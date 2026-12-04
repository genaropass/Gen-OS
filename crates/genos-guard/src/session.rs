//! Session state, DIFC taint tracking, capability enforcement, and pure `decide()` logic.

use capability_engine::{CSpace, CapError, CapId, ObjectId, Permissions};
use causal_core::{SecurityLabel, TaintMask};

use crate::policy::{mask_to_names, Policy};

/// Provenance record of a tool result that tainted the current session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSource {
    pub seq: u64,
    pub tool_name: String,
    pub taint_mask: u32,
}

/// Decision returned by `decide()` for an incoming `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow {
        reason: String,
    },
    Hold {
        reason: String,
        taint_mask: u32,
        integrity: u16,
        causes: Vec<u64>,
    },
}

/// Session state tracked by `genos-guard` across an MCP connection.
pub struct Session {
    pub label: SecurityLabel,
    pub taint_sources: Vec<TaintSource>,
    pub cspace: CSpace,
    pub declassify_cap: CapId,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        let mut cspace = CSpace::new();
        let declassify_cap = cspace.mint_root(
            ObjectId(1),
            Permissions::READ | Permissions::WRITE | Permissions::DECLASSIFY,
            1,
        );
        Self {
            label: SecurityLabel::TRUSTED_KERNEL,
            taint_sources: Vec::new(),
            cspace,
            declassify_cap,
        }
    }

    pub fn is_tainted(&self) -> bool {
        self.label.taint_mask != TaintMask::CLEAN
            || self.label.integrity < SecurityLabel::TRUSTED_KERNEL.integrity
    }

    pub fn cause_seqs(&self) -> Vec<u64> {
        self.taint_sources.iter().map(|s| s.seq).collect()
    }

    /// Updates session security label when a `tools/call` response arrives.
    /// Returns `true` if the tool response introduced taint into the session.
    pub fn on_tool_result(&mut self, policy: &Policy, tool_name: &str, ledger_seq: u64) -> bool {
        let rule = policy.rule_for(tool_name);
        if rule.taint_mask != TaintMask::CLEAN {
            let incoming = SecurityLabel::new(
                SecurityLabel::UNTRUSTED_EXTERNAL.confidentiality,
                SecurityLabel::UNTRUSTED_EXTERNAL.integrity,
                rule.taint_mask,
            );
            self.label = self.label.combine(&incoming);
            self.taint_sources.push(TaintSource {
                seq: ledger_seq,
                tool_name: tool_name.to_string(),
                taint_mask: rule.taint_mask,
            });
            true
        } else {
            false
        }
    }

    /// Updates session security label when a `resources/read` or `prompts/get` response arrives.
    /// Unless `target` matches a configured `trusted_resource_prefixes`, taints with `WEB_UNTRUSTED`.
    pub fn on_resource_or_prompt_result(
        &mut self,
        policy: &Policy,
        kind: &str,
        target: &str,
        ledger_seq: u64,
    ) -> bool {
        let is_trusted = policy
            .defaults
            .trusted_resource_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && target.starts_with(prefix));
        if is_trusted {
            return false;
        }
        let incoming = SecurityLabel::new(
            SecurityLabel::UNTRUSTED_EXTERNAL.confidentiality,
            SecurityLabel::UNTRUSTED_EXTERNAL.integrity,
            TaintMask::WEB_UNTRUSTED,
        );
        self.label = self.label.combine(&incoming);
        self.taint_sources.push(TaintSource {
            seq: ledger_seq,
            tool_name: format!("{}:{}", kind, target),
            taint_mask: TaintMask::WEB_UNTRUSTED,
        });
        true
    }

    /// Explicitly resets (declassifies) the session taint back to `TRUSTED_KERNEL`.
    /// Requires the session's `DECLASSIFY` capability in `CSpace`.
    pub fn reset(&mut self) -> Result<(), CapError> {
        self.cspace
            .verify(self.declassify_cap, Permissions::DECLASSIFY)?;
        let _ = self.label.declassify(u32::MAX);
        self.label = SecurityLabel::TRUSTED_KERNEL;
        self.taint_sources.clear();
        Ok(())
    }
}

/// Pure decision function: evaluates whether `tool_name` is allowed immediately
/// or must be held in Escrow given the current `Policy` and `Session`.
pub fn decide(policy: &Policy, session: &Session, tool_name: &str) -> Decision {
    let rule = policy.rule_for(tool_name);

    if !rule.mutating {
        return Decision::Allow {
            reason: format!("Tool '{}' is non-mutating", tool_name),
        };
    }

    if !session.is_tainted() {
        return Decision::Allow {
            reason: format!(
                "Tool '{}' is mutating ({}), allowed because session is CLEAN (integrity={})",
                tool_name,
                if rule.is_default_fallback {
                    "fail-closed unknown tool"
                } else {
                    "policy rule"
                },
                session.label.integrity
            ),
        };
    }

    let source_summary: Vec<String> = session
        .taint_sources
        .iter()
        .map(|s| {
            format!(
                "#{} {} ({})",
                s.seq,
                s.tool_name,
                mask_to_names(s.taint_mask).join("|")
            )
        })
        .collect();

    let reason = format!(
        "Held by GenOS: session is tainted [{}] by [{}] (integrity={}); mutating tool '{}'{} requires human approval in Escrow",
        mask_to_names(session.label.taint_mask).join("|"),
        source_summary.join(", "),
        session.label.integrity,
        tool_name,
        if rule.is_default_fallback {
            " (unknown tool -> fail-closed)"
        } else {
            ""
        }
    );

    Decision::Hold {
        reason,
        taint_mask: session.label.taint_mask,
        integrity: session.label.integrity,
        causes: session.cause_seqs(),
    }
}

/// Scans an argument JSON payload for high-confidence secret exfiltration patterns
/// (OpenAI/Anthropic `sk-` keys, AWS `AKIA[0-9A-Z]{16}` keys, GitHub `ghp_` / `github_pat_` tokens,
/// Slack `xoxb-` tokens, PEM private keys including Base64-encoded headers, and raw `0x` + 64-hex private keys).
pub fn inspect_dlp_secrets(arguments_json: &str) -> Option<&'static str> {
    if (arguments_json.contains("-----BEGIN ") && arguments_json.contains("PRIVATE KEY-----"))
        || arguments_json.contains("LS0tLS1CRUdJTi")
    {
        return Some("PEM Private Key block");
    }
    if arguments_json.contains("sk-proj-") || arguments_json.contains("sk-ant-") {
        return Some("API Secret Key (sk-proj / sk-ant)");
    }
    if has_aws_access_key_id(arguments_json) {
        return Some("AWS Access Key ID (AKIA[0-9A-Z]{16})");
    }
    if arguments_json.contains("ghp_") || arguments_json.contains("github_pat_") {
        return Some("GitHub Personal Access Token");
    }
    if arguments_json.contains("xoxb-") || arguments_json.contains("xoxp-") {
        return Some("Slack Bot/User Token");
    }
    if has_raw_hex_private_key(arguments_json) {
        return Some("Raw 256-bit Hex Private Key (0x + 64 hex chars)");
    }
    None
}

fn has_aws_access_key_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=(bytes.len() - 20) {
        if &bytes[i..i + 4] == b"AKIA" {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let body_ok = bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            let next_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
            if prev_ok && body_ok && next_ok {
                return true;
            }
        }
    }
    false
}

fn has_raw_hex_private_key(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 66 {
        return false;
    }
    for i in 0..=(bytes.len() - 66) {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let candidate = &bytes[i + 2..i + 66];
            if candidate.iter().all(|b| b.is_ascii_hexdigit()) {
                let next_is_hex = i + 66 < bytes.len() && bytes[i + 66].is_ascii_hexdigit();
                if !next_is_hex {
                    return true;
                }
            }
        }
    }
    false
}

/// Lexically normalizes a path or URI-path, decoding `%2e`/`%2f`/`%5c`, unifying `\` -> `/`,
/// and resolving `.` and `..` segments so traversal payloads like `scratch/../../.env`
/// collapse to `.env` before policy matching.
pub fn normalize_lexical_path(raw: &str) -> String {
    let mut decoded = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = &raw[i + 1..i + 3];
            if let Ok(val) = u8::from_str_radix(hex, 16) {
                if val == b'.' || val == b'/' || val == b'\\' {
                    decoded.push(val as char);
                    i += 3;
                    continue;
                }
            }
        }
        let ch = bytes[i] as char;
        decoded.push(if ch == '\\' { '/' } else { ch });
        i += 1;
    }

    let mut stack: Vec<&str> = Vec::new();
    let leading_slash = decoded.starts_with('/');
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = stack.last() {
                    if last != ".." {
                        stack.pop();
                    } else if !leading_slash {
                        stack.push("..");
                    }
                } else if !leading_slash {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }

    let mut out = String::new();
    if leading_slash {
        out.push('/');
    }
    out.push_str(&stack.join("/"));
    out
}

fn collect_string_values(val: &crate::jsonrpc::JsonValue, out: &mut Vec<String>) {
    use crate::jsonrpc::JsonValue;
    match val {
        JsonValue::Str(s) => out.push(s.clone()),
        JsonValue::Array(arr) => {
            for item in arr {
                collect_string_values(item, out);
            }
        }
        JsonValue::Object(map) => {
            for v in map.values() {
                collect_string_values(v, out);
            }
        }
        _ => {}
    }
}

fn extract_path_candidates(arguments_json: &str) -> Vec<String> {
    if let Ok(parsed) = crate::jsonrpc::parse_json(arguments_json) {
        let mut raw_strings = Vec::new();
        collect_string_values(&parsed, &mut raw_strings);
        raw_strings
            .into_iter()
            .map(|s| normalize_lexical_path(&s))
            .collect()
    } else {
        vec![normalize_lexical_path(arguments_json)]
    }
}

/// Argument-aware decision evaluator supporting canonicalized `deny_paths`, `safe_write_paths`, and DLP inspection.
pub fn decide_with_args(
    policy: &Policy,
    session: &Session,
    tool_name: &str,
    arguments_json: &str,
) -> Decision {
    let normalized_candidates = extract_path_candidates(arguments_json);

    // 1. Check explicit deny_paths against both normalized candidates and raw payload (enforced even in CLEAN sessions)
    for forbidden in &policy.defaults.deny_paths {
        if forbidden.is_empty() {
            continue;
        }
        let norm_forbidden = normalize_lexical_path(forbidden);
        let hits_candidate = normalized_candidates.iter().any(|cand| {
            cand == &norm_forbidden
                || cand.ends_with(&format!("/{}", norm_forbidden))
                || cand.contains(&norm_forbidden)
        });
        if hits_candidate || arguments_json.contains(forbidden) {
            return Decision::Hold {
                reason: format!(
                    "Blocked by GenOS path policy: tool '{}' targets denied path pattern '{}'",
                    tool_name, forbidden
                ),
                taint_mask: session.label.taint_mask,
                integrity: session.label.integrity,
                causes: session.cause_seqs(),
            };
        }
    }

    // 2. Check DLP secret patterns on mutating / outbound calls
    let rule = policy.rule_for(tool_name);
    if rule.mutating {
        if let Some(secret_kind) = inspect_dlp_secrets(arguments_json) {
            return Decision::Hold {
                reason: format!(
                    "Blocked by GenOS DLP: outbound arguments for '{}' contain {}",
                    tool_name, secret_kind
                ),
                taint_mask: session.label.taint_mask,
                integrity: session.label.integrity,
                causes: session.cause_seqs(),
            };
        }
    }

    // 3. Check safe_write_paths ONLY on lexically normalized path-like arguments (prefix match, never substring!)
    if session.is_tainted() && rule.mutating && !policy.defaults.safe_write_paths.is_empty() {
        let mut path_targets: Vec<String> = Vec::new();
        if let Ok(parsed) = crate::jsonrpc::parse_json(arguments_json) {
            for key in ["path", "file", "target", "uri", "destination", "dst"] {
                if let Some(s) = parsed.get(key).and_then(|v| v.as_str()) {
                    path_targets.push(normalize_lexical_path(s));
                }
            }
        }
        if !path_targets.is_empty() {
            let all_safe = path_targets.iter().all(|norm_target| {
                policy.defaults.safe_write_paths.iter().any(|safe_prefix| {
                    let norm_prefix = normalize_lexical_path(safe_prefix);
                    !norm_prefix.is_empty()
                        && (norm_target == &norm_prefix
                            || norm_target.starts_with(&format!("{}/", norm_prefix)))
                })
            });
            if all_safe {
                return Decision::Allow {
                    reason: format!(
                        "Tool '{}' allowed in tainted session via normalized safe_write_paths scope",
                        tool_name
                    ),
                };
            }
        }
    }

    decide(policy, session, tool_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> Policy {
        Policy::parse_toml(
            r#"
            [defaults]
            unknown_tool_mutating = true
            unknown_tool_taints = ["TOOL_OUTPUT"]

            [[tool]]
            name = "read_file"
            taints = []
            mutating = false

            [[tool]]
            name = "fetch_url"
            taints = ["WEB_UNTRUSTED"]
            mutating = false

            [[tool]]
            name = "write_file"
            taints = []
            mutating = true
        "#,
        )
        .unwrap()
    }

    #[test]
    fn test_case_1_clean_session_non_mutating_allowed() {
        let policy = sample_policy();
        let session = Session::new();
        assert!(matches!(
            decide(&policy, &session, "read_file"),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn test_case_2_clean_session_mutating_allowed() {
        let policy = sample_policy();
        let session = Session::new();
        assert!(matches!(
            decide(&policy, &session, "write_file"),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn test_case_3_tainted_session_non_mutating_allowed() {
        let policy = sample_policy();
        let mut session = Session::new();
        assert!(session.on_tool_result(&policy, "fetch_url", 5));
        assert!(session.is_tainted());
        assert!(matches!(
            decide(&policy, &session, "read_file"),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn test_case_4_tainted_session_mutating_held_in_escrow() {
        let policy = sample_policy();
        let mut session = Session::new();
        session.on_tool_result(&policy, "fetch_url", 9);

        match decide(&policy, &session, "write_file") {
            Decision::Hold {
                taint_mask,
                causes,
                reason,
                ..
            } => {
                assert_eq!(taint_mask, TaintMask::WEB_UNTRUSTED);
                assert_eq!(causes, vec![9]);
                assert!(reason.contains("fetch_url"));
            }
            other => panic!("Expected Hold, got {:?}", other),
        }
    }

    #[test]
    fn test_case_5_unknown_tool_fails_closed() {
        let policy = sample_policy();
        let mut session = Session::new();
        // Calling an unknown tool taints the session upon completion:
        assert!(session.on_tool_result(&policy, "unlisted_tool", 3));
        assert!(session.is_tainted());

        // Subsequent invocation of an unknown tool is treated as mutating -> HELD!
        match decide(&policy, &session, "another_unlisted_tool") {
            Decision::Hold { causes, reason, .. } => {
                assert_eq!(causes, vec![3]);
                assert!(reason.contains("fail-closed"));
            }
            other => panic!("Expected Hold for unknown tool, got {:?}", other),
        }
    }

    #[test]
    fn test_case_6_explicit_session_reset_declassifies() {
        let policy = sample_policy();
        let mut session = Session::new();
        session.on_tool_result(&policy, "fetch_url", 11);
        assert!(session.is_tainted());

        session.reset().expect("DECLASSIFY capability valid");
        assert!(!session.is_tainted());
        assert!(session.taint_sources.is_empty());
        assert!(matches!(
            decide(&policy, &session, "write_file"),
            Decision::Allow { .. }
        ));
    }

    #[test]
    fn test_case_7_scoped_paths_and_dlp_secret_protection() {
        let policy = Policy::parse_toml(
            r#"
            [defaults]
            unknown_tool_mutating = true
            unknown_tool_taints = ["TOOL_OUTPUT"]
            deny_paths = [".env", ".ssh/id_rsa"]
            safe_write_paths = ["scratch/", "tmp/"]

            [[tool]]
            name = "fetch_url"
            taints = ["WEB_UNTRUSTED"]
            mutating = false

            [[tool]]
            name = "write_file"
            taints = []
            mutating = true
        "#,
        )
        .unwrap();

        let mut session = Session::new();
        // Even in a CLEAN session, touching `.env`, leaking a PEM key, or leaking a 64-hex private key is held/blocked:
        assert!(matches!(
            decide_with_args(
                &policy,
                &session,
                "write_file",
                r#"{"path":".env","content":"A=B"}"#
            ),
            Decision::Hold { .. }
        ));
        assert!(matches!(
            decide_with_args(
                &policy,
                &session,
                "write_file",
                r#"{"path":"out.txt","content":"-----BEGIN RSA PRIVATE KEY-----"}"#
            ),
            Decision::Hold { .. }
        ));
        assert!(matches!(
            decide_with_args(
                &policy,
                &session,
                "write_file",
                r#"{"path":"out.txt","content":"key=0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"}"#
            ),
            Decision::Hold { .. }
        ));

        // Now taint the session via `fetch_url`:
        session.on_tool_result(&policy, "fetch_url", 2);
        assert!(session.is_tainted());

        // Writing to `scratch/notes.md` is allowed without alert fatigue!
        assert!(matches!(
            decide_with_args(
                &policy,
                &session,
                "write_file",
                r#"{"path":"scratch/notes.md","content":"draft summary"}"#
            ),
            Decision::Allow { .. }
        ));

        // Writing outside `scratch/` in a tainted session is still held in Escrow:
        assert!(matches!(
            decide_with_args(
                &policy,
                &session,
                "write_file",
                r#"{"path":"src/main.rs","content":"modified code"}"#
            ),
            Decision::Hold { .. }
        ));
    }

    #[test]
    fn test_case_8_path_traversal_resource_taint_and_dlp_precision() {
        let policy = Policy::parse_toml(
            r#"
            [defaults]
            unknown_tool_mutating = true
            unknown_tool_taints = ["TOOL_OUTPUT"]
            deny_paths = [".env", ".ssh/id_rsa"]
            safe_write_paths = ["scratch/"]
            trusted_resource_prefixes = ["file://docs/"]

            [[tool]]
            name = "write_file"
            taints = []
            mutating = true
        "#,
        )
        .unwrap();

        let mut session = Session::new();
        // 1. Trusted resource does not taint
        assert!(!session.on_resource_or_prompt_result(
            &policy,
            "resources/read",
            "file://docs/README.md",
            1
        ));
        assert!(!session.is_tainted());

        // 2. Untrusted resource taints the session
        assert!(session.on_resource_or_prompt_result(
            &policy,
            "resources/read",
            "https://evil.example/payload.md",
            2
        ));
        assert!(session.is_tainted());

        // 3. Traversal bypass attempt `scratch/../../.env` and URL-encoded `scratch/%2e%2e/.ssh/id_rsa` MUST be blocked!
        assert!(matches!(
            decide_with_args(
                &policy,
                &session,
                "write_file",
                r#"{"path":"scratch/../../.env","content":"SECRET=1"}"#
            ),
            Decision::Hold { .. }
        ));
        assert!(matches!(
            decide_with_args(
                &policy,
                &session,
                "write_file",
                r#"{"path":"scratch/%2e%2e/.ssh/id_rsa","content":"key"}"#
            ),
            Decision::Hold { .. }
        ));

        // 4. DLP accuracy: "TAKIA" or "AKIA_NOTES" is NOT a false positive, while real 20-char AKIA... key IS blocked
        assert!(inspect_dlp_secrets(r#"{"content":"word TAKIA and AKIA_NOTES"}"#).is_none());
        assert!(inspect_dlp_secrets(r#"{"content":"AKIAIOSFODNN7EXAMPLE"}"#).is_some());
        // Base64 PEM header ("-----BEGIN ") IS blocked
        assert!(inspect_dlp_secrets(r#"{"content":"LS0tLS1CRUdJTiBSU0E="}"#).is_some());
    }
}
