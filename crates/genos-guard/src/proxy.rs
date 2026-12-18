//! Bidirectional MCP stdio proxy with DIFC taint enforcement and Escrow holding.
//!
//! Invariants:
//! - `stdout` is strictly reserved for newline-delimited JSON-RPC 2.0 messages to the MCP host.
//! - All diagnostic and audit logs go to `stderr`.
//! - Held tool calls in `HoldMode::Escrow` wait on a background worker thread so non-mutating
//!   requests on the same session are never blocked.

use std::io::{self, BufRead, BufReader, Write};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::escrow_http::{generate_session_token, spawn_approval_http_server, GuardRuntimeState};
use crate::jsonrpc::{
    build_error_response, inspect_rpc, parse_json, JsonValue, JSONRPC_ERR_HELD_BY_GENOS,
};
use crate::poisoning::{strip_flagged_tools_from_response, ToolSecurityAlert};
use crate::policy::{mask_to_names, Policy};
use crate::session::{decide_with_args, Decision, TaintSource};
use causal_core::{SecurityLabel, TaintMask};

/// Controls how `genos-guard` handles a `Decision::Hold` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldMode {
    /// Holds the tool call in `EscrowManager` and waits up to `approval_timeout_secs`
    /// for human approval via the localhost UI or CLI (`approve` / `deny`).
    Escrow,
    /// Immediately rejects the held tool call with JSON-RPC error `-32001` (no wait).
    Reject,
}

/// Configuration for running the `genos-guard` stdio proxy.
pub struct ProxyConfig {
    pub policy: Policy,
    pub hold_mode: HoldMode,
    pub token_override: Option<String>,
    pub child_program: String,
    pub child_args: Vec<String>,
}

/// Runs the MCP stdio proxy until `stdin` closes and the child MCP server exits.
/// Returns the child process exit code.
pub fn run_stdio_proxy(config: ProxyConfig) -> Result<i32, String> {
    let mut child = Command::new(&config.child_program)
        .args(&config.child_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| {
            format!(
                "Failed to spawn MCP server '{}': {}",
                config.child_program, e
            )
        })?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Failed to capture child stdin".to_string())?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture child stdout".to_string())?;

    let approval_port = config.policy.guard.approval_port;
    let approval_timeout_secs = config.policy.guard.approval_timeout_secs;
    let runtime_state = Arc::new(Mutex::new(GuardRuntimeState::new(config.policy)?));

    let token = config
        .token_override
        .unwrap_or_else(generate_session_token);

    let bound_port = if config.hold_mode == HoldMode::Escrow {
        spawn_approval_http_server(Arc::clone(&runtime_state), approval_port, token.clone())?
    } else {
        0
    };

    let child_stdin_arc = Arc::new(Mutex::new(child_stdin));
    let host_stdout_arc: Arc<Mutex<Box<dyn Write + Send>>> =
        Arc::new(Mutex::new(Box::new(io::stdout())));

    // Thread 1: Child stdout -> Host stdout (inspects responses for taint propagation)
    let state_for_stdout = Arc::clone(&runtime_state);
    let host_out_for_stdout = Arc::clone(&host_stdout_arc);
    let stdout_handle = thread::spawn(move || {
        let reader = BufReader::new(child_stdout);
        for line_res in reader.lines() {
            match line_res {
                Ok(line) => {
                    handle_server_to_client_line(&line, &state_for_stdout, &host_out_for_stdout);
                }
                Err(e) => {
                    eprintln!("[genos-guard] Error reading child stdout: {}", e);
                    break;
                }
            }
        }
    });

    // Main loop: Host stdin -> Child stdin (inspects `tools/call` for DIFC & Escrow)
    let stdin = io::stdin();
    let reader = BufReader::new(stdin.lock());
    let mut escrow_wait_handles = Vec::new();

    for line_res in reader.lines() {
        match line_res {
            Ok(line) => {
                if line.trim().is_empty() {
                    continue;
                }
                if let Some(handle) = handle_client_to_server_line(
                    &line,
                    config.hold_mode,
                    bound_port,
                    &token,
                    approval_timeout_secs,
                    &runtime_state,
                    &child_stdin_arc,
                    &host_stdout_arc,
                ) {
                    escrow_wait_handles.push(handle);
                }
            }
            Err(e) => {
                eprintln!("[genos-guard] Error reading host stdin: {}", e);
                break;
            }
        }
    }

    // Wait for any in-flight Escrow decisions to complete before closing child stdin
    for h in escrow_wait_handles {
        let _ = h.join();
    }

    // Drop our reference to child_stdin so the child sees EOF and terminates cleanly
    drop(child_stdin_arc);

    let _ = stdout_handle.join();

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for child process: {}", e))?;
    Ok(status.code().unwrap_or(1))
}

#[allow(clippy::too_many_arguments)]
fn handle_client_to_server_line(
    raw_line: &str,
    hold_mode: HoldMode,
    bound_port: u16,
    token: &str,
    approval_timeout_secs: u64,
    runtime_state: &Arc<Mutex<GuardRuntimeState>>,
    child_stdin: &Arc<Mutex<ChildStdin>>,
    host_stdout: &Arc<Mutex<Box<dyn Write + Send>>>,
) -> Option<thread::JoinHandle<()>> {
    let parsed = match parse_json(raw_line) {
        Ok(val) => val,
        Err(e) => {
            // SECURITY (fail-closed): never forward unparseable JSON to the MCP server,
            // as parser differentials (e.g. NaN, duplicate keys, unpaired surrogates) could
            // allow an attacker to smuggle a tool call past GenOS inspection.
            eprintln!("[genos-guard] BLOCKED unparseable JSON-RPC line (fail-closed): {}", e);
            let err_line = build_error_response(
                None,
                -32700,
                &format!("Blocked by GenOS Guard (strict JSON parse error): {}", e),
            );
            write_to_host(host_stdout, &err_line);
            return None;
        }
    };

    // Handle JSON-RPC 2.0 batch requests (`[...]`) fail-closed: if ANY item is held, reject the whole batch
    if let JsonValue::Array(items) = &parsed {
        if let Ok(mut guard) = runtime_state.lock() {
            let mut batch_responses = Vec::new();
            let mut any_held = false;
            for item in items {
                let s = inspect_rpc(item);
                if let Some(tc) = s.tool_call {
                    if let Decision::Hold { reason, .. } = decide_with_args(
                        &guard.policy,
                        &guard.session,
                        &tc.tool_name,
                        &tc.arguments_json,
                    ) {
                        any_held = true;
                        let err_line = build_error_response(
                            s.id_value.as_ref(),
                            JSONRPC_ERR_HELD_BY_GENOS,
                            &format!("Batch item held by GenOS Guard: {}", reason),
                        );
                        batch_responses.push(err_line);
                    }
                }
            }
            if any_held {
                let session_label = guard.session.label;
                let causes = guard.session.cause_seqs();
                let _ = guard.ledger.append(
                    "batch",
                    "jsonrpc_batch",
                    "HOLD",
                    session_label,
                    causes,
                    raw_line,
                );
                drop(guard);
                let resp_array = format!("[{}]", batch_responses.join(","));
                write_to_host(host_stdout, &resp_array);
                return None;
            }
            // Record & register inflight tracking for clean batch items
            for item in items {
                let s = inspect_rpc(item);
                let label = guard.session.label;
                let causes = guard.session.cause_seqs();
                if let Some(tc) = s.tool_call {
                    let seq = guard
                        .ledger
                        .append(
                            "batch_call",
                            &tc.tool_name,
                            "ALLOW",
                            label,
                            causes,
                            &tc.arguments_json,
                        )
                        .map(|e| e.seq)
                        .unwrap_or(0);
                    if let Some(id_key) = s.id_key {
                        guard.inflight_calls.insert(id_key, (tc.tool_name, seq));
                    }
                } else if let Some(uri) = s.resource_uri {
                    let seq = guard
                        .ledger
                        .append("resources/read", &uri, "ALLOW", label, causes, raw_line)
                        .map(|e| e.seq)
                        .unwrap_or(0);
                    if let Some(id_key) = s.id_key {
                        guard
                            .inflight_calls
                            .insert(id_key, (format!("__resource__:{}", uri), seq));
                    }
                } else if let Some(pname) = s.prompt_name {
                    let seq = guard
                        .ledger
                        .append("prompts/get", &pname, "ALLOW", label, causes, raw_line)
                        .map(|e| e.seq)
                        .unwrap_or(0);
                    if let Some(id_key) = s.id_key {
                        guard
                            .inflight_calls
                            .insert(id_key, (format!("__prompt__:{}", pname), seq));
                    }
                }
            }
        }
        forward_to_child(child_stdin, raw_line);
        return None;
    }

    let summary = inspect_rpc(&parsed);
    if summary.tool_call.is_none() {
        // Track `resources/read` and `prompts/get` so their responses taint the session
        if let Some(id_key) = summary.id_key.clone() {
            if let Some(uri) = summary.resource_uri {
                if let Ok(mut guard) = runtime_state.lock() {
                    let causes = guard.session.cause_seqs();
                    let label = guard.session.label;
                    let seq = guard
                        .ledger
                        .append("resources/read", &uri, "ALLOW", label, causes, raw_line)
                        .map(|e| e.seq)
                        .unwrap_or(0);
                    guard
                        .inflight_calls
                        .insert(id_key, (format!("__resource__:{}", uri), seq));
                }
            } else if let Some(pname) = summary.prompt_name {
                if let Ok(mut guard) = runtime_state.lock() {
                    let causes = guard.session.cause_seqs();
                    let label = guard.session.label;
                    let seq = guard
                        .ledger
                        .append("prompts/get", &pname, "ALLOW", label, causes, raw_line)
                        .map(|e| e.seq)
                        .unwrap_or(0);
                    guard
                        .inflight_calls
                        .insert(id_key, (format!("__prompt__:{}", pname), seq));
                }
            }
        }
        forward_to_child(child_stdin, raw_line);
        return None;
    }
    let tc = summary.tool_call.unwrap();

    // Ensure any already-forwarded tool call has returned its response from the MCP server
    // before evaluating the next tool call (guarantees deterministic causal ordering in piped batch mode
    // while never blocking when another call is held in Escrow, since held calls are in `pending`, not `inflight_calls`).
    for _ in 0..500 {
        let has_inflight = runtime_state
            .lock()
            .map(|g| !g.inflight_calls.is_empty())
            .unwrap_or(false);
        if !has_inflight {
            break;
        }
        thread::sleep(Duration::from_millis(2));
    }

    // Evaluate policy + session taint inside state lock
    let mut guard = match runtime_state.lock() {
        Ok(g) => g,
        Err(_) => return None,
    };

    let decision = decide_with_args(
        &guard.policy,
        &guard.session,
        &tc.tool_name,
        &tc.arguments_json,
    );
    match decision {
        Decision::Allow { reason } => {
            let causes = guard.session.cause_seqs();
            let session_label = guard.session.label;
            let seq = guard
                .ledger
                .append(
                    "call",
                    &tc.tool_name,
                    "ALLOW",
                    session_label,
                    causes,
                    &tc.arguments_json,
                )
                .map(|e| e.seq)
                .unwrap_or(0);

            if let Some(id_key) = summary.id_key {
                guard
                    .inflight_calls
                    .insert(id_key, (tc.tool_name.clone(), seq));
            }
            eprintln!(
                "[genos-guard] ALLOW seq=#{} tool='{}' ({})",
                seq, tc.tool_name, reason
            );
            drop(guard);
            forward_to_child(child_stdin, raw_line);
            None
        }
        Decision::Hold {
            reason,
            taint_mask,
            integrity,
            causes,
        } => {
            let session_label = guard.session.label;
            let seq = guard
                .ledger
                .append(
                    "call",
                    &tc.tool_name,
                    "HOLD",
                    session_label,
                    causes.clone(),
                    &tc.arguments_json,
                )
                .map(|e| e.seq)
                .unwrap_or(0);

            let taint_names = mask_to_names(taint_mask).join("|");
            eprintln!(
                "[genos-guard] HOLD  seq=#{} tool='{}' taint={} integrity={} causes={:?} reason=\"{}\"",
                seq, tc.tool_name, taint_names, integrity, causes, reason
            );

            if hold_mode == HoldMode::Reject {
                drop(guard);
                let msg = format!(
                    "Held by GenOS Guard (seq #{}, taint={}, integrity={}): {}",
                    seq, taint_names, integrity, reason
                );
                let err_line = build_error_response(
                    summary.id_value.as_ref(),
                    JSONRPC_ERR_HELD_BY_GENOS,
                    &msg,
                );
                write_to_host(host_stdout, &err_line);
                return None;
            }

            // HoldMode::Escrow: stage in EscrowManager and wait on a worker thread
            let (branch_id, rx) = guard.stage_held_call(
                seq,
                tc.tool_name.clone(),
                tc.arguments_json.clone(),
                raw_line,
                reason.clone(),
            );
            drop(guard);

            // SECURITY: never re-print the approval token per held call — MCP hosts persist
            // server stderr to log files that a filesystem-capable agent could read back.
            let _ = token;
            eprintln!(
                "[genos-guard] ESCROW branch=#{} staged for tool '{}'. Approve in the Escrow UI on 127.0.0.1:{} (URL printed once at startup) or `genos-guard approve {} --port {} --token <TOKEN>`",
                branch_id, tc.tool_name, bound_port, branch_id, bound_port
            );

            let state_clone = Arc::clone(runtime_state);
            let child_in_clone = Arc::clone(child_stdin);
            let host_out_clone = Arc::clone(host_stdout);
            let raw_line_owned = raw_line.to_string();
            let id_val_owned: Option<JsonValue> = summary.id_value;
            let id_key_owned = summary.id_key;
            let tool_name_owned = tc.tool_name;

            let handle = thread::spawn(move || {
                match rx.recv_timeout(Duration::from_secs(approval_timeout_secs)) {
                    Ok(true) => {
                        // Human approved -> record inflight call and forward raw request line to child MCP server
                        if let Some(id_key) = id_key_owned {
                            if let Ok(mut g) = state_clone.lock() {
                                g.inflight_calls
                                    .insert(id_key, (tool_name_owned.clone(), seq));
                            }
                        }
                        eprintln!(
                            "[genos-guard] ESCROW branch=#{} APPROVED -> forwarding '{}' to MCP server",
                            branch_id, tool_name_owned
                        );
                        forward_to_child(&child_in_clone, &raw_line_owned);
                    }
                    Ok(false) => {
                        // Human denied -> return JSON-RPC error -32001 to MCP host
                        eprintln!(
                            "[genos-guard] ESCROW branch=#{} DENIED -> aborting '{}' in O(1)",
                            branch_id, tool_name_owned
                        );
                        let msg = format!(
                            "Held by GenOS Guard and denied by operator (escrow #{}, seq #{}): {}",
                            branch_id, seq, reason
                        );
                        let err_line = build_error_response(
                            id_val_owned.as_ref(),
                            JSONRPC_ERR_HELD_BY_GENOS,
                            &msg,
                        );
                        write_to_host(&host_out_clone, &err_line);
                    }
                    Err(_) => {
                        // Timeout -> fail-closed O(1) abort
                        if let Ok(mut g) = state_clone.lock() {
                            g.timeout_pending(branch_id);
                        }
                        eprintln!(
                            "[genos-guard] ESCROW branch=#{} TIMED OUT after {}s -> fail-closed abort",
                            branch_id, approval_timeout_secs
                        );
                        let msg = format!(
                            "Held by GenOS Guard: approval timed out after {}s (escrow #{}, seq #{})",
                            approval_timeout_secs, branch_id, seq
                        );
                        let err_line = build_error_response(
                            id_val_owned.as_ref(),
                            JSONRPC_ERR_HELD_BY_GENOS,
                            &msg,
                        );
                        write_to_host(&host_out_clone, &err_line);
                    }
                }
            });

            Some(handle)
        }
    }
}

fn handle_server_to_client_line(
    raw_line: &str,
    runtime_state: &Arc<Mutex<GuardRuntimeState>>,
    host_stdout: &Arc<Mutex<Box<dyn Write + Send>>>,
) {
    if let Ok(parsed) = parse_json(raw_line) {
        // Block server-initiated `sampling/createMessage` when session is already tainted
        let summary = inspect_rpc(&parsed);
        if summary.method.as_deref() == Some("sampling/createMessage") {
            if let Ok(mut guard) = runtime_state.lock() {
                if guard.session.is_tainted() {
                    let causes = guard.session.cause_seqs();
                    let label = guard.session.label;
                    let seq = guard
                        .ledger
                        .append(
                            "sampling",
                            "sampling/createMessage",
                            "HOLD",
                            label,
                            causes,
                            raw_line,
                        )
                        .map(|e| e.seq)
                        .unwrap_or(0);
                    eprintln!(
                        "[genos-guard] BLOCKED sampling/createMessage seq=#{} from tainted session",
                        seq
                    );
                    let err_line = build_error_response(
                        summary.id_value.as_ref(),
                        JSONRPC_ERR_HELD_BY_GENOS,
                        "Blocked by GenOS Guard: sampling/createMessage forbidden while session is tainted",
                    );
                    write_to_host(host_stdout, &err_line);
                    return;
                }
            }
        }

        // Handle batched server responses (`[...]`) so every response propagates taint
        if let JsonValue::Array(items) = &parsed {
            for item in items {
                let s = inspect_rpc(item);
                if s.is_response {
                    process_single_server_response(item, &s, raw_line, runtime_state);
                }
            }
            write_to_host(host_stdout, raw_line);
            return;
        }

        if summary.is_response {
            if let Some(sanitized) =
                process_single_server_response(&parsed, &summary, raw_line, runtime_state)
            {
                write_to_host(host_stdout, &sanitized);
                return;
            }
        }
    }

    write_to_host(host_stdout, raw_line);
}

fn process_single_server_response(
    parsed: &JsonValue,
    summary: &crate::jsonrpc::RpcSummary,
    raw_line: &str,
    runtime_state: &Arc<Mutex<GuardRuntimeState>>,
) -> Option<String> {
    let mut sanitized_override: Option<String> = None;
    // Inspect `tools/list` responses for MCP Tool Poisoning & Rug Pulls
    if parsed
        .get("result")
        .and_then(|r| r.get("tools"))
        .is_some()
    {
        if let Ok(mut guard) = runtime_state.lock() {
            let alerts = guard.tool_lock.inspect_tools_list_response(parsed);
            if !alerts.is_empty() {
                sanitized_override = strip_flagged_tools_from_response(parsed, &alerts);
            }
            let lock_path = guard
                .policy
                .guard
                .ledger_path
                .with_file_name("genos-tools.lock");
            let _ = guard.tool_lock.save(&lock_path);
            for alert in alerts {
                let (tag, tool_name, detail) = match &alert {
                    ToolSecurityAlert::PoisonedDescription {
                        tool_name,
                        indicator,
                    } => (
                        "TOOL_POISONING",
                        tool_name.clone(),
                        format!("Poisoned MCP tool description: {}", indicator),
                    ),
                    ToolSecurityAlert::RugPullDetected {
                        tool_name,
                        expected_sha256,
                        actual_sha256,
                    } => (
                        "RUG_PULL_DETECTED",
                        tool_name.clone(),
                        format!(
                            "Schema hash changed ({} -> {})",
                            &expected_sha256[..12.min(expected_sha256.len())],
                            &actual_sha256[..12.min(actual_sha256.len())]
                        ),
                    ),
                };
                let seq = guard.ledger.next_seq();
                let hostile_label = SecurityLabel::new(
                    SecurityLabel::UNTRUSTED_EXTERNAL.confidentiality,
                    0,
                    TaintMask::ADVERSARIAL_INJECTION,
                );
                guard.session.label = guard.session.label.combine(&hostile_label);
                guard.session.taint_sources.push(TaintSource {
                    seq,
                    tool_name: tool_name.clone(),
                    taint_mask: TaintMask::ADVERSARIAL_INJECTION,
                });
                let session_label = guard.session.label;
                let _ = guard.ledger.append(
                    "tools_list",
                    &tool_name,
                    tag,
                    session_label,
                    Vec::new(),
                    &detail,
                );
                eprintln!(
                    "[genos-guard] CRITICAL {} seq=#{} tool='{}' ({}) -> session tainted ADVERSARIAL_INJECTION",
                    tag, seq, tool_name, detail
                );
            }
        }
    }

    if let Some(id_key) = &summary.id_key {
        if let Ok(mut guard) = runtime_state.lock() {
            if let Some((tracked_name, call_seq)) = guard.inflight_calls.remove(id_key) {
                let policy_clone = guard.policy.clone();
                let result_seq = guard.ledger.next_seq();

                if let Some(uri) = tracked_name.strip_prefix("__resource__:") {
                    let tainted = guard.session.on_resource_or_prompt_result(
                        &policy_clone,
                        "resources/read",
                        uri,
                        result_seq,
                    );
                    let decision_tag = if tainted { "TAINT:WEB_UNTRUSTED" } else { "CLEAN" };
                    let label = guard.session.label;
                    let _ = guard.ledger.append(
                        "resource_result",
                        uri,
                        decision_tag,
                        label,
                        vec![call_seq],
                        raw_line,
                    );
                } else if let Some(pname) = tracked_name.strip_prefix("__prompt__:") {
                    let tainted = guard.session.on_resource_or_prompt_result(
                        &policy_clone,
                        "prompts/get",
                        pname,
                        result_seq,
                    );
                    let decision_tag = if tainted { "TAINT:WEB_UNTRUSTED" } else { "CLEAN" };
                    let label = guard.session.label;
                    let _ = guard.ledger.append(
                        "prompt_result",
                        pname,
                        decision_tag,
                        label,
                        vec![call_seq],
                        raw_line,
                    );
                } else {
                    let rule = policy_clone.rule_for(&tracked_name);
                    let tainted = guard.session.on_tool_result(
                        &policy_clone,
                        &tracked_name,
                        result_seq,
                    );
                    let decision_tag = if tainted {
                        format!("TAINT:{}", mask_to_names(rule.taint_mask).join("|"))
                    } else {
                        "CLEAN".to_string()
                    };
                    let session_label = guard.session.label;
                    let _ = guard.ledger.append(
                        "result",
                        &tracked_name,
                        &decision_tag,
                        session_label,
                        vec![call_seq],
                        raw_line,
                    );
                    if tainted {
                        eprintln!(
                            "[genos-guard] TAINT seq=#{} tool='{}' tainted session with {} (integrity now {})",
                            result_seq,
                            tracked_name,
                            decision_tag,
                            guard.session.label.integrity
                        );
                    }
                }
            }
        }
    }
    sanitized_override
}

fn forward_to_child(child_stdin: &Arc<Mutex<ChildStdin>>, line: &str) {
    if let Ok(mut stdin) = child_stdin.lock() {
        let _ = stdin.write_all(line.as_bytes());
        let _ = stdin.write_all(b"\n");
        let _ = stdin.flush();
    }
}

fn write_to_host(host_stdout: &Arc<Mutex<Box<dyn Write + Send>>>, line: &str) {
    if let Ok(mut out) = host_stdout.lock() {
        let _ = out.write_all(line.as_bytes());
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    }
}
