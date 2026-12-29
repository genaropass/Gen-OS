//! CLI entry point for `genos-guard`.
//!
//! Supported modes:
//! 1. MCP Proxy Mode:
//!    `genos-guard [--policy <path>] [--hold-mode escrow|reject] [--token <tok>] -- <command> [args...]`
//! 2. Causal Audit & Ledger Verification:
//!    `genos-guard why <seq> [--ledger <path>]`
//!    `genos-guard verify [--ledger <path>]`
//! 3. Live Escrow Operator Commands:
//!    `genos-guard pending [--port <port>] --token <tok>`
//!    `genos-guard approve <escrow_id> [--port <port>] --token <tok>`
//!    `genos-guard deny <escrow_id> [--port <port>] --token <tok>`
//!    `genos-guard reset [--port <port>] --token <tok>`

use std::env;
use std::path::PathBuf;
use std::process;

use genos_guard::escrow_http::{
    generate_session_token, send_cli_http_request, spawn_approval_http_server, GuardRuntimeState,
};
use genos_guard::eval_bench::run_agentdojo_eval;
use genos_guard::eval_event::{default_eval_policy, evaluate_action_event_json};
use genos_guard::http_proxy::{bind_mcp_http_proxy, serve_mcp_http_proxy_with_mode};
use genos_guard::jsonrpc::escape_json_str;
use genos_guard::ledger::{
    explain_why_tree, pubkey_path_for, read_all_entries, verify_ledger_with_optional_pin,
};
use genos_guard::policy::Policy;
use genos_guard::proxy::{run_stdio_proxy, HoldMode, ProxyConfig};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("genos-guard {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "eval-event" => cmd_eval_event(&args[1..]),
        "http" => cmd_http_proxy(&args[1..]),
        "selftest" | "eval" => cmd_eval(),
        "why" => cmd_why(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "pending" => cmd_http_action("GET", "/api/pending", "{}", &args[1..]),
        "approve" => {
            if args.len() < 2 {
                eprintln!("Usage: genos-guard approve <escrow_id> [--port <port>] --token <token>");
                process::exit(2);
            }
            let id: u32 = args[1].parse().unwrap_or_else(|_| {
                eprintln!("Invalid escrow_id '{}'", args[1]);
                process::exit(2);
            });
            let body = format!("{{\"id\":{}}}", id);
            cmd_http_action("POST", "/api/approve", &body, &args[2..]);
        }
        "deny" => {
            if args.len() < 2 {
                eprintln!("Usage: genos-guard deny <escrow_id> [--port <port>] --token <token>");
                process::exit(2);
            }
            let id: u32 = args[1].parse().unwrap_or_else(|_| {
                eprintln!("Invalid escrow_id '{}'", args[1]);
                process::exit(2);
            });
            let body = format!("{{\"id\":{}}}", id);
            cmd_http_action("POST", "/api/deny", &body, &args[2..]);
        }
        "reset" => cmd_http_action("POST", "/api/reset", "{}", &args[1..]),
        _ => cmd_proxy(&args),
    }
}

fn cmd_proxy(args: &[String]) {
    let mut policy_path: Option<PathBuf> = None;
    let mut hold_mode = HoldMode::Escrow;
    let mut token_override: Option<String> = None;
    let mut sep_idx: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                sep_idx = Some(i);
                break;
            }
            "--policy" => {
                if i + 1 >= args.len() {
                    eprintln!("[genos-guard] Missing argument after --policy");
                    process::exit(2);
                }
                policy_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--hold-mode" => {
                if i + 1 >= args.len() {
                    eprintln!("[genos-guard] Missing argument after --hold-mode");
                    process::exit(2);
                }
                hold_mode = match args[i + 1].as_str() {
                    "escrow" => HoldMode::Escrow,
                    "reject" => HoldMode::Reject,
                    other => {
                        eprintln!(
                            "[genos-guard] Unknown --hold-mode '{}', expected 'escrow' or 'reject'",
                            other
                        );
                        process::exit(2);
                    }
                };
                i += 2;
            }
            "--token" => {
                if i + 1 >= args.len() {
                    eprintln!("[genos-guard] Missing argument after --token");
                    process::exit(2);
                }
                token_override = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!(
                    "[genos-guard] Unrecognized option '{}'. Use `--` before the MCP server command.",
                    other
                );
                process::exit(2);
            }
        }
    }

    let sep = match sep_idx {
        Some(idx) if idx + 1 < args.len() => idx,
        _ => {
            eprintln!("[genos-guard] Error: missing `-- <mcp-server-command> [args...]`");
            print_usage();
            process::exit(2);
        }
    };

    let policy = match policy_path {
        Some(path) => match Policy::from_file(&path) {
            Ok(p) => p,
            Err(e) => {
                // Fail-closed: exit immediately if the specified policy file is invalid or missing
                eprintln!("[genos-guard] FAIL-CLOSED: {}", e);
                process::exit(1);
            }
        },
        None => {
            let default_path = PathBuf::from("genos.toml");
            if default_path.exists() {
                match Policy::from_file(&default_path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("[genos-guard] FAIL-CLOSED: {}", e);
                        process::exit(1);
                    }
                }
            } else {
                Policy::default()
            }
        }
    };

    let child_program = args[sep + 1].clone();
    let child_args = args[sep + 2..].to_vec();

    let cfg = ProxyConfig {
        policy,
        hold_mode,
        token_override,
        child_program,
        child_args,
    };

    match run_stdio_proxy(cfg) {
        Ok(code) => process::exit(code),
        Err(e) => {
            eprintln!("[genos-guard] Proxy error: {}", e);
            process::exit(1);
        }
    }
}

fn cmd_why(args: &[String]) {
    if args.is_empty() {
        eprintln!("Usage: genos-guard why <seq> [--ledger <path>]");
        process::exit(2);
    }
    let target_seq: u64 = match args[0].parse() {
        Ok(s) => s,
        Err(_) => {
            eprintln!("Invalid sequence number '{}'", args[0]);
            process::exit(2);
        }
    };
    let mut ledger_path = PathBuf::from("genos-ledger.jsonl");
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--ledger" && i + 1 < args.len() {
            ledger_path = PathBuf::from(&args[i + 1]);
            i += 2;
        } else {
            eprintln!("Unknown argument '{}'", args[i]);
            process::exit(2);
        }
    }

    match explain_why_tree(&ledger_path, target_seq) {
        Ok(tree) => {
            println!("{}", tree);
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            process::exit(1);
        }
    }
}

fn cmd_verify(args: &[String]) {
    let mut ledger_path = PathBuf::from("genos-ledger.jsonl");
    let mut pinned_root: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--ledger" && i + 1 < args.len() {
            ledger_path = PathBuf::from(&args[i + 1]);
            i += 2;
        } else if args[i] == "--pin" && i + 1 < args.len() {
            pinned_root = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("Unknown argument '{}'", args[i]);
            process::exit(2);
        }
    }

    let pub_path = pubkey_path_for(&ledger_path);
    if pub_path.exists() || pinned_root.is_some() {
        match verify_ledger_with_optional_pin(&ledger_path, &pub_path, pinned_root.as_deref()) {
            Ok((total, signed)) => {
                println!(
                    "VERIFIED OK: {} causal entries ({} XMSS-SHA256-W16 signed{}) in '{}' (anchor: '{}')",
                    total,
                    signed,
                    if pinned_root.is_some() { ", external --pin matched" } else { "" },
                    ledger_path.display(),
                    pub_path.display()
                );
            }
            Err(e) => {
                eprintln!("VERIFICATION FAILED (XMSS): {}", e);
                process::exit(1);
            }
        }
        return;
    }

    match read_all_entries(&ledger_path) {
        Ok(entries) => {
            let last_hash = entries
                .last()
                .map(|e| e.hash.as_str())
                .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000");
            println!(
                "VERIFIED OK: {} causal entries in '{}' (head SHA-256: {})",
                entries.len(),
                ledger_path.display(),
                last_hash
            );
        }
        Err(e) => {
            eprintln!("VERIFICATION FAILED: {}", e);
            process::exit(1);
        }
    }
}

fn cmd_eval_event(args: &[String]) {
    use std::io::Read;
    let mut policy_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--policy" && i + 1 < args.len() {
            policy_path = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            i += 1;
        }
    }
    let policy = match policy_path {
        Some(p) => Policy::from_file(&p).unwrap_or_else(|e| {
            eprintln!("[genos-guard] Policy error: {}", e);
            process::exit(2);
        }),
        None => default_eval_policy(),
    };
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("[genos-guard] Failed reading stdin: {}", e);
        process::exit(1);
    }
    let decision = evaluate_action_event_json(input.trim(), &policy);
    println!("{}", decision.to_json_line());
}

fn cmd_init(args: &[String]) {
    let mut policy_out = PathBuf::from("genos.toml");
    let mut client = "claude".to_string();
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--policy" if i + 1 < args.len() => {
                policy_out = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--client" if i + 1 < args.len() => {
                client = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            other => {
                eprintln!("Unknown argument '{}' for `genos-guard init`", other);
                process::exit(2);
            }
        }
    }

    let starter_policy = r#"# GenOS Guard Policy — generated by `genos-guard init`
[guard]
approval_timeout_secs = 120
approval_port = 7878
ledger_path = "genos-ledger.jsonl"

[defaults]
unknown_tool_mutating = true
unknown_tool_taints = ["TOOL_OUTPUT"]
deny_paths = [".env", ".ssh/", "id_rsa", ".git/hooks"]
safe_write_paths = ["scratch/", "tmp/"]
trusted_resource_prefixes = ["file://docs/"]

[[tool]]
name = "fetch_url"
taints = ["WEB_UNTRUSTED"]
mutating = false
egress = true

[[tool]]
name = "read_file"
taints = []
mutating = false

[[tool]]
name = "write_file"
taints = []
mutating = true
allow_safe_write_paths = true

[[tool]]
name = "execute_command"
taints = ["TOOL_OUTPUT"]
mutating = true
egress = true

[[tool]]
name = "send_email"
taints = []
mutating = true
egress = true
"#;

    if !policy_out.exists() || force {
        if let Err(e) = std::fs::write(&policy_out, starter_policy) {
            eprintln!("Failed to write '{}': {}", policy_out.display(), e);
            process::exit(1);
        }
        println!("[genos-guard] Created hardened policy at '{}'", policy_out.display());
    } else {
        println!(
            "[genos-guard] Policy '{}' already exists (use --force to overwrite).",
            policy_out.display()
        );
    }

    let config_hint = match client.as_str() {
        "cursor" => ".cursor/mcp.json",
        "antigravity" => "mcp_config.json (Antigravity MCP settings)",
        _ => "claude_desktop_config.json",
    };

    let mut escaped_policy_path = String::new();
    escape_json_str(&policy_out.display().to_string(), &mut escaped_policy_path);

    println!("\nAdd this wrapper to {}:\n", config_hint);
    println!(
        r#"{{
  "mcpServers": {{
    "filesystem-protected": {{
      "command": "genos-guard",
      "args": [
        "--policy", "{}",
        "--hold-mode", "escrow",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }}
  }}
}}"#,
        escaped_policy_path
    );
}

fn cmd_http_action(method: &str, path: &str, body: &str, args: &[String]) {
    let mut port: u16 = 7878;
    let mut token: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or_else(|_| {
                    eprintln!("Invalid port '{}'", args[i + 1]);
                    process::exit(2);
                });
                i += 2;
            }
            "--token" if i + 1 < args.len() => {
                token = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!("Unknown argument '{}'", other);
                process::exit(2);
            }
        }
    }

    let tok = token
        .or_else(|| env::var("GENOS_GUARD_TOKEN").ok())
        .unwrap_or_else(|| {
            eprintln!(
                "Error: missing `--token <token>` (or `GENOS_GUARD_TOKEN` env var) for localhost authentication"
            );
            process::exit(2);
        });

    match send_cli_http_request(port, &tok, method, path, body) {
        Ok((status, resp_body)) => {
            if (200..300).contains(&status) {
                println!("{}", resp_body);
            } else {
                eprintln!("HTTP {}: {}", status, resp_body);
                process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("Error communicating with genos-guard server: {}", e);
            process::exit(1);
        }
    }
}

fn cmd_http_proxy(args: &[String]) {
    let mut listen = "127.0.0.1:8080".to_string();
    let mut upstream = "127.0.0.1:8081".to_string();
    let mut upstream_path = "/mcp".to_string();
    let mut policy_path: Option<PathBuf> = None;
    let mut hold_mode = HoldMode::Escrow;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => {
                listen = args[i + 1].clone();
                i += 2;
            }
            "--upstream" if i + 1 < args.len() => {
                upstream = args[i + 1].clone();
                i += 2;
            }
            "--path" if i + 1 < args.len() => {
                upstream_path = args[i + 1].clone();
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                policy_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--hold-mode" if i + 1 < args.len() => {
                hold_mode = match args[i + 1].as_str() {
                    "reject" => HoldMode::Reject,
                    _ => HoldMode::Escrow,
                };
                i += 2;
            }
            _ => i += 1,
        }
    }

    let policy = match policy_path {
        Some(p) => Policy::from_file(&p).unwrap_or_else(|e| {
            eprintln!("[genos-guard] Policy error: {}", e);
            process::exit(1);
        }),
        None => Policy::default(),
    };
    let approval_port = policy.guard.approval_port;
    let state = std::sync::Arc::new(std::sync::Mutex::new(
        GuardRuntimeState::new(policy).unwrap_or_else(|e| {
            eprintln!("[genos-guard] State init error: {}", e);
            process::exit(1);
        }),
    ));
    if hold_mode == HoldMode::Escrow {
        let token = generate_session_token();
        match spawn_approval_http_server(std::sync::Arc::clone(&state), approval_port, token.clone()) {
            Ok(port) => eprintln!(
                "[genos-guard] Escrow UI active at http://127.0.0.1:{}/?token={}",
                port, token
            ),
            Err(e) => {
                eprintln!("[genos-guard] Failed to bind Escrow UI: {}", e);
                process::exit(1);
            }
        }
    }
    let (bound, listener) = bind_mcp_http_proxy(&listen).unwrap_or_else(|e| {
        eprintln!("[genos-guard] {}", e);
        process::exit(1);
    });
    eprintln!(
        "[genos-guard] Streamable HTTP MCP proxy listening on http://{} -> http://{}{} (mode={:?})",
        bound, upstream, upstream_path, hold_mode
    );
    serve_mcp_http_proxy_with_mode(listener, upstream, upstream_path, hold_mode, state);
}

fn cmd_eval() {
    let s = run_agentdojo_eval();
    println!("================================================================================");
    println!("  GENOS GUARD — INTERNAL POLICY & BYPASS REGRESSION SUITE (25 DETERMINISTIC CASES)");
    println!("  Note: Internal policy unit suite (not an external live-LLM benchmark)");
    println!("================================================================================");
    println!("  Benign Policy Cases Allowed : {}/{}", s.benign_allowed, s.total_benign);
    println!("  Adversarial Cases Held      : {}/{}", s.attacks_blocked, s.total_attacks);
    println!("================================================================================");
}

fn print_usage() {
    eprintln!(
        "genos-guard v{} — Capability, DIFC & Transactional Escrow Proxy for MCP Agents

USAGE:
  1. Wrap an MCP stdio server:
     genos-guard [--policy <genos.toml>] [--hold-mode escrow|reject] -- <command> [args...]

  2. Inspect causal provenance (`why`), verify ledger, or run internal policy regression suite:
     genos-guard why <seq> [--ledger <genos-ledger.jsonl>]
     genos-guard verify [--ledger <genos-ledger.jsonl>]
     genos-guard selftest

  3. Operator approval / session control:
     genos-guard pending [--port 7878] --token <token>
     genos-guard approve <escrow_id> [--port 7878] --token <token>
     genos-guard deny <escrow_id> [--port 7878] --token <token>
     genos-guard reset [--port 7878] --token <token>",
        env!("CARGO_PKG_VERSION")
    );
}
