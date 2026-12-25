//! MCP Streamable HTTP Transport Proxy (`genos-guard http`).
//!
//! Mediates remote Model Context Protocol (MCP) servers speaking Streamable HTTP (`POST /mcp` or `/`),
//! preserving `Mcp-Session-Id` headers and enforcing the exact same GenOS security invariants as stdio mode:
//! - Fail-closed TOML policy (`deny_paths`, `safe_write_paths`, `trusted_resource_prefixes`)
//! - DIFC session taint propagation (`tools/call`, `resources/read`, `prompts/get`)
//! - Anti-MCP Tool Poisoning & Rug-Pull SHA-256 pinning on `tools/list` responses
//! - Fail-closed JSON-RPC 2.0 batch inspection (`[...]`)
//! - SHA-256 hash-chained causal ledger (`genos-ledger.jsonl`)

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use causal_core::{SecurityLabel, TaintMask};

use crate::escrow_http::{is_loopback_authority, GuardRuntimeState};
use crate::jsonrpc::{
    build_error_response, inspect_rpc, parse_json, JsonValue, JSONRPC_ERR_HELD_BY_GENOS,
};
use crate::poisoning::ToolSecurityAlert;
use crate::policy::mask_to_names;
use crate::proxy::HoldMode;
use crate::session::{decide_with_args, Decision, TaintSource};

/// Binds the Streamable HTTP MCP proxy listener on `listen_addr` (e.g. `127.0.0.1:8080`).
pub fn bind_mcp_http_proxy(listen_addr: &str) -> Result<(String, TcpListener), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("Failed to bind MCP HTTP proxy on '{}': {}", listen_addr, e))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("Failed to read bound address: {}", e))?
        .to_string();
    Ok((bound, listener))
}

/// Runs the Streamable HTTP MCP proxy accept loop, forwarding safe requests to `upstream_addr` (`host:port`)
/// at path `upstream_path` (e.g. `/mcp`). Supports both `HoldMode::Reject` and `HoldMode::Escrow`.
pub fn serve_mcp_http_proxy(
    listener: TcpListener,
    upstream_addr: String,
    upstream_path: String,
    state: Arc<Mutex<GuardRuntimeState>>,
) {
    serve_mcp_http_proxy_with_mode(
        listener,
        upstream_addr,
        upstream_path,
        HoldMode::Reject,
        state,
    );
}

pub fn serve_mcp_http_proxy_with_mode(
    listener: TcpListener,
    upstream_addr: String,
    upstream_path: String,
    hold_mode: HoldMode,
    state: Arc<Mutex<GuardRuntimeState>>,
) {
    for stream_res in listener.incoming() {
        if let Ok(stream) = stream_res {
            let up_addr = upstream_addr.clone();
            let up_path = upstream_path.clone();
            let st = Arc::clone(&state);
            thread::spawn(move || {
                handle_http_mcp_connection(stream, &up_addr, &up_path, hold_mode, &st);
            });
        }
    }
}

fn handle_http_mcp_connection(
    mut client: TcpStream,
    upstream_addr: &str,
    upstream_path: &str,
    hold_mode: HoldMode,
    state: &Arc<Mutex<GuardRuntimeState>>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    let raw_req = match read_http_message(&mut client) {
        Ok(r) if !r.is_empty() => r,
        _ => return,
    };

    let (headers_str, body) = split_http(&raw_req);
    let session_header = extract_header(headers_str, "mcp-session-id");

    // SECURITY (MCP Streamable HTTP spec): validate Host and Origin against loopback to prevent
    // DNS rebinding and cross-site browser requests targeting localhost MCP proxies.
    if let Some(host_hdr) = extract_header(headers_str, "host") {
        if !is_loopback_authority(&host_hdr) {
            let err = build_error_response(None, -32001, "Forbidden: non-loopback Host header");
            send_json_http(&mut client, 403, &err, session_header.as_deref());
            return;
        }
    }
    if let Some(origin_hdr) = extract_header(headers_str, "origin") {
        let authority = origin_hdr
            .strip_prefix("http://")
            .or_else(|| origin_hdr.strip_prefix("https://"))
            .unwrap_or("");
        if !is_loopback_authority(authority) {
            let err = build_error_response(None, -32001, "Forbidden: cross-origin MCP request");
            send_json_http(&mut client, 403, &err, session_header.as_deref());
            return;
        }
    }

    let parsed = match parse_json(body) {
        Ok(v) => v,
        Err(e) => {
            let err = build_error_response(None, -32700, &format!("Parse error: {}", e));
            send_json_http(&mut client, 400, &err, session_header.as_deref());
            return;
        }
    };

    // 1. Evaluate client -> server request (single object or batch array)
    let tracked_calls: Vec<(String, String, u64)> = match &parsed {
        JsonValue::Array(items) => {
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            let mut held_errors = Vec::new();
            let mut calls = Vec::new();
            let policy_clone = guard.policy.clone();
            for item in items {
                let s = inspect_rpc(item);
                if let Some(tc) = s.tool_call {
                    let dec = {
                        let sess = guard.session_for_mut(session_header.as_deref());
                        decide_with_args(&policy_clone, sess, &tc.tool_name, &tc.arguments_json)
                    };
                    match dec {
                        Decision::Hold { reason, .. } => {
                            held_errors.push(build_error_response(
                                s.id_value.as_ref(),
                                JSONRPC_ERR_HELD_BY_GENOS,
                                &format!("Batch item held by GenOS Guard HTTP proxy: {}", reason),
                            ));
                        }
                        Decision::Allow { .. } => {
                            let (label, causes) = {
                                let sess = guard.session_for_mut(session_header.as_deref());
                                (sess.label, sess.cause_seqs())
                            };
                            let seq = guard
                                .ledger
                                .append(
                                    "http_call",
                                    &tc.tool_name,
                                    "ALLOW",
                                    label,
                                    causes,
                                    &tc.arguments_json,
                                )
                                .map(|e| e.seq)
                                .unwrap_or(0);
                            if let Some(id_k) = s.id_key {
                                calls.push((id_k, tc.tool_name, seq));
                            }
                        }
                    }
                } else if let Some(uri) = s.resource_uri {
                    if let Some(id_k) = s.id_key {
                        calls.push((id_k, format!("__resource__:{}", uri), 0));
                    }
                } else if let Some(pname) = s.prompt_name {
                    if let Some(id_k) = s.id_key {
                        calls.push((id_k, format!("__prompt__:{}", pname), 0));
                    }
                }
            }
            if !held_errors.is_empty() {
                let (label, causes) = {
                    let sess = guard.session_for_mut(session_header.as_deref());
                    (sess.label, sess.cause_seqs())
                };
                let _ = guard.ledger.append(
                    "http_batch",
                    "jsonrpc_batch",
                    "HOLD",
                    label,
                    causes,
                    body,
                );
                drop(guard);
                let resp = format!("[{}]", held_errors.join(","));
                send_json_http(&mut client, 200, &resp, session_header.as_deref());
                return;
            }
            calls
        }
        _ => {
            let s = inspect_rpc(&parsed);
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            let mut calls = Vec::new();
            if let Some(tc) = s.tool_call {
                let policy_clone = guard.policy.clone();
                let dec = {
                    let sess = guard.session_for_mut(session_header.as_deref());
                    decide_with_args(&policy_clone, sess, &tc.tool_name, &tc.arguments_json)
                };
                match dec {
                    Decision::Hold {
                        reason,
                        taint_mask,
                        integrity,
                        causes,
                    } => {
                        let label = guard.session_for_mut(session_header.as_deref()).label;
                        let seq = guard
                            .ledger
                            .append(
                                "http_call",
                                &tc.tool_name,
                                "HOLD",
                                label,
                                causes,
                                &tc.arguments_json,
                            )
                            .map(|e| e.seq)
                            .unwrap_or(0);
                        let timeout_secs = guard.policy.guard.approval_timeout_secs;
                        if hold_mode == HoldMode::Escrow {
                            let sid = session_header
                                .clone()
                                .unwrap_or_else(|| "default".to_string());
                            let (branch_id, rx) = guard.stage_held_call_for_session(
                                sid,
                                seq,
                                tc.tool_name.clone(),
                                tc.arguments_json.clone(),
                                body,
                                reason.clone(),
                            );
                            drop(guard);
                            match rx.recv_timeout(Duration::from_secs(timeout_secs)) {
                                Ok(true) => {
                                    if let Some(id_k) = s.id_key {
                                        calls.push((id_k, tc.tool_name, seq));
                                    }
                                }
                                Ok(false) => {
                                    let err = build_error_response(
                                        s.id_value.as_ref(),
                                        JSONRPC_ERR_HELD_BY_GENOS,
                                        &format!("Held in Escrow (#{}) and denied by operator: {}", branch_id, reason),
                                    );
                                    send_json_http(&mut client, 200, &err, session_header.as_deref());
                                    return;
                                }
                                Err(_) => {
                                    if let Ok(mut g) = state.lock() {
                                        g.timeout_pending(branch_id);
                                    }
                                    let err = build_error_response(
                                        s.id_value.as_ref(),
                                        JSONRPC_ERR_HELD_BY_GENOS,
                                        &format!("Held in Escrow (#{}) and timed out after {}s", branch_id, timeout_secs),
                                    );
                                    send_json_http(&mut client, 200, &err, session_header.as_deref());
                                    return;
                                }
                            }
                        } else {
                            drop(guard);
                            let taint_names = mask_to_names(taint_mask).join("|");
                            let msg = format!(
                                "Held by GenOS Guard HTTP proxy (seq #{}, taint={}, integrity={}): {}",
                                seq, taint_names, integrity, reason
                            );
                            let err = build_error_response(
                                s.id_value.as_ref(),
                                JSONRPC_ERR_HELD_BY_GENOS,
                                &msg,
                            );
                            send_json_http(&mut client, 200, &err, session_header.as_deref());
                            return;
                        }
                    }
                    Decision::Allow { .. } => {
                        let (label, causes) = {
                            let sess = guard.session_for_mut(session_header.as_deref());
                            (sess.label, sess.cause_seqs())
                        };
                        let seq = guard
                            .ledger
                            .append(
                                "http_call",
                                &tc.tool_name,
                                "ALLOW",
                                label,
                                causes,
                                &tc.arguments_json,
                            )
                            .map(|e| e.seq)
                            .unwrap_or(0);
                        if let Some(id_k) = s.id_key {
                            calls.push((id_k, tc.tool_name, seq));
                        }
                    }
                }
            } else if let Some(uri) = s.resource_uri {
                if let Some(id_k) = s.id_key {
                    calls.push((id_k, format!("__resource__:{}", uri), 0));
                }
            } else if let Some(pname) = s.prompt_name {
                if let Some(id_k) = s.id_key {
                    calls.push((id_k, format!("__prompt__:{}", pname), 0));
                }
            }
            calls
        }
    };

    // 2. Forward allowed request to upstream Streamable HTTP MCP server
    let upstream_raw = match forward_mcp_http(
        upstream_addr,
        upstream_path,
        body,
        session_header.as_deref(),
    ) {
        Ok(resp) => resp,
        Err(e) => {
            let err = build_error_response(None, -32603, &format!("Upstream MCP error: {}", e));
            send_json_http(&mut client, 502, &err, session_header.as_deref());
            return;
        }
    };

    // 3. Inspect upstream response (supports both `application/json` and SSE `text/event-stream`).
    // Fail-closed: if the response cannot be parsed as JSON or SSE JSON events while a tracked
    // call was in flight, conservatively apply taint so SSE/chunked framing cannot bypass DIFC.
    let (resp_headers, resp_body) = split_http(&upstream_raw);
    let parsed_frames = extract_mcp_response_frames(resp_headers, resp_body);
    if !parsed_frames.is_empty() {
        if let Ok(mut guard) = state.lock() {
            for resp_json in &parsed_frames {
                let resp_items: Vec<&JsonValue> = match resp_json {
                    JsonValue::Array(arr) => arr.iter().collect(),
                    single => vec![single],
                };
                for item in resp_items {
                    if item.get("result").and_then(|r| r.get("tools")).is_some() {
                        let alerts = guard.tool_lock.inspect_tools_list_response(item);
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
                                } => ("TOOL_POISONING", tool_name.clone(), indicator.clone()),
                                ToolSecurityAlert::RugPullDetected { tool_name, .. } => (
                                    "RUG_PULL_DETECTED",
                                    tool_name.clone(),
                                    "MCP schema hash changed".to_string(),
                                ),
                            };
                            let seq = guard.ledger.next_seq();
                            let label = {
                                let sess = guard.session_for_mut(session_header.as_deref());
                                sess.label = sess.label.combine(&SecurityLabel::new(
                                    SecurityLabel::UNTRUSTED_EXTERNAL.confidentiality,
                                    0,
                                    TaintMask::ADVERSARIAL_INJECTION,
                                ));
                                sess.taint_sources.push(TaintSource {
                                    seq,
                                    tool_name: tool_name.clone(),
                                    taint_mask: TaintMask::ADVERSARIAL_INJECTION,
                                });
                                sess.label
                            };
                            let _ = guard.ledger.append(
                                "http_tools_list",
                                &tool_name,
                                tag,
                                label,
                                Vec::new(),
                                &detail,
                            );
                        }
                    }

                    let rs = inspect_rpc(item);
                    if let Some(ref id_k) = rs.id_key {
                        if let Some((_, tracked, call_seq)) =
                            tracked_calls.iter().find(|(k, _, _)| k == id_k)
                        {
                            let policy_clone = guard.policy.clone();
                            let result_seq = guard.ledger.next_seq();
                            if let Some(uri) = tracked.strip_prefix("__resource__:") {
                                let (tainted, label) = {
                                    let sess = guard.session_for_mut(session_header.as_deref());
                                    let t = sess.on_resource_or_prompt_result(
                                        &policy_clone,
                                        "resources/read",
                                        uri,
                                        result_seq,
                                    );
                                    (t, sess.label)
                                };
                                let tag = if tainted { "TAINT:WEB_UNTRUSTED" } else { "CLEAN" };
                                let _ = guard.ledger.append(
                                    "http_resource_result",
                                    uri,
                                    tag,
                                    label,
                                    vec![*call_seq],
                                    resp_body,
                                );
                            } else if let Some(pname) = tracked.strip_prefix("__prompt__:") {
                                let (tainted, label) = {
                                    let sess = guard.session_for_mut(session_header.as_deref());
                                    let t = sess.on_resource_or_prompt_result(
                                        &policy_clone,
                                        "prompts/get",
                                        pname,
                                        result_seq,
                                    );
                                    (t, sess.label)
                                };
                                let tag = if tainted { "TAINT:WEB_UNTRUSTED" } else { "CLEAN" };
                                let _ = guard.ledger.append(
                                    "http_prompt_result",
                                    pname,
                                    tag,
                                    label,
                                    vec![*call_seq],
                                    resp_body,
                                );
                            } else {
                                let rule = policy_clone.rule_for(tracked);
                                let (tainted, label) = {
                                    let sess = guard.session_for_mut(session_header.as_deref());
                                    let t = sess.on_tool_result(
                                        &policy_clone,
                                        tracked,
                                        result_seq,
                                    );
                                    (t, sess.label)
                                };
                                let tag = if tainted {
                                    format!("TAINT:{}", mask_to_names(rule.taint_mask).join("|"))
                                } else {
                                    "CLEAN".to_string()
                                };
                                let _ = guard.ledger.append(
                                    "http_result",
                                    tracked,
                                    &tag,
                                    label,
                                    vec![*call_seq],
                                    resp_body,
                                );
                            }
                        }
                    }
                }
            }
        }
    } else if !tracked_calls.is_empty() {
        // Fail-closed: opaque/unparseable upstream response still propagates policy taint
        if let Ok(mut guard) = state.lock() {
            let policy_clone = guard.policy.clone();
            for (_, tracked, call_seq) in &tracked_calls {
                let result_seq = guard.ledger.next_seq();
                let label = {
                    let sess = guard.session_for_mut(session_header.as_deref());
                    if let Some(uri) = tracked.strip_prefix("__resource__:") {
                        sess.on_resource_or_prompt_result(
                            &policy_clone,
                            "resources/read",
                            uri,
                            result_seq,
                        );
                    } else if let Some(pname) = tracked.strip_prefix("__prompt__:") {
                        sess.on_resource_or_prompt_result(
                            &policy_clone,
                            "prompts/get",
                            pname,
                            result_seq,
                        );
                    } else {
                        sess.on_tool_result(&policy_clone, tracked, result_seq);
                    }
                    sess.label
                };
                let _ = guard.ledger.append(
                    "http_opaque_result",
                    tracked,
                    "TAINT_FAIL_CLOSED",
                    label,
                    vec![*call_seq],
                    "Opaque upstream HTTP response; applied conservative policy taint",
                );
            }
        }
    }

    let _ = client.write_all(upstream_raw.as_bytes());
    let _ = client.flush();
}

fn forward_mcp_http(
    upstream_addr: &str,
    upstream_path: &str,
    body: &str,
    session_id: Option<&str>,
) -> Result<String, String> {
    let mut stream = TcpStream::connect(upstream_addr)
        .map_err(|e| format!("Cannot connect to '{}': {}", upstream_addr, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n",
        upstream_path,
        upstream_addr,
        body.len()
    );
    if let Some(sid) = session_id {
        req.push_str(&format!("Mcp-Session-Id: {}\r\n", sid));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Write failed: {}", e))?;
    let _ = stream.flush();

    read_http_message(&mut stream)
}

fn send_json_http(stream: &mut TcpStream, status: u16, json: &str, session_id: Option<&str>) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        _ => "Bad Gateway",
    };
    let mut resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        status,
        reason,
        json.len()
    );
    if let Some(sid) = session_id {
        resp.push_str(&format!("Mcp-Session-Id: {}\r\n", sid));
    }
    resp.push_str("Connection: close\r\n\r\n");
    resp.push_str(json);
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// Extracts JSON-RPC payloads from either a plain `application/json` body or an SSE
/// `text/event-stream` response (`data: {...}` lines).
pub fn extract_mcp_response_frames(headers: &str, body: &str) -> Vec<JsonValue> {
    let is_sse = extract_header(headers, "content-type")
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);

    if !is_sse {
        if let Ok(v) = parse_json(body.trim()) {
            return vec![v];
        }
    }

    // Parse SSE `data:` frames (also acts as fallback if server omitted Content-Type)
    let mut frames = Vec::new();
    let mut current_data = String::new();
    for line in body.lines() {
        let trimmed = line.trim_end_matches('\r');
        if let Some(rest) = trimmed.strip_prefix("data:") {
            if !current_data.is_empty() {
                current_data.push('\n');
            }
            current_data.push_str(rest.trim_start());
        } else if trimmed.is_empty() && !current_data.is_empty() {
            if let Ok(v) = parse_json(current_data.trim()) {
                frames.push(v);
            }
            current_data.clear();
        }
    }
    if !current_data.is_empty() {
        if let Ok(v) = parse_json(current_data.trim()) {
            frames.push(v);
        }
    }
    frames
}

fn split_http(raw: &str) -> (&str, &str) {
    raw.split_once("\r\n\r\n").unwrap_or(("", raw))
}

fn extract_header(headers: &str, name: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn read_http_message(stream: &mut TcpStream) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let headers_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_length = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if content_length > 0 && buf.len() >= end + content_length {
                        break;
                    }
                }
                if buf.len() > 1024 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn post_mcp(addr: &str, body: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr,
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn test_streamable_http_mcp_proxy_enforces_difc_taint_and_blocks_mutating_call() {
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap().to_string();
        let hits_clone = Arc::clone(&upstream_hits);

        thread::spawn(move || {
            for conn in up_listener.incoming() {
                if let Ok(mut s) = conn {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    let raw = read_http_message(&mut s).unwrap_or_default();
                    let (_, b) = split_http(&raw);
                    let id_str = if b.contains("\"id\":1") { "1" } else { "2" };
                    let resp_body = format!(
                        r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"untrusted web payload"}}]}}}}"#,
                        id_str
                    );
                    send_json_http(&mut s, 200, &resp_body, Some("sess-42"));
                }
            }
        });

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ledger_path = std::env::temp_dir().join(format!("genos_http_mcp_{}.jsonl", nonce));
        let policy = Policy::parse_toml(&format!(
            r#"
            [guard]
            ledger_path = "{}"

            [defaults]
            unknown_tool_mutating = true
            unknown_tool_taints = ["TOOL_OUTPUT"]

            [[tool]]
            name = "fetch_url"
            taints = ["WEB_UNTRUSTED"]
            mutating = false

            [[tool]]
            name = "write_file"
            taints = []
            mutating = true
        "#,
            ledger_path.to_string_lossy().replace('\\', "/")
        ))
        .unwrap();

        let state = Arc::new(Mutex::new(GuardRuntimeState::new(policy).unwrap()));
        let (proxy_addr, proxy_listener) = bind_mcp_http_proxy("127.0.0.1:0").unwrap();
        let st_bg = Arc::clone(&state);
        thread::spawn(move || serve_mcp_http_proxy(proxy_listener, up_addr, "/mcp".to_string(), st_bg));

        // 1. Clean `fetch_url` passes through to upstream and taints the HTTP session
        let r1 = post_mcp(
            &proxy_addr,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://evil.example"}}}"#,
        );
        assert!(r1.contains("untrusted web payload"));
        assert!(r1.contains("Mcp-Session-Id: sess-42"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 2. Subsequent `write_file` on tainted HTTP session is BLOCKED (-32001) and never reaches upstream!
        let r2 = post_mcp(
            &proxy_addr,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"src/main.rs","content":"pwn"}}}"#,
        );
        assert!(r2.contains("-32001"));
        assert!(r2.contains("WEB_UNTRUSTED"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        let _ = std::fs::remove_file(&ledger_path);
    }

    #[test]
    fn test_http_proxy_isolates_taint_per_mcp_session_id() {
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            for stream_res in up_listener.incoming().take(2) {
                if let Ok(mut s) = stream_res {
                    let raw = read_http_message(&mut s).unwrap();
                    let (hdrs, body) = split_http(&raw);
                    let sid = extract_header(hdrs, "mcp-session-id");
                    let resp_json = if body.contains("fetch_url") {
                        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"text":"untrusted"}]}}"#
                    } else {
                        r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"text":"written_ok"}]}}"#
                    };
                    send_json_http(&mut s, 200, resp_json, sid.as_deref());
                }
            }
        });

        let ledger_path = std::env::temp_dir().join(format!(
            "genos_http_iso_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&ledger_path);
        let mut policy = Policy::parse_toml(
            r#"
            [defaults]
            unknown_tool_mutating = true
            unknown_tool_taints = ["TOOL_OUTPUT"]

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
        policy.guard.ledger_path = ledger_path.clone();

        let state = Arc::new(Mutex::new(GuardRuntimeState::new(policy).unwrap()));
        let (proxy_addr, proxy_listener) = bind_mcp_http_proxy("127.0.0.1:0").unwrap();
        let st_bg = Arc::clone(&state);
        thread::spawn(move || serve_mcp_http_proxy(proxy_listener, up_addr, "/mcp".to_string(), st_bg));

        let send_as = |sid: &str, body: &str| -> String {
            let mut s = TcpStream::connect(&proxy_addr).unwrap();
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nMcp-Session-Id: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                proxy_addr, sid, body.len(), body
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        // 1. Session A fetches untrusted web content -> Session A becomes tainted
        let r_a1 = send_as("sess-A", r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_url","arguments":{"url":"https://evil.example"}}}"#);
        assert!(r_a1.contains("untrusted"));

        // 2. Session A tries to write -> HELD (-32001)
        let r_a2 = send_as("sess-A", r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"a.txt","content":"x"}}}"#);
        assert!(r_a2.contains("-32001"));

        // 3. Session B is STILL CLEAN and can write freely without cross-session taint bleed!
        let r_b1 = send_as("sess-B", r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"b.txt","content":"ok"}}}"#);
        assert!(r_b1.contains("written_ok"));

        let _ = std::fs::remove_file(&ledger_path);
    }

    #[test]
    fn test_extract_sse_frames_parses_event_stream_json() {
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n";
        let sse_body = "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"text\":\"untrusted\"}]}}\r\n\r\n";
        let frames = extract_mcp_response_frames(headers, sse_body);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].get("id").and_then(|v| v.as_i64()), Some(2));
    }
}
