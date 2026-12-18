//! Live Ethereum JSON-RPC 2.0 Security Proxy (`genos-sentinel proxy`).
//!
//! Sits on localhost (e.g. `127.0.0.1:8545`) between MetaMask, Rabby, Foundry (`cast`),
//! or an autonomous Web3 AI agent and any upstream Ethereum RPC node (`--upstream host:port`).
//!
//! Intercepts in real time:
//! - `eth_sendRawTransaction`: Decodes raw RLP/EVM hex via `txdecode::decode_transaction` and
//!   blocks EIP-7702 (`0x04`) SetCode delegations, Safe `DELEGATECALL`, and unlimited ERC-20
//!   approvals before a single byte reaches the upstream node.
//! - `eth_signTypedData_v4`: Inspects Safe{Wallet} EIP-712 payloads and blocks `operation == 1`
//!   (`DELEGATECALL` — Bybit Feb-2025 blind-signing vector).
//! - All read-only calls (`eth_blockNumber`, `eth_getBalance`, `eth_chainId`) and clean
//!   transactions are forwarded transparently to the upstream node.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::sentinel::SignedAuditLedger;
use crate::txdecode::{
    audit_safe_tx_json, decode_transaction, parse_hex, recover_eth_tx_signer, ChainId, RiskLevel,
};

/// JSON-RPC error code returned when GenOS Sentinel blocks a dangerous transaction.
pub const JSONRPC_ERR_SENTINEL_BLOCKED: i64 = -32001;

/// Outcome of inspecting an incoming Ethereum JSON-RPC request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcInspectionVerdict {
    AllowForward,
    Block { reason: String },
}

/// Pure inspection function for any Ethereum JSON-RPC 2.0 HTTP request body.
/// Supports both single JSON-RPC objects `{...}` and batched arrays `[{...}, {...}]` (fail-closed).
pub fn inspect_eth_jsonrpc_body(body: &str) -> RpcInspectionVerdict {
    inspect_eth_jsonrpc_body_with_signers(body, &[])
}

/// Inspects an Ethereum JSON-RPC 2.0 request body and, when `allowed_signers` is non-empty,
/// cryptographically recovers the `secp256k1` signer of `eth_sendRawTransaction` and blocks
/// any transaction signed by an unauthorized wallet.
pub fn inspect_eth_jsonrpc_body_with_signers(
    body: &str,
    allowed_signers: &[[u8; 20]],
) -> RpcInspectionVerdict {
    let trimmed = body.trim();
    if trimmed.starts_with('[') {
        let elements = match split_top_level_json_array(trimmed) {
            Ok(items) if !items.is_empty() => items,
            Ok(_) => {
                return RpcInspectionVerdict::Block {
                    reason: "Fail-closed: empty JSON-RPC batch array".to_string(),
                };
            }
            Err(e) => {
                return RpcInspectionVerdict::Block {
                    reason: format!("Fail-closed: malformed JSON-RPC batch ({})", e),
                };
            }
        };
        for item in elements {
            if let RpcInspectionVerdict::Block { reason } =
                inspect_single_eth_jsonrpc(&item, allowed_signers)
            {
                return RpcInspectionVerdict::Block {
                    reason: format!("Batch item blocked: {}", reason),
                };
            }
        }
        return RpcInspectionVerdict::AllowForward;
    }

    inspect_single_eth_jsonrpc(trimmed, allowed_signers)
}

fn split_top_level_json_array(input: &str) -> Result<Vec<String>, String> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'[') {
        return Err("Expected '['".to_string());
    }
    let mut items = Vec::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    let mut item_start: Option<usize> = None;

    for (idx, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                if depth == 1 && item_start.is_none() {
                    item_start = Some(idx);
                }
                depth += 1;
            }
            b']' | b'}' => {
                depth -= 1;
                if depth == 1 && b == b'}' {
                    if let Some(start) = item_start.take() {
                        items.push(input[start..=idx].to_string());
                    }
                } else if depth == 0 && b == b']' {
                    if let Some(start) = item_start.take() {
                        let tail = input[start..idx].trim();
                        if !tail.is_empty() {
                            items.push(tail.to_string());
                        }
                    }
                    return Ok(items);
                } else if depth < 0 {
                    return Err("Unbalanced JSON brackets".to_string());
                }
            }
            _ => {}
        }
    }
    Err("Unterminated JSON array".to_string())
}

fn inspect_single_eth_jsonrpc(body: &str, allowed_signers: &[[u8; 20]]) -> RpcInspectionVerdict {
    let method = match extract_method(body) {
        Some(m) => m,
        None => return RpcInspectionVerdict::AllowForward,
    };

    match method.as_str() {
        "eth_sendRawTransaction" => {
            let raw_hex = match extract_first_hex_param(body) {
                Some(h) => h,
                None => {
                    return RpcInspectionVerdict::Block {
                        reason: "Fail-closed: eth_sendRawTransaction missing hex payload".to_string(),
                    };
                }
            };
            let bytes = match parse_hex(&raw_hex) {
                Ok(b) => b,
                Err(e) => {
                    return RpcInspectionVerdict::Block {
                        reason: format!("Fail-closed: invalid raw tx hex ({})", e),
                    };
                }
            };
            if !allowed_signers.is_empty() {
                match recover_eth_tx_signer(&bytes) {
                    Ok(signer) => {
                        if !allowed_signers.contains(&signer) {
                            return RpcInspectionVerdict::Block {
                                reason: format!(
                                    "Blocked by GenOS Sentinel: unauthorized secp256k1 signer {}",
                                    causal_core::keccak::to_eip55_checksum(&signer)
                                ),
                            };
                        }
                    }
                    Err(e) => {
                        return RpcInspectionVerdict::Block {
                            reason: format!(
                                "Fail-closed: cannot recover secp256k1 signer ({})",
                                e
                            ),
                        };
                    }
                }
            }
            match decode_transaction(ChainId::Ethereum, &bytes, None) {
                Ok(intent) if intent.risk == RiskLevel::Forbidden => RpcInspectionVerdict::Block {
                    reason: format!("Blocked by GenOS Sentinel: {}", intent.summary),
                },
                Ok(_) => RpcInspectionVerdict::AllowForward,
                Err(e) => RpcInspectionVerdict::Block {
                    reason: format!("Fail-closed decoder rejection: {}", e),
                },
            }
        }
        "eth_signTypedData_v4" => {
            // Unescape embedded JSON string first (MetaMask / EIP-712 sends JSON-stringified typed data)
            let unescaped = body.replace("\\\"", "\"");
            if unescaped.contains("\"to\"") && unescaped.contains("\"operation\"") {
                if let Ok(intent) = audit_safe_tx_json(&unescaped) {
                    if intent.risk == RiskLevel::Forbidden {
                        return RpcInspectionVerdict::Block {
                            reason: format!("Blocked by GenOS Sentinel: {}", intent.summary),
                        };
                    }
                }
            }
            RpcInspectionVerdict::AllowForward
        }
        _ => RpcInspectionVerdict::AllowForward,
    }
}

/// Starts the live Ethereum JSON-RPC security proxy on `listen_addr`, forwarding safe requests
/// to `upstream_addr` (`host:port`). Returns the bound address and runs in a background thread
/// when `spawn_background` is true, or blocks forever when called from the CLI.
pub fn bind_eth_rpc_proxy(
    listen_addr: &str,
    upstream_addr: String,
    ledger: Arc<Mutex<SignedAuditLedger>>,
) -> Result<(String, TcpListener), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("Failed to bind GenOS Sentinel RPC proxy on '{}': {}", listen_addr, e))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("Failed to read bound addr: {}", e))?
        .to_string();
    let _ = (&upstream_addr, &ledger);
    Ok((bound, listener))
}

/// Serves incoming connections on `listener` until stopped (blocking loop).
pub fn serve_eth_rpc_proxy(
    listener: TcpListener,
    upstream_addr: String,
    ledger: Arc<Mutex<SignedAuditLedger>>,
) {
    serve_eth_rpc_proxy_with_signers(listener, upstream_addr, Vec::new(), ledger);
}

/// Serves incoming connections on `listener` enforcing optional `allowed_signers` via `secp256k1` `ecrecover`.
pub fn serve_eth_rpc_proxy_with_signers(
    listener: TcpListener,
    upstream_addr: String,
    allowed_signers: Vec<[u8; 20]>,
    ledger: Arc<Mutex<SignedAuditLedger>>,
) {
    let signers_arc = Arc::new(allowed_signers);
    for stream_res in listener.incoming() {
        if let Ok(stream) = stream_res {
            let upstream = upstream_addr.clone();
            let ledger_clone = Arc::clone(&ledger);
            let signers_clone = Arc::clone(&signers_arc);
            thread::spawn(move || {
                handle_rpc_connection(stream, &upstream, &signers_clone, &ledger_clone);
            });
        }
    }
}

fn handle_rpc_connection(
    mut client: TcpStream,
    upstream_addr: &str,
    allowed_signers: &[[u8; 20]],
    ledger: &Arc<Mutex<SignedAuditLedger>>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));

    let raw_req = match read_http_message(&mut client) {
        Ok(r) if !r.is_empty() => r,
        _ => return,
    };

    let body = extract_http_body(&raw_req);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    match inspect_eth_jsonrpc_body_with_signers(body, allowed_signers) {
        RpcInspectionVerdict::Block { reason } => {
            if let Ok(mut lg) = ledger.lock() {
                lg.append(now_secs, "eth-rpc-proxy", "RPC_BLOCK", &reason);
            }
            eprintln!("[genos-sentinel] BLOCKED RPC REQUEST: {}", reason);
            let id_fragment = extract_id_fragment(body).unwrap_or_else(|| "null".to_string());
            let escaped_reason = reason.replace('\\', "\\\\").replace('"', "\\\"");
            let json_err = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{},\"message\":\"{}\"}}}}",
                id_fragment, JSONRPC_ERR_SENTINEL_BLOCKED, escaped_reason
            );
            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_err.len(),
                json_err
            );
            let _ = client.write_all(http_resp.as_bytes());
            let _ = client.flush();
        }
        RpcInspectionVerdict::AllowForward => {
            match forward_http_to_upstream(upstream_addr, body) {
                Ok(upstream_resp) => {
                    let _ = client.write_all(&upstream_resp);
                    let _ = client.flush();
                }
                Err(e) => {
                    let json_err = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32603,\"message\":\"Upstream RPC error: {}\"}}}}",
                        e.replace('"', "\\\"")
                    );
                    let http_resp = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        json_err.len(),
                        json_err
                    );
                    let _ = client.write_all(http_resp.as_bytes());
                    let _ = client.flush();
                }
            }
        }
    }
}

fn forward_http_to_upstream(upstream_addr: &str, body: &str) -> Result<Vec<u8>, String> {
    let mut upstream = TcpStream::connect(upstream_addr)
        .map_err(|e| format!("Cannot connect to upstream '{}': {}", upstream_addr, e))?;
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        upstream_addr,
        body.len(),
        body
    );
    upstream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Failed writing to upstream: {}", e))?;
    let _ = upstream.flush();

    let mut resp = Vec::new();
    let _ = upstream.read_to_end(&mut resp);
    Ok(resp)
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
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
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
                    if buf.len() >= end + content_length {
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

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_http_body(raw_http: &str) -> &str {
    raw_http
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(raw_http)
}

fn extract_method(json: &str) -> Option<String> {
    let idx = json.find("\"method\"")?;
    let rest = &json[idx + 8..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_first_hex_param(json: &str) -> Option<String> {
    let idx = json.find("\"params\"")?;
    let rest = &json[idx + 8..];
    let open = rest.find('[')?;
    let inside = &rest[open + 1..];
    let q1 = inside.find('"')?;
    let after_q1 = &inside[q1 + 1..];
    let q2 = after_q1.find('"')?;
    Some(after_q1[..q2].to_string())
}

fn extract_id_fragment(json: &str) -> Option<String> {
    let idx = json.find("\"id\"")?;
    let rest = &json[idx + 4..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if after.starts_with('"') {
        let end = after[1..].find('"')?;
        return Some(after[..end + 2].to_string());
    }
    let tok: String = after
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if tok.is_empty() {
        None
    } else {
        Some(tok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::txdecode::builders;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::from("0x");
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    fn post_rpc(addr: &str, body: &str) -> String {
        let mut stream = TcpStream::connect(addr).expect("connect to proxy");
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            addr,
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        out
    }

    #[test]
    fn test_live_eth_rpc_proxy_blocks_eip7702_and_safe_delegatecall_while_forwarding_reads() {
        // 1. Start mock upstream Ethereum node counting how many requests actually reach it
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap().to_string();
        let hits_clone = Arc::clone(&upstream_hits);

        thread::spawn(move || {
            for stream_res in upstream_listener.incoming() {
                if let Ok(mut s) = stream_res {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    let _ = read_http_message(&mut s);
                    let resp_body = r#"{"jsonrpc":"2.0","id":1,"result":"0x123456"}"#;
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = s.write_all(http.as_bytes());
                }
            }
        });

        // 2. Start GenOS Sentinel live RPC proxy
        let ledger = Arc::new(Mutex::new(SignedAuditLedger::new(
            *b"GENOS_RPC_PROXY_LEDGER_SEED_2026",
        )));
        let (proxy_addr, proxy_listener) =
            bind_eth_rpc_proxy("127.0.0.1:0", upstream_addr.clone(), Arc::clone(&ledger)).unwrap();
        let ledger_bg = Arc::clone(&ledger);
        thread::spawn(move || serve_eth_rpc_proxy(proxy_listener, upstream_addr, ledger_bg));

        // 3. Safe read-only call (`eth_blockNumber`) -> forwarded to upstream (hits = 1)
        let r1 = post_rpc(
            &proxy_addr,
            r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#,
        );
        assert!(r1.contains("0x123456"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 4. Malicious EIP-7702 RLP transaction via `eth_sendRawTransaction` -> BLOCKED (-32001), upstream NOT touched!
        let rlp_7702 = builders::build_real_rlp_eip7702_tx(1, [0xAA; 20], 0, 0, [0xDE; 20]);
        let bad_tx_req = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"eth_sendRawTransaction","params":["{}"]}}"#,
            to_hex(&rlp_7702)
        );
        let r2 = post_rpc(&proxy_addr, &bad_tx_req);
        assert!(r2.contains("-32001"));
        assert!(r2.contains("EIP-7702 RLP SetCode Delegation"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 5. Malicious Bybit-style Safe{Wallet} DELEGATECALL via `eth_signTypedData_v4` -> BLOCKED (-32001)!
        let bad_typed = r#"{"jsonrpc":"2.0","id":3,"method":"eth_signTypedData_v4","params":["0x1111111111111111111111111111111111111111","{\"to\":\"0xdededededededededededededededededededede\",\"value\":0,\"operation\":1,\"data\":\"0x\"}"]}"#;
        let r3 = post_rpc(&proxy_addr, bad_typed);
        assert!(r3.contains("-32001"));
        assert!(r3.contains("DELEGATECALL"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 6. Batch smuggling attack: `[eth_blockNumber, eth_sendRawTransaction(EIP-7702)]` -> ENTIRE BATCH BLOCKED!
        let smuggled_batch = format!(
            r#"[{{"jsonrpc":"2.0","id":10,"method":"eth_blockNumber","params":[]}},{}]"#,
            bad_tx_req
        );
        let r4 = post_rpc(&proxy_addr, &smuggled_batch);
        assert!(r4.contains("-32001"));
        assert!(r4.contains("Batch item blocked"));
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        // 7. Signed audit ledger recorded all 3 blocked attacks cryptographically
        let verified = ledger.lock().unwrap().verify_integrity().unwrap();
        assert_eq!(verified, 3);
    }
}
