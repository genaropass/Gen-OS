//! General-purpose Zero-Trust HTTP/REST API Guard (`genos-sentinel api-guard`).
//!
//! Protects ANY internal production HTTP/REST API (user databases, admin services, export
//! endpoints — not just crypto) against lateral movement from compromised developer laptops
//! (e.g. Contagious Interview / 1Password-style breaches):
//! 1. **Real TCP Socket CIDR Allowlist:** validates `TcpStream::peer_addr()` (never spoofable headers).
//! 2. **Sensitive Route Gate:** blocks unauthorized access to configured high-risk paths (`/admin`, `/export`, etc.).
//! 3. **Sliding-Window Velocity & Byte-Volume Circuit Breaker:** automatically freezes the proxy
//!    (`423 Locked`) if request rate or total downloaded bytes exceed quota in the configured window.
//! 4. **XMSS-Signed Audit Ledger:** every allow, block, and freeze is recorded with post-quantum XMSS signatures.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::sentinel::SignedAuditLedger;
use crate::shield::Ipv4Cidr;

#[derive(Debug, Clone)]
pub struct ApiGuardConfig {
    /// Allowed client IPv4 CIDR ranges verified against `TcpStream::peer_addr()`.
    pub allowed_cidrs: Vec<Ipv4Cidr>,
    /// Sensitive path prefixes blocked by default (e.g. `["/admin", "/export"]`).
    pub denied_path_prefixes: Vec<String>,
    /// Maximum requests allowed within `window_secs` before tripping the Circuit Breaker.
    pub max_requests_per_window: u32,
    /// Maximum cumulative response bytes allowed within `window_secs` (stops bulk data dumps).
    pub max_response_bytes_per_window: u64,
    /// Sliding window length in seconds.
    pub window_secs: u64,
}

impl Default for ApiGuardConfig {
    fn default() -> Self {
        Self {
            allowed_cidrs: vec![Ipv4Cidr::new([127, 0, 0, 0], 8)],
            denied_path_prefixes: vec!["/admin".to_string(), "/export".to_string()],
            max_requests_per_window: 100,
            max_response_bytes_per_window: 10 * 1024 * 1024, // 10 MiB / window
            window_secs: 60,
        }
    }
}

pub struct ApiGuardState {
    pub config: ApiGuardConfig,
    pub frozen: bool,
    pub freeze_reason: Option<String>,
    /// `(timestamp_secs, response_bytes)` sliding window entries.
    pub window_events: Vec<(u64, u64)>,
    pub ledger: SignedAuditLedger,
}

impl ApiGuardState {
    pub fn new(config: ApiGuardConfig, ledger_seed: [u8; 32]) -> Self {
        Self {
            config,
            frozen: false,
            freeze_reason: None,
            window_events: Vec::new(),
            ledger: SignedAuditLedger::new(ledger_seed),
        }
    }

    /// Creates an API Guard whose XMSS-signed audit ledger is persisted to disk (`log_path`)
    /// with crash-safe leaf-index state (`xmss_state_path`). Requires a STABLE seed across restarts.
    pub fn new_persistent(
        config: ApiGuardConfig,
        ledger_seed: [u8; 32],
        log_path: std::path::PathBuf,
        xmss_state_path: std::path::PathBuf,
    ) -> Result<Self, String> {
        Ok(Self {
            config,
            frozen: false,
            freeze_reason: None,
            window_events: Vec::new(),
            ledger: SignedAuditLedger::new_persistent(ledger_seed, log_path, xmss_state_path)?,
        })
    }

    /// Total response bytes already counted inside the current sliding window.
    pub fn window_bytes(&mut self, now_secs: u64) -> u64 {
        self.prune_window(now_secs);
        self.window_events.iter().map(|(_, b)| *b).sum()
    }

    /// Trips the global Circuit Breaker with an audited reason.
    pub fn freeze(&mut self, peer_ip: [u8; 4], now_secs: u64, tag: &str, reason: String) {
        let peer_str = format!("{}.{}.{}.{}", peer_ip[0], peer_ip[1], peer_ip[2], peer_ip[3]);
        self.frozen = true;
        self.freeze_reason = Some(reason.clone());
        self.ledger.append(now_secs, &peer_str, tag, &reason);
    }

    fn prune_window(&mut self, now_secs: u64) {
        let cutoff = now_secs.saturating_sub(self.config.window_secs);
        self.window_events.retain(|(ts, _)| *ts >= cutoff);
    }

    /// Evaluates pre-flight Ring 1 (CIDR) + Sensitive Path + Circuit Breaker invariants.
    pub fn evaluate_request(
        &mut self,
        peer_ip: [u8; 4],
        method: &str,
        path: &str,
        now_secs: u64,
    ) -> Result<(), (u16, String)> {
        let peer_str = format!("{}.{}.{}.{}", peer_ip[0], peer_ip[1], peer_ip[2], peer_ip[3]);

        // 1. Global Circuit Breaker check
        if self.frozen {
            let reason = self
                .freeze_reason
                .clone()
                .unwrap_or_else(|| "Circuit breaker FROZEN".to_string());
            self.ledger.append(
                now_secs,
                &peer_str,
                "API_CIRCUIT_FROZEN",
                &format!("Blocked {} {} while frozen: {}", method, path, reason),
            );
            return Err((423, format!("GenOS API Guard FROZEN: {}", reason)));
        }

        // 2. Real TCP peer IP CIDR allowlist check
        if !self.config.allowed_cidrs.is_empty()
            && !self
                .config
                .allowed_cidrs
                .iter()
                .any(|cidr| cidr.contains(peer_ip))
        {
            self.ledger.append(
                now_secs,
                &peer_str,
                "API_IP_DENIED",
                &format!("Unauthorized peer IP {} for {} {}", peer_str, method, path),
            );
            return Err((
                403,
                format!("Forbidden: peer IP {} outside allowed CIDR", peer_str),
            ));
        }

        // 3. Sensitive path check on the CANONICAL path (percent-decoded, dot-segments resolved,
        // case-folded) so `/%61dmin`, `/api/../admin`, `//admin` or `/ADMIN` cannot bypass it.
        let canonical = match canonicalize_request_path(path) {
            Ok(c) => c,
            Err(e) => {
                self.ledger.append(
                    now_secs,
                    &peer_str,
                    "API_PATH_MALFORMED",
                    &format!("Rejected malformed target {} {}: {}", method, path, e),
                );
                return Err((400, format!("Bad Request: {}", e)));
            }
        };
        for denied in &self.config.denied_path_prefixes {
            let d_lc = match canonicalize_request_path(denied) {
                Ok(d) => d,
                Err(_) => continue,
            };
            if d_lc != "/" && (canonical == d_lc || canonical.starts_with(&format!("{}/", d_lc))) {
                self.ledger.append(
                    now_secs,
                    &peer_str,
                    "API_PATH_BLOCKED",
                    &format!("Blocked sensitive route {} {}", method, path),
                );
                return Err((
                    403,
                    format!("Forbidden: sensitive route '{}' blocked by GenOS API Guard", path),
                ));
            }
        }

        // 4. Sliding-window request velocity check
        self.prune_window(now_secs);
        if self.window_events.len() as u32 >= self.config.max_requests_per_window {
            let reason = format!(
                "Request velocity exceeded ({} reqs in {}s window) from {}",
                self.window_events.len() + 1,
                self.config.window_secs,
                peer_str
            );
            self.frozen = true;
            self.freeze_reason = Some(reason.clone());
            self.ledger
                .append(now_secs, &peer_str, "API_VELOCITY_FREEZE", &reason);
            return Err((423, format!("GenOS API Guard FROZEN: {}", reason)));
        }

        Ok(())
    }

    /// Records completed response byte volume and trips the Circuit Breaker if bulk-dump quota is exceeded.
    pub fn record_response_volume(
        &mut self,
        peer_ip: [u8; 4],
        method: &str,
        path: &str,
        bytes: u64,
        now_secs: u64,
    ) -> Result<(), String> {
        let peer_str = format!("{}.{}.{}.{}", peer_ip[0], peer_ip[1], peer_ip[2], peer_ip[3]);
        self.prune_window(now_secs);
        self.window_events.push((now_secs, bytes));

        let total_bytes: u64 = self.window_events.iter().map(|(_, b)| *b).sum();
        if total_bytes > self.config.max_response_bytes_per_window {
            let reason = format!(
                "Bulk data exfiltration velocity exceeded ({} bytes > {} cap in {}s) on {} {}",
                total_bytes, self.config.max_response_bytes_per_window, self.config.window_secs, method, path
            );
            self.frozen = true;
            self.freeze_reason = Some(reason.clone());
            self.ledger
                .append(now_secs, &peer_str, "API_VOLUME_FREEZE", &reason);
            return Err(reason);
        }

        self.ledger.append(
            now_secs,
            &peer_str,
            "API_ALLOW",
            &format!("{} {} ({} bytes)", method, path, bytes),
        );
        Ok(())
    }
}

/// Canonicalizes an HTTP request-target for policy matching:
/// strips absolute-form `scheme://authority`, query and fragment; percent-decodes once
/// (rejecting double-encoding, NUL and invalid escapes); unifies `\` -> `/`; resolves `.`/`..`;
/// collapses `//`; and lowercases. Always returns a path starting with `/`.
pub fn canonicalize_request_path(target: &str) -> Result<String, String> {
    let mut t = target.trim();
    if let Some(rest) = t.strip_prefix("http://").or_else(|| t.strip_prefix("https://")) {
        t = match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        };
    }
    let t = t.split(['?', '#']).next().unwrap_or("");

    let bytes = t.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 3 > bytes.len() {
                return Err("truncated percent-escape in path".to_string());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "invalid percent-escape in path".to_string())?;
            let v = u8::from_str_radix(hex, 16)
                .map_err(|_| "invalid percent-escape in path".to_string())?;
            decoded.push(v);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    if decoded.contains(&0) {
        return Err("NUL byte in path".to_string());
    }
    if decoded.contains(&b'%') {
        return Err("double percent-encoding in path is not allowed".to_string());
    }
    let decoded = String::from_utf8(decoded).map_err(|_| "non-UTF-8 path".to_string())?;
    let unified = decoded.replace('\\', "/").to_ascii_lowercase();

    let mut stack: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    Ok(format!("/{}", stack.join("/")))
}

/// Binds the general-purpose `genos-sentinel api-guard` listener.
pub fn bind_api_guard(listen_addr: &str) -> Result<(String, TcpListener), String> {
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("Failed to bind api-guard on '{}': {}", listen_addr, e))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("Failed to inspect local_addr: {}", e))?
        .to_string();
    Ok((bound, listener))
}

/// Runs the `genos-sentinel api-guard` accept loop.
pub fn serve_api_guard(
    listener: TcpListener,
    upstream_addr: String,
    state: Arc<Mutex<ApiGuardState>>,
) {
    for stream_res in listener.incoming() {
        if let Ok(stream) = stream_res {
            let up = upstream_addr.clone();
            let st = Arc::clone(&state);
            thread::spawn(move || {
                handle_api_connection(stream, &up, &st);
            });
        }
    }
}

const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const HARD_RESPONSE_CAP_BYTES: usize = 4 * 1024 * 1024;

fn handle_api_connection(
    mut client: TcpStream,
    upstream_addr: &str,
    state: &Arc<Mutex<ApiGuardState>>,
) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(10)));

    let peer_ip = match client.peer_addr().map(|a| a.ip()) {
        Ok(IpAddr::V4(v4)) => v4.octets(),
        _ => {
            send_api_error(&mut client, 403, "Forbidden: non-IPv4 peer rejected");
            return;
        }
    };

    // 0. Strict single-request parser (blocks pipelined request smuggling, duplicate CL, client TE)
    let (method, target, sanitized_req) = match read_single_http_request(&mut client) {
        Ok(parsed) => parsed,
        Err((status, msg)) => {
            send_api_error(&mut client, status, &msg);
            return;
        }
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // 1. Pre-flight Zero-Trust check + compute remaining byte budget for this sliding window
    let remaining_budget: u64 = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if let Err((status, msg)) = guard.evaluate_request(peer_ip, &method, &target, now_secs) {
            drop(guard);
            send_api_error(&mut client, status, &msg);
            return;
        }
        let used = guard.window_bytes(now_secs);
        guard
            .config
            .max_response_bytes_per_window
            .saturating_sub(used)
    };

    // 2. Forward ONLY the single sanitized request (with `Connection: close`) to upstream
    let mut up_stream = match TcpStream::connect(upstream_addr) {
        Ok(s) => s,
        Err(e) => {
            send_api_error(&mut client, 502, &format!("Upstream API error: {}", e));
            return;
        }
    };
    let _ = up_stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = up_stream.set_write_timeout(Some(Duration::from_secs(5)));
    if up_stream.write_all(&sanitized_req).is_err() {
        send_api_error(&mut client, 502, "Failed forwarding to upstream API");
        return;
    }
    let _ = up_stream.flush();

    // 3. Read full upstream response until EOF (handles `Transfer-Encoding: chunked` & streaming).
    // Fails closed with 423 Locked if response exceeds remaining byte budget or hard cap.
    let (upstream_resp, body_bytes) =
        match read_upstream_response(&mut up_stream, remaining_budget) {
            Ok(v) => v,
            Err(ResponseReadError::VolumeExceeded(bytes_seen)) => {
                let reason = format!(
                    "Streaming/chunked response exceeded volume cap ({} bytes seen > {} remaining) on {} {}",
                    bytes_seen, remaining_budget, method, target
                );
                if let Ok(mut guard) = state.lock() {
                    guard.freeze(peer_ip, now_secs, "API_VOLUME_FREEZE", reason.clone());
                }
                send_api_error(&mut client, 423, &format!("GenOS API Guard FROZEN: {}", reason));
                return;
            }
            Err(ResponseReadError::Io(e)) => {
                send_api_error(&mut client, 502, &format!("Upstream read error: {}", e));
                return;
            }
        };

    // 4. Record response volume in sliding window
    let volume_res = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        guard.record_response_volume(peer_ip, &method, &target, body_bytes, now_secs)
    };

    if let Err(reason) = volume_res {
        send_api_error(&mut client, 423, &format!("GenOS API Guard FROZEN: {}", reason));
        return;
    }

    let _ = client.write_all(&upstream_resp);
    let _ = client.flush();
}

fn send_api_error(stream: &mut TcpStream, status: u16, msg: &str) {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        413 => "Payload Too Large",
        423 => "Locked",
        _ => "Bad Gateway",
    };
    let escaped = msg.replace('\\', "\\\\").replace('"', "\\\"");
    let body = format!("{{\"error\":\"{}\"}}", escaped);
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// Strictly parses a SINGLE HTTP/1.1 request, preventing request smuggling & pipelining:
/// - Rejects `Transfer-Encoding` on client requests and duplicate `Content-Length` headers.
/// - Rejects any extra/pipelined bytes trailing after `header_end + content_length`.
/// - Rewrites `Connection` header to `Connection: close` before forwarding to upstream.
fn read_single_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, Vec<u8>), (u16, String)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > MAX_REQUEST_BYTES {
                    return Err((413, "Request exceeds 1 MiB limit".to_string()));
                }
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let end = pos + 4;
                        let hdr_text = std::str::from_utf8(&buf[..pos])
                            .map_err(|_| (400, "Non-UTF-8 HTTP headers".to_string()))?;
                        let mut seen_cl = false;
                        for line in hdr_text.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                let kl = k.trim().to_ascii_lowercase();
                                if kl == "transfer-encoding" {
                                    return Err((
                                        400,
                                        "Transfer-Encoding on client requests rejected (anti-smuggling)"
                                            .to_string(),
                                    ));
                                }
                                if kl == "content-length" {
                                    if seen_cl {
                                        return Err((
                                            400,
                                            "Duplicate Content-Length rejected (anti-smuggling)"
                                                .to_string(),
                                        ));
                                    }
                                    seen_cl = true;
                                    content_length = v.trim().parse::<usize>().map_err(|_| {
                                        (400, "Invalid Content-Length header".to_string())
                                    })?;
                                }
                            }
                        }
                        header_end = Some(end);
                    }
                }
                if let Some(end) = header_end {
                    let expected_total = end.saturating_add(content_length);
                    if buf.len() > expected_total {
                        return Err((
                            400,
                            "Pipelined/smuggled trailing request bytes rejected".to_string(),
                        ));
                    }
                    if buf.len() == expected_total {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }

    let end = header_end.ok_or_else(|| (400, "Incomplete HTTP request".to_string()))?;
    let expected_total = end.saturating_add(content_length);
    if buf.len() != expected_total {
        return Err((400, "Truncated or mismatched HTTP request body".to_string()));
    }

    let hdr_text = std::str::from_utf8(&buf[..end - 4])
        .map_err(|_| (400, "Non-UTF-8 HTTP headers".to_string()))?;
    let mut lines = hdr_text.lines();
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "Missing HTTP request line".to_string()))?;
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err((400, "Malformed HTTP request line".to_string()));
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();

    // Rebuild headers forcing `Connection: close` so upstream closes after this single response
    let mut sanitized = Vec::with_capacity(buf.len() + 32);
    sanitized.extend_from_slice(req_line.as_bytes());
    sanitized.extend_from_slice(b"\r\n");
    for line in lines {
        if let Some((k, _)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("connection") {
                continue;
            }
        }
        sanitized.extend_from_slice(line.as_bytes());
        sanitized.extend_from_slice(b"\r\n");
    }
    sanitized.extend_from_slice(b"Connection: close\r\n\r\n");
    sanitized.extend_from_slice(&buf[end..expected_total]);

    Ok((method, target, sanitized))
}

enum ResponseReadError {
    VolumeExceeded(u64),
    Io(String),
}

/// Reads the full upstream HTTP response until EOF (handles `Transfer-Encoding: chunked`
/// and streaming responses accurately) while enforcing `remaining_budget` and `HARD_RESPONSE_CAP_BYTES`.
fn read_upstream_response(
    stream: &mut TcpStream,
    remaining_budget: u64,
) -> Result<(Vec<u8>, u64), ResponseReadError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;

    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                    }
                }
                let body_seen = header_end
                    .map(|end| buf.len().saturating_sub(end) as u64)
                    .unwrap_or(0);
                if body_seen > remaining_budget || buf.len() > HARD_RESPONSE_CAP_BYTES {
                    return Err(ResponseReadError::VolumeExceeded(body_seen));
                }
            }
            Err(e) => {
                if buf.is_empty() {
                    return Err(ResponseReadError::Io(e.to_string()));
                }
                break;
            }
        }
    }

    let body_bytes = header_end
        .map(|end| buf.len().saturating_sub(end) as u64)
        .unwrap_or(buf.len() as u64);
    Ok((buf, body_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_api_guard_blocks_ip_sensitive_routes_and_bulk_exfiltration_circuit_breaker() {
        // 1. Unit checks: CIDR + sensitive path + bulk volume Circuit Breaker
        let cfg = ApiGuardConfig {
            allowed_cidrs: vec![Ipv4Cidr::new([10, 0, 0, 0], 8)],
            denied_path_prefixes: vec!["/admin".to_string(), "/export".to_string()],
            max_requests_per_window: 5,
            max_response_bytes_per_window: 1_000,
            window_secs: 60,
        };
        let mut st = ApiGuardState::new(cfg, *b"GENOS_API_GUARD_TEST_SEED_2026_1");

        // Outside CIDR -> 403
        assert_eq!(
            st.evaluate_request([192, 168, 1, 5], "GET", "/users/1", 100)
                .unwrap_err()
                .0,
            403
        );
        // Allowed CIDR + encoded/traversal bypasses of `/admin` and `/export` -> 403
        for bypass in ["/%61dmin", "/api/../admin", "//admin", "/ADMIN/users", "/export?all=true"] {
            assert_eq!(
                st.evaluate_request([10, 1, 2, 3], "GET", bypass, 101)
                    .unwrap_err()
                    .0,
                403,
                "Expected 403 for bypass path '{}'",
                bypass
            );
        }
        // Normal request -> OK
        assert!(st.evaluate_request([10, 1, 2, 3], "GET", "/users/1", 102).is_ok());
        assert!(st
            .record_response_volume([10, 1, 2, 3], "GET", "/users/1", 400, 102)
            .is_ok());

        // Bulk download exceeds 1_000 byte cap -> trips Circuit Breaker!
        assert!(st
            .record_response_volume([10, 1, 2, 3], "GET", "/users/all", 800, 103)
            .is_err());
        assert!(st.frozen);

        // Subsequent normal request is FROZEN (423 Locked)
        assert_eq!(
            st.evaluate_request([10, 1, 2, 3], "GET", "/health", 104)
                .unwrap_err()
                .0,
            423
        );

        // XMSS-signed audit ledger verified
        assert!(st.ledger.verify_integrity().unwrap() >= 5);
    }

    #[test]
    fn test_api_guard_live_http_proxy_end_to_end() {
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            for s in up_listener.incoming().take(2).flatten() {
                let mut stream = s;
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let body = r#"{"user":"alice","plan":"pro"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let cfg = ApiGuardConfig {
            allowed_cidrs: vec![Ipv4Cidr::new([127, 0, 0, 0], 8)],
            denied_path_prefixes: vec!["/export".to_string()],
            max_requests_per_window: 10,
            max_response_bytes_per_window: 40, // allows 1st response (29B), trips on 2nd (58B > 40B)
            window_secs: 60,
        };
        let state = Arc::new(Mutex::new(ApiGuardState::new(
            cfg,
            *b"GENOS_API_GUARD_LIVE_SEED_2026_2",
        )));
        let (proxy_addr, listener) = bind_api_guard("127.0.0.1:0").unwrap();
        let st_bg = Arc::clone(&state);
        thread::spawn(move || serve_api_guard(listener, up_addr, st_bg));

        let http_get = |path: &str| -> String {
            let mut s = TcpStream::connect(&proxy_addr).unwrap();
            let req = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                path, proxy_addr
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        // 1. Sensitive `/export` -> 403 Forbidden
        assert!(http_get("/export").contains("403 Forbidden"));
        // 2. First normal `/users/1` -> 200 OK
        let r1 = http_get("/users/1");
        assert!(r1.contains("200 OK") && r1.contains("alice"));
        // 3. Second `/users/2` exceeds 40B volume cap -> 423 Locked (Circuit Breaker FROZEN)
        assert!(http_get("/users/2").contains("423 Locked"));
    }

    #[test]
    fn test_api_guard_blocks_pipelined_request_smuggling_and_chunked_overflow() {
        // Upstream that replies with `Transfer-Encoding: chunked` > 30 bytes
        let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = up_listener.accept() {
                let mut tmp = [0u8; 1024];
                let _ = stream.read(&mut tmp);
                let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                    14\r\n01234567890123456789\r\n\
                    14\r\nabcdefghijklmnopqrst\r\n\
                    0\r\n\r\n";
                let _ = stream.write_all(chunked.as_bytes());
                let _ = stream.flush();
            }
        });

        let cfg = ApiGuardConfig {
            allowed_cidrs: vec![Ipv4Cidr::new([127, 0, 0, 0], 8)],
            denied_path_prefixes: vec!["/admin".to_string()],
            max_requests_per_window: 10,
            max_response_bytes_per_window: 30,
            window_secs: 60,
        };
        let state = Arc::new(Mutex::new(ApiGuardState::new(
            cfg,
            *b"GENOS_API_GUARD_SMUG_SEED_2026_3",
        )));
        let (proxy_addr, listener) = bind_api_guard("127.0.0.1:0").unwrap();
        let st_bg = Arc::clone(&state);
        thread::spawn(move || serve_api_guard(listener, up_addr, st_bg));

        // 1. Pipelined smuggling attack (`GET /users/1` + `DELETE /admin` in one write) -> 400 Bad Request
        let mut s1 = TcpStream::connect(&proxy_addr).unwrap();
        let smuggled = format!(
            "GET /users/1 HTTP/1.1\r\nHost: {}\r\n\r\nDELETE /admin HTTP/1.1\r\nHost: {}\r\n\r\n",
            proxy_addr, proxy_addr
        );
        s1.write_all(smuggled.as_bytes()).unwrap();
        s1.flush().unwrap();
        let mut out1 = String::new();
        s1.read_to_string(&mut out1).unwrap();
        assert!(out1.contains("400 Bad Request"), "Got: {}", out1);

        // 2. Chunked streaming response exceeding 30B cap -> 423 Locked + Circuit Breaker FROZEN
        let mut s2 = TcpStream::connect(&proxy_addr).unwrap();
        let req2 = format!(
            "GET /stream HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            proxy_addr
        );
        s2.write_all(req2.as_bytes()).unwrap();
        s2.flush().unwrap();
        let mut out2 = String::new();
        s2.read_to_string(&mut out2).unwrap();
        assert!(out2.contains("423 Locked"), "Got: {}", out2);
        assert!(state.lock().unwrap().frozen);
    }
}
