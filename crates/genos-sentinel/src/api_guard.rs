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

        // 3. Sensitive path prefix check (case-insensitive)
        let path_lc = path.to_ascii_lowercase();
        for denied in &self.config.denied_path_prefixes {
            let d_lc = denied.to_ascii_lowercase();
            if !d_lc.is_empty() && (path_lc == d_lc || path_lc.starts_with(&format!("{}/", d_lc)) || path_lc.starts_with(&format!("{}?", d_lc))) {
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

    let raw_req = match read_http(&mut client) {
        Ok(r) if !r.is_empty() => r,
        _ => return,
    };

    let req_line = raw_req.lines().next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // 1. Pre-flight Zero-Trust check
    {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if let Err((status, msg)) = guard.evaluate_request(peer_ip, method, target, now_secs) {
            drop(guard);
            send_api_error(&mut client, status, &msg);
            return;
        }
    }

    // 2. Forward to upstream production API
    let mut up_stream = match TcpStream::connect(upstream_addr) {
        Ok(s) => s,
        Err(e) => {
            send_api_error(&mut client, 502, &format!("Upstream API error: {}", e));
            return;
        }
    };
    let _ = up_stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = up_stream.set_write_timeout(Some(Duration::from_secs(5)));
    if up_stream.write_all(raw_req.as_bytes()).is_err() {
        send_api_error(&mut client, 502, "Failed forwarding to upstream API");
        return;
    }
    let _ = up_stream.flush();

    let upstream_resp = match read_http(&mut up_stream) {
        Ok(r) => r,
        Err(e) => {
            send_api_error(&mut client, 502, &format!("Upstream read error: {}", e));
            return;
        }
    };

    let body_bytes = upstream_resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.len() as u64)
        .unwrap_or(upstream_resp.len() as u64);

    // 3. Post-flight bulk exfiltration volume check
    let volume_res = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        guard.record_response_volume(peer_ip, method, target, body_bytes, now_secs)
    };

    if let Err(reason) = volume_res {
        send_api_error(&mut client, 423, &format!("GenOS API Guard FROZEN: {}", reason));
        return;
    }

    let _ = client.write_all(upstream_resp.as_bytes());
    let _ = client.flush();
}

fn send_api_error(stream: &mut TcpStream, status: u16, msg: &str) {
    let reason = match status {
        403 => "Forbidden",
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

fn read_http(stream: &mut TcpStream) -> Result<String, String> {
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
                        let hdrs = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdrs.lines() {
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
                if buf.len() > 4 * 1024 * 1024 {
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
        // Allowed CIDR + sensitive `/export` -> 403
        assert_eq!(
            st.evaluate_request([10, 1, 2, 3], "GET", "/export?all=true", 101)
                .unwrap_err()
                .0,
            403
        );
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
                let _ = read_http(&mut stream);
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
}
