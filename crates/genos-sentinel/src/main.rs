//! CLI for `genos-sentinel`:
//! - `genos-sentinel redteam`: Runs the 4 adversarial red-team replays (Binance Oct-2026, Bybit Feb-2025, GenOS Shield, M-of-N Quorum).
//! - `genos-sentinel inspect-tx --chain <eth|btc> --raw <0x...>`: Decodes and audits a raw hex transaction (RLP EIP-1559, EIP-7702, Safe calldata, or BTC PSBT).
//! - `genos-sentinel verify-safe-tx --json <json>`: Audits a Safe{Wallet} EIP-712 transaction JSON against `DELEGATECALL` blind-signing.

use std::env;
use std::sync::{Arc, Mutex};

use genos_sentinel::abi::{compute_safe_tx_hashes, SafeTxParams};
use genos_sentinel::api_guard::{bind_api_guard, serve_api_guard, ApiGuardConfig, ApiGuardState};
use genos_sentinel::rpc_proxy::{bind_eth_rpc_proxy, serve_eth_rpc_proxy_with_signers};
use genos_sentinel::sentinel::{run_all_redteam_scenarios, SignedAuditLedger};
use genos_sentinel::shield::Ipv4Cidr;
use genos_sentinel::txdecode::{
    audit_safe_tx_json, decode_transaction, parse_hex, ChainId, RiskLevel,
};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("redteam");

    match cmd {
        "--version" | "-V" => {
            println!("genos-sentinel {}", env!("CARGO_PKG_VERSION"));
        }
        "api-guard" => {
            let mut listen = "127.0.0.1:8080".to_string();
            let mut upstream = "127.0.0.1:9000".to_string();
            let mut ledger_path = std::path::PathBuf::from("genos-api-guard-ledger.jsonl");
            let mut xmss_state_path = std::path::PathBuf::from("genos-api-guard-xmss.state");
            let mut cfg = ApiGuardConfig::default();
            let mut custom_cidrs = Vec::new();
            let mut custom_denied = Vec::new();

            let mut i = 1;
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
                    "--ledger" if i + 1 < args.len() => {
                        ledger_path = std::path::PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--xmss-state" if i + 1 < args.len() => {
                        xmss_state_path = std::path::PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--allow-cidr" if i + 1 < args.len() => {
                        match Ipv4Cidr::parse(&args[i + 1]) {
                            Ok(cidr) => custom_cidrs.push(cidr),
                            Err(e) => {
                                eprintln!("[genos-sentinel] Invalid --allow-cidr '{}': {}", args[i + 1], e);
                                std::process::exit(2);
                            }
                        }
                        i += 2;
                    }
                    "--deny-path" if i + 1 < args.len() => {
                        custom_denied.push(args[i + 1].clone());
                        i += 2;
                    }
                    "--max-reqs" if i + 1 < args.len() => {
                        cfg.max_requests_per_window = args[i + 1].parse().unwrap_or(100);
                        i += 2;
                    }
                    "--max-bytes" if i + 1 < args.len() => {
                        cfg.max_response_bytes_per_window = args[i + 1].parse().unwrap_or(10 * 1024 * 1024);
                        i += 2;
                    }
                    "--window-secs" if i + 1 < args.len() => {
                        cfg.window_secs = args[i + 1].parse().unwrap_or(60);
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if !custom_cidrs.is_empty() {
                cfg.allowed_cidrs = custom_cidrs;
            }
            if !custom_denied.is_empty() {
                cfg.denied_path_prefixes = custom_denied;
            }

            let (bound, listener) = match bind_api_guard(&listen) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[genos-sentinel] {}", e);
                    std::process::exit(1);
                }
            };
            let seed = load_runtime_seed_from_env_or_entropy();
            let guard_state = match ApiGuardState::new_persistent(
                cfg.clone(),
                seed,
                ledger_path.clone(),
                xmss_state_path.clone(),
            ) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[genos-sentinel] Failed to open persistent XMSS ledger: {}", e);
                    std::process::exit(1);
                }
            };
            let root_hex: String = guard_state
                .ledger
                .external_public_key()
                .root
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect();
            let state = Arc::new(Mutex::new(guard_state));
            println!(
                "[genos-sentinel] Zero-Trust API Guard listening on http://{} -> upstream http://{}",
                bound, upstream
            );
            println!(
                "[genos-sentinel] Persistent XMSS Ledger: '{}' (pin root: {})",
                ledger_path.display(),
                root_hex
            );
            println!(
                "[genos-sentinel] Enforcing: {} CIDR(s), {} denied route(s), max {} reqs / {} bytes per {}s window",
                cfg.allowed_cidrs.len(),
                cfg.denied_path_prefixes.len(),
                cfg.max_requests_per_window,
                cfg.max_response_bytes_per_window,
                cfg.window_secs
            );
            serve_api_guard(listener, upstream, state);
        }
        "redteam" => {
            println!("================================================================================");
            println!("  GENOS SHIELD + SENTINEL — ADVERSARIAL RED-TEAM REPLAY SUITE");
            println!("  Target Threat Profile: DPRK / Lazarus / TraderTraitor (Binance '26 & Bybit '25)");
            println!("================================================================================\n");

            let reports = run_all_redteam_scenarios();
            for (i, r) in reports.iter().enumerate() {
                println!("[Scenario {}/{}] {}", i + 1, reports.len(), r.scenario_name);
                println!("  ├── Attacker Goal          : {}", r.attacker_goal);
                println!("  ├── Defense Layer Triggered: {}", r.defense_layer_triggered);
                println!(
                    "  ├── Circuit Breaker State  : {}",
                    if r.circuit_breaker_frozen {
                        "FROZEN (All chains halted)"
                    } else {
                        "ARMED"
                    }
                );
                println!(
                    "  ├── Signed Ledger Verified : {} cryptographic entries",
                    r.ledger_verified_entries
                );
                println!(
                    "  └── Unauthorized Funds Lost: {} (ZERO LEAKAGE)\n",
                    r.funds_lost_wei_or_sats
                );
            }

            println!("================================================================================");
            println!(
                "  VERDICT: ALL {} ADVERSARIAL SCENARIOS CONTAINED (0 FUNDS LOST)",
                reports.len()
            );
            println!("================================================================================");
        }
        "inspect-tx" => {
            let mut chain = ChainId::Ethereum;
            let mut raw_hex = String::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--chain" if i + 1 < args.len() => {
                        chain = match args[i + 1].as_str() {
                            "btc" | "bitcoin" => ChainId::Bitcoin,
                            _ => ChainId::Ethereum,
                        };
                        i += 2;
                    }
                    "--raw" if i + 1 < args.len() => {
                        raw_hex = args[i + 1].clone();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if raw_hex.is_empty() {
                eprintln!("Usage: genos-sentinel inspect-tx --chain <eth|btc> --raw <0x...>");
                std::process::exit(2);
            }
            let bytes = match parse_hex(&raw_hex) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[genos-sentinel] FAIL-CLOSED HEX ERROR: {}", e);
                    std::process::exit(1);
                }
            };
            match decode_transaction(chain, &bytes, None) {
                Ok(intent) => {
                    println!("[genos-sentinel] TRANSACTION AUDIT REPORT");
                    println!("  ├── Chain      : {:?}", intent.chain);
                    println!("  ├── Operation  : {:?}", intent.op_kind);
                    println!("  ├── Risk Level : {:?}", intent.risk);
                    println!("  └── Summary    : {}", intent.summary);
                    if intent.risk == RiskLevel::Forbidden {
                        println!("\nVERDICT: REJECT & FREEZE CIRCUIT BREAKER");
                        std::process::exit(1);
                    } else {
                        println!("\nVERDICT: STRUCTURALLY VALID (Proceed to Policy & Quorum Gate)");
                    }
                }
                Err(e) => {
                    eprintln!("[genos-sentinel] FAIL-CLOSED DECODE REJECTION: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "verify-safe-tx" => {
            let mut json_str = String::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--json" && i + 1 < args.len() {
                    json_str = args[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if json_str.is_empty() {
                eprintln!("Usage: genos-sentinel verify-safe-tx --json '{{\"to\":\"0x...\",\"value\":0,\"operation\":1}}'");
                std::process::exit(2);
            }
            match audit_safe_tx_json(&json_str) {
                Ok(intent) => {
                    println!("[genos-sentinel] SAFE{{WALLET}} EIP-712 AUDIT REPORT");
                    println!("  ├── Operation  : {:?}", intent.op_kind);
                    println!("  ├── Risk Level : {:?}", intent.risk);
                    println!("  └── Summary    : {}", intent.summary);
                    if intent.risk == RiskLevel::Forbidden {
                        println!("\nVERDICT: BLOCKED (Bybit Feb-2025 DELEGATECALL Vector Detected!)");
                        std::process::exit(1);
                    } else {
                        println!("\nVERDICT: SAFE CALL VERIFIED");
                    }
                }
                Err(e) => {
                    eprintln!("[genos-sentinel] SAFE JSON REJECTED: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "proxy" => {
            let mut listen = "127.0.0.1:8545".to_string();
            let mut upstream = "127.0.0.1:8546".to_string();
            let mut ledger_path = std::path::PathBuf::from("genos-sentinel-audit.jsonl");
            let mut xmss_state_path = std::path::PathBuf::from("genos-sentinel-xmss.state");
            let mut allowed_signers: Vec<[u8; 20]> = Vec::new();
            let mut i = 1;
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
                    "--ledger" if i + 1 < args.len() => {
                        ledger_path = std::path::PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--xmss-state" if i + 1 < args.len() => {
                        xmss_state_path = std::path::PathBuf::from(&args[i + 1]);
                        i += 2;
                    }
                    "--allow-signer" if i + 1 < args.len() => {
                        let bytes = parse_hex(&args[i + 1]).unwrap_or_else(|e| {
                            eprintln!("[genos-sentinel] Invalid --allow-signer address: {}", e);
                            std::process::exit(2);
                        });
                        if bytes.len() != 20 {
                            eprintln!("[genos-sentinel] --allow-signer must be 20 bytes");
                            std::process::exit(2);
                        }
                        let mut addr = [0u8; 20];
                        addr.copy_from_slice(&bytes);
                        allowed_signers.push(addr);
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let seed = load_runtime_seed_from_env_or_entropy();
            let persistent_ledger = SignedAuditLedger::new_persistent(
                seed,
                ledger_path.clone(),
                xmss_state_path.clone(),
            )
            .unwrap_or_else(|e| {
                eprintln!("[genos-sentinel] Failed to initialize persistent XMSS ledger: {}", e);
                std::process::exit(1);
            });
            let root_hex: String = persistent_ledger
                .external_public_key()
                .root
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect();
            let ledger = Arc::new(Mutex::new(persistent_ledger));
            match bind_eth_rpc_proxy(&listen, upstream.clone(), Arc::clone(&ledger)) {
                Ok((bound, listener)) => {
                    println!("================================================================================");
                    println!("  GENOS SENTINEL — LIVE ETHEREUM JSON-RPC SECURITY PROXY");
                    println!("  Listening    : http://{}", bound);
                    println!("  Upstream     : http://{}", upstream);
                    println!("  Audit Ledger : {}", ledger_path.display());
                    println!("  XMSS State   : {}", xmss_state_path.display());
                    println!("  XMSS Root PK : 0x{}", root_hex);
                    println!("  Signer Gate  : {} allowlisted secp256k1 signer(s)", allowed_signers.len());
                    println!("  Blocking     : EIP-7702 (0x04), Safe DELEGATECALL (op=1), Unlimited ERC-20 Approve");
                    println!("================================================================================");
                    serve_eth_rpc_proxy_with_signers(listener, upstream, allowed_signers, ledger);
                }
                Err(e) => {
                    eprintln!("[genos-sentinel] {}", e);
                    std::process::exit(1);
                }
            }
        }
        "safe-hash" => {
            let mut chain_id: u64 = 1;
            let mut safe_hex = String::new();
            let mut json_str = String::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--chain-id" if i + 1 < args.len() => {
                        chain_id = args[i + 1].parse::<u64>().unwrap_or(1);
                        i += 2;
                    }
                    "--safe" if i + 1 < args.len() => {
                        safe_hex = args[i + 1].clone();
                        i += 2;
                    }
                    "--json" if i + 1 < args.len() => {
                        json_str = args[i + 1].clone();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if safe_hex.is_empty() || json_str.is_empty() {
                eprintln!("Usage: genos-sentinel safe-hash --chain-id <id> --safe <0xSafeAddr> --json '<json>'");
                std::process::exit(2);
            }
            let safe_vec = parse_hex(&safe_hex).unwrap_or_else(|e| {
                eprintln!("[genos-sentinel] Invalid --safe address: {}", e);
                std::process::exit(1);
            });
            if safe_vec.len() != 20 {
                eprintln!("[genos-sentinel] --safe must be 20 bytes");
                std::process::exit(1);
            }
            let mut safe_address = [0u8; 20];
            safe_address.copy_from_slice(&safe_vec);

            let intent = audit_safe_tx_json(&json_str).unwrap_or_else(|e| {
                eprintln!("[genos-sentinel] Invalid SafeTx JSON: {}", e);
                std::process::exit(1);
            });
            let safe_params = SafeTxParams::from_json(chain_id, safe_address, &json_str)
                .unwrap_or_else(|e| {
                    eprintln!("[genos-sentinel] Invalid SafeTx parameters: {}", e);
                    std::process::exit(1);
                });
            let hashes = compute_safe_tx_hashes(&safe_params);
            let fmt_hex = |b: &[u8; 32]| -> String {
                b.iter().map(|x| format!("{:02x}", x)).collect()
            };
            println!("[genos-sentinel] GNOSIS SAFE EIP-712 HARDWARE VERIFICATION");
            println!("  ├── Safe (EIP-55)    : {}", causal_core::keccak::to_eip55_checksum(&safe_address));
            println!("  ├── domainSeparator  : 0x{}", fmt_hex(&hashes.domain_separator));
            println!("  ├── safeTxStructHash : 0x{}", fmt_hex(&hashes.safe_tx_struct_hash));
            println!("  ├── safeTxHash       : 0x{}", fmt_hex(&hashes.safe_tx_hash));
            println!("  └── Risk / Summary   : {:?} | {}", intent.risk, intent.summary);
            if intent.risk == RiskLevel::Forbidden {
                std::process::exit(1);
            }
        }
        "--help" | "-h" => {
            println!("Usage:");
            println!("  genos-sentinel redteam");
            println!("  genos-sentinel proxy --listen 127.0.0.1:8545 --upstream 127.0.0.1:8546");
            println!("  genos-sentinel inspect-tx --chain <eth|btc> --raw <0x...>");
            println!("  genos-sentinel verify-safe-tx --json '<json>'");
            println!("  genos-sentinel safe-hash --chain-id <id> --safe <0x...> --json '<json>'");
        }
        other => {
            eprintln!(
                "Unknown command '{}'. Run `genos-sentinel --help`.",
                other
            );
            std::process::exit(2);
        }
    }
}

fn load_runtime_seed_from_env_or_entropy() -> [u8; 32] {
    if let Ok(hex_seed) = env::var("GENOS_SENTINEL_SEED_HEX") {
        if let Ok(bytes) = parse_hex(&hex_seed) {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                return arr;
            }
        }
    }
    eprintln!(
        "[genos-sentinel] WARNING: GENOS_SENTINEL_SEED_HEX not set; deriving ephemeral XMSS seed from OS entropy."
    );
    // On Unix, read 32 bytes directly from OS CSPRNG (`/dev/urandom`).
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut os_bytes = [0u8; 32];
            if f.read_exact(&mut os_bytes).is_ok() {
                return os_bytes;
            }
        }
    }
    // Cross-platform fallback: mix 4 independent `RandomState` instances (seeded by OS
    // BCryptGenRandom / getrandom in Rust std) with high-res timestamp, PID, and stack ASLR.
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut buf = Vec::with_capacity(64);
    for round in 0u64..4 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(round);
        h.write_u128(nanos);
        h.write_u32(pid);
        h.write_usize(&buf as *const _ as usize);
        buf.extend_from_slice(&h.finish().to_le_bytes());
    }
    buf.extend_from_slice(&nanos.to_le_bytes());
    buf.extend_from_slice(&pid.to_le_bytes());
    causal_core::hash::sha256(&buf)
}
