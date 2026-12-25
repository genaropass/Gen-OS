//! `genos-sentinel`: Zero-Trust OS Perimeter (`GenOS Shield`) & Mandatory Policy Co-Signer
//! (`GenOS Sentinel`) engineered to defend against state-sponsored supply-chain, blind-signing,
//! and compromised-endpoint attacks (Binance Oct-2026 / Bybit Feb-2025).

pub mod a2a;
pub mod abi;
pub mod api_guard;
pub mod policy;
pub mod quorum;
pub mod rpc_proxy;
pub mod sentinel;
pub mod shield;
pub mod txdecode;
pub mod xmss_store;
