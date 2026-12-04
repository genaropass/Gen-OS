//! Crash-safe disk-persisted stateful XMSS signer (`FileBackedXmssSigner`).
//!
//! Guarantees that a one-time WOTS leaf index is NEVER reused across process restarts or crashes:
//! Before generating any signature with leaf `k`, the signer atomically writes `next_leaf_index = k + 1`
//! with an integrity MAC to a temporary state file, calls `File::sync_all()` (`fsync`), and
//! atomically renames it over the state file.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use causal_core::hash::sha256;
use causal_core::pqc::{XmssError, XmssKeyPair, XmssPublicKey, XmssSignature};

/// Disk-backed stateful XMSS signer preventing WOTS leaf reuse across restarts.
pub struct FileBackedXmssSigner {
    state_path: PathBuf,
    master_seed: [u8; 32],
    keypair: XmssKeyPair,
}

impl FileBackedXmssSigner {
    /// Opens an existing XMSS state file or initializes a new one at `next_leaf_index = 0`.
    pub fn open_or_create(
        state_path: impl AsRef<Path>,
        master_seed: [u8; 32],
        height: u8,
    ) -> Result<Self, String> {
        let path = state_path.as_ref().to_path_buf();
        let next_idx = if path.exists() {
            Self::read_and_verify_state(&path, &master_seed, height)?
        } else {
            Self::persist_state_atomic(&path, &master_seed, height, 0)?;
            0
        };

        let keypair = XmssKeyPair::from_seed_with_index(master_seed, height, next_idx)
            .map_err(|e| format!("XMSS init error: {:?}", e))?;

        Ok(Self {
            state_path: path,
            master_seed,
            keypair,
        })
    }

    pub fn public_key(&self) -> XmssPublicKey {
        self.keypair.public_key()
    }

    pub fn next_leaf_index(&self) -> u32 {
        self.keypair.next_leaf_index()
    }

    /// Persists `next_leaf_index = current + 1` with `sync_all()` BEFORE emitting the signature.
    pub fn sign(&mut self, message: &[u8]) -> Result<XmssSignature, String> {
        let current_idx = self.keypair.next_leaf_index();
        let max_sigs = self.keypair.max_signatures();
        if current_idx >= max_sigs {
            return Err(format!("XMSS signer exhausted: {:?}", XmssError::KeyExhausted));
        }

        // Fail-closed: persist the incremented index to durable storage BEFORE signing!
        Self::persist_state_atomic(
            &self.state_path,
            &self.master_seed,
            self.keypair.public_key().height,
            current_idx + 1,
        )?;

        self.keypair
            .sign(message)
            .map_err(|e| format!("XMSS sign failed: {:?}", e))
    }

    fn compute_state_mac(master_seed: &[u8; 32], height: u8, next_leaf_index: u32) -> [u8; 32] {
        let mut buf = [0u8; 32 + 1 + 4 + 14];
        buf[0..32].copy_from_slice(master_seed);
        buf[32] = height;
        buf[33..37].copy_from_slice(&next_leaf_index.to_le_bytes());
        buf[37..51].copy_from_slice(b"XMSS_STATE_MAC");
        sha256(&buf)
    }

    fn persist_state_atomic(
        path: &Path,
        master_seed: &[u8; 32],
        height: u8,
        next_leaf_index: u32,
    ) -> Result<(), String> {
        let mac = Self::compute_state_mac(master_seed, height, next_leaf_index);
        let mut record = [0u8; 1 + 4 + 32];
        record[0] = height;
        record[1..5].copy_from_slice(&next_leaf_index.to_le_bytes());
        record[5..37].copy_from_slice(&mac);

        let tmp_path = path.with_extension("tmp");
        {
            let mut file = File::create(&tmp_path)
                .map_err(|e| format!("Failed creating XMSS state temp file: {}", e))?;
            file.write_all(&record)
                .map_err(|e| format!("Failed writing XMSS state: {}", e))?;
            file.sync_all()
                .map_err(|e| format!("Failed fsyncing XMSS state: {}", e))?;
        }
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("Failed atomic rename of XMSS state: {}", e))?;
        Ok(())
    }

    fn read_and_verify_state(
        path: &Path,
        master_seed: &[u8; 32],
        expected_height: u8,
    ) -> Result<u32, String> {
        let bytes = fs::read(path).map_err(|e| format!("Failed reading XMSS state: {}", e))?;
        if bytes.len() != 37 {
            return Err("Corrupted XMSS state file length (fail-closed)".to_string());
        }
        let height = bytes[0];
        if height != expected_height {
            return Err(format!(
                "XMSS state height mismatch: expected {}, got {}",
                expected_height, height
            ));
        }
        let next_idx = u32::from_le_bytes(bytes[1..5].try_into().unwrap());
        let expected_mac = Self::compute_state_mac(master_seed, height, next_idx);
        if bytes[5..37] != expected_mac {
            return Err("XMSS state file MAC verification failed (tampering detected)".to_string());
        }
        Ok(next_idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_xmss_state_persists_across_process_restarts_without_leaf_reuse() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let state_path = std::env::temp_dir().join(format!("genos_xmss_state_{}.bin", nonce));
        let seed = [0x33u8; 32];

        let (pk, sig0, sig1) = {
            let mut signer = FileBackedXmssSigner::open_or_create(&state_path, seed, 3).unwrap();
            let s0 = signer.sign(b"msg_0").unwrap();
            let s1 = signer.sign(b"msg_1").unwrap();
            assert_eq!(s0.leaf_index, 0);
            assert_eq!(s1.leaf_index, 1);
            (signer.public_key(), s0, s1)
        };

        // Simulate process restart: reopen from the same state file
        let mut reopened = FileBackedXmssSigner::open_or_create(&state_path, seed, 3).unwrap();
        assert_eq!(reopened.next_leaf_index(), 2);
        let sig2 = reopened.sign(b"msg_2").unwrap();
        assert_eq!(sig2.leaf_index, 2);

        assert!(pk.verify(b"msg_0", &sig0));
        assert!(pk.verify(b"msg_1", &sig1));
        assert!(pk.verify(b"msg_2", &sig2));

        let _ = fs::remove_file(&state_path);
    }
}
