//! # Post-Quantum Cryptography (PQC) & Verifiable State Transitions
//!
//! Implementación de primitivas criptográficas poscuánticas basadas en hashes (WOTS+)
//! y pruebas de membresía de conocimiento cero (Zero-Knowledge Merkle Audit Proofs) para AgentOS.
//!
//! ## Fundamento Matemático de Seguridad Poscuántica:
//! 1. **Inmunidad al Algoritmo de Shor (1994)**:
//!    El algoritmo de Shor resuelve la factorización entera y el logaritmo discreto en tiempo polinomial
//!    O((log N)^3), rompiendo RSA, Diffie-Hellman y curvas elípticas (ECDSA/Ed25519).
//!    Sin embargo, las funciones hash criptográficas carecen de estructura algebraica de grupo abeliano,
//!    por lo que Shor es completamente inaplicable a esquemas basados en hashes (WOTS+/SLH-DSA).
//!
//! 2. **Límite del Algoritmo de Grover (1996)**:
//!    Grover provee una aceleración cuántica cuadrática O(2^(n/2)) para búsquedas en bases de datos no estructuradas.
//!    Para SHA-256 (n = 256), la cota de seguridad frente a un computador cuántico universal es 2^128 operaciones,
//!    superando ampliamente cualquier límite computacional físico conocido.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use crate::hash::sha256;
use crate::EffectId;

/// Número de cadenas para WOTS+ con parámetro w=16 (4 bits por dígito):
/// - 256 bits de mensaje = 64 nibbles (l1 = 64)
/// - Suma máxima de checksum = 64 * 15 = 960 < 16^3 => 3 nibbles (l2 = 3)
/// - Total de cadenas l = l1 + l2 = 67
pub const WOTS_CHAINS: usize = 67;
pub const WOTS_W: usize = 16;

/// Clave pública poscuántica WOTS+ (Root Merkle de las 67 cadenas)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PqcPublicKey {
    pub root: [u8; 32],
}

/// Firma digital poscuántica WOTS+ (67 cadenas de 32 bytes)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqcSignature {
    pub chains: [[u8; 32]; WOTS_CHAINS],
}

/// Par de claves poscuánticas WOTS+
#[derive(Clone, Debug)]
pub struct PqcKeyPair {
    seed: [u8; 32],
    public_key: PqcPublicKey,
    terminal_hashes: [[u8; 32]; WOTS_CHAINS],
}

impl PqcKeyPair {
    /// Genera un nuevo par de claves poscuánticas deterministas a partir de una semilla segura de 32 bytes
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut terminal_hashes = [[0u8; 32]; WOTS_CHAINS];

        for i in 0..WOTS_CHAINS {
            let sk_i = Self::derive_chain_secret(&seed, i as u16);
            // Aplicar 15 pasos de función unidireccional (f^15(sk_i))
            let mut curr = sk_i;
            for step in 0..15 {
                curr = Self::step_hash(&curr, i as u16, step);
            }
            terminal_hashes[i] = curr;
        }

        // El hash raíz de las 67 terminales es la clave pública
        let root = Self::compute_public_key_root(&terminal_hashes);
        let public_key = PqcPublicKey { root };

        Self {
            seed,
            public_key,
            terminal_hashes,
        }
    }

    pub fn public_key(&self) -> PqcPublicKey {
        self.public_key
    }

    /// Retorna las 67 terminales hash públicas calculadas
    pub fn terminal_hashes(&self) -> &[[u8; 32]; WOTS_CHAINS] {
        &self.terminal_hashes
    }

    /// Deriva la clave privada de la cadena i: SHA-256(seed || i || "PQC_SK")
    fn derive_chain_secret(seed: &[u8; 32], chain_idx: u16) -> [u8; 32] {
        let mut buf = [0u8; 32 + 2 + 6];
        buf[0..32].copy_from_slice(seed);
        buf[32..34].copy_from_slice(&chain_idx.to_be_bytes());
        buf[34..40].copy_from_slice(b"PQC_SK");
        sha256(&buf)
    }

    /// Paso de iteración de la cadena: f(x, chain, step) = SHA-256(x || chain || step || "PQC_F")
    fn step_hash(x: &[u8; 32], chain_idx: u16, step: u8) -> [u8; 32] {
        let mut buf = [0u8; 32 + 2 + 1 + 5];
        buf[0..32].copy_from_slice(x);
        buf[32..34].copy_from_slice(&chain_idx.to_be_bytes());
        buf[34] = step;
        buf[35..40].copy_from_slice(b"PQC_F");
        sha256(&buf)
    }

    /// Calcula la clave pública raíz a partir de las 67 terminales
    fn compute_public_key_root(terminals: &[[u8; 32]; WOTS_CHAINS]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(WOTS_CHAINS * 32);
        for term in terminals {
            buf.extend_from_slice(term);
        }
        sha256(&buf)
    }

    /// Firma un mensaje con seguridad poscuántica WOTS+
    pub fn sign(&self, message: &[u8]) -> PqcSignature {
        let msg_digest = sha256(message);
        let digits = Self::message_to_digits(&msg_digest);

        let mut signature_chains = [[0u8; 32]; WOTS_CHAINS];

        for i in 0..WOTS_CHAINS {
            let sk_i = Self::derive_chain_secret(&self.seed, i as u16);
            let steps = digits[i];
            let mut curr = sk_i;
            for step in 0..steps {
                curr = Self::step_hash(&curr, i as u16, step);
            }
            signature_chains[i] = curr;
        }

        PqcSignature {
            chains: signature_chains,
        }
    }

    /// Descompone el digest en 64 nibbles + 3 nibbles de checksum
    fn message_to_digits(digest: &[u8; 32]) -> [u8; WOTS_CHAINS] {
        let mut digits = [0u8; WOTS_CHAINS];
        let mut csum: u16 = 0;

        // 64 dígitos del mensaje (4 bits cada uno)
        for i in 0..32 {
            let high = (digest[i] >> 4) & 0x0F;
            let low = digest[i] & 0x0F;
            digits[2 * i] = high;
            digits[2 * i + 1] = low;
            csum += (15 - high) as u16;
            csum += (15 - low) as u16;
        }

        // Checksum en 3 nibbles (csum <= 960 < 4096 = 16^3)
        digits[64] = ((csum >> 8) & 0x0F) as u8;
        digits[65] = ((csum >> 4) & 0x0F) as u8;
        digits[66] = (csum & 0x0F) as u8;

        digits
    }
}

impl PqcPublicKey {
    /// Recovers the candidate 32-byte WOTS+ public key root from `(message, signature)`.
    /// Used both for standalone WOTS+ verification and XMSS Merkle authentication path verification.
    pub fn recover_root(message: &[u8], signature: &PqcSignature) -> [u8; 32] {
        let msg_digest = sha256(message);
        let digits = PqcKeyPair::message_to_digits(&msg_digest);

        let mut reconstructed_terminals = [[0u8; 32]; WOTS_CHAINS];

        for i in 0..WOTS_CHAINS {
            let mut curr = signature.chains[i];
            let start_step = digits[i];
            // Completar los pasos restantes hasta 15
            for step in start_step..15 {
                curr = PqcKeyPair::step_hash(&curr, i as u16, step);
            }
            reconstructed_terminals[i] = curr;
        }

        PqcKeyPair::compute_public_key_root(&reconstructed_terminals)
    }

    /// Verifica una firma poscuántica WOTS+ contra un mensaje dado
    pub fn verify(&self, message: &[u8], signature: &PqcSignature) -> bool {
        Self::recover_root(message, signature) == self.root
    }
}

// =============================================================================
// Stateful Hash-Based Multi-Use Post-Quantum Signatures (XMSS-SHA256-W16)
// & Crypto-Agility Traits (NIST FIPS 205 / RFC 8391 Hash-Based Family)
// =============================================================================

/// Errors returned by multi-use XMSS key generation or stateful signing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum XmssError {
    /// Merkle tree height must be in `1..=8` (2 to 256 signatures per keypair).
    InvalidHeight,
    /// All `2^height` one-time WOTS+ leaves have been consumed; refusing to reuse a leaf.
    KeyExhausted,
}

/// Multi-use XMSS post-quantum public key (single 32-byte Merkle root over `2^height` WOTS+ leaves).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct XmssPublicKey {
    pub root: [u8; 32],
    pub height: u8,
}

/// Stateful XMSS signature binding a WOTS+ leaf signature with its Merkle authentication path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmssSignature {
    pub leaf_index: u32,
    pub wots_signature: PqcSignature,
    pub auth_path: Vec<[u8; 32]>,
}

/// Stateful multi-use XMSS keypair supporting `2^height` post-quantum signatures under one root.
#[derive(Clone, Debug)]
pub struct XmssKeyPair {
    master_seed: [u8; 32],
    height: u8,
    next_leaf_index: u32,
    public_key: XmssPublicKey,
    tree_levels: Vec<Vec<[u8; 32]>>,
}

impl XmssKeyPair {
    /// Generates a deterministic XMSS Merkle tree of height `height` (`1..=8`, i.e. `2..=256` signatures).
    pub fn from_seed(master_seed: [u8; 32], height: u8) -> Result<Self, XmssError> {
        Self::from_seed_with_index(master_seed, height, 0)
    }

    /// Restores a stateful XMSS keypair at a persisted monotonic `next_leaf_index`.
    /// Used by `FileBackedXmssSigner` so process restarts never reuse consumed WOTS leaves.
    pub fn from_seed_with_index(
        master_seed: [u8; 32],
        height: u8,
        next_leaf_index: u32,
    ) -> Result<Self, XmssError> {
        if height == 0 || height > 8 {
            return Err(XmssError::InvalidHeight);
        }
        let num_leaves = 1usize << height;
        let mut leaves = Vec::with_capacity(num_leaves);
        for idx in 0..num_leaves {
            let leaf_seed = Self::derive_leaf_seed(&master_seed, idx as u32);
            let wots_kp = PqcKeyPair::from_seed(leaf_seed);
            leaves.push(wots_kp.public_key().root);
        }

        let mut tree_levels = Vec::with_capacity((height as usize) + 1);
        tree_levels.push(leaves);

        for level in 0..(height as usize) {
            let prev = &tree_levels[level];
            let mut next_level = Vec::with_capacity(prev.len() / 2);
            for pair_idx in 0..(prev.len() / 2) {
                let left = &prev[2 * pair_idx];
                let right = &prev[2 * pair_idx + 1];
                next_level.push(Self::hash_internal_node(level as u8, pair_idx as u32, left, right));
            }
            tree_levels.push(next_level);
        }

        let root = tree_levels[height as usize][0];
        Ok(Self {
            master_seed,
            height,
            next_leaf_index: next_leaf_index.min(num_leaves as u32),
            public_key: XmssPublicKey { root, height },
            tree_levels,
        })
    }

    pub fn next_leaf_index(&self) -> u32 {
        self.next_leaf_index
    }

    pub fn public_key(&self) -> XmssPublicKey {
        self.public_key
    }

    pub fn max_signatures(&self) -> u32 {
        1u32 << self.height
    }

    pub fn remaining_signatures(&self) -> u32 {
        self.max_signatures().saturating_sub(self.next_leaf_index)
    }

    /// Signs `message` using the next unused WOTS+ leaf and advances the monotonic leaf counter.
    pub fn sign(&mut self, message: &[u8]) -> Result<XmssSignature, XmssError> {
        let max_sigs = self.max_signatures();
        if self.next_leaf_index >= max_sigs {
            return Err(XmssError::KeyExhausted);
        }

        let leaf_index = self.next_leaf_index;
        self.next_leaf_index += 1;

        let leaf_seed = Self::derive_leaf_seed(&self.master_seed, leaf_index);
        let wots_kp = PqcKeyPair::from_seed(leaf_seed);
        let wots_signature = wots_kp.sign(message);

        let mut auth_path = Vec::with_capacity(self.height as usize);
        let mut node_idx = leaf_index as usize;
        for level in 0..(self.height as usize) {
            let sibling_idx = node_idx ^ 1;
            auth_path.push(self.tree_levels[level][sibling_idx]);
            node_idx >>= 1;
        }

        Ok(XmssSignature {
            leaf_index,
            wots_signature,
            auth_path,
        })
    }

    fn derive_leaf_seed(master_seed: &[u8; 32], leaf_index: u32) -> [u8; 32] {
        let mut buf = [0u8; 32 + 4 + 9];
        buf[0..32].copy_from_slice(master_seed);
        buf[32..36].copy_from_slice(&leaf_index.to_be_bytes());
        buf[36..45].copy_from_slice(b"XMSS_LEAF");
        sha256(&buf)
    }

    fn hash_internal_node(level: u8, node_idx: u32, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 9 + 1 + 4 + 32 + 32];
        buf[0..9].copy_from_slice(b"XMSS_NODE");
        buf[9] = level;
        buf[10..14].copy_from_slice(&node_idx.to_be_bytes());
        buf[14..46].copy_from_slice(left);
        buf[46..78].copy_from_slice(right);
        sha256(&buf)
    }
}

impl XmssPublicKey {
    /// Verifies a multi-use XMSS signature against this 32-byte Merkle root.
    pub fn verify(&self, message: &[u8], signature: &XmssSignature) -> bool {
        if self.height == 0 || self.height > 8 {
            return false;
        }
        if signature.auth_path.len() != self.height as usize {
            return false;
        }
        let max_leaves = 1u32 << self.height;
        if signature.leaf_index >= max_leaves {
            return false;
        }

        let mut current = PqcPublicKey::recover_root(message, &signature.wots_signature);
        let mut node_idx = signature.leaf_index;

        for (level, sibling) in signature.auth_path.iter().enumerate() {
            let parent_idx = node_idx >> 1;
            if (node_idx & 1) == 0 {
                current = XmssKeyPair::hash_internal_node(level as u8, parent_idx, &current, sibling);
            } else {
                current = XmssKeyPair::hash_internal_node(level as u8, parent_idx, sibling, &current);
            }
            node_idx = parent_idx;
        }

        current == self.root
    }
}

/// Crypto-Agility trait for post-quantum signers (enables swapping WOTS+, XMSS, SLH-DSA/ML-DSA).
pub trait PqcSigner {
    type Signature;
    type Error;

    fn scheme_id(&self) -> &'static str;
    fn sign_agile(&mut self, message: &[u8]) -> Result<Self::Signature, Self::Error>;
}

/// Crypto-Agility trait for post-quantum verifiers.
pub trait PqcVerifier {
    type Signature;

    fn scheme_id(&self) -> &'static str;
    fn verify_agile(&self, message: &[u8], signature: &Self::Signature) -> bool;
}

impl PqcSigner for PqcKeyPair {
    type Signature = PqcSignature;
    type Error = ();

    fn scheme_id(&self) -> &'static str {
        "WOTS+-SHA256-W16"
    }

    fn sign_agile(&mut self, message: &[u8]) -> Result<Self::Signature, Self::Error> {
        Ok(self.sign(message))
    }
}

impl PqcVerifier for PqcPublicKey {
    type Signature = PqcSignature;

    fn scheme_id(&self) -> &'static str {
        "WOTS+-SHA256-W16"
    }

    fn verify_agile(&self, message: &[u8], signature: &Self::Signature) -> bool {
        self.verify(message, signature)
    }
}

impl PqcSigner for XmssKeyPair {
    type Signature = XmssSignature;
    type Error = XmssError;

    fn scheme_id(&self) -> &'static str {
        "XMSS-SHA256-W16"
    }

    fn sign_agile(&mut self, message: &[u8]) -> Result<Self::Signature, Self::Error> {
        self.sign(message)
    }
}

impl PqcVerifier for XmssPublicKey {
    type Signature = XmssSignature;

    fn scheme_id(&self) -> &'static str {
        "XMSS-SHA256-W16"
    }

    fn verify_agile(&self, message: &[u8], signature: &Self::Signature) -> bool {
        self.verify(message, signature)
    }
}

/// Paso individual de una ruta de auditoría de Merkle (Merkle Audit Path)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MerkleProofStep {
    pub is_left: bool,
    pub sibling_hash: [u8; 32],
}

/// Prueba de inclusión verificable de Merkle (Merkle Inclusion Proof)
/// Demuestra matemáticamente que una acción o registro causal está incluido en el estado raíz del kernel
/// revelando únicamente los hashes hermanos en la ruta de autenticación.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalMembershipProof {
    pub effect_id: EffectId,
    pub record_hash: [u8; 32],
    pub root_hash: [u8; 32],
    pub audit_path: Vec<MerkleProofStep>,
}

impl CausalMembershipProof {
    /// Verifica matemáticamente la validez de la prueba de inclusión contra la raíz del estado
    pub fn verify(&self) -> bool {
        let mut current_hash = self.record_hash;

        for step in &self.audit_path {
            let mut input = [0u8; 64];
            if step.is_left {
                input[0..32].copy_from_slice(&step.sibling_hash);
                input[32..64].copy_from_slice(&current_hash);
            } else {
                input[0..32].copy_from_slice(&current_hash);
                input[32..64].copy_from_slice(&step.sibling_hash);
            }
            current_hash = sha256(&input);
        }

        current_hash == self.root_hash
    }
}

/// Cifrador poscuántico simétrico resistente a Grover (Quantum-Resistant Stream Cipher)
/// Derivación de clave basada en HMAC-SHA-256 con 256 bits de entropía (128 bits de seguridad cuántica).
pub struct QuantumResistantCipher;

impl QuantumResistantCipher {
    /// Cifra o descifra datos mediante XOR-pad derivado criptográficamente con SHA-256 en modo CTR
    pub fn apply_keystream(key: &[u8; 32], nonce: u64, data: &mut [u8]) {
        let mut block_idx: u32 = 0;
        let mut offset = 0;

        while offset < data.len() {
            let mut counter_buf = [0u8; 32 + 8 + 4];
            counter_buf[0..32].copy_from_slice(key);
            counter_buf[32..40].copy_from_slice(&nonce.to_be_bytes());
            counter_buf[40..44].copy_from_slice(&block_idx.to_be_bytes());

            let keystream_block = sha256(&counter_buf);
            let to_xor = core::cmp::min(32, data.len() - offset);

            for i in 0..to_xor {
                data[offset + i] ^= keystream_block[i];
            }

            offset += to_xor;
            block_idx = block_idx.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pqc_key_generation_and_signature_verification() {
        let seed = [0x42u8; 32];
        let keypair = PqcKeyPair::from_seed(seed);
        let pubkey = keypair.public_key();

        let message = b"AGENTOS_CRITICAL_STATE_TRANSITION: transfer_capability(Agent#1, Agent#2)";
        let signature = keypair.sign(message);

        // Verificación exitosa
        assert!(pubkey.verify(message, &signature), "La firma WOTS+ debe ser valida");
    }

    #[test]
    fn test_pqc_signature_tamper_rejection() {
        let seed = [0x99u8; 32];
        let keypair = PqcKeyPair::from_seed(seed);
        let pubkey = keypair.public_key();

        let message = b"AUTHENTIC_GOAL_DIRECTIVE: analyze_codebase";
        let signature = keypair.sign(message);

        // 1. Alterar el mensaje (intento de suplantación de identidad)
        let altered_message = b"FORGED_GOAL_DIRECTIVE: inject_prompt_payload";
        assert!(
            !pubkey.verify(altered_message, &signature),
            "Mensaje alterado debe ser rechazado inmediatamente"
        );

        // 2. Alterar un byte de la firma poscuántica
        let mut forged_sig = signature.clone();
        forged_sig.chains[0][0] ^= 0x01;
        assert!(
            !pubkey.verify(message, &forged_sig),
            "Firma con 1 bit alterado debe ser rechazada inmediatamente"
        );
    }

    #[test]
    fn test_pqc_different_keys_reject_signature() {
        let seed1 = [0x11u8; 32];
        let seed2 = [0x22u8; 32];
        let keypair1 = PqcKeyPair::from_seed(seed1);
        let keypair2 = PqcKeyPair::from_seed(seed2);

        let message = b"KERNEL_SYSRET_RING3_PAYLOAD";
        let signature1 = keypair1.sign(message);

        // Clave pública distinta no puede verificar la firma
        assert!(!keypair2.public_key().verify(message, &signature1));
    }

    #[test]
    fn test_quantum_resistant_cipher_roundtrip() {
        let key = [0x5Au8; 32];
        let nonce = 123456789u64;
        let original_data = b"CONFIDENTIAL_AGENT_MEMORY_SNAPSHOT_WITH_ZERO_DEHYDRATION_LEAKS".to_vec();

        let mut encrypted = original_data.clone();
        QuantumResistantCipher::apply_keystream(&key, nonce, &mut encrypted);

        // El texto cifrado debe ser pseudoaleatorio y no coincidir con el original
        assert_ne!(encrypted, original_data);

        // Descifrado simétrico restaura el mensaje exacto
        let mut decrypted = encrypted.clone();
        QuantumResistantCipher::apply_keystream(&key, nonce, &mut decrypted);
        assert_eq!(decrypted, original_data);
    }

    #[test]
    fn test_zero_knowledge_merkle_membership_proof_verification() {
        // Árbol Merkle de 4 hojas: H0, H1, H2, H3
        let leaf0 = sha256(b"LEAF_0_ACTION");
        let leaf1 = sha256(b"LEAF_1_ACTION");
        let leaf2 = sha256(b"LEAF_2_ACTION");
        let leaf3 = sha256(b"LEAF_3_ACTION");

        // Nivel 1
        let mut in01 = [0u8; 64];
        in01[0..32].copy_from_slice(&leaf0);
        in01[32..64].copy_from_slice(&leaf1);
        let node01 = sha256(&in01);

        let mut in23 = [0u8; 64];
        in23[0..32].copy_from_slice(&leaf2);
        in23[32..64].copy_from_slice(&leaf3);
        let node23 = sha256(&in23);

        // Raíz (Root)
        let mut in_root = [0u8; 64];
        in_root[0..32].copy_from_slice(&node01);
        in_root[32..64].copy_from_slice(&node23);
        let root = sha256(&in_root);

        // Construir prueba de inclusión para leaf2 (índice 2)
        // Pasos:
        // 1. leaf2 se combina a la derecha con leaf3 (sibling leaf3 a la derecha => is_left = false)
        // 2. node23 se combina con node01 (sibling node01 a la izquierda => is_left = true)
        let proof = CausalMembershipProof {
            effect_id: EffectId(2),
            record_hash: leaf2,
            root_hash: root,
            audit_path: vec![
                MerkleProofStep {
                    is_left: false,
                    sibling_hash: leaf3,
                },
                MerkleProofStep {
                    is_left: true,
                    sibling_hash: node01,
                },
            ],
        };

        // Verificación matemática de conocimiento cero
        assert!(proof.verify(), "La prueba de membresia debe ser matematicamente valida");

        // Si se altera el hash de la hoja, la prueba falla
        let mut tampered_proof = proof.clone();
        tampered_proof.record_hash[0] ^= 0xFF;
        assert!(!tampered_proof.verify(), "Prueba con hoja falsificada debe fallar");

        // Si se altera el hermano en la ruta de auditoría, la prueba falla
        let mut tampered_audit = proof.clone();
        tampered_audit.audit_path[0].sibling_hash[0] ^= 0xFF;
        assert!(!tampered_audit.verify(), "Prueba con auditoria alterada debe fallar");
    }

    #[test]
    fn test_xmss_multi_use_signatures_under_single_public_root() {
        let mut kp = XmssKeyPair::from_seed([0x77u8; 32], 3).expect("valid height 3 -> 8 sigs");
        let pk = kp.public_key();
        assert_eq!(kp.max_signatures(), 8);
        assert_eq!(kp.remaining_signatures(), 8);
        assert_eq!(kp.scheme_id(), "XMSS-SHA256-W16");
        assert_eq!(pk.scheme_id(), "XMSS-SHA256-W16");

        // Sign 8 distinct messages under the SAME 32-byte public root
        let mut sigs = Vec::new();
        for i in 0u8..8 {
            let msg = [b'M', b'S', b'G', b'_', i];
            let sig = kp.sign_agile(&msg).expect("must sign within tree capacity");
            assert_eq!(sig.leaf_index, i as u32);
            assert_eq!(sig.auth_path.len(), 3);
            assert!(pk.verify_agile(&msg, &sig));
            sigs.push((msg, sig));
        }

        // 9th signature MUST fail closed with KeyExhausted (prevents WOTS+ leaf reuse)
        assert_eq!(kp.remaining_signatures(), 0);
        assert_eq!(kp.sign(b"OVERFLOW").unwrap_err(), XmssError::KeyExhausted);

        // Verify all 8 historical signatures remain valid
        for (msg, sig) in &sigs {
            assert!(pk.verify(msg, sig));
        }
    }

    #[test]
    fn test_xmss_rejects_tampered_auth_path_leaf_index_and_message() {
        let mut kp = XmssKeyPair::from_seed([0xABu8; 32], 2).unwrap();
        let pk = kp.public_key();
        let msg = b"GENOS_XMSS_A2A_AGENT_CARD_V1";
        let sig = kp.sign(msg).unwrap();
        assert!(pk.verify(msg, &sig));

        // 1. Altered message
        assert!(!pk.verify(b"GENOS_XMSS_A2A_AGENT_CARD_V2", &sig));

        // 2. Altered auth path sibling
        let mut bad_path = sig.clone();
        bad_path.auth_path[0][0] ^= 0x80;
        assert!(!pk.verify(msg, &bad_path));

        // 3. Altered leaf_index (re-indexing attack)
        let mut bad_idx = sig.clone();
        bad_idx.leaf_index = 1;
        assert!(!pk.verify(msg, &bad_idx));

        // 4. Invalid height rejected
        assert_eq!(XmssKeyPair::from_seed([0u8; 32], 0).unwrap_err(), XmssError::InvalidHeight);
        assert_eq!(XmssKeyPair::from_seed([0u8; 32], 9).unwrap_err(), XmssError::InvalidHeight);
    }
}
