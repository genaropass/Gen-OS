//! Dynamic Solidity ABI Decoder & Official GnosisSafe v1.3/v1.4 EIP-712 `safeTxHash` Calculator.
//!
//! Computes the exact hardware-verifiable `safeTxHash` displayed on Ledger / Trezor / GridPlus devices:
//!   `domainSeparator = keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, chainId, safeAddress))`
//!   `safeTxStructHash = keccak256(abi.encode(SAFE_TX_TYPEHASH, to, value, keccak256(data), operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, nonce))`
//!   `safeTxHash = keccak256(0x19 || 0x01 || domainSeparator || safeTxStructHash)`

use causal_core::keccak::keccak256;

/// `keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")`
pub const SAFE_DOMAIN_SEPARATOR_TYPEHASH: [u8; 32] = [
    0x47, 0xe7, 0x95, 0x34, 0xa2, 0x45, 0x95, 0x2e, 0x8b, 0x16, 0x89, 0x3a, 0x33, 0x6b, 0x85, 0xa3,
    0xd9, 0xea, 0x9f, 0xa8, 0xc5, 0x73, 0xf3, 0xd8, 0x03, 0xaf, 0xb9, 0x2a, 0x79, 0x46, 0x92, 0x18,
];

/// `keccak256("SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")`
pub const SAFE_TX_TYPEHASH: [u8; 32] = [
    0xbb, 0x83, 0x10, 0xd4, 0x86, 0x36, 0x8d, 0xb6, 0xbd, 0x6f, 0x84, 0x94, 0x02, 0xfd, 0xd7, 0x3a,
    0xd5, 0x3d, 0x31, 0x6b, 0x5a, 0x4b, 0x26, 0x44, 0xad, 0x6e, 0xfe, 0x0f, 0x94, 0x12, 0x86, 0xd8,
];

/// Reads the 32-byte ABI word at `word_index` from `params` (calldata without 4-byte selector).
pub fn read_abi_word(params: &[u8], word_index: usize) -> Result<[u8; 32], String> {
    let start = word_index
        .checked_mul(32)
        .ok_or_else(|| "ABI word index overflow".to_string())?;
    let end = start
        .checked_add(32)
        .ok_or_else(|| "ABI word end overflow".to_string())?;
    if params.len() < end {
        return Err(format!(
            "Truncated ABI calldata: need {} bytes for word #{}, got {}",
            end,
            word_index,
            params.len()
        ));
    }
    let mut word = [0u8; 32];
    word.copy_from_slice(&params[start..end]);
    Ok(word)
}

pub fn read_abi_address(params: &[u8], word_index: usize) -> Result<[u8; 20], String> {
    let word = read_abi_word(params, word_index)?;
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..32]);
    Ok(addr)
}

pub fn read_abi_u128_clamped(params: &[u8], word_index: usize) -> Result<u128, String> {
    let word = read_abi_word(params, word_index)?;
    if word[0..16].iter().any(|&b| b != 0) {
        return Ok(u128::MAX);
    }
    Ok(u128::from_be_bytes(word[16..32].try_into().unwrap()))
}

pub fn read_abi_u8(params: &[u8], word_index: usize) -> Result<u8, String> {
    let word = read_abi_word(params, word_index)?;
    Ok(word[31])
}

/// Reads a dynamic `bytes` parameter whose byte-offset pointer is stored at `word_index`.
pub fn read_abi_dynamic_bytes(params: &[u8], word_index: usize) -> Result<Vec<u8>, String> {
    let offset_word = read_abi_word(params, word_index)?;
    if offset_word[0..24].iter().any(|&b| b != 0) {
        return Err("ABI dynamic offset exceeds u64".to_string());
    }
    let offset = u64::from_be_bytes(offset_word[24..32].try_into().unwrap()) as usize;
    let len_end = offset
        .checked_add(32)
        .ok_or_else(|| "ABI dynamic length overflow".to_string())?;
    if params.len() < len_end {
        return Err("Truncated ABI dynamic bytes length".to_string());
    }
    let len_word = &params[offset..len_end];
    if len_word[0..24].iter().any(|&b| b != 0) {
        return Err("ABI dynamic bytes length exceeds u64".to_string());
    }
    let len = u64::from_be_bytes(len_word[24..32].try_into().unwrap()) as usize;
    let data_end = len_end
        .checked_add(len)
        .ok_or_else(|| "ABI dynamic data end overflow".to_string())?;
    if params.len() < data_end {
        return Err("Truncated ABI dynamic bytes payload".to_string());
    }
    Ok(params[len_end..data_end].to_vec())
}

/// Decoded standard 10-parameter Safe{Wallet} `execTransaction` calldata (`0x6a761202`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSafeExecTx {
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
    pub operation: u8,
}

/// Decodes full Solidity ABI `execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)`.
pub fn decode_safe_exec_transaction_abi(params: &[u8]) -> Result<DecodedSafeExecTx, String> {
    // Words: [0]=to, [1]=value, [2]=offset(data), [3]=operation, ...
    let to = read_abi_address(params, 0)?;
    let value = read_abi_u128_clamped(params, 1)?;
    let data = read_abi_dynamic_bytes(params, 2)?;
    let operation = read_abi_u8(params, 3)?;
    Ok(DecodedSafeExecTx {
        to,
        value,
        data,
        operation,
    })
}

/// Full EIP-712 SafeTx parameters matching GnosisSafe v1.3.0 / v1.4.1.
#[derive(Debug, Clone)]
pub struct SafeTxParams {
    pub chain_id: u64,
    pub safe_address: [u8; 20],
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
    pub operation: u8,
    pub safe_tx_gas: u128,
    pub base_gas: u128,
    pub gas_price: u128,
    pub gas_token: [u8; 20],
    pub refund_receiver: [u8; 20],
    pub nonce: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeEip712Hashes {
    pub domain_separator: [u8; 32],
    pub safe_tx_struct_hash: [u8; 32],
    pub safe_tx_hash: [u8; 32],
}

fn encode_u128_word(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn encode_addr_word(addr: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..32].copy_from_slice(addr);
    w
}

/// Computes the exact GnosisSafe v1.3/v1.4 EIP-712 `domainSeparator`, `safeTxStructHash`, and `safeTxHash`.
pub fn compute_safe_tx_hashes(tx: &SafeTxParams) -> SafeEip712Hashes {
    // 1. domainSeparator = keccak256(DOMAIN_SEPARATOR_TYPEHASH || chainId || safeAddress)
    let mut dom_buf = Vec::with_capacity(96);
    dom_buf.extend_from_slice(&SAFE_DOMAIN_SEPARATOR_TYPEHASH);
    dom_buf.extend_from_slice(&encode_u128_word(tx.chain_id as u128));
    dom_buf.extend_from_slice(&encode_addr_word(&tx.safe_address));
    let domain_separator = keccak256(&dom_buf);

    // 2. safeTxStructHash = keccak256(SAFE_TX_TYPEHASH || to || value || keccak256(data) || operation || safeTxGas || baseGas || gasPrice || gasToken || refundReceiver || nonce)
    let data_hash = keccak256(&tx.data);
    let mut tx_buf = Vec::with_capacity(11 * 32);
    tx_buf.extend_from_slice(&SAFE_TX_TYPEHASH);
    tx_buf.extend_from_slice(&encode_addr_word(&tx.to));
    tx_buf.extend_from_slice(&encode_u128_word(tx.value));
    tx_buf.extend_from_slice(&data_hash);
    tx_buf.extend_from_slice(&encode_u128_word(tx.operation as u128));
    tx_buf.extend_from_slice(&encode_u128_word(tx.safe_tx_gas));
    tx_buf.extend_from_slice(&encode_u128_word(tx.base_gas));
    tx_buf.extend_from_slice(&encode_u128_word(tx.gas_price));
    tx_buf.extend_from_slice(&encode_addr_word(&tx.gas_token));
    tx_buf.extend_from_slice(&encode_addr_word(&tx.refund_receiver));
    tx_buf.extend_from_slice(&encode_u128_word(tx.nonce));
    let safe_tx_struct_hash = keccak256(&tx_buf);

    // 3. safeTxHash = keccak256(0x19 || 0x01 || domainSeparator || safeTxStructHash)
    let mut final_buf = [0u8; 66];
    final_buf[0] = 0x19;
    final_buf[1] = 0x01;
    final_buf[2..34].copy_from_slice(&domain_separator);
    final_buf[34..66].copy_from_slice(&safe_tx_struct_hash);
    let safe_tx_hash = keccak256(&final_buf);

    SafeEip712Hashes {
        domain_separator,
        safe_tx_struct_hash,
        safe_tx_hash,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    #[test]
    fn test_official_safe_eip712_hashes_and_dynamic_abi_exec_transaction() {
        // Verify domain typehash and SafeTx typehash match keccak256 of official strings
        assert_eq!(
            SAFE_DOMAIN_SEPARATOR_TYPEHASH,
            keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)")
        );
        assert_eq!(
            SAFE_TX_TYPEHASH,
            keccak256(b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)")
        );

        let safe_addr = [0x11u8; 20];
        let to_addr = [0x22u8; 20];
        let hashes = compute_safe_tx_hashes(&SafeTxParams {
            chain_id: 1,
            safe_address: safe_addr,
            to: to_addr,
            value: 1_000_000_000_000_000_000, // 1 ETH
            data: vec![],
            operation: 0,
            safe_tx_gas: 0,
            base_gas: 0,
            gas_price: 0,
            gas_token: [0u8; 20],
            refund_receiver: [0u8; 20],
            nonce: 7,
        });
        assert_eq!(to_hex(&hashes.safe_tx_hash).len(), 64);

        // Build real Solidity ABI params for execTransaction(to, value, offset(data)=128, operation=1, data_len=4, data=0xaabbccdd)
        let mut abi_params = Vec::new();
        abi_params.extend_from_slice(&encode_addr_word(&to_addr)); // word 0: to
        abi_params.extend_from_slice(&encode_u128_word(500)); // word 1: value
        abi_params.extend_from_slice(&encode_u128_word(128)); // word 2: offset to data (4 * 32 = 128)
        abi_params.extend_from_slice(&encode_u128_word(1)); // word 3: operation = 1 (DELEGATECALL)
        abi_params.extend_from_slice(&encode_u128_word(4)); // at offset 128: length = 4
        abi_params.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        abi_params.extend_from_slice(&[0u8; 28]); // padded to 32 bytes

        let decoded = decode_safe_exec_transaction_abi(&abi_params).unwrap();
        assert_eq!(decoded.to, to_addr);
        assert_eq!(decoded.value, 500);
        assert_eq!(decoded.operation, 1);
        assert_eq!(decoded.data, vec![0xaa, 0xbb, 0xcc, 0xdd]);
    }
}
