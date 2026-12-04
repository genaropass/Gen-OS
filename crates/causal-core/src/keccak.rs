//! Pure-Rust `#![no_std]` Keccak-256 (Ethereum / EIP-712 / EIP-55) implementation.
//!
//! Uses the original Keccak-f[1600] 24-round sponge permutation with domain separation
//! byte `0x01` (pre-FIPS 202 padding used by Ethereum, Solidity ABI selectors, and Safe{Wallet}).

#[cfg(not(feature = "std"))]
use alloc::{format, string::String};

const RATE_BYTES: usize = 136; // 1088 bits for Keccak-256

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

#[inline]
fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        // Rho & Pi
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[PI[i]] = state[i].rotate_left(RHO[i]);
        }

        // Chi
        for y in 0..5 {
            let row = 5 * y;
            for x in 0..5 {
                state[row + x] = b[row + x] ^ ((!b[row + ((x + 1) % 5)]) & b[row + ((x + 2) % 5)]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}

/// Computes the standard 32-byte Ethereum Keccak-256 digest of `data`.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut offset = 0usize;

    while data.len() - offset >= RATE_BYTES {
        absorb_block(&mut state, &data[offset..offset + RATE_BYTES]);
        keccak_f1600(&mut state);
        offset += RATE_BYTES;
    }

    let mut last_block = [0u8; RATE_BYTES];
    let rem = data.len() - offset;
    last_block[..rem].copy_from_slice(&data[offset..]);
    // Original Keccak padding (0x01 ... 0x80) used by Ethereum
    last_block[rem] ^= 0x01;
    last_block[RATE_BYTES - 1] ^= 0x80;

    absorb_block(&mut state, &last_block);
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    for i in 0..(RATE_BYTES / 8) {
        let lane = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        state[i] ^= lane;
    }
}

/// Formats a 20-byte Ethereum address as an EIP-55 mixed-case checksum hex string (`0x...`).
pub fn to_eip55_checksum(addr: &[u8; 20]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut lower = [0u8; 40];
    for (i, &b) in addr.iter().enumerate() {
        lower[2 * i] = HEX_LOWER[(b >> 4) as usize];
        lower[2 * i + 1] = HEX_LOWER[(b & 0x0F) as usize];
    }
    let hash = keccak256(&lower);
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for i in 0..40 {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0F
        };
        let ch = lower[i] as char;
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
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
    fn test_keccak256_official_ethereum_vectors() {
        // 1. Empty string vector
        assert_eq!(
            to_hex(&keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );

        // 2. ERC-20 `transfer(address,uint256)` 4-byte selector == 0xa9059cbb
        let sel = keccak256(b"transfer(address,uint256)");
        assert_eq!(&sel[0..4], &[0xa9, 0x05, 0x9c, 0xbb]);

        // 3. Safe{Wallet} `SafeTx` EIP-712 typehash == 0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8
        let safe_tx_typehash = keccak256(
            b"SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)",
        );
        assert_eq!(
            to_hex(&safe_tx_typehash),
            "bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8"
        );
    }

    #[test]
    fn test_eip55_checksum_official_vector() {
        let addr = [
            0x5a, 0xAe, 0xb6, 0x05, 0x3F, 0x3E, 0x94, 0xC9, 0xb9, 0xA0, 0x9f, 0x33, 0x66, 0x94,
            0x35, 0xE7, 0xEf, 0x1B, 0xeA, 0xed,
        ];
        assert_eq!(
            to_eip55_checksum(&addr),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
    }
}
