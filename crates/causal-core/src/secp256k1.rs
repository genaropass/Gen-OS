//! Pure-Rust `#![no_std]` `secp256k1` Elliptic Curve Public Key & Ethereum Address Recovery (`ecrecover`).
//!
//! Enables `genos-sentinel` to cryptographically recover the `from` Ethereum address from any
//! signed transaction (`(msg_hash, v, r, s)`) with zero external crate dependencies.

use crate::keccak::keccak256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Secp256k1Error {
    InvalidRecoveryId,
    InvalidScalar,
    PointNotOnCurve,
    InfinityPoint,
}

/// 256-bit unsigned integer stored in little-endian 64-bit limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    /// secp256k1 field prime: p = 2^256 - 2^32 - 977
    pub const SECP_P: Self = Self([
        0xFFFFFFFEFFFFFC2F,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
    ]);

    /// secp256k1 curve order: n
    pub const SECP_N: Self = Self([
        0xBFD25E8CD0364141,
        0xBAAEDCE6AF48A03B,
        0xFFFFFFFFFFFFFFFE,
        0xFFFFFFFFFFFFFFFF,
    ]);

    /// (p + 1) / 4 for square root mod p (since p == 3 mod 4)
    pub const SECP_P_PLUS_1_DIV_4: Self = Self([
        0xFFFFFFFFBFFFFF0C,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
        0x3FFFFFFFFFFFFFFF,
    ]);

    /// Generator G.x
    pub const GX: Self = Self([
        0x59F2815B16F81798,
        0x029BFCDB2DCE28D9,
        0x55A06295CE870B07,
        0x79BE667EF9DCBBAC,
    ]);

    /// Generator G.y
    pub const GY: Self = Self([
        0x9C47D08FFB10D4B8,
        0xFD17B448A6855419,
        0x5DA4FBFC0E1108A8,
        0x483ADA7726A3C465,
    ]);

    pub fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        Self([
            u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
            u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        ])
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn cmp_u256(&self, other: &Self) -> core::cmp::Ordering {
        for i in (0..4).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        core::cmp::Ordering::Equal
    }

    pub fn ge(&self, other: &Self) -> bool {
        self.cmp_u256(other) != core::cmp::Ordering::Less
    }

    pub fn add_with_carry(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    pub fn sub_with_borrow(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs_i = self.0[i] as u128;
            let rhs_i = (rhs.0[i] as u128) + borrow;
            if lhs_i >= rhs_i {
                out[i] = (lhs_i - rhs_i) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs_i - rhs_i) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }

    pub fn add_mod(self, rhs: Self, m: Self) -> Self {
        let (sum, carry) = self.add_with_carry(rhs);
        if carry || sum.ge(&m) {
            sum.sub_with_borrow(m).0
        } else {
            sum
        }
    }

    pub fn sub_mod(self, rhs: Self, m: Self) -> Self {
        let (diff, borrow) = self.sub_with_borrow(rhs);
        if borrow {
            diff.add_with_carry(m).0
        } else {
            diff
        }
    }

    pub fn neg_mod(self, m: Self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            m.sub_with_borrow(self).0
        }
    }

    /// Exact `(self * rhs) mod m` using 512-bit schoolbook product + bit-by-bit modular reduction.
    pub fn mul_mod(self, rhs: Self, m: Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let acc = (prod[i + j] as u128)
                    + (self.0[i] as u128) * (rhs.0[j] as u128)
                    + carry;
                prod[i + j] = acc as u64;
                carry = acc >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        Self::reduce_512(&prod, m)
    }

    fn reduce_512(prod: &[u64; 8], m: Self) -> Self {
        let mut rem = Self::ZERO;
        for limb_idx in (0..8).rev() {
            let limb = prod[limb_idx];
            for bit_idx in (0..64).rev() {
                let bit = (limb >> bit_idx) & 1;
                // rem = (rem << 1) | bit, reduced mod m
                let (mut shifted, carry) = rem.add_with_carry(rem);
                shifted.0[0] |= bit;
                rem = if carry || shifted.ge(&m) {
                    shifted.sub_with_borrow(m).0
                } else {
                    shifted
                };
            }
        }
        rem
    }

    pub fn reduce_mod(self, m: Self) -> Self {
        if self.ge(&m) {
            self.sub_with_borrow(m).0
        } else {
            self
        }
    }

    /// Modular exponentiation `self^exp mod m`.
    pub fn pow_mod(self, exp: Self, m: Self) -> Self {
        let mut result = Self::ONE;
        let mut base = self.reduce_mod(m);
        for limb in exp.0 {
            for bit_idx in 0..64 {
                if ((limb >> bit_idx) & 1) == 1 {
                    result = result.mul_mod(base, m);
                }
                base = base.mul_mod(base, m);
            }
        }
        result
    }

    /// Modular inverse `self^(m-2) mod m` for prime `m` (Fermat's Little Theorem).
    pub fn inv_mod(self, m: Self) -> Self {
        let exp = m.sub_with_borrow(Self([2, 0, 0, 0])).0;
        self.pow_mod(exp, m)
    }
}

/// Affine point on secp256k1 (`y^2 = x^3 + 7 mod p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    Infinity,
    Affine { x: U256, y: U256 },
}

/// Jacobian projective point `(X, Y, Z)` representing affine `(X / Z^2, Y / Z^3)` with `Z = 0` as infinity.
/// Eliminates modular inversions inside scalar multiplication (1 inversion total instead of ~384).
#[derive(Clone, Copy, Debug)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: U256::ZERO,
        y: U256::ONE,
        z: U256::ZERO,
    };

    fn from_affine(pt: Point) -> Self {
        match pt {
            Point::Infinity => Self::INFINITY,
            Point::Affine { x, y } => Self {
                x,
                y,
                z: U256::ONE,
            },
        }
    }

    fn double(self) -> Self {
        let p = U256::SECP_P;
        if self.z.is_zero() || self.y.is_zero() {
            return Self::INFINITY;
        }
        // secp256k1 has a = 0:
        let a = self.y.mul_mod(self.y, p);
        let x_a = self.x.mul_mod(a, p);
        let two_xa = x_a.add_mod(x_a, p);
        let b = two_xa.add_mod(two_xa, p); // 4 * X * Y^2
        let a2 = a.mul_mod(a, p);
        let two_a2 = a2.add_mod(a2, p);
        let four_a2 = two_a2.add_mod(two_a2, p);
        let c = four_a2.add_mod(four_a2, p); // 8 * Y^4
        let x2 = self.x.mul_mod(self.x, p);
        let d = x2.add_mod(x2, p).add_mod(x2, p); // 3 * X^2

        let x3 = d.mul_mod(d, p).sub_mod(b.add_mod(b, p), p);
        let y3 = d.mul_mod(b.sub_mod(x3, p), p).sub_mod(c, p);
        let yz = self.y.mul_mod(self.z, p);
        let z3 = yz.add_mod(yz, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add(self, rhs: Self) -> Self {
        let p = U256::SECP_P;
        if self.z.is_zero() {
            return rhs;
        }
        if rhs.z.is_zero() {
            return self;
        }
        let z1z1 = self.z.mul_mod(self.z, p);
        let z2z2 = rhs.z.mul_mod(rhs.z, p);
        let u1 = self.x.mul_mod(z2z2, p);
        let u2 = rhs.x.mul_mod(z1z1, p);
        let s1 = self.y.mul_mod(z2z2.mul_mod(rhs.z, p), p);
        let s2 = rhs.y.mul_mod(z1z1.mul_mod(self.z, p), p);

        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }
        let h = u2.sub_mod(u1, p);
        let r = s2.sub_mod(s1, p);
        let h2 = h.mul_mod(h, p);
        let h3 = h.mul_mod(h2, p);
        let v = u1.mul_mod(h2, p);

        let x3 = r.mul_mod(r, p).sub_mod(h3, p).sub_mod(v.add_mod(v, p), p);
        let y3 = r.mul_mod(v.sub_mod(x3, p), p).sub_mod(s1.mul_mod(h3, p), p);
        let z3 = h.mul_mod(self.z, p).mul_mod(rhs.z, p);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn to_affine(self) -> Point {
        if self.z.is_zero() {
            return Point::Infinity;
        }
        let p = U256::SECP_P;
        let z_inv = self.z.inv_mod(p);
        let z_inv2 = z_inv.mul_mod(z_inv, p);
        let z_inv3 = z_inv2.mul_mod(z_inv, p);
        Point::Affine {
            x: self.x.mul_mod(z_inv2, p),
            y: self.y.mul_mod(z_inv3, p),
        }
    }
}

impl Point {
    pub const GENERATOR: Self = Point::Affine {
        x: U256::GX,
        y: U256::GY,
    };

    pub fn double(self) -> Self {
        JacobianPoint::from_affine(self).double().to_affine()
    }

    pub fn add(self, rhs: Self) -> Self {
        JacobianPoint::from_affine(self)
            .add(JacobianPoint::from_affine(rhs))
            .to_affine()
    }

    pub fn scalar_mul(self, scalar: U256) -> Self {
        let mut acc = JacobianPoint::INFINITY;
        let mut base = JacobianPoint::from_affine(self);
        for limb in scalar.0 {
            for bit_idx in 0..64 {
                if ((limb >> bit_idx) & 1) == 1 {
                    acc = acc.add(base);
                }
                base = base.double();
            }
        }
        acc.to_affine()
    }

    pub fn to_uncompressed_64(self) -> Result<[u8; 64], Secp256k1Error> {
        match self {
            Point::Infinity => Err(Secp256k1Error::InfinityPoint),
            Point::Affine { x, y } => {
                let mut out = [0u8; 64];
                out[0..32].copy_from_slice(&x.to_be_bytes());
                out[32..64].copy_from_slice(&y.to_be_bytes());
                Ok(out)
            }
        }
    }
}

/// Derives the 20-byte Ethereum address from a 32-byte secp256k1 private key (`keccak256(priv*G)[12..32]`).
pub fn eth_address_from_privkey(privkey: &[u8; 32]) -> Result<[u8; 20], Secp256k1Error> {
    let d = U256::from_be_bytes(privkey);
    if d.is_zero() || d.ge(&U256::SECP_N) {
        return Err(Secp256k1Error::InvalidScalar);
    }
    let pub64 = Point::GENERATOR.scalar_mul(d).to_uncompressed_64()?;
    let hash = keccak256(&pub64);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

/// Recovers the 64-byte uncompressed secp256k1 public key from `(msg_hash, v, r, s)`.
/// Accepts `v` as raw recovery id (`0`/`1`), legacy Ethereum (`27`/`28`), or EIP-155 (`>= 35`).
pub fn ecrecover_pubkey(
    msg_hash: &[u8; 32],
    v: u64,
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> Result<[u8; 64], Secp256k1Error> {
    let rec_id: u8 = if v <= 3 {
        v as u8
    } else if v == 27 || v == 28 {
        (v - 27) as u8
    } else if v >= 35 {
        ((v - 35) % 2) as u8
    } else {
        return Err(Secp256k1Error::InvalidRecoveryId);
    };

    let p = U256::SECP_P;
    let n = U256::SECP_N;
    let r = U256::from_be_bytes(r_bytes);
    let s = U256::from_be_bytes(s_bytes);
    if r.is_zero() || r.ge(&n) || s.is_zero() || s.ge(&n) {
        return Err(Secp256k1Error::InvalidScalar);
    }

    // 1. Reconstruct R.x
    let x = if rec_id >= 2 {
        let (x_cand, carry) = r.add_with_carry(n);
        if carry || x_cand.ge(&p) {
            return Err(Secp256k1Error::PointNotOnCurve);
        }
        x_cand
    } else {
        r
    };

    // 2. Compute y = sqrt(x^3 + 7) mod p
    let x3 = x.mul_mod(x, p).mul_mod(x, p);
    let rhs = x3.add_mod(U256([7, 0, 0, 0]), p);
    let mut y = rhs.pow_mod(U256::SECP_P_PLUS_1_DIV_4, p);
    if y.mul_mod(y, p) != rhs {
        return Err(Secp256k1Error::PointNotOnCurve);
    }
    if ((y.0[0] & 1) as u8) != (rec_id & 1) {
        y = y.neg_mod(p);
    }
    let r_point = Point::Affine { x, y };

    // 3. Q = r^-1 * (s * R - z * G) mod n
    let z = U256::from_be_bytes(msg_hash).reduce_mod(n);
    let r_inv = r.inv_mod(n);
    let u1 = z.neg_mod(n).mul_mod(r_inv, n);
    let u2 = s.mul_mod(r_inv, n);

    let q_point = Point::GENERATOR
        .scalar_mul(u1)
        .add(r_point.scalar_mul(u2));
    q_point.to_uncompressed_64()
}

/// Recovers the 20-byte Ethereum signer address from `(msg_hash, v, r, s)`.
pub fn ecrecover_eth_address(
    msg_hash: &[u8; 32],
    v: u64,
    r_bytes: &[u8; 32],
    s_bytes: &[u8; 32],
) -> Result<[u8; 20], Secp256k1Error> {
    let pub64 = ecrecover_pubkey(msg_hash, v, r_bytes, s_bytes)?;
    let hash = keccak256(&pub64);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::to_eip55_checksum;

    #[test]
    fn test_secp256k1_known_ethereum_privkey_1_address() {
        // Well-known Ethereum vector: privkey = 0x00..01 -> 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf
        let mut privkey = [0u8; 32];
        privkey[31] = 1;
        let addr = eth_address_from_privkey(&privkey).unwrap();
        assert_eq!(
            to_eip55_checksum(&addr),
            "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        );
    }

    #[test]
    fn test_ecdsa_sign_and_ecrecover_eth_address_roundtrip() {
        let priv_bytes = keccak256(b"GENOS_SECP256K1_TEST_SIGNER_PRIVKEY");
        let expected_addr = eth_address_from_privkey(&priv_bytes).unwrap();
        let d = U256::from_be_bytes(&priv_bytes);
        let n = U256::SECP_N;

        let msg_hash = keccak256(b"GenOS Ethereum Transaction Signing Payload");
        let z = U256::from_be_bytes(&msg_hash).reduce_mod(n);

        // Deterministic nonce k
        let k_bytes = keccak256(b"GENOS_DETERMINISTIC_K_NONCE");
        let k = U256::from_be_bytes(&k_bytes).reduce_mod(n);

        let r_pt = Point::GENERATOR.scalar_mul(k);
        let (rx, ry) = match r_pt {
            Point::Affine { x, y } => (x, y),
            Point::Infinity => panic!("unexpected infinity"),
        };
        let r = rx.reduce_mod(n);
        let k_inv = k.inv_mod(n);
        let s = k_inv.mul_mod(z.add_mod(r.mul_mod(d, n), n), n);
        let v = (ry.0[0] & 1) as u64;

        let recovered =
            ecrecover_eth_address(&msg_hash, v, &r.to_be_bytes(), &s.to_be_bytes()).unwrap();
        assert_eq!(recovered, expected_addr);

        // Legacy Ethereum v = 27/28 also recovers the exact same address
        let recovered_legacy =
            ecrecover_eth_address(&msg_hash, v + 27, &r.to_be_bytes(), &s.to_be_bytes()).unwrap();
        assert_eq!(recovered_legacy, expected_addr);
    }
}
