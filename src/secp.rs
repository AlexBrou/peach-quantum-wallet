//! secp256k1 helpers: the group order, scalar arithmetic modulo it, points from scalars, ECDSA, DER.
//!
//! Scalars are `BigUint`s reduced modulo `N`. Points and signatures go through libsecp256k1 (the `bitcoin` crate's
//! `secp256k1`), so key material never meets a hand-written point multiplication.

use bitcoin::secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1, SecretKey};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use std::sync::LazyLock;

/// The group order, q in the paper.
pub static N: LazyLock<BigUint> = LazyLock::new(|| {
    BigUint::parse_bytes(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16).unwrap()
});

pub static SECP: LazyLock<Secp256k1<bitcoin::secp256k1::All>> = LazyLock::new(Secp256k1::new);

pub fn modn(x: &BigUint) -> BigUint {
    x % &*N
}

/// (a - b) mod N for any a, b.
pub fn sub_mod(a: &BigUint, b: &BigUint) -> BigUint {
    let n = &*N;
    ((a % n) + n - (b % n)) % n
}

/// -a mod N.
pub fn neg_mod(a: &BigUint) -> BigUint {
    let a = a % &*N;
    if a.is_zero() {
        a
    } else {
        &*N - a
    }
}

pub fn mul_mod(a: &BigUint, b: &BigUint) -> BigUint {
    (a * b) % &*N
}

pub fn inv_mod(a: &BigUint) -> BigUint {
    // N is prime: a^(N-2).
    a.modpow(&(&*N - BigUint::from(2u32)), &N)
}

/// A scalar as 32 big-endian bytes. Panics above 2^256.
pub fn to32(x: &BigUint) -> [u8; 32] {
    let b = x.to_bytes_be();
    assert!(b.len() <= 32, "scalar wider than 256 bits");
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(&b);
    out
}

pub fn from_be(b: &[u8]) -> BigUint {
    BigUint::from_bytes_be(b)
}

pub fn secret_key(x: &BigUint) -> SecretKey {
    SecretKey::from_slice(&to32(x)).expect("a scalar in 1 .. N - 1")
}

/// x G, compressed. x must be in 1 .. N - 1.
pub fn point(x: &BigUint) -> PublicKey {
    PublicKey::from_secret_key(&SECP, &secret_key(x))
}

/// The bytes of a positive number in a DER signature.
pub fn der_int(v: &BigUint) -> Vec<u8> {
    let mut b = v.to_bytes_be();
    if b.is_empty() {
        b.push(0);
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    b
}

pub fn der_len(v: &BigUint) -> usize {
    der_int(v).len()
}

/// A signature (r, s) in strict DER with its hash-type byte.
pub fn der(r: &BigUint, s: &BigUint, hashtype: u8) -> Vec<u8> {
    let a = der_int(r);
    let b = der_int(s);
    let mut body = vec![0x02, a.len() as u8];
    body.extend_from_slice(&a);
    body.push(0x02);
    body.push(b.len() as u8);
    body.extend_from_slice(&b);
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out.push(hashtype);
    out
}

/// ECDSA with RFC 6979 nonces and a low second number, as Bitcoin Core accepts it, in DER with SIGHASH_ALL.
/// `digest` is the 32-byte signature hash in the order it is computed.
pub fn sign_all(key: &BigUint, digest: &[u8; 32]) -> Vec<u8> {
    let msg = Message::from_digest(*digest);
    let mut sig: Signature = SECP.sign_ecdsa(&msg, &secret_key(key));
    sig.normalize_s();
    let mut out = sig.serialize_der().to_vec();
    out.push(0x01);
    out
}

pub fn is_one(x: &BigUint) -> bool {
    x.is_one()
}
