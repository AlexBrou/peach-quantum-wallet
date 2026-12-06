//! 256-bit numbers for the search's hot test, on the CPU: four 64-bit limbs, most significant first, so that the
//! derived ordering is numeric.

use num_bigint::BigUint;
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct U256(pub [u64; 4]);

pub static N: LazyLock<U256> = LazyLock::new(|| U256::from_big(&crate::secp::N));

impl U256 {
    pub fn from_big(x: &BigUint) -> Self {
        U256::from_be_bytes(&crate::secp::to32(x))
    }

    pub fn from_be_bytes(b: &[u8; 32]) -> Self {
        let mut l = [0u64; 4];
        for (i, c) in b.chunks(8).enumerate() {
            l[i] = u64::from_be_bytes(c.try_into().unwrap());
        }
        U256(l)
    }

    /// Eight 32-bit limbs, most significant first.
    pub fn words(&self) -> [u32; 8] {
        let mut w = [0u32; 8];
        for i in 0..4 {
            w[2 * i] = (self.0[i] >> 32) as u32;
            w[2 * i + 1] = self.0[i] as u32;
        }
        w
    }

    /// (self - o, borrow).
    pub fn sub(&self, o: &U256) -> (U256, bool) {
        let mut r = [0u64; 4];
        let mut borrow = false;
        for i in (0..4).rev() {
            let (t, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (t, b2) = t.overflowing_sub(borrow as u64);
            r[i] = t;
            borrow = b1 || b2;
        }
        (U256(r), borrow)
    }

    /// (self + o, carry).
    pub fn add(&self, o: &U256) -> (U256, bool) {
        let mut r = [0u64; 4];
        let mut carry = false;
        for i in (0..4).rev() {
            let (t, c1) = self.0[i].overflowing_add(o.0[i]);
            let (t, c2) = t.overflowing_add(carry as u64);
            r[i] = t;
            carry = c1 || c2;
        }
        (U256(r), carry)
    }

    /// self mod q, for any self below 2^256 (< 2q).
    pub fn reduce(&self) -> U256 {
        if *self >= *N {
            self.sub(&N).0
        } else {
            *self
        }
    }

    /// (self - o) mod q, both below q.
    pub fn sub_mod(&self, o: &U256) -> U256 {
        let (r, b) = self.sub(o);
        if b {
            r.add(&N).0
        } else {
            r
        }
    }

    /// 2 self mod q, self below q.
    pub fn dbl_mod(&self) -> U256 {
        let (r, c) = self.add(self);
        if c || r >= *N {
            r.sub(&N).0
        } else {
            r
        }
    }

    /// min(self, q - self), self below q.
    pub fn fold(&self) -> U256 {
        let neg = N.sub(self).0;
        if neg < *self {
            neg
        } else {
            *self
        }
    }
}

/// The strictest position's test: d = 2 (z0 - z1) mod q lies at a folded distance in [a, L] from a target.
/// The targets are > 2L apart, so only the two around d can pass.
pub fn passes(z0: &U256, z1: &U256, targets: &[U256], a: &U256, l: &U256) -> bool {
    let d = z0.reduce().sub_mod(&z1.reduce()).dbl_mod();
    let i = targets.partition_point(|t| t <= &d);
    let m = targets.len();
    for c in [targets[(i + m - 1) % m], targets[i % m]] {
        let u = d.sub_mod(&c).fold();
        if &u >= a && &u <= l {
            return true;
        }
    }
    false
}
