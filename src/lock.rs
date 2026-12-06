//! SegWit PQSB: the P2WSH lock with pins. A port of `qsb2/predicate.py`, `qsb2/p2wsh.py` and `qsb2/p2wsh_pins.py`
//! from github.com/EspressoSystems/PQSB (implementation-app), at the levels of its `LEVELS` table.
//!
//! The lock commits to n openings Σ_j = (r, s_j), each a DER signature with the public first number r of R = kG,
//! k = (q + 1) / 2. The script holds C_j = HASH160(Σ_j). A spend shows one opening for each of h positions; position
//! i takes the BIP 143 digests z1 = D_i and z0 = D_(i+1) (one per OP_CODESEPARATOR), and passes with sign e when
//! t = 2 (z0 - z1) + e s_j, folded to u = min(t, q - t), gives T = (r, u) of exactly D_i bytes. Four ECDSA checks in
//! the script stand in for that distance test. The first k positions are pinned: each also opens, by its tag
//! SHA256(Σ), the commitment j places below its own, which takes away most of a forger's freedom to reorder.

use crate::script::*;
use crate::secp::{self, der, der_len, from_be, inv_mod, mul_mod, neg_mod, point, sub_mod, N};
use bitcoin::hashes::{hash160, sha256, Hash};
use num_bigint::BigUint;
use num_traits::{One, ToPrimitive, Zero};
use std::collections::HashMap;
use std::sync::LazyLock;

/// k = (q + 1) / 2, the public nonce of every opening.
pub static K: LazyLock<BigUint> = LazyLock::new(|| (&*N + 1u32) >> 1);
/// 1 / k = 2.
pub const KINV: u32 = 2;
/// r = X(kG) mod q: 21 bytes in DER.
pub static R: LazyLock<BigUint> = LazyLock::new(|| {
    let p = point(&K).serialize_uncompressed();
    from_be(&p[1..33]) % &*N
});
pub static RINV: LazyLock<BigUint> = LazyLock::new(|| inv_mod(&R));

/// A level: the lengths of T by position, the number of commitments, the number of pinned positions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level {
    pub bits: u32,
    pub limits: &'static [usize],
    pub n: usize,
    pub k: usize,
}

/// The levels of `p2wsh_pins.LEVELS`.
pub const LEVELS: [Level; 6] = [
    Level { bits: 64, limits: &[58, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, k: 4 },
    Level { bits: 72, limits: &[57, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, k: 4 },
    Level { bits: 80, limits: &[56, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, k: 4 },
    Level { bits: 87, limits: &[55, 59, 59, 59, 59, 59, 59, 59], n: 88, k: 6 },
    Level { bits: 88, limits: &[55, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, k: 4 },
    Level { bits: 95, limits: &[55, 58, 59, 59, 59, 59, 59, 59], n: 88, k: 6 },
];

pub fn level(bits: u32) -> Option<Level> {
    LEVELS.iter().copied().find(|l| l.bits == bits)
}

/// The part of the signer's solutions that leave (h - k)! arrangements (`p2wsh_pins.KEPT`).
fn kept(n: usize, h: usize, k: usize) -> f64 {
    match (n, h, k) {
        (79, 9, 4) => 0.952,
        (88, 8, 6) => 0.947,
        _ => 0.95,
    }
}

// ------------------------------------------------------------------------------------------------ the predicate

/// (a, L): T = (r, u) has exactly D bytes when a <= u <= L.
pub fn bounds(d: usize) -> (BigUint, BigUint) {
    assert!(d >= 30, "D below 30");
    let b = d - 28;
    let a = BigUint::one() << (8 * b - 9);
    let l = (BigUint::one() << (8 * b - 1)) - 1u32;
    (a, l)
}

/// d = (z0 - z1) / k = 2 (z0 - z1) mod q.
pub fn dist(z0: &BigUint, z1: &BigUint) -> BigUint {
    mul_mod(&sub_mod(z0, z1), &BigUint::from(KINV))
}

/// The sign e in (1, -1) for which the opening (r, s) gives T of exactly D bytes, or 0.
pub fn sign_of(z0: &BigUint, z1: &BigUint, s: &BigUint, d_len: usize) -> i8 {
    let (a, l) = bounds(d_len);
    let d = dist(z0, z1);
    for e in [1i8, -1] {
        let t = if e == 1 { (&d + s) % &*N } else { sub_mod(&d, s) };
        let u = std::cmp::min(t.clone(), neg_mod(&t));
        if a <= u && u <= l {
            return e;
        }
    }
    0
}

/// (T, A, B) for an opening (r, s) that passes with sign e: T in strict DER with type ALL, the keys compressed.
/// None when a key would be the point at infinity.
pub fn items(z0: &BigUint, z1: &BigUint, s: &BigUint, e: i8) -> Option<(Vec<u8>, [u8; 33], [u8; 33])> {
    let es = if e == 1 { s % &*N } else { neg_mod(s) };
    let t = (dist(z0, z1) + &es) % &*N;
    let c = mul_mod(&es, &K); // e s R = c G
    let a = mul_mod(&sub_mod(&c, z1), &RINV);
    let b = mul_mod(&sub_mod(&neg_mod(&c), z0), &RINV);
    if a.is_zero() || b.is_zero() {
        return None;
    }
    let u = std::cmp::min(t.clone(), neg_mod(&t));
    Some((der(&R, &u, 1), point(&a).serialize(), point(&b).serialize()))
}

// ------------------------------------------------------------------------------------------------ chances

fn big_f64(x: &BigUint) -> f64 {
    x.to_f64().unwrap()
}

fn n_f64() -> f64 {
    big_f64(&N)
}

/// The chance that a uniform d lets one secret opening pass at exactly D bytes.
pub fn p_exact(d: usize) -> f64 {
    let (a, l) = bounds(d);
    4.0 * big_f64(&(l - a + 1u32)) / n_f64()
}

/// The chance for T of at most D bytes with first number r: the forger's distance term.
pub fn p_upto(d: usize) -> f64 {
    let (_, l) = bounds(d);
    4.0 * big_f64(&l) / n_f64()
}

fn count_len(l: i64) -> f64 {
    if l < 1 {
        return 0.0;
    }
    let lo = if l == 1 { 1.0 } else { 2f64.powi((8 * l - 9) as i32) };
    let hi = (2f64.powi((8 * l - 1) as i32) - 1.0).min(n_f64() - 1.0);
    (hi - lo + 1.0).max(0.0)
}

/// The correction delta for a limit of D bytes (`predicate.delta`).
pub fn delta(d: usize) -> f64 {
    let c = d as i64 - 7 - der_len(&neg_mod(&R)) as i64;
    let lc = if c >= 1 { 2f64.powi((8 * c - 1) as i32) - 1.0 } else { 0.0 };
    let p = BigUint::parse_bytes(b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16).unwrap();
    let pq = big_f64(&(p - &*N));
    let (mut kd, mut jd) = (0.0f64, 0.0f64);
    for lx in 1..34i64 {
        for lt in 1..34i64 {
            if lx + lt > d as i64 - 7 {
                continue;
            }
            let n_t = count_len(lt);
            kd += count_len(lx) * n_t;
            let lo = if lx == 1 { 1.0 } else { 2f64.powi((8 * lx - 9) as i32) };
            let hi = (2f64.powi((8 * lx - 1) as i32) - 1.0).min(pq - 1.0);
            jd += (hi - lo + 1.0).max(0.0) * n_t;
        }
    }
    let nn = n_f64();
    4.0 * lc / nn + 256.0 * (16.0 * kd + 48.0 * jd) / (nn * nn)
}

/// The falling factorial (n)_k.
pub fn ff(n: usize, k: usize) -> f64 {
    ((n - k + 1)..=n).map(|x| x as f64).product()
}

fn factorial(n: usize) -> u64 {
    (1..=n as u64).product()
}

// ------------------------------------------------------------------------------------------------ the lock

/// One position's choice: (entry index, sign).
pub type Choice = (usize, i8);

pub struct PinLock {
    pub level: Level,
    /// The secret second numbers s_j; entry j is commitment C_(j+1).
    pub s: Vec<BigUint>,
    /// The ordinary private key, for the final OP_CHECKSIG.
    pub key: BigUint,
    pub d: Vec<usize>,
    pub n: usize,
    pub h: usize,
    pub k: usize,
    /// The most arrangements a spend may leave a forger: (h - k)!.
    pub cutoff: u64,
    pub openings: Vec<Vec<u8>>,
    pub coms: Vec<[u8; 20]>,
    pub tags: Vec<[u8; 32]>,
    pub pubkey: [u8; 33],
    pub script: Vec<u8>,
    /// Where the script code of each digest D_0 .. D_h begins.
    pub codes: Vec<usize>,
    signed: Vec<(BigUint, usize, i8)>,
}

/// The window bounds for key generation: (lo, width, spread) of `p2wsh.Lock.generate`.
pub fn cells(limits: &[usize], n: usize) -> (BigUint, BigUint, BigUint) {
    let l = bounds(*limits.iter().max().unwrap()).1;
    let lo = &l + 1u32;
    let hi = ((&*N - 1u32) >> 1) - &l;
    let width = (&hi - &lo + 1u32) / BigUint::from(n);
    let spread = &width - (&l << 1) - 1u32;
    assert!(spread >= BigUint::one() << 200, "the cells are too narrow");
    (lo, width, spread)
}

impl PinLock {
    pub fn new(level: Level, s: Vec<BigUint>, key: BigUint) -> anyhow::Result<Self> {
        let d = level.limits.to_vec();
        let (n, h, k) = (s.len(), d.len(), level.k);
        anyhow::ensure!(n == level.n, "a lock of this level takes {} scalars", level.n);
        let openings: Vec<Vec<u8>> = s.iter().map(|x| der(&R, x, 1)).collect();
        let coms: Vec<[u8; 20]> = openings.iter().map(|o| hash160::Hash::hash(o).to_byte_array()).collect();
        let tags: Vec<[u8; 32]> = openings.iter().map(|o| sha256::Hash::hash(o).to_byte_array()).collect();
        let pubkey = point(&key).serialize();
        let script = script_of(&coms, &pubkey, &d, k);
        let mut codes = vec![0];
        codes.extend(separators_after(&script));
        anyhow::ensure!(codes.len() == h + 1, "the script has the wrong number of separators");
        let mut signed: Vec<(BigUint, usize, i8)> =
            s.iter().enumerate().flat_map(|(j, x)| [(x.clone(), j, 1i8), (neg_mod(x), j, -1i8)]).collect();
        signed.sort();
        let lock = PinLock {
            level,
            s,
            key,
            d,
            n,
            h,
            k,
            cutoff: factorial(h - k),
            openings,
            coms,
            tags,
            pubkey,
            script,
            codes,
            signed,
        };
        lock.check_setup()?;
        Ok(lock)
    }

    /// The rules key generation must meet (`p2wsh.Lock.check_setup`): low-s openings, distinct commitments, every
    /// two of the 2n signed scalars more than 2L apart around the circle, and at most 201 operations.
    pub fn check_setup(&self) -> anyhow::Result<()> {
        let l = bounds(*self.d.iter().max().unwrap()).1;
        let half = (&*N - 1u32) >> 1;
        anyhow::ensure!(self.s.iter().all(|x| &l < x && x <= &half), "a scalar outside L < s <= (q - 1) / 2");
        let mut c = self.coms.clone();
        c.sort();
        c.dedup();
        anyhow::ensure!(c.len() == self.n, "two commitments are the same");
        let v: Vec<&BigUint> = self.signed.iter().map(|(v, _, _)| v).collect();
        let two_l = &l << 1;
        for w in v.windows(2) {
            anyhow::ensure!(w[1] - w[0] > two_l, "two acceptance windows overlap");
        }
        anyhow::ensure!(v[0] + &*N - v[v.len() - 1] > two_l, "two acceptance windows overlap");
        anyhow::ensure!(count_ops(&self.script) <= MAX_OPS, "more than 201 operations");
        anyhow::ensure!(self.script.len() <= MAX_STANDARD_P2WSH_SCRIPT, "a script over the standard size");
        Ok(())
    }

    /// The scriptPubKey of the lock: OP_0 <SHA256(script)>.
    pub fn script_pubkey(&self) -> bitcoin::ScriptBuf {
        bitcoin::ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::hash(&self.script))
    }

    pub fn address(&self, network: bitcoin::Network) -> bitcoin::Address {
        bitcoin::Address::from_script(&self.script_pubkey(), network).expect("a p2wsh script")
    }

    /// The position the search filters on: the strictest (shortest T), the first of those.
    pub fn first(&self) -> usize {
        (0..self.h).min_by_key(|&i| (self.d[i], i)).unwrap()
    }

    /// The signed scalars, sorted: (e s mod q, entry, e).
    pub fn signed(&self) -> &[(BigUint, usize, i8)] {
        &self.signed
    }

    // ---- the signer

    /// [(entry, e)] of the openings that pass a position with digests z0, z1 at exactly D bytes.
    pub fn matches(&self, z0: &BigUint, z1: &BigUint, d_len: usize) -> Vec<Choice> {
        let mut out = Vec::new();
        for (j, s) in self.s.iter().enumerate() {
            let e = sign_of(z0, z1, s, d_len);
            if e != 0 {
                out.push((j, e));
            }
        }
        out
    }

    /// The signer's test of one transaction from its digests D_0 .. D_h: one entry a position, all distinct, every
    /// pin met and no more than `cutoff` arrangements left, and no key at infinity. None if it does not pass.
    pub fn try_digests(&self, dig: &[[u8; 32]]) -> Option<Vec<Choice>> {
        assert_eq!(dig.len(), self.h + 1);
        let z: Vec<BigUint> = dig.iter().map(|x| from_be(x)).collect();
        let mut order: Vec<usize> = (0..self.h).collect();
        order.sort_by_key(|&i| (self.d[i], i));
        let mut cand: Vec<Vec<Choice>> = vec![vec![]; self.h];
        for &i in &order {
            cand[i] = self.matches(&z[i + 1], &z[i], self.d[i]);
            if cand[i].is_empty() {
                return None;
            }
        }
        let sol = self.assign(&cand)?;
        let ok = sol.iter().enumerate().all(|(i, &(j, e))| items(&z[i + 1], &z[i], &self.s[j], e).is_some());
        ok.then_some(sol)
    }

    /// One entry a position from cand[i], all distinct, with every pin met and no more than `cutoff` arrangements.
    pub fn assign(&self, cand: &[Vec<Choice>]) -> Option<Vec<Choice>> {
        let mut out: Vec<Choice> = Vec::new();
        fn go(lock: &PinLock, cand: &[Vec<Choice>], out: &mut Vec<Choice>, i: usize) -> bool {
            if i == lock.h {
                let entries: Vec<usize> = out.iter().map(|c| c.0).collect();
                return match picks(lock.n, lock.k, &entries) {
                    Some((_, tags)) => arrangements(lock.n, lock.h, lock.k, &entries, &tags) <= lock.cutoff,
                    None => false,
                };
            }
            for &(j, e) in &cand[i] {
                if out.iter().all(|&(x, _)| x != j) {
                    out.push((j, e));
                    if go(lock, cand, out, i + 1) {
                        return true;
                    }
                    out.pop();
                }
            }
            false
        }
        go(self, cand, &mut out, 0).then_some(out)
    }

    /// The witness of a spend: bottom first, the ordinary signature, then for each position from the last,
    /// [tag] T A Σ B index, then the script. Refuses a solution whose pins cannot be met or that leaves a forger
    /// more than `cutoff` arrangements. Returns the witness and the arrangements it leaves.
    pub fn witness(&self, dig: &[[u8; 32]], sol: &[Choice]) -> anyhow::Result<(Vec<Vec<u8>>, u64)> {
        let z: Vec<BigUint> = dig.iter().map(|x| from_be(x)).collect();
        let entries: Vec<usize> = sol.iter().map(|c| c.0).collect();
        let (idx, tags) = picks(self.n, self.k, &entries).ok_or_else(|| anyhow::anyhow!("the pins cannot be met"))?;
        let left = arrangements(self.n, self.h, self.k, &entries, &tags);
        anyhow::ensure!(left <= self.cutoff, "this solution leaves a forger {left} arrangements, over {}", self.cutoff);
        let mut groups: Vec<Vec<Vec<u8>>> = Vec::new();
        for (i, &(j, e)) in sol.iter().enumerate() {
            let (t, a, b) = items(&z[i + 1], &z[i], &self.s[j], e).ok_or_else(|| anyhow::anyhow!("a key at infinity"))?;
            let mut g = Vec::new();
            if i < self.k {
                g.push(self.tags[tags[i]].to_vec());
            }
            g.extend([t, a.to_vec(), self.openings[j].clone(), b.to_vec(), encode_num(idx[i] as i64)]);
            groups.push(g);
        }
        let mut w = vec![secp::sign_all(&self.key, &dig[self.h])];
        for g in groups.into_iter().rev() {
            w.extend(g);
        }
        w.push(self.script.clone());
        Ok((w, left))
    }

    /// The most virtual bytes a spend of this lock can take, with outputs of these scriptPubKey lengths.
    pub fn spend_vsize(&self, out_spk_lens: &[usize]) -> u64 {
        let size = |n: usize| if n < 253 { 1 } else { 3 };
        let mut items = vec![73usize];
        for i in 0..self.h {
            if i < self.k {
                items.push(32);
            }
            items.extend([self.d[i], 33, self.openings[0].len(), 33, 1]);
        }
        items.push(self.script.len());
        let witness = 2 + size(items.len()) + items.iter().map(|&n| size(n) + n).sum::<usize>();
        let outs: usize = out_spk_lens.iter().map(|&l| 8 + size(l) + l).sum();
        let base = 4 + 1 + 41 + size(out_spk_lens.len()) + outs + 4;
        ((4 * base + witness) as u64).div_ceil(4)
    }

    // ---- figures

    /// Expected transactions the signer tries (`PinLock.owner_tries`).
    pub fn owner_tries(&self) -> f64 {
        let mut ways = 1.0;
        let mut m = self.n as f64;
        for (i, &d) in self.d.iter().enumerate() {
            let pin = i < self.k;
            ways *= (m - if pin { (i + 1) as f64 } else { 0.0 }) * p_exact(d);
            m -= if pin { 2.0 } else { 1.0 };
        }
        1.0 / (ways * kept(self.n, self.h, self.k))
    }

    /// The expected tries at the strictest position alone: how often the GPU filter reports.
    pub fn first_tries(&self) -> f64 {
        1.0 / (self.n as f64 * p_exact(self.d[self.first()]))
    }

    /// The bound on one forger's try with the openings and tags of one spend that leaves `cutoff` arrangements.
    pub fn forgery_bound(&self) -> f64 {
        let p: Vec<f64> = self.d.iter().map(|&d| p_upto(d)).collect();
        let second: f64 = (1..=self.h)
            .map(|l| ff(self.h, l) * p[..l - 1].iter().product::<f64>() * delta(self.d[l - 1]))
            .sum();
        self.cutoff as f64 * p.iter().product::<f64>() + second
    }
}

/// The script of the pinned lock from its public parts (`p2wsh_pins.script_of`, gates on).
pub fn script_of(coms: &[[u8; 20]], pubkey: &[u8; 33], limits: &[usize], k: usize) -> Vec<u8> {
    #[derive(PartialEq, Clone, Copy)]
    enum L {
        Tag(usize),
        T(usize),
        A(usize),
        H(usize),
        B(usize),
        Idx(usize),
    }
    let (n, h) = (coms.len(), limits.len());
    let mut below: Vec<L> = Vec::new();
    for i in (0..h).rev() {
        if i < k {
            below.push(L::Tag(i));
        }
        below.extend([L::T(i), L::A(i), L::H(i), L::B(i), L::Idx(i)]);
    }
    let (mut pool, mut top) = (n, 0usize);
    let depth = |below: &Vec<L>, pool: usize, top: usize, label: L| -> i64 {
        let at = below.iter().position(|&x| x == label).unwrap();
        (top + pool + below.len() - 1 - at) as i64
    };
    let remove = |below: &mut Vec<L>, label: L| {
        let at = below.iter().position(|&x| x == label).unwrap();
        below.remove(at);
    };
    let mut s: Vec<u8> = Vec::new();
    for j in (1..=n).rev() {
        s.extend(push(&coms[j - 1])); // C_n first, C_1 on top
    }
    for i in 0..h {
        if i < k {
            s.extend(num(depth(&below, pool, top, L::Idx(i))));
            s.push(OP_PICK);
        } else {
            s.extend(num(depth(&below, pool, top, L::Idx(i))));
            s.push(OP_ROLL);
            remove(&mut below, L::Idx(i));
        }
        s.push(OP_ROLL);
        pool -= 1;
        top = 1; // the commitment of the position
        s.extend(num(depth(&below, pool, top, L::H(i))));
        s.extend([OP_PICK, OP_HASH160, OP_EQUALVERIFY]);
        top = 0;
        if i < k {
            s.extend(num(depth(&below, pool, top, L::Idx(i))));
            s.push(OP_ROLL);
            remove(&mut below, L::Idx(i));
            if i > 0 {
                s.extend(num(i as i64));
                s.push(OP_ADD);
            }
            s.push(OP_ROLL);
            pool -= 1;
            top = 1; // the commitment of the pin
            s.extend(num(depth(&below, pool, top, L::Tag(i))));
            s.extend([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY]);
            remove(&mut below, L::Tag(i));
            top = 0;
        }
    }
    s.extend(std::iter::repeat_n(OP_2DROP, pool / 2));
    if pool % 2 == 1 {
        s.push(OP_DROP);
    }
    for &lim in limits.iter().take(h) {
        s.push(OP_OVER);
        s.extend(num(3));
        s.extend([OP_PICK, OP_CHECKSIGVERIFY]);
        s.extend(num(3));
        s.extend([OP_PICK, OP_SIZE]);
        s.extend(num(lim as i64));
        s.extend([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY]);
        s.extend([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY]);
    }
    s.extend(push(pubkey));
    s.push(OP_CHECKSIG);
    s
}

/// (index of each position, the pins' entries) as the script takes them for `entries`, the pool places by position
/// (place 0 is C_1, nearest the top). None where a pin finds nothing below, or would take a later position's entry.
pub fn picks(n: usize, k: usize, entries: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    let mut pool: Vec<usize> = (0..n).collect();
    let (mut idx, mut tags) = (Vec::new(), Vec::new());
    for (i, &e) in entries.iter().enumerate() {
        let d = pool.iter().position(|&x| x == e)?;
        pool.remove(d);
        idx.push(d);
        if i < k {
            if d + i >= pool.len() || entries[i + 1..].contains(&pool[d + i]) {
                return None;
            }
            tags.push(pool.remove(d + i));
        }
    }
    Some((idx, tags))
}

/// How many orders of the h openings of a spend the script accepts when only that spend's k tags can be shown.
/// Exact (`p2wsh_pins.arrangements`).
pub fn arrangements(n: usize, h: usize, k: usize, gates: &[usize], tags: &[usize]) -> u64 {
    assert!(n <= 128);
    let bit = |x: usize| 1u128 << x;
    let gates_m = gates.iter().fold(0u128, |m, &g| m | bit(g));
    let tags_m = tags.iter().fold(0u128, |m, &t| m | bit(t));
    let mut memo: HashMap<(u128, u128), u64> = HashMap::new();
    #[allow(clippy::too_many_arguments)]
    fn go(
        n: usize,
        h: usize,
        k: usize,
        gates: u128,
        tags: u128,
        used: u128,
        shown: u128,
        memo: &mut HashMap<(u128, u128), u64>,
    ) -> u64 {
        let i = used.count_ones() as usize;
        if i == k {
            return factorial(h - k);
        }
        if let Some(&v) = memo.get(&(used, shown)) {
            return v;
        }
        let gone = used | shown;
        let mut total = 0;
        let mut rest = gates & !used;
        while rest != 0 {
            let g = rest.trailing_zeros() as usize;
            rest &= rest - 1;
            let (mut at, mut skip) = (g + 1, i);
            while at < n && ((gone >> at) & 1 == 1 || skip > 0) {
                if (gone >> at) & 1 == 0 {
                    skip -= 1;
                }
                at += 1;
            }
            if at < n && (tags & !shown) >> at & 1 == 1 {
                total += go(n, h, k, gates, tags, used | 1 << g, shown | 1 << at, memo);
            }
        }
        memo.insert((used, shown), total);
        total
    }
    go(n, h, k, gates_m, tags_m, 0, 0, &mut memo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r_is_the_papers() {
        assert_eq!(*R, BigUint::parse_bytes(b"3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63", 16).unwrap());
        assert_eq!(der_len(&R), 21);
        assert_eq!(der_len(&neg_mod(&R)), 33);
    }

    #[test]
    fn arrangements_small() {
        // Every gate unpinned: h! orders.
        assert_eq!(arrangements(10, 3, 0, &[0, 1, 2], &[]), 6);
    }
}
