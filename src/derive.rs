//! Deterministic secrets: every vault's scalars and ordinary key come from the BIP 39 seed.
//!
//! Specification (v1):
//!
//! 1. seed = BIP39(mnemonic, passphrase) (12 or 24 English words), master = BIP32 master key of the seed.
//! 2. node = master / 8780' / coin' / level' / index'   (coin 0 on mainnet, 1 elsewhere; level is the lock's bits,
//!    64, 72, 80, 87, 88 or 95). Every step is hardened, so no public derivation exists.
//! 3. vault = HMAC-SHA512(key = "PQSB/p2wsh-pins/v1", data = node private key (32) || node chain code (32)).
//! 4. A byte stream: block i = HMAC-SHA512(key = vault, data = "stream" || i as 8 bytes big-endian), i = 0, 1, ..;
//!    bytes are taken in order.
//! 5. randbelow(m): take ceil(bits(m) / 8) bytes as a big-endian number, clear the bits above bits(m), and take it if
//!    below m; else draw again (rejection sampling: uniform, no bias).
//! 6. As `p2wsh.Lock.generate`: L = the largest accepted u of the loosest position (59 bytes), lo = L + 1,
//!    hi = (q - 1) / 2 - L, width = (hi - lo + 1) / n, spread = width - 2L - 1. The cells 0 .. n - 1 are shuffled
//!    with Fisher-Yates (for i from n - 1 down to 1: j = randbelow(i + 1), swap i and j), then scalar j is
//!    lo + cell_j * width + randbelow(spread), for j = 0 .. n - 1 in order. Neighbouring windows stay over 2L apart.
//! 7. The ordinary key is 1 + randbelow(q - 1), drawn after the scalars.

use crate::lock::{cells, Level, PinLock};
use crate::secp::N;
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::hashes::{hmac, sha512, Hash, HashEngine};
use num_bigint::BigUint;
use zeroize::Zeroize;

pub const PURPOSE: u32 = 8780;
const VAULT_KEY: &[u8] = VAULT_KEY_LABEL.as_bytes();

/// The wallet's root: the BIP 32 master key of the seed. Zeroed on drop.
pub struct Root {
    master: Xpriv,
}

impl Drop for Root {
    fn drop(&mut self) {
        // Xpriv holds its key in a secp256k1 SecretKey; overwrite what we can reach.
        self.master.chain_code = bitcoin::bip32::ChainCode::from([0u8; 32]);
        self.master.private_key = bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap();
    }
}

/// Parse and check a mnemonic: English, 12 or 24 words, valid checksum.
pub fn parse_mnemonic(words: &str) -> anyhow::Result<bip39::Mnemonic> {
    let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &words.split_whitespace().collect::<Vec<_>>().join(" "))
        .map_err(|e| anyhow::anyhow!("invalid seed phrase: {e}"))?;
    anyhow::ensure!(matches!(m.word_count(), 12 | 24), "the seed phrase must have 12 or 24 words");
    Ok(m)
}

pub fn new_mnemonic(words: usize) -> anyhow::Result<bip39::Mnemonic> {
    anyhow::ensure!(matches!(words, 12 | 24), "12 or 24 words");
    Ok(bip39::Mnemonic::generate_in(bip39::Language::English, words)?)
}

impl Root {
    pub fn from_mnemonic(m: &bip39::Mnemonic, passphrase: &str) -> anyhow::Result<Self> {
        let mut seed = m.to_seed_normalized(passphrase);
        // The network of an Xpriv only changes its serialization, never the keys derived.
        let master = Xpriv::new_master(bitcoin::NetworkKind::Main, &seed);
        seed.zeroize();
        Ok(Root { master: master? })
    }

    /// The vault key of step 3, and the node it comes from when tracing.
    fn vault_key_traced(&self, coin: u32, level: u32, index: u32, trace: Option<&mut Trace>) -> anyhow::Result<[u8; 64]> {
        let path = [
            ChildNumber::from_hardened_idx(PURPOSE)?,
            ChildNumber::from_hardened_idx(coin)?,
            ChildNumber::from_hardened_idx(level)?,
            ChildNumber::from_hardened_idx(index)?,
        ];
        let node = self.master.derive_priv(&crate::secp::SECP, &path)?;
        let mut data = [0u8; 64];
        data[..32].copy_from_slice(&node.private_key.secret_bytes());
        data[32..].copy_from_slice(node.chain_code.as_bytes());
        let mut e = hmac::HmacEngine::<sha512::Hash>::new(VAULT_KEY);
        e.input(&data);
        let out = hmac::Hmac::<sha512::Hash>::from_engine(e).to_byte_array();
        if let Some(t) = trace {
            t.path = format!("m/{PURPOSE}'/{coin}'/{level}'/{index}'");
            t.master_fingerprint = self.master.fingerprint(&crate::secp::SECP).to_bytes();
            t.node_key.copy_from_slice(&data[..32]);
            t.node_chain_code.copy_from_slice(&data[32..]);
            t.node_pubkey = node.private_key.public_key(&crate::secp::SECP).serialize();
            t.vault_key = out;
        }
        data.zeroize();
        Ok(out)
    }

    /// The lock of a vault: deterministic in (seed, passphrase, coin, level, index).
    pub fn lock(&self, coin: u32, level: Level, index: u32) -> anyhow::Result<PinLock> {
        self.derive_lock(coin, level, index, None)
    }

    /// The lock and every step of its derivation, for display. The same code as [`Root::lock`].
    pub fn lock_traced(&self, coin: u32, level: Level, index: u32) -> anyhow::Result<(PinLock, Trace)> {
        let mut t = Trace::default();
        let lock = self.derive_lock(coin, level, index, Some(&mut t))?;
        Ok((lock, t))
    }

    fn derive_lock(&self, coin: u32, level: Level, index: u32, mut trace: Option<&mut Trace>) -> anyhow::Result<PinLock> {
        let mut key = self.vault_key_traced(coin, level.bits, index, trace.as_deref_mut())?;
        let mut stream = Stream::new(&key);
        key.zeroize();
        let (lo, width, spread) = cells(level.limits, level.n);
        let mut order: Vec<usize> = (0..level.n).collect();
        let mut swaps = Vec::new();
        for i in (1..level.n).rev() {
            let (j, draw) = stream.randbelow_traced(&BigUint::from(i + 1));
            let j: usize = j.try_into().unwrap();
            order.swap(i, j);
            swaps.push((i, j, draw));
        }
        let mut scalars = Vec::with_capacity(level.n);
        let mut offsets = Vec::with_capacity(level.n);
        for &c in &order {
            let (off, draw) = stream.randbelow_traced(&spread);
            scalars.push(&lo + BigUint::from(c) * &width + &off);
            offsets.push((off, draw));
        }
        let (k, key_draw) = stream.randbelow_traced(&(&*N - 1u32));
        let ordinary = k + 1u32;
        if let Some(t) = trace {
            t.lo = lo;
            t.width = width;
            t.spread = spread;
            t.swaps = swaps;
            t.cells = order;
            t.offsets = offsets;
            t.key_draw = key_draw;
            t.blocks = stream.counter;
        }
        PinLock::new(level, scalars, ordinary)
    }
}

/// Where a randbelow draw took its bytes from the stream: [start, end) in bytes, and how many draws it rejected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Draw {
    pub start: u64,
    pub end: u64,
    pub rejected: u32,
}

/// Every step of one vault's derivation (spec v1), as [`Root::lock_traced`] took it. Holds secrets: zeroed on drop
/// where it can be.
pub struct Trace {
    /// Step 2: the BIP 32 path and its node.
    pub path: String,
    pub master_fingerprint: [u8; 4],
    pub node_key: [u8; 32],
    pub node_chain_code: [u8; 32],
    pub node_pubkey: [u8; 33],
    /// Step 3.
    pub vault_key: [u8; 64],
    /// Step 4: stream blocks computed.
    pub blocks: u64,
    /// Step 6: the windows.
    pub lo: BigUint,
    pub width: BigUint,
    pub spread: BigUint,
    /// Fisher-Yates: (i, j) swapped, i from n - 1 down to 1.
    pub swaps: Vec<(usize, usize, Draw)>,
    /// The cell of each scalar after the shuffle.
    pub cells: Vec<usize>,
    /// randbelow(spread) of each scalar.
    pub offsets: Vec<(BigUint, Draw)>,
    /// Step 7: the draw of the ordinary key (key = 1 + that draw).
    pub key_draw: Draw,
}

impl Default for Trace {
    fn default() -> Self {
        Trace {
            path: String::new(),
            master_fingerprint: [0; 4],
            node_key: [0; 32],
            node_chain_code: [0; 32],
            node_pubkey: [0; 33],
            vault_key: [0; 64],
            blocks: 0,
            lo: BigUint::default(),
            width: BigUint::default(),
            spread: BigUint::default(),
            swaps: vec![],
            cells: vec![],
            offsets: vec![],
            key_draw: Draw::default(),
        }
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        self.node_key.zeroize();
        self.node_chain_code.zeroize();
        self.vault_key.zeroize();
    }
}

pub const VAULT_KEY_LABEL: &str = "PQSB/p2wsh-pins/v1";

/// The byte stream of step 4.
struct Stream {
    key: [u8; 64],
    counter: u64,
    buf: Vec<u8>,
    /// Bytes taken so far.
    taken: u64,
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.key.zeroize();
        self.buf.zeroize();
    }
}

impl Stream {
    fn new(key: &[u8; 64]) -> Self {
        Stream { key: *key, counter: 0, buf: Vec::new(), taken: 0 }
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            let mut e = hmac::HmacEngine::<sha512::Hash>::new(&self.key);
            e.input(b"stream");
            e.input(&self.counter.to_be_bytes());
            self.counter += 1;
            self.buf.extend_from_slice(&hmac::Hmac::<sha512::Hash>::from_engine(e).to_byte_array());
        }
        self.taken += n as u64;
        let rest = self.buf.split_off(n);
        std::mem::replace(&mut self.buf, rest)
    }

    fn randbelow_traced(&mut self, m: &BigUint) -> (BigUint, Draw) {
        let start = self.taken;
        let mut rejected = 0;
        loop {
            let before = self.taken;
            let v = self.randbelow_once(m);
            if let Some(v) = v {
                return (v, Draw { start, end: self.taken, rejected });
            }
            debug_assert!(self.taken > before);
            rejected += 1;
        }
    }

    /// One try of randbelow: None when rejected.
    fn randbelow_once(&mut self, m: &BigUint) -> Option<BigUint> {
        assert!(*m > BigUint::from(0u32));
        let bits = m.bits() as usize;
        let nbytes = bits.div_ceil(8);
        let mut b = self.bytes(nbytes);
        let extra = nbytes * 8 - bits;
        if extra > 0 {
            b[0] &= 0xffu8 >> extra;
        }
        let v = BigUint::from_bytes_be(&b);
        b.zeroize();
        (&v < m).then_some(v)
    }
}

pub fn coin_type(network: bitcoin::Network) -> u32 {
    if network == bitcoin::Network::Bitcoin {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_distinct() {
        let m = parse_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        let root = Root::from_mnemonic(&m, "").unwrap();
        let lv = crate::lock::level(80).unwrap();
        let a = root.lock(1, lv, 0).unwrap();
        let b = root.lock(1, lv, 0).unwrap();
        let c = root.lock(1, lv, 1).unwrap();
        assert_eq!(a.script, b.script);
        assert_ne!(a.script, c.script);
        assert_eq!(a.script.len(), 1985);
        assert_eq!(crate::script::count_ops(&a.script), 201);
    }

    #[test]
    fn the_trace_is_the_derivation() {
        let m = parse_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        let root = Root::from_mnemonic(&m, "").unwrap();
        for bits in [64, 87] {
            let lv = crate::lock::level(bits).unwrap();
            let plain = root.lock(1, lv, 3).unwrap();
            let (lock, t) = root.lock_traced(1, lv, 3).unwrap();
            assert_eq!(lock.script, plain.script);
            assert_eq!(t.path, format!("m/8780'/1'/{bits}'/3'"));
            assert_eq!(t.swaps.len(), lv.n - 1);
            let mut c = t.cells.clone();
            c.sort();
            assert_eq!(c, (0..lv.n).collect::<Vec<_>>(), "the cells are a permutation");
            for j in 0..lv.n {
                assert_eq!(lock.s[j], &t.lo + BigUint::from(t.cells[j]) * &t.width + &t.offsets[j].0);
            }
            // the draws tile the stream in order, ending where the blocks end or before
            let mut at = 0;
            for d in t.swaps.iter().map(|x| x.2).chain(t.offsets.iter().map(|x| x.1)).chain([t.key_draw]) {
                assert_eq!(d.start, at);
                assert!(d.end > d.start);
                at = d.end;
            }
            assert!(at <= t.blocks * 64 && at > (t.blocks - 1) * 64);
            assert_eq!(t.node_pubkey, crate::secp::point(&BigUint::from_bytes_be(&t.node_key)).serialize());
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        assert!(parse_mnemonic("abandon abandon abandon").is_err());
    }
}
