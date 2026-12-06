//! The signer's search: find a transaction whose digests let one opening pass at every position.
//!
//! A try is one nLockTime. An engine (GPU or CPU) computes, for each try, the two digests of the strictest position
//! from SHA-256 midstates (only the last block or two of each BIP 143 preimage hold the locktime), the distance
//! d = 2 (z0 - z1) mod q, and looks d up among the sorted signed scalars: it reports the locktimes at which some
//! opening passes that position. The host checks every report against the whole lock (every position, distinct
//! openings, the pins, the arrangements left to a forger) before it builds a witness, as `qsb2/solver.py` does.
//!
//! The outer nonce, once all 2^32 locktimes are tried, is one satoshi more of fee.

pub mod cpu;
pub mod gpu;
pub mod u256;

use crate::lock::{bounds, PinLock};
use crate::txbuild;
use bitcoin::{OutPoint, ScriptBuf, Transaction, Witness};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use u256::U256;

/// One digest of a job: the SHA-256 state before the block that holds the locktime, and the last one or two
/// blocks with the padding, the locktime bytes zero.
#[derive(Clone, Debug)]
pub struct DigestJob {
    pub mid: [u32; 8],
    pub tail: [u8; 128],
    pub nblocks: usize,
    /// The byte offset of the locktime's first byte in `tail`.
    pub lt_off: usize,
}

impl DigestJob {
    pub fn new(pre: &[u8]) -> Self {
        let len = pre.len();
        let cut = (len - 8) / 64 * 64;
        let mut mid = IV;
        for block in pre[..cut].chunks(64) {
            compress(&mut mid, block.try_into().unwrap());
        }
        let mut tail = [0u8; 128];
        let rest = &pre[cut..];
        tail[..rest.len()].copy_from_slice(rest);
        tail[rest.len()] = 0x80;
        let nblocks = if rest.len() + 9 <= 64 { 1 } else { 2 };
        tail[nblocks * 64 - 8..nblocks * 64].copy_from_slice(&((len as u64) * 8).to_be_bytes());
        let lt_off = len - 8 - cut;
        tail[lt_off..lt_off + 4].copy_from_slice(&[0; 4]);
        DigestJob { mid, tail, nblocks, lt_off }
    }

    /// The double SHA-256 at this locktime, as 32 bytes.
    pub fn digest(&self, lt: u32) -> [u8; 32] {
        let mut t = self.tail;
        t[self.lt_off..self.lt_off + 4].copy_from_slice(&lt.to_le_bytes());
        let mut s = self.mid;
        for b in 0..self.nblocks {
            compress(&mut s, t[b * 64..b * 64 + 64].try_into().unwrap());
        }
        outer(&s)
    }

    /// The tail as big-endian words, for the GPU.
    pub fn words(&self) -> [u32; 32] {
        let mut w = [0u32; 32];
        for (i, c) in self.tail.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes(c.try_into().unwrap());
        }
        w
    }
}

pub const IV: [u32; 8] =
    [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

pub fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    sha2::compress256(state, &[(*block).into()]);
}

/// The second SHA-256 of a double hash, from the state of the first.
pub fn outer(inner: &[u32; 8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    for (i, w) in inner.iter().enumerate() {
        block[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    block[32] = 0x80;
    block[62] = 0x01; // 256 bits
    let mut s = IV;
    compress(&mut s, &block);
    let mut out = [0u8; 32];
    for (i, w) in s.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// What an engine needs for one transaction (its fee fixed): the two digests of the strictest position, the
/// sorted signed scalars, the bounds of T's exact length there.
#[derive(Clone, Debug)]
pub struct Job {
    /// z1 = D_first.
    pub x: DigestJob,
    /// z0 = D_(first + 1).
    pub y: DigestJob,
    /// The 2n values ±s_j mod q, sorted. d passes when its folded distance to one of them is in [a, L].
    pub targets: Vec<U256>,
    pub a: U256,
    pub l: U256,
}

impl Job {
    pub fn new(lock: &PinLock, tx: &Transaction, amount: u64) -> Self {
        let f = lock.first();
        let x = DigestJob::new(&txbuild::bip143_preimage(tx, &lock.script[lock.codes[f]..], amount));
        let y = DigestJob::new(&txbuild::bip143_preimage(tx, &lock.script[lock.codes[f + 1]..], amount));
        let mut targets: Vec<U256> = lock.signed().iter().map(|(v, _, _)| U256::from_big(v)).collect();
        targets.sort();
        let (a, l) = bounds(lock.d[f]);
        Job { x, y, targets, a: U256::from_big(&a), l: U256::from_big(&l) }
    }

    /// The exact test of one locktime at the strictest position, on the CPU: the reference for both engines.
    pub fn test(&self, lt: u32) -> bool {
        let z1 = U256::from_be_bytes(&self.x.digest(lt));
        let z0 = U256::from_be_bytes(&self.y.digest(lt));
        u256::passes(&z0, &z1, &self.targets, &self.a, &self.l)
    }
}

/// A search engine: runs the strictest position's test over a range of locktimes, returns the ones that pass.
pub trait Engine: Send {
    fn name(&self) -> String;
    fn is_gpu(&self) -> bool;
    fn prepare(&mut self, job: &Job) -> anyhow::Result<()>;
    /// Locktimes in base .. base + count (count >= 1, no wrap past 2^32) that pass, in increasing order.
    fn run(&mut self, base: u32, count: u32) -> anyhow::Result<Vec<u32>>;
}

/// The best engine here: the GPU (Metal on macOS, Vulkan or DirectX 12 elsewhere) if there is one that is not a
/// software renderer, else every CPU core.
pub fn best_engine(force_cpu: bool) -> Box<dyn Engine> {
    if !force_cpu {
        match gpu::GpuEngine::new() {
            Ok(g) => return Box::new(g),
            Err(e) => eprintln!("no GPU engine: {e:#}; searching on the CPU"),
        }
    }
    Box::new(cpu::CpuEngine::new())
}

// ------------------------------------------------------------------------------------------------ the driver

/// A spend to search for: one vault output, paid to `outputs`. `absorber` is the output whose value pays the outer
/// nonce, one satoshi a round; it may not fall below `absorber_min`.
#[derive(Clone)]
pub struct Plan {
    pub outpoint: OutPoint,
    pub amount: u64,
    pub outputs: Vec<(ScriptBuf, u64)>,
    pub absorber: usize,
    pub absorber_min: u64,
}

#[derive(Default)]
pub struct Progress {
    pub tries: AtomicU64,
    /// Reports of the engine (the strictest position passes) checked on the host.
    pub reports: AtomicU64,
    pub bump: AtomicU64,
    pub cancel: AtomicBool,
    pub status: Mutex<String>,
    pub engine: Mutex<String>,
    pub started: Mutex<Option<Instant>>,
}

impl Progress {
    pub fn set_status(&self, s: impl Into<String>) {
        *self.status.lock().unwrap() = s.into();
    }
    pub fn rate(&self) -> f64 {
        match *self.started.lock().unwrap() {
            Some(t) => self.tries.load(Ordering::Relaxed) as f64 / t.elapsed().as_secs_f64().max(1e-3),
            None => 0.0,
        }
    }
}

pub struct Found {
    pub tx: Transaction,
    pub tries: u64,
    pub seconds: f64,
    pub bump: u64,
    pub arrangements: u64,
    /// The opening shown at each position: (entry, sign).
    pub selection: Vec<crate::lock::Choice>,
    /// The digests D_0 .. D_h of the found transaction.
    pub digests: Vec<[u8; 32]>,
}

/// The tries of one engine launch: aimed at about a tenth of a second.
fn next_count(engine: &dyn Engine, last: Option<(u32, f64)>) -> u32 {
    let (lo, hi) = if engine.is_gpu() { (1u32 << 18, 1u32 << 26) } else { (1 << 14, 1 << 22) };
    match last {
        None => lo,
        Some((c, secs)) => {
            let want = (c as f64 * 0.12 / secs.max(1e-4)).clamp(lo as f64, hi as f64);
            want as u32
        }
    }
}

/// Search until a spend is found or `progress.cancel` is set.
pub fn search(lock: &PinLock, plan: &Plan, engine: &mut dyn Engine, progress: &Progress) -> anyhow::Result<Found> {
    *progress.engine.lock().unwrap() = engine.name();
    *progress.started.lock().unwrap() = Some(Instant::now());
    let start = Instant::now();
    for bump in 0u64.. {
        progress.bump.store(bump, Ordering::Relaxed);
        let mut outputs = plan.outputs.clone();
        let v = outputs[plan.absorber].1.checked_sub(bump).filter(|v| *v >= plan.absorber_min);
        let Some(v) = v else {
            anyhow::bail!("the search ran out of fee room: {bump} sats more than planned; try a larger amount");
        };
        outputs[plan.absorber].1 = v;
        let mut tx = txbuild::spend_tx(plan.outpoint, &outputs, 0);
        let job = Job::new(lock, &tx, plan.amount);
        engine.prepare(&job)?;
        let mut base: u64 = 0;
        let mut last = None;
        while base < 1u64 << 32 {
            if progress.cancel.load(Ordering::Relaxed) {
                anyhow::bail!("cancelled");
            }
            let count = (next_count(engine, last) as u64).min((1u64 << 32) - base) as u32;
            let t = Instant::now();
            let hits = engine.run(base as u32, count)?;
            last = Some((count, t.elapsed().as_secs_f64()));
            progress.tries.fetch_add(count as u64, Ordering::Relaxed);
            for lt in hits {
                progress.reports.fetch_add(1, Ordering::Relaxed);
                tx.lock_time = bitcoin::absolute::LockTime::from_consensus(lt);
                let dig = txbuild::digests(&tx, &lock.script, &lock.codes, plan.amount);
                if let Some(sol) = lock.try_digests(&dig) {
                    let (w, left) = lock.witness(&dig, &sol)?;
                    tx.input[0].witness = Witness::from_slice(&w);
                    return Ok(Found {
                        tx,
                        tries: progress.tries.load(Ordering::Relaxed),
                        seconds: start.elapsed().as_secs_f64(),
                        bump,
                        arrangements: left,
                        selection: sol,
                        digests: dig.to_vec(),
                    });
                }
            }
            base += count as u64;
        }
    }
    unreachable!()
}

/// The engine's rate on a lock of this layout, tries a second, over about `seconds`.
pub fn benchmark(lock: &PinLock, engine: &mut dyn Engine, seconds: f64) -> anyhow::Result<f64> {
    let spk = lock.script_pubkey();
    let tx = txbuild::spend_tx(OutPoint::null(), &[(spk, 40_000)], 0);
    let job = Job::new(lock, &tx, 50_000);
    engine.prepare(&job)?;
    engine.run(0, 1 << 16)?; // warm-up
    let (mut tries, mut base, t) = (0u64, 1u32 << 16, Instant::now());
    let mut last = None;
    while t.elapsed().as_secs_f64() < seconds {
        let count = next_count(engine, last);
        let t1 = Instant::now();
        engine.run(base, count)?;
        last = Some((count, t1.elapsed().as_secs_f64()));
        tries += count as u64;
        base = base.wrapping_add(count).min(u32::MAX - (1 << 27));
    }
    Ok(tries as f64 / t.elapsed().as_secs_f64())
}

pub type Shared<T> = Arc<T>;
