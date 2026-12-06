//! The GPU engine against the CPU engine. Needs a GPU (Metal, Vulkan or DirectX 12):
//!     cargo test --release --test gpu -- --ignored

use bitcoin::{hashes::Hash, OutPoint, Txid};
use pqsb::search::{self, cpu::CpuEngine, gpu::GpuEngine, DigestJob, Engine, Job, Plan, Progress};
use pqsb::{derive, lock, txbuild, verify};

fn root() -> derive::Root {
    derive::Root::from_mnemonic(&derive::parse_mnemonic("legal winner thank year wave sausage worth useful legal winner thank yellow").unwrap(), "TREZOR").unwrap()
}

/// Every place the locktime can take in a preimage's last block (offsets 0 to 63, with one or two blocks after it,
/// including the four bytes split across two blocks): the GPU reports exactly the CPU's locktimes.
#[test]
#[ignore = "needs a GPU"]
fn gpu_equals_cpu_at_every_locktime_offset() {
    let l = root().lock(0, lock::level(64).unwrap(), 7).unwrap();
    let tx = txbuild::spend_tx(OutPoint { txid: Txid::from_byte_array([5; 32]), vout: 0 }, &[(l.script_pubkey(), 1000)], 0);
    let base = Job::new(&l, &tx, 2000);
    let (mut gpu, mut cpu) = (GpuEngine::new().expect("a GPU"), CpuEngine::new());
    let mut total = 0;
    for off in 0..64usize {
        for extra in [0usize, 64] {
            let len = 8 + off + extra + 64;
            let pre: Vec<u8> = (0..len).map(|i| (i * 131 + off * 7) as u8).collect();
            let mut pre2 = pre.clone();
            pre2.reverse();
            let mut job = base.clone();
            job.x = DigestJob::new(&pre);
            job.y = DigestJob::new(&pre2[..len - 3 * (off % 5)]);
            assert_eq!(job.x.lt_off, off);
            gpu.prepare(&job).unwrap();
            cpu.prepare(&job).unwrap();
            let g = gpu.run(123_456, 1 << 18).unwrap();
            assert_eq!(g, cpu.run(123_456, 1 << 18).unwrap(), "offset {off}, {} blocks", job.x.nblocks);
            total += g.len();
        }
    }
    assert!(total > 10_000, "the comparison saw reports: {total}");
}

/// Real jobs at every level: the same reports from both engines.
#[test]
#[ignore = "needs a GPU"]
fn gpu_equals_cpu_on_real_jobs() {
    let (mut gpu, mut cpu) = (GpuEngine::new().expect("a GPU"), CpuEngine::new());
    let mut seen = 0;
    for lv in lock::LEVELS {
        let l = root().lock(1, lv, 0).unwrap();
        let tx = txbuild::spend_tx(OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 1 }, &[(l.script_pubkey(), 40_000)], 0);
        let job = Job::new(&l, &tx, 50_000);
        gpu.prepare(&job).unwrap();
        cpu.prepare(&job).unwrap();
        let g = gpu.run(0x7fff_0000, 1 << 21).unwrap();
        assert_eq!(g, cpu.run(0x7fff_0000, 1 << 21).unwrap(), "level {}", lv.bits);
        seen += g.len();
    }
    assert!(seen > 1000);
}

/// A level-80 spend on the GPU (about 2^31.8 tries: seconds on a recent GPU), checked by consensus.
#[test]
#[ignore = "needs a GPU"]
fn a_level_80_spend_on_the_gpu() {
    let l = root().lock(1, lock::level(80).unwrap(), 3).unwrap();
    let to = bitcoin::ScriptBuf::from_bytes([0x00, 0x14].into_iter().chain([1u8; 20]).collect());
    let plan = Plan { outpoint: OutPoint { txid: Txid::from_byte_array([3; 32]), vout: 0 }, amount: 100_000, outputs: vec![(to, 97_000)], absorber: 0, absorber_min: 90_000 };
    let mut gpu = GpuEngine::new().expect("a GPU");
    let f = search::search(&l, &plan, &mut gpu, &Progress::default()).unwrap();
    verify::all(&f.tx, &l.script_pubkey(), 100_000).unwrap();
    assert_eq!(f.arrangements, 120);
    eprintln!("level 80: {} tries in {:.1} s on {}", f.tries, f.seconds, gpu.name());
}
