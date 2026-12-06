//! Whole spends on the CPU engine, checked by Bitcoin Core's consensus library; and what a forger might try with
//! a spend's witness, refused. No GPU, no network.

use bitcoin::{hashes::Hash, OutPoint, ScriptBuf, Sequence, Transaction, Txid};
use pqsb::search::{self, cpu::CpuEngine, Job, Plan, Progress};
use pqsb::{derive, lock, txbuild, verify};

const AMOUNT: u64 = 250_000;

fn lock64(index: u32) -> lock::PinLock {
    let m = derive::parse_mnemonic("legal winner thank year wave sausage worth useful legal winner thank yellow").unwrap();
    derive::Root::from_mnemonic(&m, "spend-tests").unwrap().lock(1, lock::level(64).unwrap(), index).unwrap()
}

fn plan(outputs: Vec<(ScriptBuf, u64)>) -> Plan {
    let absorber = outputs.len() - 1;
    Plan { outpoint: OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 3 }, amount: AMOUNT, outputs, absorber, absorber_min: 1_000 }
}

fn p2wpkh() -> ScriptBuf {
    ScriptBuf::from_bytes([0x00, 0x14].into_iter().chain([0x42; 20]).collect())
}

fn spend(l: &lock::PinLock, p: &Plan) -> search::Found {
    search::search(l, p, &mut CpuEngine::new(), &Progress::default()).unwrap()
}

#[test]
fn a_spend_passes_every_check() {
    let l = lock64(0);
    let change = lock64(1).script_pubkey();
    let f = spend(&l, &plan(vec![(p2wpkh(), 100_000), (change, AMOUNT - 100_000 - 2_500)]));
    verify::all(&f.tx, &l.script_pubkey(), AMOUNT).unwrap();
    let tx = &f.tx;
    assert_eq!(tx.input.len(), 1);
    assert_eq!(tx.input[0].sequence, Sequence::MAX, "final: no RBF, no relative lock");
    assert!(!tx.is_explicitly_rbf());
    assert_eq!(tx.version, bitcoin::transaction::Version::TWO);
    assert_eq!(tx.input[0].witness.len(), 51, "a signature, 4 pinned groups of 6, 5 groups of 5, the script");
    assert!(tx.vsize() as u64 <= l.spend_vsize(&[22, 34]), "the fee estimate is an upper bound");
    assert_eq!(f.arrangements, 120, "the fewest a forger can be left: (9 - 4)!");
    assert_eq!(f.bump, 0);
    // The engine's filter agrees with the full check at the locktime found.
    let mut unsigned = tx.clone();
    unsigned.input[0].witness = bitcoin::Witness::new();
    assert!(Job::new(&l, &unsigned, AMOUNT).test(tx.lock_time.to_consensus_u32()));
}

#[test]
fn the_search_is_deterministic() {
    let l = lock64(2);
    let p = plan(vec![(p2wpkh(), AMOUNT - 2_000)]);
    assert_eq!(spend(&l, &p).tx, spend(&l, &p).tx);
}

fn refused(l: &lock::PinLock, tx: &Transaction, what: &str) {
    assert!(verify::consensus(tx, &l.script_pubkey(), AMOUNT).is_err(), "consensus accepted: {what}");
}

#[test]
fn tampering_is_refused() {
    let l = lock64(3);
    let f = spend(&l, &plan(vec![(p2wpkh(), AMOUNT - 2_000)]));
    let good = f.tx;
    verify::consensus(&good, &l.script_pubkey(), AMOUNT).unwrap();
    let items: Vec<Vec<u8>> = good.input[0].witness.iter().map(|x| x.to_vec()).collect();
    let with = |w: Vec<Vec<u8>>| {
        let mut t = good.clone();
        t.input[0].witness = bitcoin::Witness::from_slice(&w);
        t
    };
    // Every witness item but the script, one bit flipped.
    for i in 0..items.len() - 1 {
        let mut w = items.clone();
        let last = w[i].len().saturating_sub(1);
        if w[i].is_empty() {
            w[i].push(1);
        } else {
            w[i][last / 2] ^= 0x01;
        }
        refused(&l, &with(w), &format!("witness item {i} changed"));
    }
    // Groups exchanged: the openings of two unpinned positions swapped (items 1..=5 and 6..=10 are the last two).
    let mut w = items.clone();
    for k in 0..5 {
        w.swap(1 + k, 6 + k);
    }
    refused(&l, &with(w), "two positions exchanged");
    // An item dropped, an item added.
    let mut w = items.clone();
    w.remove(3);
    refused(&l, &with(w), "an item dropped");
    let mut w = items.clone();
    w.insert(0, vec![1]);
    refused(&l, &with(w), "an item added");
    // The transaction changed under the witness.
    let mut t = good.clone();
    t.output[0].value -= bitcoin::Amount::from_sat(1);
    refused(&l, &t, "one satoshi less");
    let mut t = good.clone();
    t.lock_time = bitcoin::absolute::LockTime::from_consensus(t.lock_time.to_consensus_u32() ^ 1);
    refused(&l, &t, "another locktime");
    let mut t = good.clone();
    t.input[0].sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
    refused(&l, &t, "made replaceable");
    let mut t = good.clone();
    t.output[0].script_pubkey = ScriptBuf::from_bytes([0x00, 0x14].into_iter().chain([0x43; 20]).collect());
    refused(&l, &t, "paid elsewhere");
    // The right witness against another vault's output.
    assert!(verify::consensus(&good, &lock64(4).script_pubkey(), AMOUNT).is_err());
    // And the funded amount is committed.
    assert!(verify::consensus(&good, &l.script_pubkey(), AMOUNT + 1).is_err());
}

#[test]
fn every_choice_the_signer_returns_is_valid() {
    // Many reports at the strictest position, each checked in full: any solution try_digests returns must make a
    // witness that consensus accepts.
    let l = lock64(5);
    let tx = txbuild::spend_tx(OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 0 }, &[(p2wpkh(), AMOUNT - 3_000)], 0);
    let job = Job::new(&l, &tx, AMOUNT);
    let mut eng = CpuEngine::new();
    use pqsb::search::Engine;
    eng.prepare(&job).unwrap();
    let reports = eng.run(0, 1 << 20).unwrap();
    assert!(reports.len() > 100);
    let mut solved = 0;
    for lt in reports {
        let mut t = tx.clone();
        t.lock_time = bitcoin::absolute::LockTime::from_consensus(lt);
        let dig = txbuild::digests(&t, &l.script, &l.codes, AMOUNT);
        if let Some(sol) = l.try_digests(&dig) {
            let (w, left) = l.witness(&dig, &sol).unwrap();
            assert!(left <= l.cutoff);
            t.input[0].witness = bitcoin::Witness::from_slice(&w);
            verify::all(&t, &l.script_pubkey(), AMOUNT).unwrap();
            solved += 1;
        }
    }
    assert!(solved >= 3, "{solved} spends in 2^20 tries at level 64");
}
