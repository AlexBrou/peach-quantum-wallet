//! The Receive page's dry run (src/dryrun.rs): a pasted transaction that pays a vault, and a spend of that whole coin,
//! searched on the CPU at level 64 and checked by Bitcoin Core's consensus library. No GPU, no network.

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::{absolute::LockTime, transaction::Version, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use pqsb::search::{self, cpu::CpuEngine, Progress};
use pqsb::{derive, dryrun, lock, verify};

fn lock64(index: u32) -> lock::PinLock {
    let m = derive::parse_mnemonic("legal winner thank year wave sausage worth useful legal winner thank yellow").unwrap();
    derive::Root::from_mnemonic(&m, "dry-run-tests").unwrap().lock(1, lock::level(64).unwrap(), index).unwrap()
}

fn p2wpkh(b: u8) -> ScriptBuf {
    ScriptBuf::from_bytes([0x00, 0x14].into_iter().chain([b; 20]).collect())
}

/// A transaction as another wallet would make it: one input, a payment to `spk` at output 1, change at 0.
fn funding(spk: &ScriptBuf, value: u64) -> Transaction {
    let mut w = Witness::new();
    w.push([0x30; 71]);
    w.push([0x02; 33]);
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([5; 32]), vout: 1 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: w,
        }],
        output: vec![
            TxOut { value: Amount::from_sat(1_234_567), script_pubkey: p2wpkh(0x11) },
            TxOut { value: Amount::from_sat(value), script_pubkey: spk.clone() },
        ],
    }
}

#[test]
fn a_dry_run_spends_the_pasted_coin() {
    let l = lock64(0);
    let spk = l.script_pubkey();
    let parent = funding(&spk, 300_000);
    // Pasted with line breaks and spaces, as it may come out of another tool.
    let hex = serialize_hex(&parent);
    let pasted = format!("  {}\n{} \n", &hex[..100], &hex[100..]);
    let f = dryrun::parse_funding(&pasted, &spk).unwrap();
    assert_eq!((f.vout, f.value, f.outputs_to_vault), (1, 300_000, 1));
    assert_eq!(f.outpoint(), OutPoint { txid: parent.compute_txid(), vout: 1 });

    let to = p2wpkh(0x22);
    let s = dryrun::plan(&l, &f, &to, 2.0).unwrap();
    assert_eq!(s.send + s.fee, 300_000, "the whole coin: payment and fee, no change");
    let found = search::search(&l, &s.plan, &mut CpuEngine::new(), &Progress::default()).unwrap();
    verify::all(&found.tx, &spk, f.value).unwrap();

    let tx = &found.tx;
    assert_eq!(tx.input.len(), 1);
    assert_eq!(tx.input[0].previous_output, f.outpoint(), "it spends the pasted transaction's output to the vault");
    assert_eq!(tx.output.len(), 1, "no change");
    assert_eq!(tx.output[0].script_pubkey, to);
    assert!(!tx.is_explicitly_rbf());
    assert!(tx.output[0].value.to_sat() >= s.plan.absorber_min);

    let (package, alone) = dryrun::node_commands(&parent, tx);
    assert_eq!(package, format!("bitcoin-cli testmempoolaccept '[\"{}\",\"{}\"]'", hex, serialize_hex(tx)));
    assert_eq!(alone, format!("bitcoin-cli testmempoolaccept '[\"{}\"]'", serialize_hex(tx)));
}

#[test]
fn what_a_dry_run_refuses() {
    let l = lock64(1);
    let spk = l.script_pubkey();
    assert!(dryrun::parse_funding("", &spk).is_err(), "nothing pasted");
    assert!(dryrun::parse_funding("zz", &spk).is_err(), "not hex");
    assert!(dryrun::parse_funding("0200000001", &spk).is_err(), "not a whole transaction");
    let mut bytes = hex::decode(serialize_hex(&funding(&spk, 300_000))).unwrap();
    bytes.push(0);
    assert!(dryrun::parse_funding(&hex::encode(bytes), &spk).is_err(), "bytes after the transaction");
    // A transaction that pays another vault.
    let other = funding(&lock64(2).script_pubkey(), 300_000);
    assert!(dryrun::parse_funding(&serialize_hex(&other), &spk).is_err(), "it does not pay this vault");

    let f = dryrun::parse_funding(&serialize_hex(&funding(&spk, 300_000)), &spk).unwrap();
    assert!(dryrun::plan(&l, &f, &spk, 2.0).is_err(), "paying the vault back to itself");
    assert!(dryrun::plan(&l, &f, &p2wpkh(0x22), 0.5).is_err(), "a fee rate below 1 sat/vB");
    // A coin too small to pay the fee and leave a payment above dust.
    let small = dryrun::parse_funding(&serialize_hex(&funding(&spk, 2_000)), &spk).unwrap();
    assert!(dryrun::plan(&l, &small, &p2wpkh(0x22), 2.0).is_err(), "a coin below the spend's fee");
}

#[test]
fn two_payments_to_the_vault_take_the_first() {
    let l = lock64(3);
    let spk = l.script_pubkey();
    let mut t = funding(&spk, 300_000);
    t.output.push(TxOut { value: Amount::from_sat(50_000), script_pubkey: spk.clone() });
    let f = dryrun::parse_funding(&serialize_hex(&t), &spk).unwrap();
    assert_eq!((f.vout, f.value, f.outputs_to_vault), (1, 300_000, 2));
}
