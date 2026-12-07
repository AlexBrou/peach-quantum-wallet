//! Against a running nigiri (`nigiri start`): receive, pay with change, sweep the change, restore from the seed, over
//! Electrum and over Esplora; every spend relayed by Bitcoin Core and mined.
//!     cargo test --release --test regtest -- --ignored --test-threads=1
//! PQSB_ELECTRUM, PQSB_ESPLORA and PQSB_FAUCET override tcp://localhost:50000, http://localhost:3000 and
//! http://localhost:3000.

use bitcoin::{Address, Network};
use pqsb::chain::{self, Chain, Kind};
use pqsb::search::{self, Progress};
use pqsb::{derive, verify, wallet::Wallet};
use std::str::FromStr;
use std::time::Duration;

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or(d.into())
}

fn faucet(addr: &str, btc: f64) {
    chain::nigiri_faucet(&env("PQSB_FAUCET", "http://localhost:3000"), addr, btc).unwrap();
}

fn to() -> Address {
    Address::from_str("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080").unwrap().require_network(Network::Regtest).unwrap()
}

/// Mine a block (the faucet mines after it pays) and wait for the indexer.
fn mine(c: &dyn Chain) {
    let tip = c.tip().unwrap();
    faucet(&to().to_string(), 0.0001);
    for _ in 0..60 {
        if c.tip().unwrap() > tip {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("no block");
}

/// Sync until `ok` holds: the indexer may lag the node by seconds.
fn sync_until(w: &mut Wallet, c: &dyn Chain, ok: impl Fn(&Wallet) -> bool) {
    for _ in 0..60 {
        w.sync(c, &|_| {}).unwrap();
        if ok(w) {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("the wallet did not reach the expected state");
}

fn round_trip(kind: Kind, url: &str, bits: u32) {
    let c = chain::connect(kind, url).unwrap();
    let words = derive::new_mnemonic(12).unwrap().to_string();
    let m = derive::parse_mnemonic(&words).unwrap();
    let mut w = Wallet::new(Network::Regtest, derive::Root::from_mnemonic(&m, "pw").unwrap());
    w.sync(c.as_ref(), &|_| {}).unwrap();
    let id = w.fresh(bits).unwrap();
    faucet(&w.vault(id).address.to_string(), 0.01);
    sync_until(&mut w, c.as_ref(), |w| w.vault(id).utxos.iter().any(|u| u.height.is_some()));
    let u = w.vault(id).utxos[0].clone();
    let mut engine = search::best_engine(false);

    // Pay with change.
    let d = w.draft(id, u.outpoint, &to(), Some(300_000), 2.0, false, true).unwrap();
    let f = search::search(&w.vault(id).lock, &d.plan, engine.as_mut(), &Progress::default()).unwrap();
    verify::all(&f.tx, &w.vault(id).spk, u.value).unwrap();
    c.broadcast(&f.tx).expect("Bitcoin Core relays the spend");
    w.mark_broadcast(id);
    assert!(w.draft(id, u.outpoint, &to(), None, 2.0, false, false).is_err(), "no second spend of a vault");
    mine(c.as_ref());
    let cv = d.change_vault.unwrap();
    sync_until(&mut w, c.as_ref(), |w| w.vault(cv).utxos.iter().any(|u| u.height.is_some()));
    assert_eq!(w.vault(id).status(), "spent");
    assert_eq!(w.balance().0, d.change - f.bump);

    // A restore from the seed alone sees the same.
    let mut w2 = Wallet::new(Network::Regtest, derive::Root::from_mnemonic(&derive::parse_mnemonic(&words).unwrap(), "pw").unwrap());
    w2.sync(c.as_ref(), &|_| {}).unwrap();
    assert_eq!(w2.balance(), w.balance());
    assert_eq!(w2.vault(id).status(), "spent");
    let next = w2.fresh(bits).unwrap();
    assert!(next.index > cv.index, "a restore never hands out a used vault");

    // Sweep the change: no change output.
    let u2 = w.vault(cv).utxos[0].clone();
    let d2 = w.draft(cv, u2.outpoint, &to(), None, 1.0, false, true).unwrap();
    let f2 = search::search(&w.vault(cv).lock, &d2.plan, engine.as_mut(), &Progress::default()).unwrap();
    verify::all(&f2.tx, &w.vault(cv).spk, u2.value).unwrap();
    c.broadcast(&f2.tx).unwrap();
    mine(c.as_ref());
    sync_until(&mut w, c.as_ref(), |w| w.vault(cv).spent_from);
    assert_eq!(w.balance(), (0, 0));
}

#[test]
#[ignore = "needs nigiri and a GPU (seconds) or minutes of CPU"]
fn esplora_level_80() {
    round_trip(Kind::Esplora, &env("PQSB_ESPLORA", "http://localhost:3000"), 80);
}

#[test]
#[ignore = "needs nigiri and a GPU (seconds) or minutes of CPU"]
fn electrum_level_80() {
    round_trip(Kind::Electrum, &env("PQSB_ELECTRUM", "tcp://localhost:50000"), 80);
}

/// Bitcoin Core's JSON-RPC on nigiri (PQSB_RPC and PQSB_RPC_AUTH override the defaults).
fn rpc(method: &str, params: serde_json::Value) -> serde_json::Value {
    let (url, auth) = (env("PQSB_RPC", chain::NIGIRI_RPC), env("PQSB_RPC_AUTH", chain::NIGIRI_RPC_AUTH));
    chain::core_rpc(&url, &auth, method, params).unwrap()
}

/// testmempoolaccept on these raw transactions: whether each is allowed, with the node's reason when not.
fn accepted(txs: &[String]) -> Vec<(bool, String)> {
    rpc("testmempoolaccept", serde_json::json!([txs]))
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["allowed"].as_bool().unwrap_or(false), format!("{}{}", r["reject-reason"], r["package-error"])))
        .collect()
}

/// The Receive page's dry run, judged by Bitcoin Core itself: another wallet (the node's) signs a payment to a level-80
/// vault without broadcasting it; the dry run spends that coin; testmempoolaccept accepts the pair, and refuses the
/// spend changed by one satoshi. Then the payment is mined and the spend alone is accepted.
#[test]
#[ignore = "needs nigiri and a GPU (seconds) or minutes of CPU"]
fn dry_run_accepted_by_bitcoin_core() {
    use bitcoin::consensus::encode::serialize_hex;
    let m = derive::parse_mnemonic(&derive::new_mnemonic(12).unwrap().to_string()).unwrap();
    let lock = derive::Root::from_mnemonic(&m, "").unwrap().lock(1, pqsb::lock::level(80).unwrap(), 0).unwrap();
    let addr = Address::from_script(&lock.script_pubkey(), Network::Regtest).unwrap();

    // The payment to the vault, signed by the node's wallet and not broadcast.
    // (The Receive page's "Make one with nigiri" button.)
    let (url, auth) = (env("PQSB_RPC", chain::NIGIRI_RPC), env("PQSB_RPC_AUTH", chain::NIGIRI_RPC_AUTH));
    let funding_hex = chain::core_unbroadcast_payment(&url, &auth, &addr.to_string(), 0.01).unwrap();
    // Not broadcast: the node does not know it.
    let txid = bitcoin::consensus::encode::deserialize::<bitcoin::Transaction>(&hex::decode(&funding_hex).unwrap()).unwrap().compute_txid();
    assert!(chain::core_rpc(&url, &auth, "getmempoolentry", serde_json::json!([txid.to_string()])).is_err());

    let f = pqsb::dryrun::parse_funding(&funding_hex, &lock.script_pubkey()).unwrap();
    assert_eq!(f.value, 1_000_000);
    let s = pqsb::dryrun::plan(&lock, &f, &to().script_pubkey(), 2.0).unwrap();
    let mut engine = search::best_engine(false);
    let found = search::search(&lock, &s.plan, engine.as_mut(), &Progress::default()).unwrap();
    verify::all(&found.tx, &lock.script_pubkey(), f.value).unwrap();
    let spend_hex = serialize_hex(&found.tx);
    eprintln!("dry run: {} tries in {:.1} s on {}", found.tries, found.seconds, engine.name());

    // Both together, the funding not broadcast: allowed.
    let r = accepted(&[funding_hex.clone(), spend_hex.clone()]);
    assert!(r.iter().all(|(ok, _)| *ok), "the node refused the pair: {r:?}");
    // The node really checks the vault's script: one satoshi less under the same witness is refused.
    let mut less = found.tx.clone();
    less.output[0].value -= bitcoin::Amount::from_sat(1);
    let r = accepted(&[funding_hex.clone(), serialize_hex(&less)]);
    assert!(!r[1].0, "the node accepted a changed spend: {r:?}");
    // The spend alone, before its funding exists: refused (missing inputs).
    assert!(!accepted(std::slice::from_ref(&spend_hex))[0].0);

    // Once the payment is mined, the spend alone: allowed.
    rpc("sendrawtransaction", serde_json::json!([funding_hex]));
    rpc("generatetoaddress", serde_json::json!([1, to().to_string()]));
    let r = accepted(&[spend_hex]);
    assert!(r[0].0, "the node refused the spend: {r:?}");
}
