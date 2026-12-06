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
