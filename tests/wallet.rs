//! The wallet's rules against an in-memory chain: scanning and the gap, fresh addresses never reused, the dust rule,
//! one coin a spend, vaults whose openings are public, no second broadcast, mainnet levels. No network.

use bitcoin::{
    absolute::LockTime, hashes::Hash, transaction::Version, Address, Amount, Network, OutPoint, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness,
};
use pqsb::chain::{Chain, HistoryItem};
use pqsb::wallet::{forgery_worth_btc, levels_for, spend_cost, Safety, VaultId, Wallet, GAP};
use pqsb::{derive, lock};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Mutex;

const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[derive(Default)]
struct Mock {
    txs: Mutex<Vec<(Transaction, Option<u32>)>>,
    n: Mutex<u8>,
}

impl Mock {
    fn add(&self, tx: Transaction, height: Option<u32>) -> Txid {
        let id = tx.compute_txid();
        self.txs.lock().unwrap().push((tx, height));
        id
    }

    /// A transaction from elsewhere paying `value` to `spk`.
    fn fund(&self, spk: &ScriptBuf, value: u64, height: Option<u32>) -> OutPoint {
        let mut n = self.n.lock().unwrap();
        *n += 1;
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([*n; 32]), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut { value: Amount::from_sat(value), script_pubkey: spk.clone() }],
        };
        drop(n);
        OutPoint { txid: self.add(tx, height), vout: 0 }
    }

    /// A transaction spending `op` to somewhere else (its witness does not matter here).
    fn spend(&self, op: OutPoint, height: Option<u32>) {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn { previous_output: op, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: Witness::new() }],
            output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey: elsewhere().script_pubkey() }],
        };
        self.add(tx, height);
    }
}

impl Chain for Mock {
    fn histories(&self, spks: &[ScriptBuf]) -> anyhow::Result<Vec<Vec<HistoryItem>>> {
        let txs = self.txs.lock().unwrap();
        let spk_of = |op: &OutPoint| {
            txs.iter().find(|(t, _)| t.compute_txid() == op.txid).map(|(t, _)| t.output[op.vout as usize].script_pubkey.clone())
        };
        Ok(spks
            .iter()
            .map(|spk| {
                txs.iter()
                    .filter(|(t, _)| {
                        t.output.iter().any(|o| &o.script_pubkey == spk)
                            || t.input.iter().any(|i| spk_of(&i.previous_output).as_ref() == Some(spk))
                    })
                    .map(|(t, h)| HistoryItem { txid: t.compute_txid(), height: *h })
                    .collect()
            })
            .collect())
    }
    fn get_tx(&self, txid: &Txid) -> anyhow::Result<Transaction> {
        let txs = self.txs.lock().unwrap();
        Ok(txs.iter().find(|(t, _)| t.compute_txid() == *txid).unwrap().0.clone())
    }
    fn broadcast(&self, tx: &Transaction) -> anyhow::Result<Txid> {
        Ok(self.add(tx.clone(), None))
    }
    fn fee_rate(&self, _: u16) -> anyhow::Result<Option<f64>> {
        Ok(Some(1.0))
    }
    fn tip(&self) -> anyhow::Result<u32> {
        Ok(200)
    }
}

fn elsewhere() -> Address {
    Address::from_str("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080").unwrap().require_network(Network::Regtest).unwrap()
}

fn wallet(network: Network) -> Wallet {
    Wallet::new(network, derive::Root::from_mnemonic(&derive::parse_mnemonic(WORDS).unwrap(), "").unwrap())
}

/// The scriptPubKey of a vault of this wallet, from a second copy (as a payer would have the address).
fn spk(network: Network, bits: u32, index: u32) -> ScriptBuf {
    let root = derive::Root::from_mnemonic(&derive::parse_mnemonic(WORDS).unwrap(), "").unwrap();
    root.lock(derive::coin_type(network), lock::level(bits).unwrap(), index).unwrap().script_pubkey()
}

fn id(bits: u32, index: u32) -> VaultId {
    VaultId { bits, index }
}

#[test]
fn fresh_addresses_are_never_reused() {
    let chain = Mock::default();
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.peek_fresh(80).unwrap(), id(80, 0));
    assert_eq!(w.peek_fresh(80).unwrap(), id(80, 0), "a peek hands nothing out");
    assert_eq!(w.fresh(80).unwrap(), id(80, 0));
    assert_eq!(w.fresh(80).unwrap(), id(80, 1), "a handed-out address is not given again, funded or not");
    // Someone pays vault 2 (say, a restored copy handed it out): it is used, so skipped.
    chain.fund(&spk(Network::Regtest, 80, 2), 50_000, Some(100));
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.fresh(80).unwrap(), id(80, 3));
    // Levels are separate chains.
    assert_eq!(w.fresh(88).unwrap(), id(88, 0));
}

#[test]
fn a_restore_finds_funds_within_the_gap_and_hands_out_past_them() {
    let chain = Mock::default();
    chain.fund(&spk(Network::Regtest, 80, 15), 10_000, Some(10));
    chain.fund(&spk(Network::Regtest, 80, 15 + GAP), 20_000, Some(11)); // within the gap of 15
    chain.fund(&spk(Network::Regtest, 87, 3), 30_000, Some(12));
    chain.fund(&spk(Network::Regtest, 88, 2 * GAP + 5), 40_000, Some(13)); // past the gap: not scanned
    chain.fund(&spk(Network::Regtest, 64, 0), 50_000, Some(14)); // an unsafe level: never scanned
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.balance(), (60_000, 0));
    assert_eq!(w.vault(id(80, 35)).balance(), 20_000);
    assert!(!w.vaults.contains_key(&id(88, 2 * GAP + 5)), "only GAP unused in a row are scanned");
    assert!(!w.vaults.keys().any(|v| v.bits < 80), "64 and 72 bits are not scanned");
    // Index 0 is still unused, so it is handed out first; a used vault never is.
    let a = w.fresh(80).unwrap();
    assert_eq!(a, id(80, 0));
    for _ in 0..40 {
        let f = w.fresh(80).unwrap();
        assert!(f.index != 15 && f.index != 35);
    }
    assert!(w.beyond_gap(id(80, 35 + GAP + 1)));
    assert!(!w.beyond_gap(id(80, 35 + GAP)));
}

#[test]
fn statuses_and_balances() {
    let chain = Mock::default();
    let op = chain.fund(&spk(Network::Regtest, 80, 0), 70_000, None);
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.vault(id(80, 0)).status(), "funded (unconfirmed)");
    assert_eq!(w.balance(), (0, 70_000));
    assert_eq!(w.spendable().len(), 1);
    chain.spend(op, Some(150));
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.vault(id(80, 0)).status(), "spent");
    assert!(w.vault(id(80, 0)).spent_from);
    assert_eq!(w.balance(), (0, 0));
    assert!(w.spendable().is_empty());
}

#[test]
fn the_dust_rule() {
    let chain = Mock::default();
    let value = 100_000u64;
    let op = chain.fund(&spk(Network::Regtest, 80, 0), value, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    let from = id(80, 0);
    let lock = w.vault(from).lock.clone();
    let fee_rate = 3.0;
    let fee2 = (lock.spend_vsize(&[22, 34]) as f64 * fee_rate).ceil() as u64;
    let cost = spend_cost(&lock, fee_rate);
    let room = pqsb::wallet::nonce_room(&lock);
    let to = elsewhere();
    // Change worth less than its own spend: refused, at every such amount near the edge.
    for change in [1, cost / 2, cost, cost + room - 1] {
        let e = w.draft(from, op, &to, Some(value - fee2 - change), fee_rate, false, false).err();
        assert!(e.is_some(), "change of {change} accepted, its spend costs {cost}");
        assert!(e.unwrap().to_string().contains("below what it costs to spend it"));
    }
    // Change just worth it: accepted, to a fresh vault of the same level.
    let d = w.draft(from, op, &to, Some(value - fee2 - (cost + room)), fee_rate, false, false).unwrap();
    assert_eq!(d.change, cost + room);
    assert_eq!(d.change_vault.unwrap().bits, 80);
    assert_eq!(d.plan.absorber_min, cost, "the fee nonce never takes the change below its spend cost");
    // No change at all: accepted, one output.
    let d = w.draft(from, op, &to, Some(value - fee2), fee_rate, false, false).unwrap();
    assert_eq!((d.change, d.plan.outputs.len()), (0, 1));
    // Everything: one output, the fee of one output.
    let d = w.draft(from, op, &to, None, fee_rate, false, false).unwrap();
    assert_eq!(d.plan.outputs.len(), 1);
    assert_eq!(d.amount + d.fee, value);
    // A payment below the network's dust limit, more than the coin, a fee rate below 1: refused.
    assert!(w.draft(from, op, &to, Some(100), fee_rate, false, false).is_err());
    assert!(w.draft(from, op, &to, Some(value), fee_rate, false, false).is_err());
    assert!(w.draft(from, op, &to, Some(10_000), 0.5, false, false).is_err());
}

#[test]
fn a_coin_worth_less_than_its_spend_cannot_be_sent() {
    let chain = Mock::default();
    let op = chain.fund(&spk(Network::Regtest, 80, 0), 1_500, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    assert!(w.draft(id(80, 0), op, &elsewhere(), None, 2.0, false, false).is_err());
}

#[test]
fn a_preview_hands_out_no_change_vault_and_a_search_does() {
    let chain = Mock::default();
    let op = chain.fund(&spk(Network::Regtest, 80, 0), 500_000, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    let to = elsewhere();
    let a = w.draft(id(80, 0), op, &to, Some(100_000), 1.0, false, false).unwrap().change_vault.unwrap();
    let b = w.draft(id(80, 0), op, &to, Some(100_000), 1.0, false, false).unwrap().change_vault.unwrap();
    assert_eq!(a, b);
    let c = w.draft(id(80, 0), op, &to, Some(100_000), 1.0, false, true).unwrap().change_vault.unwrap();
    assert_eq!(c, a);
    let d = w.draft(id(80, 0), op, &to, Some(100_000), 1.0, false, true).unwrap().change_vault.unwrap();
    assert_ne!(d, c, "a reserved change vault is never given again");
    assert_ne!(w.fresh(80).unwrap(), c);
}

#[test]
fn a_vault_whose_openings_are_public_needs_an_override() {
    let chain = Mock::default();
    let s = spk(Network::Regtest, 80, 0);
    let first = chain.fund(&s, 60_000, Some(100));
    let second = chain.fund(&s, 80_000, Some(101)); // the address was paid twice
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.vault(id(80, 0)).utxos.len(), 2);
    chain.spend(first, Some(102));
    w.sync(&chain, &|_| {}).unwrap();
    let v = w.vault(id(80, 0));
    assert_eq!(v.status(), "openings public, funds left");
    assert_eq!(v.balance(), 80_000);
    let e = w.draft(id(80, 0), second, &elsewhere(), None, 1.0, false, false).err().unwrap();
    assert!(e.to_string().contains("openings are already public"));
    let d = w.draft(id(80, 0), second, &elsewhere(), None, 1.0, true, false).unwrap();
    assert!(d.warnings.iter().any(|x| x.contains("reduced security")));
}

#[test]
fn never_a_second_broadcast_or_a_payment_to_itself() {
    let chain = Mock::default();
    let op = chain.fund(&spk(Network::Regtest, 80, 0), 60_000, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    let own = w.vault(id(80, 0)).address.clone();
    assert!(w.draft(id(80, 0), op, &own, None, 1.0, false, false).is_err(), "paying a vault to itself reuses it");
    w.mark_broadcast(id(80, 0));
    let e = w.draft(id(80, 0), op, &elsewhere(), None, 1.0, false, false).err().unwrap();
    assert!(e.to_string().contains("already broadcast"));
}

#[test]
fn one_coin_a_spend() {
    let chain = Mock::default();
    let a = chain.fund(&spk(Network::Regtest, 80, 0), 60_000, Some(100));
    chain.fund(&spk(Network::Regtest, 80, 1), 60_000, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.balance().0, 120_000);
    // 100,000 is less than the balance but more than any one coin.
    assert!(w.draft(id(80, 0), a, &elsewhere(), Some(100_000), 1.0, false, false).is_err());
    let d = w.draft(id(80, 0), a, &elsewhere(), Some(30_000), 1.0, false, false).unwrap();
    assert_eq!(d.plan.outpoint, a);
    // A coin of another vault is not this vault's.
    let other = w.vault(id(80, 1)).utxos[0].outpoint;
    assert!(w.draft(id(80, 0), other, &elsewhere(), None, 1.0, false, false).is_err());
}

#[test]
fn only_80_bits_and_more_are_offered() {
    for net in [Network::Bitcoin, Network::Regtest] {
        let bits: Vec<u32> = levels_for(net).iter().map(|l| l.bits).collect();
        assert_eq!(bits, vec![80, 87, 88, 95]);
        let mut w = wallet(net);
        assert!(w.fresh(64).is_err() && w.fresh(72).is_err());
    }
    let mut w = wallet(Network::Bitcoin);
    let f = w.fresh(80).unwrap();
    assert!(w.vault(f).address.to_string().starts_with("bc1q"));
    // A regtest address is refused on mainnet before any draft.
    assert!(Address::from_str("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080").unwrap().require_network(Network::Bitcoin).is_err());
}

#[test]
fn rescanning_is_stable() {
    let chain = Mock::default();
    chain.fund(&spk(Network::Regtest, 87, 0), 99_000, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    let before: HashMap<VaultId, u64> = w.vaults.values().map(|v| (v.id, v.balance())).collect();
    w.sync(&chain, &|_| {}).unwrap();
    let after: HashMap<VaultId, u64> = w.vaults.values().map(|v| (v.id, v.balance())).collect();
    assert_eq!(before, after);
    assert_eq!(w.balance(), (99_000, 0));
}

#[test]
fn the_history_shows_each_transaction_from_the_vaults() {
    let chain = Mock::default();
    let a = chain.fund(&spk(Network::Regtest, 80, 0), 60_000, Some(100));
    chain.fund(&spk(Network::Regtest, 88, 0), 70_000, None);
    chain.spend(a, Some(105));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    let h = w.history();
    assert_eq!(h.len(), 3);
    // the unconfirmed first, then the newest
    assert_eq!(h.iter().map(|e| e.height).collect::<Vec<_>>(), vec![None, Some(105), Some(100)]);
    assert_eq!((h[0].received, h[0].spent, h[0].net()), (70_000, 0, 70_000));
    assert_eq!(h[0].vaults, vec![id(88, 0)]);
    assert_eq!(h[0].fee, None, "a payment from elsewhere: its input's value is unknown");
    assert_eq!((h[1].received, h[1].spent, h[1].net()), (0, 60_000, -60_000));
    assert_eq!(h[1].fee, Some(59_000));
    assert_eq!(h[1].external, vec![(elsewhere().script_pubkey(), 1_000)]);
    assert_eq!(h[1].vaults, vec![id(80, 0)]);
    assert_eq!(h[2].txid, a.txid);
}

#[test]
fn safety_ratings_and_the_forgery_estimate() {
    assert_eq!(Safety::of(64), Safety::Unsafe);
    assert_eq!(Safety::of(72), Safety::Unsafe);
    assert_eq!(Safety::of(80), Safety::Minimum);
    assert_eq!(Safety::of(87), Safety::Recommended);
    assert_eq!(Safety::of(88), Safety::Recommended);
    assert_eq!(Safety::of(95), Safety::Overcautious);
    for lv in lock::LEVELS {
        assert_ne!(Safety::of(lv.bits).label(), "");
    }
    // the paper's figure: about 3,300 BTC at 88 bits (bound 2^-88.09)
    let w = forgery_worth_btc((-88.09f64).exp2());
    assert!((3_200.0..3_400.0).contains(&w), "{w}");
    assert!(forgery_worth_btc((-64.09f64).exp2()) < 0.001);
    assert!(levels_for(Network::Bitcoin).iter().all(|l| Safety::of(l.bits) != Safety::Unsafe));
}

#[test]
fn a_vault_with_history_is_never_handed_out_again() {
    let chain = Mock::default();
    chain.fund(&spk(Network::Regtest, 80, 0), 60_000, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    assert!(w.hand_out(id(80, 0)).is_err(), "funded: no second payment");
    w.hand_out(id(80, 3)).unwrap();
    assert!(w.vault(id(80, 3)).revealed);
    assert_ne!(w.fresh(80).unwrap(), id(80, 3), "a vault handed out from the list is not handed out again");
    assert!(w.hand_out(id(64, 0)).is_err(), "no 64-bit vault is offered");
    assert!(w.hand_out(id(72, 0)).is_err(), "no 72-bit vault is offered");
}

#[test]
fn a_larger_gap_limit_finds_vaults_further_out() {
    let chain = Mock::default();
    chain.fund(&spk(Network::Regtest, 80, 30), 50_000, Some(10)); // 30 unused before it: past the default gap
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.balance(), (0, 0), "the default gap of {GAP} stops before index 30");
    assert!(w.set_gap(0).is_err() && w.set_gap(pqsb::wallet::MAX_GAP + 1).is_err());
    w.set_gap(31).unwrap();
    w.sync(&chain, &|_| {}).unwrap();
    assert_eq!(w.balance(), (50_000, 0));
    assert!(!w.beyond_gap(id(80, 30 + 31)), "the warning follows the setting");
    assert!(w.beyond_gap(id(80, 30 + 32)));
}

#[test]
fn moving_to_an_own_vault_never_takes_it_as_change() {
    let chain = Mock::default();
    let value = 1_000_000u64;
    let op = chain.fund(&spk(Network::Regtest, 80, 0), value, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    let from = id(80, 0);
    // The next fresh vault of the same level is 80/1: exactly what change would take.
    assert_eq!(w.peek_fresh(80).unwrap(), id(80, 1));
    let to = Address::from_script(&spk(Network::Regtest, 80, 1), Network::Regtest).unwrap();
    for reserve in [false, true] {
        let d = w.draft(from, op, &to, Some(200_000), 2.0, false, reserve).unwrap();
        let cv = d.change_vault.unwrap();
        assert_ne!(cv, id(80, 1), "the destination is never the change (reserve = {reserve})");
        assert_eq!(cv.bits, 80, "change stays at the level spent from");
        assert_ne!(w.vault(cv).spk, d.to);
        assert!(d.plan.outputs[0].0 != d.plan.outputs[1].0, "two outputs, two addresses");
        assert!(d.warnings.iter().any(|x| x.contains("80 bits / 1")));
    }
    // Reserved: the destination is handed out too, so Receive never offers it again.
    assert!(w.vault(id(80, 1)).revealed);
    let next = w.fresh(80).unwrap();
    assert!(next != id(80, 1) && next != id(80, 2), "neither destination nor change is handed out again");
    // Sending everything to an own vault also hands it out.
    let to3 = Address::from_script(&spk(Network::Regtest, 80, 4), Network::Regtest).unwrap();
    w.draft(from, op, &to3, None, 2.0, false, true).unwrap();
    assert!(w.vault(id(80, 4)).revealed);
}

#[test]
fn an_own_vault_with_history_is_never_paid_again() {
    let chain = Mock::default();
    let op = chain.fund(&spk(Network::Regtest, 80, 0), 1_000_000, Some(100));
    chain.fund(&spk(Network::Regtest, 87, 0), 50_000, Some(100));
    let mut w = wallet(Network::Regtest);
    w.sync(&chain, &|_| {}).unwrap();
    let used = Address::from_script(&spk(Network::Regtest, 87, 0), Network::Regtest).unwrap();
    let e = w.draft(id(80, 0), op, &used, Some(200_000), 2.0, false, false).err().unwrap().to_string();
    assert!(e.contains("reuse"), "{e}");
    assert!(w.draft(id(80, 0), op, &used, None, 2.0, false, false).is_err());
}
