//! The wallet: vaults derived from the seed, found on chain by scanning, and spends planned under the wallet's
//! rules.
//!
//! * A vault is one lock, one address: m/8780'/coin'/level'/index'. Each level has its own chain of indexes, scanned
//!   until `gap` unused ones in a row (GAP by default; a setting).
//! * No address reuse: a receive or change address is always one that has no history and that this session has not
//!   handed out. A vault whose script has been spent from once has shown its openings and is never offered again.
//! * One vault UTXO per transaction: the search is over input 0's digests, so a spend has one PQSB input.
//! * No RBF: every input's sequence number is final (0xffffffff).
//! * Dust: change below what it would cost to spend it later (a whole PQSB spend at today's fee rate) is refused.

use crate::chain::Chain;
use crate::derive::{coin_type, Root};
use crate::lock::{level, Level, PinLock, LEVELS};
use crate::search::Plan;
use bitcoin::{Address, Network, OutPoint, ScriptBuf, Transaction, Txid};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

/// The default gap limit: unused vaults in a row a scan looks past the last used one.
pub const GAP: u32 = 20;
/// The largest gap limit allowed: each step scans every level, so a larger one only makes syncs slower.
pub const MAX_GAP: u32 = 1000;
/// The length of a P2WSH scriptPubKey: the change output and the worst case of a future spend's output.
const P2WSH_SPK: usize = 34;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultId {
    pub bits: u32,
    pub index: u32,
}

#[derive(Clone, Debug)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub value: u64,
    pub height: Option<u32>,
}

pub struct Vault {
    pub id: VaultId,
    pub lock: Arc<PinLock>,
    pub address: Address,
    pub spk: ScriptBuf,
    pub history: Vec<crate::chain::HistoryItem>,
    pub utxos: Vec<Utxo>,
    /// Some transaction spends an output of this script: its openings are public.
    pub spent_from: bool,
    /// Handed out in this session (receive or change), funded or not.
    pub revealed: bool,
}

impl Vault {
    pub fn used(&self) -> bool {
        !self.history.is_empty()
    }
    pub fn balance(&self) -> u64 {
        self.utxos.iter().map(|u| u.value).sum()
    }
    pub fn status(&self) -> &'static str {
        if self.spent_from && !self.utxos.is_empty() {
            "openings public, funds left"
        } else if self.spent_from {
            "spent"
        } else if !self.utxos.is_empty() {
            if self.utxos.iter().all(|u| u.height.is_some()) {
                "funded"
            } else {
                "funded (unconfirmed)"
            }
        } else if self.used() {
            "used"
        } else if self.revealed {
            "handed out"
        } else {
            "unused"
        }
    }
}

pub struct Wallet {
    pub network: Network,
    root: Root,
    pub vaults: BTreeMap<VaultId, Vault>,
    txs: HashMap<Txid, Transaction>,
    pub tip: u32,
    /// The gap limit of scans (GAP unless set).
    pub gap: u32,
    /// Vaults whose spend this session broadcast: never search or broadcast a second, different spend.
    pub broadcast_from: HashSet<VaultId>,
}

/// The levels the wallet offers, scans and spends: 80 bits and more, on every network. 64 and 72 bits stay in
/// `lock::LEVELS` (the reference's table, and its test vectors) but are unsafe ([`Safety::Unsafe`]): never offered.
pub fn levels_for(_network: Network) -> Vec<Level> {
    LEVELS.iter().copied().filter(|l| Safety::of(l.bits) != Safety::Unsafe).collect()
}

/// How a level stands against a forger who sees the spend in flight and has a quantum computer to break its ordinary
/// key. The PQSB paper ("Interpreting the security level") prices a forgery by the mining it displaces; see
/// [`forgery_worth_btc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Safety {
    /// A forgery costs less than a block's reward (64 bits: about 0.0002 BTC of mining). Never offered.
    Unsafe,
    /// About 13 BTC of mining at 80 bits: small amounts.
    Minimum,
    /// About 1,600 BTC (87 bits) to 3,300 BTC (88 bits) of mining, at a signing time of minutes to an hour on a GPU.
    Recommended,
    /// Hundreds of thousands of BTC, at days of signing on a GPU.
    Overcautious,
}

impl Safety {
    pub fn of(bits: u32) -> Safety {
        match bits {
            0..=79 => Safety::Unsafe,
            80..=86 => Safety::Minimum,
            87..=88 => Safety::Recommended,
            _ => Safety::Overcautious,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Safety::Unsafe => "unsafe: tests only",
            Safety::Minimum => "minimum: small amounts",
            Safety::Recommended => "recommended",
            Safety::Overcautious => "overcautious: days to sign",
        }
    }
}

/// Header hashes a block takes, log2, at the difficulty the PQSB paper uses (2^79.04), and the block subsidy.
pub const BLOCK_HASHES_LOG2: f64 = 79.04;
pub const SUBSIDY_BTC: f64 = 3.125;

/// The paper's estimate of what an expected forgery costs, in BTC of block subsidy given up: a forgery try costs as
/// much as two mining hashes, and a forger needs 1/bound tries. A vault holding more than this is worth attacking (once
/// its ordinary key falls to a quantum computer). An estimate of scale, not a proof; it moves with the difficulty.
pub fn forgery_worth_btc(bound: f64) -> f64 {
    SUBSIDY_BTC * (1.0 - bound.log2() - BLOCK_HASHES_LOG2).exp2()
}

/// One transaction of the wallet's history, seen from its vaults.
#[derive(Clone, Debug)]
pub struct TxEntry {
    pub txid: Txid,
    pub height: Option<u32>,
    /// Paid to the wallet's vaults.
    pub received: u64,
    /// Taken from the wallet's vaults (its inputs that spend them).
    pub spent: u64,
    /// When every input's value is known.
    pub fee: Option<u64>,
    /// The vaults it pays or spends.
    pub vaults: Vec<VaultId>,
    /// Its outputs to scripts outside the wallet.
    pub external: Vec<(ScriptBuf, u64)>,
}

impl TxEntry {
    pub fn net(&self) -> i64 {
        self.received as i64 - self.spent as i64
    }
}

impl Wallet {
    /// Every transaction that touches a vault, the unconfirmed first, then the newest.
    pub fn history(&self) -> Vec<TxEntry> {
        let ours: HashMap<&ScriptBuf, VaultId> = self.vaults.values().map(|v| (&v.spk, v.id)).collect();
        let heights: HashMap<Txid, Option<u32>> =
            self.vaults.values().flat_map(|v| v.history.iter().map(|h| (h.txid, h.height))).collect();
        let mut out: Vec<TxEntry> = heights
            .iter()
            .filter_map(|(txid, height)| {
                let tx = self.txs.get(txid)?;
                let mut e = TxEntry {
                    txid: *txid,
                    height: *height,
                    received: 0,
                    spent: 0,
                    fee: None,
                    vaults: vec![],
                    external: vec![],
                };
                let mut known_in = Some(0u64);
                for i in &tx.input {
                    let prev = self.txs.get(&i.previous_output.txid).and_then(|p| p.output.get(i.previous_output.vout as usize));
                    match prev {
                        Some(o) => {
                            known_in = known_in.map(|k| k + o.value.to_sat());
                            if let Some(id) = ours.get(&o.script_pubkey) {
                                e.spent += o.value.to_sat();
                                e.vaults.push(*id);
                            }
                        }
                        None => known_in = None,
                    }
                }
                for o in &tx.output {
                    match ours.get(&o.script_pubkey) {
                        Some(id) => {
                            e.received += o.value.to_sat();
                            e.vaults.push(*id);
                        }
                        None => e.external.push((o.script_pubkey.clone(), o.value.to_sat())),
                    }
                }
                let out_sum: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
                e.fee = known_in.and_then(|k| k.checked_sub(out_sum));
                e.vaults.sort();
                e.vaults.dedup();
                Some(e)
            })
            .collect();
        out.sort_by_key(|e| (std::cmp::Reverse(e.height.unwrap_or(u32::MAX)), e.txid));
        out
    }

    pub fn new(network: Network, root: Root) -> Self {
        Wallet { network, root, vaults: BTreeMap::new(), txs: HashMap::new(), tip: 0, gap: GAP, broadcast_from: HashSet::new() }
    }

    fn derive(&self, id: VaultId) -> anyhow::Result<Vault> {
        let lock = self.root.lock(coin_type(self.network), level(id.bits).unwrap(), id.index)?;
        let spk = lock.script_pubkey();
        let address = lock.address(self.network);
        Ok(Vault {
            id,
            lock: Arc::new(lock),
            address,
            spk,
            history: vec![],
            utxos: vec![],
            spent_from: false,
            revealed: false,
        })
    }

    fn ensure(&mut self, ids: &[VaultId]) -> anyhow::Result<()> {
        let missing: Vec<VaultId> = ids.iter().copied().filter(|id| !self.vaults.contains_key(id)).collect();
        let made: Vec<anyhow::Result<Vault>> = missing.par_iter().map(|&id| self.derive(id)).collect();
        for v in made {
            let v = v?;
            self.vaults.insert(v.id, v);
        }
        Ok(())
    }

    /// Scan every level of the network until GAP unused vaults in a row past the last used or handed-out one, and
    /// recompute every vault's history, UTXOs and state.
    pub fn sync(&mut self, chain: &dyn Chain, log: &dyn Fn(String)) -> anyhow::Result<()> {
        self.tip = chain.tip()?;
        let gap = self.gap;
        for lv in levels_for(self.network) {
            let mut next = 0u32;
            let mut last_active: i64 = -1;
            loop {
                let ids: Vec<VaultId> = (next..next + gap).map(|index| VaultId { bits: lv.bits, index }).collect();
                log(format!("level {}: vaults {} to {}", lv.bits, next, next + gap - 1));
                self.ensure(&ids)?;
                let spks: Vec<ScriptBuf> = ids.iter().map(|id| self.vaults[id].spk.clone()).collect();
                let hist = chain.histories(&spks)?;
                for (id, h) in ids.iter().zip(hist) {
                    let v = self.vaults.get_mut(id).unwrap();
                    v.history = h;
                    if v.used() || v.revealed {
                        last_active = last_active.max(id.index as i64);
                    }
                }
                next += gap;
                if (next as i64) - 1 - last_active >= gap as i64 {
                    break;
                }
            }
        }
        // The transactions of every history, then the UTXOs and spends of each vault.
        let need: Vec<Txid> = self
            .vaults
            .values()
            .flat_map(|v| v.history.iter().map(|h| h.txid))
            .filter(|t| !self.txs.contains_key(t))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for t in need {
            log(format!("fetching {t}"));
            let tx = chain.get_tx(&t)?;
            self.txs.insert(t, tx);
        }
        let heights: HashMap<Txid, Option<u32>> =
            self.vaults.values().flat_map(|v| v.history.iter().map(|h| (h.txid, h.height))).collect();
        let mut spent: HashSet<OutPoint> = HashSet::new();
        for v in self.vaults.values() {
            for h in &v.history {
                for i in &self.txs[&h.txid].input {
                    spent.insert(i.previous_output);
                }
            }
        }
        for v in self.vaults.values_mut() {
            v.utxos.clear();
            v.spent_from = false;
            for h in &v.history {
                let tx = &self.txs[&h.txid];
                let txid = tx.compute_txid();
                for (n, o) in tx.output.iter().enumerate() {
                    if o.script_pubkey == v.spk {
                        let op = OutPoint { txid, vout: n as u32 };
                        if spent.contains(&op) {
                            v.spent_from = true;
                        } else {
                            v.utxos.push(Utxo { outpoint: op, value: o.value.to_sat(), height: heights[&txid] });
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn balance(&self) -> (u64, u64) {
        let mut conf = 0;
        let mut unconf = 0;
        for v in self.vaults.values() {
            for u in &v.utxos {
                if u.height.is_some() {
                    conf += u.value
                } else {
                    unconf += u.value
                }
            }
        }
        (conf, unconf)
    }

    /// The next fresh vault of a level: no history, not handed out. Marks it handed out.
    pub fn fresh(&mut self, bits: u32) -> anyhow::Result<VaultId> {
        self.next_fresh(bits, &[], true)
    }

    /// The first vault of a level that is neither used nor handed out, and whose address is none of
    /// `avoid`; with `reserve` it is marked handed out so it is never given again.
    fn next_fresh(&mut self, bits: u32, avoid: &[&ScriptBuf], reserve: bool) -> anyhow::Result<VaultId> {
        anyhow::ensure!(levels_for(self.network).iter().any(|l| l.bits == bits), "level {bits} is not offered here");
        let mut index = 0u32;
        loop {
            let id = VaultId { bits, index };
            self.ensure(&[id])?;
            let v = &self.vaults[&id];
            if !v.used() && !v.revealed && !avoid.contains(&&v.spk) {
                if reserve {
                    self.vaults.get_mut(&id).unwrap().revealed = true;
                }
                return Ok(id);
            }
            index += 1;
        }
    }

    /// Set the gap limit of the next scans: 1 to MAX_GAP.
    pub fn set_gap(&mut self, gap: u32) -> anyhow::Result<()> {
        anyhow::ensure!((1..=MAX_GAP).contains(&gap), "the gap limit must be between 1 and {MAX_GAP}");
        self.gap = gap;
        Ok(())
    }

    /// Hand out this vault's address to receive: only one that has never received or spent. Marks it handed out.
    pub fn hand_out(&mut self, id: VaultId) -> anyhow::Result<()> {
        anyhow::ensure!(levels_for(self.network).iter().any(|l| l.bits == id.bits), "level {} is not offered here", id.bits);
        self.ensure(&[id])?;
        let v = self.vaults.get_mut(&id).unwrap();
        anyhow::ensure!(!v.used(), "vault {} bits / {} already has a transaction: never receive to it again", id.bits, id.index);
        v.revealed = true;
        Ok(())
    }

    /// The vault `fresh` would hand out next, without handing it out.
    pub fn peek_fresh(&mut self, bits: u32) -> anyhow::Result<VaultId> {
        self.next_fresh(bits, &[], false)
    }

    /// Whether a fresh vault lies past the gap a restore scans: its funds would be found only after earlier
    /// vaults are used.
    pub fn beyond_gap(&self, id: VaultId) -> bool {
        let last_used =
            self.vaults.values().filter(|v| v.id.bits == id.bits && v.used()).map(|v| v.id.index as i64).max().unwrap_or(-1);
        id.index as i64 > last_used + self.gap as i64
    }

    pub fn spendable(&self) -> Vec<(VaultId, Utxo)> {
        let mut out: Vec<(VaultId, Utxo)> = self
            .vaults
            .values()
            .flat_map(|v| v.utxos.iter().map(move |u| (v.id, u.clone())))
            .collect();
        out.sort_by_key(|(_, u)| std::cmp::Reverse(u.value));
        out
    }

    /// Every step of a vault's derivation, checked against the vault's lock.
    pub fn trace(&self, id: VaultId) -> anyhow::Result<crate::derive::Trace> {
        let (lock, t) = self.root.lock_traced(coin_type(self.network), level(id.bits).unwrap(), id.index)?;
        anyhow::ensure!(
            self.vaults.get(&id).is_none_or(|v| v.lock.script == lock.script),
            "the traced derivation differs from the vault's lock"
        );
        Ok(t)
    }

    pub fn vault(&self, id: VaultId) -> &Vault {
        &self.vaults[&id]
    }

    pub fn mark_broadcast(&mut self, id: VaultId) {
        self.broadcast_from.insert(id);
    }
}

/// A spend the user asked for, checked under the wallet's rules.
pub struct Draft {
    pub from: VaultId,
    pub utxo: Utxo,
    pub to: ScriptBuf,
    pub amount: u64,
    pub fee: u64,
    pub vsize: u64,
    pub change: u64,
    pub change_vault: Option<VaultId>,
    /// What spending the change later would cost at this fee rate.
    pub change_spend_cost: u64,
    /// The most extra fee the search's outer nonce may take, one satoshi per 2^32 tries.
    pub nonce_room: u64,
    pub plan: Plan,
    pub warnings: Vec<String>,
}

/// The fee the outer nonce may need: ten times the expected number of 2^32-locktime rounds, plus 20.
pub fn nonce_room(lock: &PinLock) -> u64 {
    (lock.owner_tries() / 4_294_967_296.0 * 10.0).ceil() as u64 + 20
}

/// 1234567 -> "1,234,567".
pub fn fmt_sats(v: u64) -> String {
    let s = v.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub fn spend_cost(lock: &PinLock, fee_rate: f64) -> u64 {
    (lock.spend_vsize(&[P2WSH_SPK]) as f64 * fee_rate).ceil() as u64
}

/// Everything of one coin to one output, no change: what is sent, the fee, the size, and the search's plan.
pub struct Sweep {
    pub send: u64,
    pub fee: u64,
    pub vsize: u64,
    pub nonce_room: u64,
    pub plan: Plan,
}

/// Plan a spend of the whole coin `outpoint` of `value` sats, locked by `lock`, to `to_spk`. The payment must stay
/// above dust after the fee and the search's nonce room.
pub fn sweep(lock: &PinLock, outpoint: OutPoint, value: u64, to_spk: &ScriptBuf, fee_rate: f64) -> anyhow::Result<Sweep> {
    anyhow::ensure!(fee_rate >= 1.0, "the fee rate must be at least 1 sat/vB");
    anyhow::ensure!(*to_spk != lock.script_pubkey(), "paying the vault back to itself would reuse its address");
    let room = nonce_room(lock);
    let dust_to = to_spk.minimal_non_dust().to_sat();
    let vsize = lock.spend_vsize(&[to_spk.len()]);
    let fee = (vsize as f64 * fee_rate).ceil() as u64;
    let send = value.checked_sub(fee).filter(|s| *s >= dust_to + room).ok_or_else(|| {
        anyhow::anyhow!("this coin of {} sats cannot pay the fee of {fee} sats and a payment above dust", fmt_sats(value))
    })?;
    let plan = Plan { outpoint, amount: value, outputs: vec![(to_spk.clone(), send)], absorber: 0, absorber_min: send - room };
    Ok(Sweep { send, fee, vsize, nonce_room: room, plan })
}

impl Wallet {
    /// Check a spend and plan its search. `amount` None: send everything, no change. `override_reuse`: spend from a
    /// vault whose openings are already public (reduced security). `reserve`: hand out the change vault (for a
    /// spend about to be searched); false only previews it.
    #[allow(clippy::too_many_arguments)]
    pub fn draft(
        &mut self,
        from: VaultId,
        outpoint: OutPoint,
        to: &Address,
        amount: Option<u64>,
        fee_rate: f64,
        override_reuse: bool,
        reserve: bool,
    ) -> anyhow::Result<Draft> {
        anyhow::ensure!(fee_rate >= 1.0, "the fee rate must be at least 1 sat/vB");
        let to_spk = to.script_pubkey();
        anyhow::ensure!(!self.broadcast_from.contains(&from), "a spend of this vault was already broadcast this session");
        let v = self.vault(from);
        let utxo = v.utxos.iter().find(|u| u.outpoint == outpoint).cloned().ok_or_else(|| anyhow::anyhow!("no such coin"))?;
        anyhow::ensure!(
            !v.spent_from || override_reuse,
            "this vault's openings are already public (it was spent from before): a second spend would show more of \
             them and lower its security. Tick the override only if you accept that."
        );
        let mut warnings = vec![];
        if v.spent_from {
            warnings.push("spending from a vault whose openings are public: reduced security".into());
        }
        if to_spk == v.spk {
            anyhow::bail!("paying the vault back to itself would reuse its address");
        }
        let lock = v.lock.clone();
        // Paying one of this wallet's own vaults (moving between vaults) is fine once: that vault must
        // never have been used, and it is then never handed out again nor taken as change.
        let own_to = self.vaults.iter().find(|(_, x)| x.spk == to_spk).map(|(id, x)| (*id, x.used()));
        if let Some((tid, used)) = own_to {
            anyhow::ensure!(
                !used,
                "the recipient is vault {} bits / {} of this wallet, which already has a transaction: paying it again would reuse its address",
                tid.bits,
                tid.index
            );
            warnings.push(format!("the recipient is vault {} bits / {} of this wallet", tid.bits, tid.index));
            if reserve {
                self.vaults.get_mut(&tid).unwrap().revealed = true;
            }
        }
        let room = nonce_room(&lock);
        let dust_to = to_spk.minimal_non_dust().to_sat();
        match amount {
            None => {
                let Sweep { send, fee, vsize, plan, .. } = sweep(&lock, outpoint, utxo.value, &to_spk, fee_rate)?;
                Ok(Draft {
                    from,
                    utxo,
                    to: to_spk,
                    amount: send,
                    fee,
                    vsize,
                    change: 0,
                    change_vault: None,
                    change_spend_cost: 0,
                    nonce_room: room,
                    plan,
                    warnings,
                })
            }
            Some(amount) => {
                anyhow::ensure!(amount >= dust_to, "the amount is below the dust limit of {dust_to} sats");
                let vsize = lock.spend_vsize(&[to_spk.len(), P2WSH_SPK]);
                let fee = (vsize as f64 * fee_rate).ceil() as u64;
                let change = utxo.value.checked_sub(amount + fee).ok_or_else(|| {
                    anyhow::anyhow!("this coin holds {} sats: not enough for {} sats and a fee of {} sats", fmt_sats(utxo.value), fmt_sats(amount), fmt_sats(fee))
                })?;
                if change == 0 {
                    // Exactly the coin: no change output. The nonce takes its room from the payment.
                    let plan = Plan {
                        outpoint,
                        amount: utxo.value,
                        outputs: vec![(to_spk.clone(), amount)],
                        absorber: 0,
                        absorber_min: amount.saturating_sub(room).max(dust_to),
                    };
                    let vsize1 = lock.spend_vsize(&[to_spk.len()]);
                    return Ok(Draft {
                        from,
                        utxo,
                        to: to_spk,
                        amount,
                        fee,
                        vsize: vsize1,
                        change: 0,
                        change_vault: None,
                        change_spend_cost: 0,
                        nonce_room: room,
                        plan,
                        warnings,
                    });
                }
                // The change goes to a fresh vault of the same level; it must be worth spending.
                let change_level = lock.level.bits;
                let cost = spend_cost(&lock, fee_rate);
                anyhow::ensure!(
                    change >= cost + room,
                    "the change would be {} sats, below what it costs to spend it later ({} sats for a \
                     {} vB PQSB spend at {fee_rate} sat/vB{}). Send everything instead, or change the amount so \
                     that no change is left or the change is at least {} sats.",
                    fmt_sats(change),
                    fmt_sats(cost),
                    lock.spend_vsize(&[P2WSH_SPK]),
                    if room > 0 { format!(", plus {room} sats of search room") } else { String::new() },
                    fmt_sats(cost + room)
                );
                // The change vault is never the recipient (nor the vault spent from): skip any vault whose
                // address is already an output or input of this transaction.
                let from_spk = self.vault(from).spk.clone();
                let cv = self.next_fresh(change_level, &[&to_spk, &from_spk], reserve)?;
                let change_spk = self.vault(cv).spk.clone();
                anyhow::ensure!(change_spk != to_spk && change_spk != from_spk, "the change address collides with another address of this transaction");
                let plan = Plan {
                    outpoint,
                    amount: utxo.value,
                    outputs: vec![(to_spk.clone(), amount), (change_spk, change)],
                    absorber: 1,
                    absorber_min: cost,
                };
                Ok(Draft {
                    from,
                    utxo,
                    to: to_spk,
                    amount,
                    fee,
                    vsize,
                    change,
                    change_vault: Some(cv),
                    change_spend_cost: cost,
                    nonce_room: room,
                    plan,
                    warnings,
                })
            }
        }
    }
}
