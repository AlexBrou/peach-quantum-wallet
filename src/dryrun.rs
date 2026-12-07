//! A dry run of a spend: take a transaction that pays a vault (pasted as hex, broadcast or not), plan a spend of
//! that whole coin to an address, search it like a real spend, and hand back both transactions so that the user's
//! own Bitcoin Core node can check them with `testmempoolaccept`, which validates without relaying.
//!
//! The wallet itself is not touched: no vault is reserved or marked, and nothing is broadcast.

use crate::lock::PinLock;
use crate::wallet::{sweep, Sweep};
use bitcoin::consensus::encode::{deserialize, serialize_hex};
use bitcoin::{OutPoint, ScriptBuf, Transaction};

/// The coin a pasted transaction gives the vault.
pub struct Funding {
    pub tx: Transaction,
    pub vout: u32,
    pub value: u64,
    /// How many outputs of it pay the vault: more than one means the address was paid twice.
    pub outputs_to_vault: usize,
}

impl Funding {
    pub fn outpoint(&self) -> OutPoint {
        OutPoint { txid: self.tx.compute_txid(), vout: self.vout }
    }
}

/// Read a raw transaction in hex (spaces and line breaks ignored) and find its output to the vault `spk`.
pub fn parse_funding(hex_tx: &str, spk: &ScriptBuf) -> anyhow::Result<Funding> {
    let clean: String = hex_tx.chars().filter(|c| !c.is_whitespace()).collect();
    anyhow::ensure!(!clean.is_empty(), "paste the transaction that pays this vault, in hex");
    let bytes = hex::decode(&clean).map_err(|e| anyhow::anyhow!("not hex: {e}"))?;
    let tx: Transaction = deserialize(&bytes).map_err(|e| anyhow::anyhow!("not a valid raw transaction: {e}"))?;
    let to_vault: Vec<(usize, u64)> =
        tx.output.iter().enumerate().filter(|(_, o)| o.script_pubkey == *spk).map(|(i, o)| (i, o.value.to_sat())).collect();
    let &(vout, value) = to_vault.first().ok_or_else(|| anyhow::anyhow!("this transaction does not pay this vault's address"))?;
    Ok(Funding { tx, vout: vout as u32, value, outputs_to_vault: to_vault.len() })
}

/// The spend to search: the whole coin to `to_spk`, no change.
pub fn plan(lock: &PinLock, funding: &Funding, to_spk: &ScriptBuf, fee_rate: f64) -> anyhow::Result<Sweep> {
    sweep(lock, funding.outpoint(), funding.value, to_spk, fee_rate)
}

/// The commands that check both transactions on a Bitcoin Core node without broadcasting them: the pair as a
/// package (funding not yet broadcast), or the spend alone (funding already in the mempool or a block).
pub fn node_commands(funding: &Transaction, spend: &Transaction) -> (String, String) {
    let (f, s) = (serialize_hex(funding), serialize_hex(spend));
    (format!("bitcoin-cli testmempoolaccept '[\"{f}\",\"{s}\"]'"), format!("bitcoin-cli testmempoolaccept '[\"{s}\"]'"))
}
