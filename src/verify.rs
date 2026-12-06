//! Checks on a finished spend before it may be broadcast: Bitcoin Core's consensus library (libbitcoinconsensus),
//! the standard P2WSH relay limits, no RBF signal, and the same witness refused when it pays one satoshi less.

use crate::script::{MAX_STANDARD_P2WSH_ITEM, MAX_STANDARD_P2WSH_ITEMS, MAX_STANDARD_P2WSH_SCRIPT};
use bitcoin::consensus::encode::serialize;
use bitcoin::{ScriptBuf, Transaction};

/// Consensus: the input spends `spk` of `amount` under every rule before Taproot (P2SH, DERSIG, NULLDUMMY, CLTV,
/// CSV, WITNESS, NULLFAIL, ...).
pub fn consensus(tx: &Transaction, spk: &ScriptBuf, amount: u64) -> anyhow::Result<()> {
    bitcoinconsensus::verify(spk.as_bytes(), amount, &serialize(tx), None, 0)
        .map_err(|e| anyhow::anyhow!("Bitcoin Core's consensus library refused the spend: {e:?}"))
}

/// Every check before broadcast.
pub fn all(tx: &Transaction, spk: &ScriptBuf, amount: u64) -> anyhow::Result<()> {
    consensus(tx, spk, amount)?;
    anyhow::ensure!(tx.input.len() == 1, "one PQSB input a transaction");
    for i in &tx.input {
        anyhow::ensure!(!i.sequence.is_rbf(), "the transaction signals RBF: refused");
    }
    let w = &tx.input[0].witness;
    anyhow::ensure!(w.len() <= MAX_STANDARD_P2WSH_ITEMS + 1, "too many witness items to relay");
    let items: Vec<&[u8]> = w.iter().collect();
    anyhow::ensure!(items.last().map(|s| s.len()).unwrap_or(0) <= MAX_STANDARD_P2WSH_SCRIPT, "witness script too large to relay");
    for it in &items[..items.len() - 1] {
        anyhow::ensure!(it.len() <= MAX_STANDARD_P2WSH_ITEM, "a witness item over 80 bytes: not relayed");
    }
    for o in &tx.output {
        anyhow::ensure!(o.value >= o.script_pubkey.minimal_non_dust(), "an output below the dust limit");
    }
    // The witness must commit to the amounts: the same witness, one satoshi less to the first output, is refused.
    let mut less = tx.clone();
    less.output[0].value -= bitcoin::Amount::from_sat(1);
    anyhow::ensure!(consensus(&less, spk, amount).is_err(), "the witness does not commit to the outputs");
    Ok(())
}
