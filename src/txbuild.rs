//! The spend transaction: one PQSB input, one or two outputs, BIP 143 preimages and digests.
//!
//! No RBF: the input's sequence number is 0xffffffff, final, which signals no replaceability (BIP 125 needs a
//! sequence below 0xfffffffe) and disables nLockTime. nLockTime is still committed by every signature hash, so it is
//! a free 32-bit nonce for the search: no value of it delays the transaction. The outer nonce, once all 2^32
//! locktimes of one transaction are tried, is one more satoshi of fee.

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

/// Final: no relative lock time, no locktime enforcement, no RBF signal.
pub const SEQUENCE: Sequence = Sequence::MAX;
pub const VERSION: Version = Version::TWO;

pub fn spend_tx(outpoint: OutPoint, outputs: &[(ScriptBuf, u64)], locktime: u32) -> Transaction {
    Transaction {
        version: VERSION,
        lock_time: LockTime::from_consensus(locktime),
        input: vec![TxIn { previous_output: outpoint, script_sig: ScriptBuf::new(), sequence: SEQUENCE, witness: Witness::new() }],
        output: outputs
            .iter()
            .map(|(spk, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: spk.clone() })
            .collect(),
    }
}

/// The BIP 143 preimage of input 0 with this script code, SIGHASH_ALL. Its last 8 bytes are nLockTime and the type.
pub fn bip143_preimage(tx: &Transaction, script_code: &[u8], amount: u64) -> Vec<u8> {
    let inp = &tx.input[0];
    let mut prevouts = Vec::new();
    let mut seqs = Vec::new();
    for i in &tx.input {
        prevouts.extend(serialize(&i.previous_output));
        seqs.extend(i.sequence.0.to_le_bytes());
    }
    let mut outs = Vec::new();
    for o in &tx.output {
        outs.extend(serialize(o));
    }
    let mut b = Vec::with_capacity(160 + script_code.len());
    b.extend(tx.version.0.to_le_bytes());
    b.extend(sha256d::Hash::hash(&prevouts).to_byte_array());
    b.extend(sha256d::Hash::hash(&seqs).to_byte_array());
    b.extend(serialize(&inp.previous_output));
    b.extend(serialize(&bitcoin::VarInt(script_code.len() as u64)));
    b.extend(script_code);
    b.extend(amount.to_le_bytes());
    b.extend(inp.sequence.0.to_le_bytes());
    b.extend(sha256d::Hash::hash(&outs).to_byte_array());
    b.extend(tx.lock_time.to_consensus_u32().to_le_bytes());
    b.extend(1u32.to_le_bytes());
    b
}

/// D_0 .. D_h of input 0: one digest per script code, each starting after an OP_CODESEPARATOR.
pub fn digests(tx: &Transaction, script: &[u8], codes: &[usize], amount: u64) -> Vec<[u8; 32]> {
    codes.iter().map(|&at| sha256d::Hash::hash(&bip143_preimage(tx, &script[at..], amount)).to_byte_array()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};

    #[test]
    fn preimage_matches_rust_bitcoin() {
        let spk = ScriptBuf::from_bytes(vec![0x00, 0x14].into_iter().chain([7u8; 20]).collect());
        let op = OutPoint { txid: bitcoin::Txid::from_byte_array([3u8; 32]), vout: 5 };
        let tx = spend_tx(op, &[(spk.clone(), 12_345), (spk, 999)], 0xdeadbeef);
        let code = vec![0x51u8, 0xac, 0x75, 0x76];
        let mine = sha256d::Hash::hash(&bip143_preimage(&tx, &code, 50_000)).to_byte_array();
        let mut cache = SighashCache::new(&tx);
        let theirs = cache
            .p2wsh_signature_hash(0, bitcoin::Script::from_bytes(&code), Amount::from_sat(50_000), EcdsaSighashType::All)
            .unwrap();
        assert_eq!(mine, theirs.to_byte_array());
    }
}
