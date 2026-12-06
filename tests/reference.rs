//! Spends signed by the reference implementation (tests/fixtures/reference_spends.json, written by
//! tools/make_reference_fixtures.py from github.com/EspressoSystems/PQSB). From the seed alone, this wallet must derive
//! the same lock and, on the same transaction, choose the same openings and write the same witness, byte for byte.

use bitcoin::{consensus::deserialize, Transaction, Witness};
use pqsb::{derive, lock, txbuild, verify};

#[test]
fn same_witness_as_the_reference_byte_for_byte() {
    let doc: serde_json::Value = serde_json::from_str(include_str!("fixtures/reference_spends.json")).unwrap();
    let m = derive::parse_mnemonic(doc["mnemonic"].as_str().unwrap()).unwrap();
    let root = derive::Root::from_mnemonic(&m, doc["passphrase"].as_str().unwrap()).unwrap();
    let coin = doc["coin"].as_u64().unwrap() as u32;
    let spends = doc["spends"].as_array().unwrap();
    assert_eq!(spends.len(), 7);
    let mut levels = std::collections::BTreeSet::new();
    for s in spends {
        let (bits, index, amount) =
            (s["bits"].as_u64().unwrap() as u32, s["index"].as_u64().unwrap() as u32, s["amount"].as_u64().unwrap());
        levels.insert(bits);
        let l = root.lock(coin, lock::level(bits).unwrap(), index).unwrap();
        let theirs: Transaction = deserialize(&hex::decode(s["signed_by_reference"].as_str().unwrap()).unwrap()).unwrap();
        // The reference's transaction passes Bitcoin Core's consensus library against our derived output.
        verify::all(&theirs, &l.script_pubkey(), amount).unwrap();
        // Ours, on the same unsigned transaction.
        let mut unsigned = theirs.clone();
        unsigned.input[0].witness = Witness::new();
        let dig = txbuild::digests(&unsigned, &l.script, &l.codes, amount);
        let sol = l.try_digests(&dig).expect("we find a solution where the reference did");
        let (ours, left) = l.witness(&dig, &sol).unwrap();
        let theirs_w: Vec<Vec<u8>> = theirs.input[0].witness.iter().map(|x| x.to_vec()).collect();
        assert_eq!(ours.len(), theirs_w.len(), "level {bits}/{index}: witness items");
        for (i, (a, b)) in ours.iter().zip(&theirs_w).enumerate() {
            assert_eq!(hex::encode(a), hex::encode(b), "level {bits}/{index}: witness item {i}");
        }
        assert_eq!(left, s["arrangements"].as_u64().unwrap());
        unsigned.input[0].witness = Witness::from_slice(&ours);
        assert_eq!(bitcoin::consensus::serialize(&unsigned), bitcoin::consensus::serialize(&theirs));
    }
    assert_eq!(levels.into_iter().collect::<Vec<_>>(), vec![64, 72, 80]);
}
