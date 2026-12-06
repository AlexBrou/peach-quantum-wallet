//! Whole spends made by this wallet, dumped as JSON with the secrets of their locks, for
//! tools/refspend_check.py to rebuild and check with the reference implementation.
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{hashes::Hash, OutPoint, ScriptBuf, Txid};
use pqsb::search::{self, Plan, Progress};
use pqsb::{derive, lock, verify};

fn main() -> anyhow::Result<()> {
    let m = derive::parse_mnemonic("legal winner thank year wave sausage worth useful legal winner thank yellow")?;
    let root = derive::Root::from_mnemonic(&m, "")?;
    let mut engine = search::best_engine(false);
    eprintln!("{}", engine.name());
    let p2wpkh = ScriptBuf::from_bytes([0x00, 0x14].into_iter().chain([0x11; 20]).collect());
    let p2tr = ScriptBuf::from_bytes([0x51, 0x20].into_iter().chain([0x22; 32]).collect());
    let mut cases = Vec::new();
    // (level, index, recipient, with change)
    let plan: Vec<(u32, u32, &ScriptBuf, bool)> = vec![
        (64, 0, &p2wpkh, false),
        (64, 1, &p2wpkh, true),
        (64, 2, &p2tr, true),
        (64, 3, &p2tr, false),
        (72, 0, &p2wpkh, true),
        (72, 1, &p2tr, false),
        (80, 0, &p2wpkh, true),
    ];
    for (n, (bits, index, to, change)) in plan.into_iter().enumerate() {
        let l = root.lock(1, lock::level(bits).unwrap(), index)?;
        let change_spk = root.lock(1, lock::level(bits).unwrap(), index + 100)?.script_pubkey();
        let amount = 1_000_000 + n as u64 * 7_777;
        let op = OutPoint { txid: Txid::from_byte_array([n as u8 + 1; 32]), vout: n as u32 };
        let outputs = if change { vec![(to.clone(), 300_000), (change_spk, amount - 300_000 - 3_000)] } else { vec![(to.clone(), amount - 2_000)] };
        let absorber = outputs.len() - 1;
        let p = Plan { outpoint: op, amount, outputs, absorber, absorber_min: 1_000 };
        let f = search::search(&l, &p, engine.as_mut(), &Progress::default())?;
        verify::all(&f.tx, &l.script_pubkey(), amount)?;
        eprintln!("level {bits}/{index}: {} tries, {:.2} s", f.tries, f.seconds);
        cases.push(format!(
            "{{\"bits\":{bits},\"index\":{index},\"scalars\":[{}],\"key\":\"{:064x}\",\"amount\":{amount},\"spk\":\"{}\",\"tx\":\"{}\"}}",
            l.s.iter().map(|s| format!("\"{s:064x}\"")).collect::<Vec<_>>().join(","),
            l.key,
            hex::encode(l.script_pubkey().as_bytes()),
            serialize_hex(&f.tx)
        ));
    }
    println!("[{}]", cases.join(","));
    Ok(())
}
