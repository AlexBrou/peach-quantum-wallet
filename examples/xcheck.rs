//! Dumps derived locks and pick/arrangement results as JSON, for comparison with the reference Python.
use pqsb::{derive, lock};

fn main() {
    let m = derive::parse_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
    let root = derive::Root::from_mnemonic(&m, "").unwrap();
    let mut out = Vec::new();
    for bits in [64u32, 80, 87, 95] {
        let lv = lock::level(bits).unwrap();
        let l = root.lock(1, lv, 3).unwrap();
        // pseudo-random entry choices
        let mut x: u64 = 0x1234_5678 ^ bits as u64;
        let mut cases = Vec::new();
        for _ in 0..300 {
            let mut entries: Vec<usize> = Vec::new();
            while entries.len() < l.h {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let e = ((x >> 33) as usize) % l.n;
                if !entries.contains(&e) { entries.push(e); }
            }
            let p = lock::picks(l.n, l.k, &entries);
            let arr = p.as_ref().map(|(_, t)| lock::arrangements(l.n, l.h, l.k, &entries, t));
            cases.push(format!(
                "{{\"entries\":{:?},\"picks\":{},\"arr\":{}}}",
                entries,
                match &p { Some((i, t)) => format!("[{:?},{:?}]", i, t), None => "null".into() },
                arr.map(|a| a.to_string()).unwrap_or("null".into())
            ));
        }
        out.push(format!(
            "{{\"bits\":{},\"scalars\":[{}],\"key\":\"{:064x}\",\"script\":\"{}\",\"owner_tries\":{},\"bound\":{},\"vsize\":{},\"cases\":[{}]}}",
            bits,
            l.s.iter().map(|s| format!("\"{:064x}\"", s)).collect::<Vec<_>>().join(","),
            l.key,
            hex::encode(&l.script),
            l.owner_tries(),
            l.forgery_bound(),
            l.spend_vsize(&[22]),
            cases.join(",")
        ));
    }
    println!("[{}]", out.join(","));
}
