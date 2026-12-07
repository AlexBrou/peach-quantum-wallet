//! Prints the seed, then one line per vault (index 0 to count - 1 at every level), in the format of the Lean spec's
//! `pqsb-derive`. tools/compare_lean.sh runs both and checks the outputs are identical.
//!
//! cargo run --release --example dump_vaults -- "<mnemonic>" "<passphrase>" <coin> <count>
use pqsb::derive::{parse_mnemonic, Root};
use pqsb::lock::LEVELS;
use std::io::Write;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [mn, pass, coin, count] = args.as_slice() else {
        anyhow::bail!("usage: dump_vaults \"<mnemonic>\" \"<passphrase>\" <coin> <count>");
    };
    let (coin, count): (u32, u32) = (coin.parse()?, count.parse()?);
    let m = parse_mnemonic(mn)?;
    let root = Root::from_mnemonic(&m, pass)?;
    let out = std::io::stdout();
    let mut out = out.lock();
    writeln!(out, "seed {}", hex::encode(m.to_seed_normalized(pass)))?;
    for lv in LEVELS {
        for index in 0..count {
            let (lock, t) = root.lock_traced(coin, lv, index)?;
            let cells: Vec<String> = t.cells.iter().map(|c| c.to_string()).collect();
            let secrets: Vec<String> = lock.s.iter().map(|s| format!("{s:064x}")).collect();
            writeln!(
                out,
                "{} {index} node={}{} vault={} cells={} s={} key={:064x}",
                lv.bits,
                hex::encode(t.node_key),
                hex::encode(t.node_chain_code),
                hex::encode(t.vault_key),
                cells.join(","),
                secrets.join(","),
                lock.key
            )?;
        }
    }
    Ok(())
}
