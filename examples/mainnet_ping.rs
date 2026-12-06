//! The default mainnet servers answer: the tip and a fee estimate only, no wallet data.
use pqsb::chain::{self, Kind};
fn main() {
    for (k, u) in [(Kind::Electrum, "ssl://electrum.blockstream.info:50002"), (Kind::Esplora, "https://blockstream.info/api")] {
        match chain::connect(k, u) {
            Ok(c) => println!("{k:?} {u}: tip {:?}, fee for 6 blocks {:?} sat/vB", c.tip().map_err(|e| e.to_string()), c.fee_rate(6).map_err(|e| e.to_string())),
            Err(e) => println!("{k:?} {u}: {e:#}"),
        }
    }
}
