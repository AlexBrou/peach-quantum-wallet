//! The chain backends: an Electrum server (electrs, Fulcrum, ...) or an Esplora HTTP API (blockstream.info,
//! mempool.space, nigiri's chopsticks), behind one trait.

use bitcoin::{ScriptBuf, Transaction, Txid};
use electrum_client::ElectrumApi;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Electrum,
    Esplora,
}

/// A transaction touching a script: its id, and its height if confirmed.
#[derive(Clone, Debug)]
pub struct HistoryItem {
    pub txid: Txid,
    pub height: Option<u32>,
}

pub trait Chain: Send + Sync {
    /// The history of each script, in the order given.
    fn histories(&self, spks: &[ScriptBuf]) -> anyhow::Result<Vec<Vec<HistoryItem>>>;
    fn get_tx(&self, txid: &Txid) -> anyhow::Result<Transaction>;
    fn broadcast(&self, tx: &Transaction) -> anyhow::Result<Txid>;
    /// sat/vB for confirmation within `target` blocks, if the server has an estimate.
    fn fee_rate(&self, target: u16) -> anyhow::Result<Option<f64>>;
    fn tip(&self) -> anyhow::Result<u32>;
}

pub fn connect(kind: Kind, url: &str) -> anyhow::Result<Box<dyn Chain>> {
    match kind {
        Kind::Electrum => Ok(Box::new(Electrum::new(url)?)),
        Kind::Esplora => Ok(Box::new(Esplora::new(url))),
    }
}

// ------------------------------------------------------------------------------------------------ Electrum

pub struct Electrum {
    client: electrum_client::Client,
}

impl Electrum {
    pub fn new(url: &str) -> anyhow::Result<Self> {
        let config = electrum_client::ConfigBuilder::new().timeout(Some(Duration::from_secs(30))).retry(2).build();
        let client = electrum_client::Client::from_config(url, config)
            .map_err(|e| anyhow::anyhow!("cannot reach the Electrum server at {url}: {e}"))?;
        Ok(Electrum { client })
    }
}

impl Chain for Electrum {
    fn histories(&self, spks: &[ScriptBuf]) -> anyhow::Result<Vec<Vec<HistoryItem>>> {
        let mut out = Vec::with_capacity(spks.len());
        for chunk in spks.chunks(50) {
            let res = self.client.batch_script_get_history(chunk.iter().map(|s| s.as_script()))?;
            for h in res {
                out.push(
                    h.into_iter()
                        .map(|x| HistoryItem { txid: x.tx_hash, height: (x.height > 0).then_some(x.height as u32) })
                        .collect(),
                );
            }
        }
        Ok(out)
    }

    fn get_tx(&self, txid: &Txid) -> anyhow::Result<Transaction> {
        Ok(self.client.transaction_get(txid)?)
    }

    fn broadcast(&self, tx: &Transaction) -> anyhow::Result<Txid> {
        Ok(self.client.transaction_broadcast(tx)?)
    }

    fn fee_rate(&self, target: u16) -> anyhow::Result<Option<f64>> {
        let btc_per_kb = self.client.estimate_fee(target as usize, None)?;
        Ok((btc_per_kb > 0.0).then_some(btc_per_kb * 1e8 / 1000.0))
    }

    fn tip(&self) -> anyhow::Result<u32> {
        Ok(self.client.block_headers_subscribe()?.height as u32)
    }
}

// ------------------------------------------------------------------------------------------------ Esplora

pub struct Esplora {
    client: esplora_client::BlockingClient,
}

impl Esplora {
    pub fn new(url: &str) -> Self {
        let client = esplora_client::Builder::new(url.trim_end_matches('/')).timeout(Duration::from_secs(30)).build_blocking();
        Esplora { client }
    }

    fn history(&self, spk: &ScriptBuf) -> anyhow::Result<Vec<HistoryItem>> {
        let mut out: Vec<HistoryItem> = Vec::new();
        let mut last = None;
        loop {
            let page = self.client.get_scripthash_txs(spk, last)?;
            let n_confirmed = page.iter().filter(|t| t.status.confirmed).count();
            for t in &page {
                if !out.iter().any(|h| h.txid == t.txid) {
                    out.push(HistoryItem {
                        txid: t.txid,
                        height: if t.status.confirmed { t.status.block_height } else { None },
                    });
                }
            }
            // A page of 25 confirmed transactions may have more behind it.
            if n_confirmed < 25 {
                break;
            }
            last = page.iter().rev().find(|t| t.status.confirmed).map(|t| t.txid);
        }
        Ok(out)
    }
}

impl Chain for Esplora {
    fn histories(&self, spks: &[ScriptBuf]) -> anyhow::Result<Vec<Vec<HistoryItem>>> {
        // A few requests at a time: public servers limit the rate of a client.
        let mut out: Vec<Option<anyhow::Result<Vec<HistoryItem>>>> = (0..spks.len()).map(|_| None).collect();
        for (chunk_i, chunk) in spks.chunks(8).enumerate() {
            let res: Vec<anyhow::Result<Vec<HistoryItem>>> = std::thread::scope(|s| {
                let hs: Vec<_> = chunk.iter().map(|spk| s.spawn(move || self.history(spk))).collect();
                hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("a request panicked")))).collect()
            });
            for (i, r) in res.into_iter().enumerate() {
                out[chunk_i * 8 + i] = Some(r);
            }
        }
        out.into_iter().map(|r| r.unwrap()).collect()
    }

    fn get_tx(&self, txid: &Txid) -> anyhow::Result<Transaction> {
        self.client.get_tx(txid)?.ok_or_else(|| anyhow::anyhow!("transaction {txid} not found"))
    }

    fn broadcast(&self, tx: &Transaction) -> anyhow::Result<Txid> {
        Ok(self.client.broadcast(tx)?)
    }

    fn fee_rate(&self, target: u16) -> anyhow::Result<Option<f64>> {
        let est = self.client.get_fee_estimates()?;
        let best = est
            .iter()
            .filter(|(t, _)| **t <= target)
            .max_by_key(|(t, _)| **t)
            .or_else(|| est.iter().min_by_key(|(t, _)| **t))
            .map(|(_, r)| r.to_sat_per_kwu() as f64 * 4.0 / 1000.0);
        Ok(best)
    }

    fn tip(&self) -> anyhow::Result<u32> {
        Ok(self.client.get_height()?)
    }
}

/// Regtest only: nigiri's chopsticks faucet (POST /faucet), which pays an address and mines a block.
pub fn nigiri_faucet(base_url: &str, address: &str, btc: f64) -> anyhow::Result<String> {
    let body = format!("{{\"address\":\"{address}\",\"amount\":{btc}}}");
    let r = bitreq::post(format!("{}/faucet", base_url.trim_end_matches('/')))
        .with_header("Content-Type", "application/json")
        .with_body(body)
        .with_timeout(30)
        .send()?;
    anyhow::ensure!(r.status_code == 200, "faucet: HTTP {} {}", r.status_code, r.as_str().unwrap_or(""));
    Ok(r.as_str()?.to_string())
}

/// Regtest only: nigiri's Bitcoin Core JSON-RPC.
pub const NIGIRI_RPC: &str = "http://localhost:18443";
/// nigiri's RPC user and password.
pub const NIGIRI_RPC_AUTH: &str = "admin1:123";

/// One call to a Bitcoin Core node's JSON-RPC (`auth` is "user:password"): its result, or its error.
pub fn core_rpc(url: &str, auth: &str, method: &str, params: serde_json::Value) -> anyhow::Result<serde_json::Value> {
    let body = serde_json::json!({ "jsonrpc": "1.0", "id": 1, "method": method, "params": params }).to_string();
    let r = bitreq::post(url)
        .with_header("Authorization", format!("Basic {}", base64(auth.as_bytes())))
        .with_header("Content-Type", "text/plain")
        .with_body(body)
        .with_timeout(60)
        .send()?;
    anyhow::ensure!(r.status_code != 401, "{method}: the node refused the RPC user and password");
    let v: serde_json::Value = serde_json::from_str(r.as_str()?).map_err(|e| anyhow::anyhow!("{method}: HTTP {}: {e}", r.status_code))?;
    anyhow::ensure!(v["error"].is_null(), "{method}: {}", v["error"]["message"].as_str().unwrap_or(&v["error"].to_string()));
    Ok(v["result"].clone())
}

/// Regtest only: a payment of `btc` to `address`, made and signed by the node's own wallet and **not broadcast**;
/// its raw hex. For the dry run: nothing reaches the mempool and no block is mined.
pub fn core_unbroadcast_payment(url: &str, auth: &str, address: &str, btc: f64) -> anyhow::Result<String> {
    let raw = core_rpc(url, auth, "createrawtransaction", serde_json::json!([[], { address: btc }]))?;
    let funded = core_rpc(url, auth, "fundrawtransaction", serde_json::json!([raw]))?;
    let signed = core_rpc(url, auth, "signrawtransactionwithwallet", serde_json::json!([funded["hex"]]))?;
    anyhow::ensure!(signed["complete"].as_bool() == Some(true), "the node's wallet could not sign the payment: {}", signed["errors"]);
    signed["hex"].as_str().map(str::to_string).ok_or_else(|| anyhow::anyhow!("no hex in the node's answer"))
}

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            s.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_matches_rfc_4648() {
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(super::base64(i.as_bytes()), o);
        }
        assert_eq!(super::base64(b"admin1:123"), "YWRtaW4xOjEyMw==");
    }
}
