//! Testing only (feature `autopilot`): drives the UI through a regtest session against nigiri and saves a
//! screenshot of each screen as BMP in $PQSB_SHOTS.

use eframe::egui;
use std::time::{Duration, Instant};

pub struct Autopilot {
    pub step: usize,
    pub at: Instant,
    pub dir: String,
    pub pending: Option<String>,
}

impl Autopilot {
    pub fn new() -> Option<Self> {
        let dir = std::env::var("PQSB_SHOTS").ok()?;
        Some(Autopilot { step: 0, at: Instant::now(), dir, pending: None })
    }

    pub fn waited(&self, secs: f64) -> bool {
        self.at.elapsed() > Duration::from_secs_f64(secs)
    }

    pub fn next(&mut self) {
        self.step += 1;
        self.at = Instant::now();
    }

    pub fn shoot(&mut self, ctx: &egui::Context, name: &str) {
        self.pending = Some(name.to_string());
        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
    }

    /// Saves a screenshot that arrived this frame; true once saved.
    pub fn collect(&mut self, ctx: &egui::Context) -> bool {
        let mut saved = false;
        ctx.input(|i| {
            for e in &i.raw.events {
                if let egui::Event::Screenshot { image, .. } = e {
                    if let Some(name) = self.pending.take() {
                        let path = format!("{}/{name}.bmp", self.dir);
                        let _ = std::fs::write(&path, bmp(image.size[0], image.size[1], &image.pixels));
                        saved = true;
                    }
                }
            }
        });
        saved
    }
}

fn bmp(w: usize, h: usize, px: &[egui::Color32]) -> Vec<u8> {
    let row = (w * 3).div_ceil(4) * 4;
    let size = 54 + row * h;
    let mut b = Vec::with_capacity(size);
    b.extend(b"BM");
    b.extend((size as u32).to_le_bytes());
    b.extend([0u8; 4]);
    b.extend(54u32.to_le_bytes());
    b.extend(40u32.to_le_bytes());
    b.extend((w as i32).to_le_bytes());
    b.extend((h as i32).to_le_bytes());
    b.extend(1u16.to_le_bytes());
    b.extend(24u16.to_le_bytes());
    b.extend([0u8; 24]);
    for y in (0..h).rev() {
        for x in 0..w {
            let c = px[y * w + x];
            b.extend([c.b(), c.g(), c.r()]);
        }
        b.extend(std::iter::repeat_n(0u8, row - w * 3));
    }
    b
}

/// A payment of `value` sats to `spk` as another wallet would make it, never broadcast: for the dry-run screens.
pub fn funding_hex(spk: &bitcoin::ScriptBuf, value: u64) -> String {
    use bitcoin::{hashes::Hash, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
    let mut w = Witness::new();
    w.push([0x30; 71]);
    w.push([0x02; 33]);
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: OutPoint { txid: Txid::from_byte_array([5; 32]), vout: 1 }, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness: w }],
        output: vec![TxOut { value: Amount::from_sat(value), script_pubkey: spk.clone() }],
    };
    bitcoin::consensus::encode::serialize_hex(&tx)
}
