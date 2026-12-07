//! The desktop UI (egui). Nothing is written to disk: the seed is asked for each time the wallet opens, and every
//! vault is found again by scanning.

use crate::chain::{self, Chain, Kind};
use crate::derive;
use crate::lock::{level, PinLock};
use crate::search::{self, Engine, Found, Progress};
use crate::theme::{self, primary, title};
use crate::verify;
use crate::wallet::{forgery_worth_btc, levels_for, spend_cost, Safety, VaultId, Wallet};
use bitcoin::{Address, Network, OutPoint, Txid};
use eframe::egui::{self, Color32, RichText};
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroize;

enum Msg {
    Log(String),
    Error(String),
    Synced(Option<f64>),
    Found(Box<Found>, VaultId, u64),
    SearchFailed(String),
    /// A dry run's spend, found and checked: the vault and the funding transaction it spends.
    DryRunFound(Box<Found>, VaultId, Box<bitcoin::Transaction>, u64),
    DryRunFailed(String),
    /// A regtest payment to the vault, made by nigiri's node and not broadcast: the dry run's funding transaction.
    DryRunFunding(String),
    Broadcast(Txid),
    Rate(String, f64),
    Opened(Box<Session>),
    /// A new server for the open session.
    Reconnected(Arc<dyn Chain>, Kind, String),
}

type SharedEngine = Arc<Mutex<Box<dyn Engine>>>;

struct Session {
    wallet: Arc<Mutex<Wallet>>,
    /// Fixed for the session: never read from the wallet, whose lock a sync holds for seconds.
    network: Network,
    chain: Arc<dyn Chain>,
    kind: Kind,
    url: String,
    /// The tip and balance last read, shown while a sync holds the wallet.
    last: Option<(u32, (u64, u64))>,
    /// The engines this session can search on (the GPU's first, when there is one) and the one in use.
    engines: Vec<(String, SharedEngine)>,
    which: usize,
}

impl Session {
    fn engine(&self) -> SharedEngine {
        self.engines[self.which].1.clone()
    }
    fn engine_name(&self) -> &str {
        &self.engines[self.which].0
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Vaults,
    Receive,
    Send,
    History,
    Engine,
    Settings,
    Information,
}

enum SendState {
    Idle,
    Searching(Arc<Progress>, f64),
    Found(Box<Found>, VaultId, u64),
    Sent(Txid),
}

/// The Receive page's dry run: a spend of a coin to this vault, searched and checked but never broadcast.
enum DryRun {
    Idle,
    Searching(Arc<Progress>, f64, VaultId),
    /// The spend, the vault, the funding transaction and the coin's value.
    Found(Box<Found>, VaultId, Box<bitcoin::Transaction>, u64),
}

pub struct App {
    logo: theme::Logo,
    /// The Settings form of an open session: the server, and the gap limit as typed.
    server_kind: Kind,
    server_url: String,
    settings_gap: String,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    // the unlock form
    network: Network,
    kind: Kind,
    url: String,
    seed: String,
    passphrase: String,
    show_seed: bool,
    new_words: Option<String>,
    use_gpu: bool,
    opening: bool,
    // the session
    session: Option<Session>,
    tab: Tab,
    busy: Option<String>,
    log: Vec<String>,
    error: Option<String>,
    fee_rate: String,
    /// Measured rates, by engine name.
    rates: std::collections::HashMap<String, f64>,
    // receive
    recv_bits: u32,
    recv: Option<VaultId>,
    faucet_url: String,
    faucet_btc: String,
    // send
    from: Option<(VaultId, OutPoint)>,
    to: String,
    amount: String,
    max: bool,
    override_reuse: bool,
    confirm_mainnet: bool,
    send: SendState,
    // the dry run on the Receive page: the funding transaction as pasted, the address to pay
    dry_funding: String,
    dry_to: String,
    dry: DryRun,
    /// Set by the autopilot: press "Find dry-run spend" on the next frame.
    press_dry: bool,
    show_unused: bool,
    /// The derivation of the receive vault on display, and whether its secrets are shown.
    recv_trace: Option<(VaultId, Arc<crate::derive::Trace>)>,
    show_secrets: bool,
    #[cfg(feature = "autopilot")]
    pilot: Option<crate::autopilot::Autopilot>,
}

fn default_url(network: Network, kind: Kind) -> &'static str {
    match (network, kind) {
        (Network::Bitcoin, Kind::Electrum) => "ssl://electrum.blockstream.info:50002",
        (Network::Bitcoin, Kind::Esplora) => "https://blockstream.info/api",
        (_, Kind::Electrum) => "tcp://localhost:50000",
        (_, Kind::Esplora) => "http://localhost:3000",
    }
}

fn sats(v: u64) -> String {
    format!("{} sats", crate::wallet::fmt_sats(v))
}

fn duration(secs: f64) -> String {
    if !secs.is_finite() {
        return "?".into();
    }
    if secs < 1.0 {
        "under a second".into()
    } else if secs < 120.0 {
        format!("{secs:.0} s")
    } else if secs < 7200.0 {
        format!("{:.0} min", secs / 60.0)
    } else if secs < 172_800.0 {
        format!("{:.1} hours", secs / 3600.0)
    } else {
        format!("{:.0} days", secs / 86400.0)
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.passphrase.zeroize();
        if let Some(w) = self.new_words.as_mut() {
            w.zeroize();
        }
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        let (tx, rx) = channel();
        App {
            logo: theme::Logo::load(&cc.egui_ctx),
            server_kind: Kind::Electrum,
            server_url: String::new(),
            settings_gap: crate::wallet::GAP.to_string(),
            tx,
            rx,
            network: Network::Bitcoin,
            kind: Kind::Electrum,
            url: default_url(Network::Bitcoin, Kind::Electrum).into(),
            seed: String::new(),
            passphrase: String::new(),
            show_seed: false,
            new_words: None,
            use_gpu: true,
            opening: false,
            session: None,
            tab: Tab::Vaults,
            busy: None,
            log: vec![],
            error: None,
            fee_rate: String::new(),
            rates: Default::default(),
            recv_bits: 80,
            recv: None,
            faucet_url: "http://localhost:3000".into(),
            faucet_btc: "0.01".into(),
            from: None,
            to: String::new(),
            amount: String::new(),
            max: false,
            override_reuse: false,
            confirm_mainnet: false,
            send: SendState::Idle,
            dry_funding: String::new(),
            dry_to: String::new(),
            dry: DryRun::Idle,
            press_dry: false,
            show_unused: false,
            recv_trace: None,
            show_secrets: false,
            #[cfg(feature = "autopilot")]
            pilot: crate::autopilot::Autopilot::new(),
        }
    }

    /// Testing only: one step of the scripted session.
    #[cfg(feature = "autopilot")]
    fn autopilot(&mut self, ctx: &egui::Context) {
        let Some(mut p) = self.pilot.take() else { return };
        ctx.request_repaint_after(Duration::from_millis(100));
        if p.pending.is_some() {
            if p.collect(ctx) {
                p.next();
            }
            self.pilot = Some(p);
            return;
        }
        let idle = self.busy.is_none() && !self.opening;
        match p.step {
            0 if p.waited(1.0) => {
                self.seed = derive::new_mnemonic(12).unwrap().to_string();
                self.network = Network::Regtest;
                self.url = default_url(self.network, self.kind).into();
                p.shoot(ctx, "01-unlock");
            }
            1 => {
                self.open();
                p.next();
            }
            2 if self.session.is_some() && idle && p.waited(1.0) => {
                self.tab = Tab::Receive;
                self.recv_bits = 80;
                p.next();
            }
            3 if p.waited(0.5) => {
                let s = self.session.as_ref().unwrap();
                self.recv = s.wallet.lock().unwrap().fresh(80).ok();
                p.next();
            }
            4 if p.waited(0.5) => {
                self.show_secrets = true; // a throwaway regtest seed
                ctx.set_zoom_factor(0.5);
                p.shoot(ctx, "02-receive");
            }
            5 => {
                ctx.set_zoom_factor(1.0);
                // fund through the faucet, then wait for the sync
                let s = self.session.as_ref().unwrap();
                let a = s.wallet.lock().unwrap().vault(self.recv.unwrap()).address.to_string();
                chain::nigiri_faucet(&self.faucet_url, &a, 0.02).unwrap();
                p.next();
            }
            6 if p.waited(4.0) && idle => {
                self.sync();
                p.next();
            }
            7 if p.waited(1.0) && idle => {
                self.tab = Tab::Vaults;
                p.next();
            }
            8 if p.waited(0.5) => p.shoot(ctx, "03-vaults"),
            9 => {
                self.tab = Tab::Send;
                let s = self.session.as_ref().unwrap();
                let c = s.wallet.lock().unwrap().spendable();
                self.from = c.first().map(|(id, u)| (*id, u.outpoint));
                self.to = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".into();
                self.amount = "1996500".into(); // change below its spend cost: refused
                self.fee_rate = "2".into();
                p.next();
            }
            10 if p.waited(0.5) => p.shoot(ctx, "04-send-dust-refused"),
            11 => {
                self.amount = "500000".into();
                p.next();
            }
            12 if p.waited(0.5) => p.shoot(ctx, "05-send-draft"),
            13 => {
                self.find_spend_for_pilot();
                p.next();
            }
            14 if p.waited(1.5) => p.shoot(ctx, "06-searching"),
            15 if matches!(self.send, SendState::Found(..)) && p.waited(0.5) => {
                ctx.set_zoom_factor(0.7);
                p.shoot(ctx, "07-found");
            }
            16 => {
                ctx.set_zoom_factor(1.0);
                self.tab = Tab::Engine;
                self.benchmark();
                p.next();
            }
            17 if idle && p.waited(1.0) => p.shoot(ctx, "08-engine"),
            18 => {
                let s = self.session.as_mut().unwrap();
                s.which = s.engines.len() - 1; // the CPU
                self.benchmark();
                p.next();
            }
            19 if idle && p.waited(1.0) => p.shoot(ctx, "09-engine-cpu"),
            20 => {
                self.sync();
                self.tab = Tab::History;
                p.next();
            }
            21 if idle && p.waited(1.0) => p.shoot(ctx, "10-history"),
            22 => {
                self.tab = Tab::Vaults;
                p.next();
            }
            23 if p.waited(0.5) => p.shoot(ctx, "11-vaults"),
            24 => {
                // what the "details" button of the funded vault does
                let s = self.session.as_ref().unwrap();
                let id = s.wallet.lock().unwrap().vaults.values().find(|v| v.used()).map(|v| v.id).unwrap();
                self.recv = Some(id);
                self.recv_bits = id.bits;
                self.tab = Tab::Receive;
                ctx.set_zoom_factor(0.6);
                p.next();
            }
            25 if p.waited(1.0) => p.shoot(ctx, "12-receive-used"),
            26 => {
                ctx.set_zoom_factor(1.0);
                self.tab = Tab::Information;
                p.next();
            }
            27 if p.waited(0.5) => p.shoot(ctx, "13-information"),
            28 => {
                self.tab = Tab::Settings;
                self.settings_gap = "40".into();
                p.next();
            }
            29 if p.waited(0.5) => p.shoot(ctx, "14-settings"),
            30 if idle => {
                let s = self.session.as_ref().unwrap();
                s.wallet.lock().unwrap().set_gap(40).unwrap();
                self.sync();
                self.server_kind = Kind::Esplora;
                self.server_url = "http://localhost:3000".into();
                p.next();
            }
            31 if idle && p.waited(0.5) => {
                self.connect_server();
                p.next();
            }
            32 if idle && p.waited(1.0) => {
                let n = self.session.as_ref().unwrap().wallet.lock().unwrap().vaults.len();
                assert!(n >= 4 * 40, "a gap of 40 scans 40 vaults a level: {n}");
                p.shoot(ctx, "15-settings-after")
            }
            // The dry run, on a fresh vault: a payment to it that is never broadcast, then a spend of it.
            33 if idle => {
                let s = self.session.as_mut().unwrap();
                s.which = 0; // back to the best engine: the GPU when there is one
                let mut w = s.wallet.lock().unwrap();
                let id = w.fresh(80).unwrap();
                self.dry_funding = crate::autopilot::funding_hex(&w.vault(id).spk, 1_000_000);
                drop(w);
                self.recv = Some(id);
                self.recv_bits = 80;
                self.dry_to = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".into();
                self.tab = Tab::Receive;
                ctx.set_zoom_factor(0.6);
                p.next();
            }
            34 if p.waited(1.0) => p.shoot(ctx, "16-dryrun-form"),
            35 => {
                self.press_dry = true;
                p.next();
            }
            36 if matches!(self.dry, DryRun::Found(..)) && p.waited(0.5) => p.shoot(ctx, "17-dryrun-found"),
            37 => std::process::exit(0),
            _ => {}
        }
        self.pilot = Some(p);
    }

    fn pump(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Log(s) => self.busy = Some(s),
                Msg::Error(e) => {
                    self.busy = None;
                    self.opening = false;
                    self.log.push(format!("error: {e}"));
                    self.error = Some(e);
                }
                Msg::Synced(fee) => {
                    self.busy = None;
                    if let Some(f) = fee {
                        if self.fee_rate.is_empty() {
                            self.fee_rate = format!("{:.1}", f.max(1.0));
                        }
                    }
                    if self.fee_rate.is_empty() {
                        self.fee_rate = "1.0".into();
                    }
                    self.log.push("synced".into());
                }
                Msg::Found(f, id, value) => {
                    let SendState::Searching(_, _) = self.send else { continue };
                    let fee = value.saturating_sub(f.tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>());
                    self.log.push(format!("spend found: {} tries in {:.1} s", f.tries, f.seconds));
                    self.send = SendState::Found(f, id, fee);
                }
                Msg::SearchFailed(e) => {
                    self.send = SendState::Idle;
                    self.error = Some(e.clone());
                    self.log.push(format!("search: {e}"));
                }
                Msg::DryRunFound(f, id, funding, value) => {
                    let DryRun::Searching(..) = self.dry else { continue };
                    self.log.push(format!("dry run: spend found in {} tries, {:.1} s", f.tries, f.seconds));
                    self.dry = DryRun::Found(f, id, funding, value);
                }
                Msg::DryRunFunding(hex) => {
                    self.busy = None;
                    self.log.push("nigiri made a payment to the vault (not broadcast)".into());
                    self.dry_funding = hex;
                }
                Msg::DryRunFailed(e) => {
                    self.dry = DryRun::Idle;
                    self.error = Some(format!("dry run: {e}"));
                    self.log.push(format!("dry run: {e}"));
                }
                Msg::Broadcast(txid) => {
                    self.busy = None;
                    self.log.push(format!("broadcast {txid}"));
                    self.send = SendState::Sent(txid);
                    self.sync();
                }
                Msg::Rate(name, r) => {
                    self.busy = None;
                    self.log.push(format!("{name}: {:.1} million tries a second", r / 1e6));
                    self.rates.insert(name, r);
                }
                Msg::Reconnected(c, kind, url) => {
                    self.busy = None;
                    if let Some(s) = self.session.as_mut() {
                        s.chain = c;
                        s.kind = kind;
                        s.url = url.clone();
                        self.log.push(format!("connected to {url}"));
                        self.sync();
                    }
                }
                Msg::Opened(s) => {
                    self.opening = false;
                    (self.server_kind, self.server_url) = (s.kind, s.url.clone());
                    self.settings_gap = crate::wallet::GAP.to_string();
                    self.session = Some(*s);
                    self.recv_bits = 80;
                    self.sync();
                }
            }
        }
    }

    fn open(&mut self) {
        self.error = None;
        let m = match derive::parse_mnemonic(&self.seed) {
            Ok(m) => m,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };
        let root = match derive::Root::from_mnemonic(&m, &self.passphrase) {
            Ok(r) => r,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };
        drop(m);
        self.seed.zeroize();
        self.passphrase.zeroize();
        if let Some(w) = self.new_words.as_mut() {
            w.zeroize();
        }
        self.new_words = None;
        self.opening = true;
        let (network, kind, url, gpu, tx) = (self.network, self.kind, self.url.clone(), self.use_gpu, self.tx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Log(format!("connecting to {url}")));
            let chain: Arc<dyn Chain> = match chain::connect(kind, &url) {
                Ok(c) => Arc::from(c),
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("{e:#}")));
                    return;
                }
            };
            let _ = tx.send(Msg::Log("starting the search engines".into()));
            let mut engines: Vec<(String, SharedEngine)> = vec![];
            if gpu {
                let g = search::best_engine(false);
                if g.is_gpu() {
                    engines.push((g.name(), Arc::new(Mutex::new(g))));
                }
            }
            let c = search::best_engine(true);
            engines.push((c.name(), Arc::new(Mutex::new(c))));
            let s = Session {
                wallet: Arc::new(Mutex::new(Wallet::new(network, root))),
                network,
                chain,
                kind,
                url,
                last: None,
                engines,
                which: 0,
            };
            let _ = tx.send(Msg::Opened(Box::new(s)));
        });
    }

    /// Connect the open session to another server; on success it replaces the old one and syncs.
    fn connect_server(&mut self) {
        let (kind, url, tx) = (self.server_kind, self.server_url.trim().to_string(), self.tx.clone());
        self.busy = Some(format!("connecting to {url}"));
        std::thread::spawn(move || match chain::connect(kind, &url) {
            Ok(c) => {
                let _ = tx.send(Msg::Reconnected(Arc::from(c), kind, url));
            }
            Err(e) => {
                let _ = tx.send(Msg::Error(format!("{url}: {e:#}")));
            }
        });
    }

    /// Settings of the open session: the server and the gap limit. Nothing is saved: they last until the wallet closes.
    fn settings_ui(&mut self, ui: &mut egui::Ui) {
        let Some(s) = &self.session else { return };
        let (network, kind, url, wallet) = (s.network, s.kind, s.url.clone(), s.wallet.clone());
        ui.heading("Settings");
        ui.label(
            RichText::new("Settings last until you close the wallet: like the seed, nothing is saved to disk.").color(theme::MUTED),
        );
        ui.add_space(8.0);
        let card = |ui: &mut egui::Ui, add: &mut dyn FnMut(&mut egui::Ui)| {
            egui::Frame::new()
                .fill(theme::CARD)
                .stroke(egui::Stroke::new(1.0_f32, theme::PRIMARY_MILD))
                .corner_radius(12)
                .inner_margin(16)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width().min(860.0));
                    add(ui)
                });
            ui.add_space(12.0);
        };

        let mut connect = false;
        card(ui, &mut |ui| {
            ui.label(title("Bitcoin node", 22.0));
            ui.label(RichText::new(format!(
                "The Electrum or Esplora server this {} wallet reads the chain from and broadcasts to. It learns which \
                 addresses are yours: your own node is the private choice.",
                if network == Network::Bitcoin { "mainnet" } else { "regtest" }
            )).color(theme::MUTED));
            ui.horizontal(|ui| {
                ui.label("Connected to");
                ui.label(RichText::new(format!("{} · {url}", if kind == Kind::Electrum { "Electrum" } else { "Esplora" })).strong());
            });
            ui.add_space(4.0);
            egui::Grid::new("server").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("Type");
                ui.horizontal(|ui| {
                    let before = self.server_kind;
                    ui.selectable_value(&mut self.server_kind, Kind::Electrum, "Electrum");
                    ui.selectable_value(&mut self.server_kind, Kind::Esplora, "Esplora");
                    if self.server_kind != before {
                        self.server_url = default_url(network, self.server_kind).into();
                    }
                });
                ui.end_row();
                ui.label("URL");
                ui.add(egui::TextEdit::singleline(&mut self.server_url).desired_width(480.0));
                ui.end_row();
            });
            ui.label(
                RichText::new(match self.server_kind {
                    Kind::Electrum => "Electrum: tcp://host:port or ssl://host:port (for example ssl://electrum.blockstream.info:50002)",
                    Kind::Esplora => "Esplora: the API's base URL (for example https://blockstream.info/api)",
                })
                .small()
                .color(theme::MUTED),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let changed = self.server_kind != kind || self.server_url.trim() != url;
                let ready = self.busy.is_none() && !self.server_url.trim().is_empty() && changed;
                if ui.add_enabled(ready, primary("Connect")).clicked() {
                    connect = true;
                }
                if ui.button("Default").clicked() {
                    self.server_url = default_url(network, self.server_kind).into();
                }
                if ui.button("Undo").clicked() {
                    (self.server_kind, self.server_url) = (kind, url.clone());
                }
            });
        });
        if connect {
            self.connect_server();
        }

        let gap_now = wallet.try_lock().map(|w| w.gap).ok();
        let mut apply: Option<u32> = None;
        card(ui, &mut |ui| {
            ui.label(title("Gap limit", 22.0));
            ui.label(RichText::new(format!(
                "How many unused addresses in a row a sync looks past the last used one, at every level, before it stops. \
                 The default, {}, finds every vault this wallet hands out in order. Raise it to restore a seed whose vaults \
                 were used with larger holes between them (for example addresses handed out but paid much later). \
                 A larger gap only makes syncs slower.",
                crate::wallet::GAP
            )).color(theme::MUTED));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Gap limit");
                ui.add(egui::TextEdit::singleline(&mut self.settings_gap).desired_width(80.0));
                match gap_now {
                    Some(g) => ui.label(RichText::new(format!("now {g}")).color(theme::MUTED)),
                    None => ui.label(RichText::new("syncing…").color(theme::MUTED)),
                };
            });
            let parsed = self.settings_gap.trim().parse::<u32>().ok().filter(|g| (1..=crate::wallet::MAX_GAP).contains(g));
            if parsed.is_none() {
                ui.colored_label(theme::DANGER, format!("a whole number from 1 to {}", crate::wallet::MAX_GAP));
            }
            ui.horizontal(|ui| {
                let ready = self.busy.is_none() && parsed.is_some() && gap_now.is_some() && parsed != gap_now;
                if ui.add_enabled(ready, primary("Apply and sync")).clicked() {
                    apply = parsed;
                }
                if ui.button("Default").clicked() {
                    self.settings_gap = crate::wallet::GAP.to_string();
                }
            });
        });
        if let Some(g) = apply {
            let res = wallet.lock().unwrap().set_gap(g);
            match res {
                Ok(()) => {
                    self.log.push(format!("gap limit {g}"));
                    self.sync();
                }
                Err(e) => self.error = Some(format!("{e:#}")),
            }
        }
    }

    fn sync(&mut self) {
        let Some(s) = &self.session else { return };
        self.busy = Some("syncing".into());
        let (w, c, tx) = (s.wallet.clone(), s.chain.clone(), self.tx.clone());
        std::thread::spawn(move || {
            let log = |m: String| {
                let _ = tx.send(Msg::Log(m));
            };
            let res = w.lock().unwrap().sync(c.as_ref(), &log);
            match res {
                Ok(()) => {
                    let fee = c.fee_rate(6).ok().flatten();
                    let _ = tx.send(Msg::Synced(fee));
                }
                Err(e) => {
                    let _ = tx.send(Msg::Error(format!("sync: {e:#}")));
                }
            }
        });
    }

    fn benchmark(&mut self) {
        let Some(s) = &self.session else { return };
        self.busy = Some("measuring the engine".into());
        let (e, name, w, tx) = (s.engine(), s.engine_name().to_string(), s.wallet.clone(), self.tx.clone());
        std::thread::spawn(move || {
            let lock: Arc<PinLock> = {
                let mut w = w.lock().unwrap();
                match w.peek_fresh(80) {
                    Ok(id) => w.vault(id).lock.clone(),
                    Err(e) => {
                        let _ = tx.send(Msg::Error(format!("{e:#}")));
                        return;
                    }
                }
            };
            let mut e = e.lock().unwrap();
            match search::benchmark(&lock, e.as_mut(), 4.0) {
                Ok(r) => {
                    let _ = tx.send(Msg::Rate(name, r));
                }
                Err(err) => {
                    let _ = tx.send(Msg::Error(format!("benchmark: {err:#}")));
                }
            }
        });
    }

    /// The measured rate of the engine in use.
    fn rate(&self) -> Option<f64> {
        let s = self.session.as_ref()?;
        self.rates.get(s.engine_name()).copied()
    }

    /// The choice of engine: GPU or CPU, while nothing searches on it.
    fn engine_picker(&mut self, ui: &mut egui::Ui) {
        let searching = matches!(self.send, SendState::Searching(..));
        let free = !searching && self.busy.is_none();
        let Some(s) = self.session.as_mut() else { return };
        ui.horizontal(|ui| {
            ui.label("Search on");
            for i in 0..s.engines.len() {
                let name = s.engines[i].0.clone();
                if ui.add_enabled(free, egui::Button::selectable(s.which == i, &name)).clicked() {
                    s.which = i;
                }
            }
            if s.engines.len() == 1 {
                ui.label(RichText::new("(no GPU: none found, or turned off when the wallet was opened)").weak());
            }
        });
    }

    fn fee(&self) -> Option<f64> {
        self.fee_rate.trim().parse::<f64>().ok().filter(|f| *f >= 1.0 && f.is_finite())
    }

    // ------------------------------------------------------------------------------------------ screens

    fn unlock_ui(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(18.0);
            ui.add(egui::Image::new(&self.logo.large).fit_to_exact_size(egui::vec2(150.0, 150.0)));
            ui.add_space(4.0);
            ui.label(title(theme::NAME, 34.0));
            ui.label(RichText::new(format!("version {}", theme::VERSION)).color(theme::MUTED));
            ui.label(RichText::new("Quantum-safe Bitcoin with SegWit PQSB: P2WSH locks with pins, invented by Espresso Systems").color(theme::MUTED));
            ui.add_space(10.0);
        });
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_max_width(760.0);
            egui::Grid::new("unlock").num_columns(2).spacing([12.0, 10.0]).show(ui, |ui| {
                ui.label("Network");
                ui.horizontal(|ui| {
                    let before = (self.network, self.kind);
                    ui.selectable_value(&mut self.network, Network::Bitcoin, RichText::new("Mainnet").color(theme::DANGER));
                    ui.selectable_value(&mut self.network, Network::Regtest, "Regtest (nigiri)");
                    if before.0 != self.network {
                        self.url = default_url(self.network, self.kind).into();
                    }
                });
                ui.end_row();
                ui.label("Server");
                ui.horizontal(|ui| {
                    let before = self.kind;
                    ui.selectable_value(&mut self.kind, Kind::Electrum, "Electrum");
                    ui.selectable_value(&mut self.kind, Kind::Esplora, "Esplora");
                    if before != self.kind {
                        self.url = default_url(self.network, self.kind).into();
                    }
                });
                ui.end_row();
                ui.label("URL");
                ui.add(egui::TextEdit::singleline(&mut self.url).desired_width(520.0));
                ui.end_row();
                ui.label("Seed phrase");
                ui.vertical(|ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.seed)
                            .password(!self.show_seed)
                            .desired_rows(2)
                            .desired_width(520.0)
                            .hint_text("12 or 24 words"),
                    );
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.show_seed, "show");
                        ui.separator();
                        for n in [12usize, 24] {
                            if ui.button(format!("New {n}-word seed")).clicked() {
                                match derive::new_mnemonic(n) {
                                    Ok(m) => {
                                        self.seed = m.to_string();
                                        self.new_words = Some(m.to_string());
                                        self.show_seed = true;
                                    }
                                    Err(e) => self.error = Some(e.to_string()),
                                }
                            }
                        }
                    });
                });
                ui.end_row();
                ui.label("Passphrase");
                ui.add(egui::TextEdit::singleline(&mut self.passphrase).password(true).desired_width(520.0).hint_text("optional (BIP 39)"));
                ui.end_row();
                ui.label("Search");
                ui.checkbox(&mut self.use_gpu, "use the GPU when there is one (Metal, Vulkan or DirectX 12)");
                ui.end_row();
            });
            if let Some(w) = &self.new_words {
                ui.add_space(8.0);
                ui.colored_label(theme::WARN, "Write these words down, in order. They are the only backup: this app saves nothing.");
                let words: Vec<&str> = w.split_whitespace().collect();
                egui::Grid::new("words").num_columns(6).show(ui, |ui| {
                    for (i, word) in words.iter().enumerate() {
                        ui.label(RichText::new(format!("{:>2}. {word}", i + 1)).monospace());
                        if i % 6 == 5 {
                            ui.end_row();
                        }
                    }
                });
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let can = !self.opening && !self.seed.trim().is_empty();
                if ui.add_enabled(can, primary("Open wallet")).clicked() {
                    self.open();
                }
                if self.opening {
                    ui.spinner();
                    if let Some(b) = &self.busy {
                        ui.label(b);
                    }
                }
            });
        });
        ui.add_space(10.0);
        ui.label(
            RichText::new(
                "Experimental software, after the PQSB paper's own warning: nothing here has been audited. Use regtest \
                 first and small amounts on mainnet. Each address takes one payment; each spend takes one vault.",
            )
            .weak(),
        );
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let Some(s) = self.session.as_mut() else { return };
        if let Ok(w) = s.wallet.try_lock() {
            s.last = Some((w.tip, w.balance()));
        }
        let (network, kind, url, last) = (s.network, s.kind, s.url.clone(), s.last);
        ui.horizontal(|ui| {
            ui.add(egui::Image::new(&self.logo.small).fit_to_exact_size(egui::vec2(34.0, 34.0)));
            ui.label(title(theme::NAME, 21.0));
            ui.label(RichText::new(format!("v{}", theme::VERSION)).color(theme::MUTED))
                .on_hover_text(format!("{} version {}", theme::NAME, theme::VERSION));
            ui.separator();
            match network {
                Network::Bitcoin => ui.label(RichText::new(" MAINNET ").strong().color(Color32::WHITE).background_color(theme::DANGER)),
                _ => ui.label(RichText::new(" REGTEST ").strong().color(Color32::WHITE).background_color(theme::INFO)),
            };
            let kind_name = if kind == Kind::Electrum { "Electrum" } else { "Esplora" };
            if ui
                .button(format!("{kind_name} · {url}"))
                .on_hover_text("change the Electrum or Esplora server in Settings")
                .clicked()
            {
                self.tab = Tab::Settings;
            }
            if let Some((tip, (c, u))) = last {
                ui.separator();
                ui.label(format!("tip {tip}"));
                ui.separator();
                ui.label(RichText::new(sats(c)).strong());
                if u > 0 {
                    ui.label(format!("+ {} unconfirmed", sats(u)));
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close wallet").clicked() {
                    if let SendState::Searching(p, _) = &self.send {
                        p.cancel.store(true, Ordering::Relaxed);
                    }
                    self.session = None;
                    self.send = SendState::Idle;
                    self.recv = None;
                    self.recv_trace = None;
                    self.show_secrets = false;
                    self.from = None;
                    self.log.clear();
                    return;
                }
                if ui.add_enabled(self.busy.is_none(), egui::Button::new("Sync")).clicked() {
                    self.sync();
                }
                if self.busy.is_some() {
                    ui.spinner();
                }
            });
        });
    }

    fn vaults_ui(&mut self, ui: &mut egui::Ui) {
        let Some(s) = &self.session else { return };
        let Ok(mut w) = s.wallet.try_lock() else {
            ui.spinner();
            return;
        };
        let mut open: Option<VaultId> = None;
        ui.horizontal(|ui| {
            ui.heading("Vaults");
            ui.checkbox(&mut self.show_unused, "show unused");
        });
        ui.label(
            RichText::new("Each vault is one lock and one address, derived at m/8780'/coin'/level'/index'. A vault is funded once and spent once.")
                .weak(),
        );
        ui.add_space(6.0);
        let fee = self.fee().unwrap_or(1.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("vaults").striped(true).num_columns(7).spacing([14.0, 6.0]).show(ui, |ui| {
                for h in ["", "level", "index", "address", "status", "balance", ""] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for v in w.vaults.values() {
                    if !self.show_unused && !v.used() && !v.revealed {
                        continue;
                    }
                    let label = if v.used() { "details" } else { "receive" };
                    let hover = if v.used() {
                        "Open this vault on the Receive page for its keys, secrets and script. It has a transaction: never send to it again."
                    } else {
                        "Open this vault on the Receive page to receive to it (hands its address out) and see its keys, secrets and script."
                    };
                    if ui.small_button(label).on_hover_text(hover).clicked() {
                        open = Some(v.id);
                    }
                    ui.colored_label(safety_color(Safety::of(v.id.bits)), format!("{} bits", v.id.bits))
                        .on_hover_text(Safety::of(v.id.bits).label());
                    ui.label(v.id.index.to_string());
                    let a = v.address.to_string();
                    if ui.add(egui::Label::new(RichText::new(&a).monospace().size(11.0)).sense(egui::Sense::click())).on_hover_text("click to copy").clicked() {
                        ui.ctx().copy_text(a);
                    }
                    let color = match v.status() {
                        "funded" => theme::OK,
                        "funded (unconfirmed)" => theme::WARN,
                        "openings public, funds left" => theme::DANGER,
                        _ => theme::MUTED,
                    };
                    ui.colored_label(color, v.status());
                    ui.label(if v.utxos.is_empty() { String::new() } else { sats(v.balance()) });
                    let cost = spend_cost(&v.lock, fee);
                    if !v.utxos.is_empty() && v.balance() < cost {
                        ui.colored_label(theme::DANGER, format!("worth less than its spend ({})", sats(cost)));
                    } else if v.utxos.len() > 1 {
                        ui.colored_label(theme::DANGER, format!("{} payments to one address: spend one at a time", v.utxos.len()));
                    } else {
                        ui.label("");
                    }
                    ui.end_row();
                }
            });
        });
        if let Some(id) = open {
            let ok = if w.vault(id).used() { Ok(()) } else { w.hand_out(id) };
            match ok {
                Ok(()) => {
                    self.recv = Some(id);
                    self.recv_bits = id.bits;
                    self.tab = Tab::Receive;
                }
                Err(e) => self.error = Some(format!("{e:#}")),
            }
        }
    }

    fn receive_ui(&mut self, ui: &mut egui::Ui) {
        let Some(s) = &self.session else { return };
        let (wallet, chain) = (s.wallet.clone(), s.chain.clone());
        let Ok(mut w) = wallet.try_lock() else {
            ui.spinner();
            return;
        };
        ui.heading("Receive");
        let network = w.network;
        ui.horizontal(|ui| {
            ui.label("Security level");
            egui::ComboBox::from_id_salt("level")
                .selected_text(format!("{} bits · {}", self.recv_bits, Safety::of(self.recv_bits).label()))
                .width(300.0)
                .show_ui(ui, |ui| {
                    for lv in levels_for(network) {
                        let text = RichText::new(format!("{} bits · {}", lv.bits, Safety::of(lv.bits).label()))
                            .color(safety_color(Safety::of(lv.bits)));
                        ui.selectable_value(&mut self.recv_bits, lv.bits, text);
                    }
                });
            if ui.button("New address").clicked() {
                match w.fresh(self.recv_bits) {
                    Ok(id) => self.recv = Some(id),
                    Err(e) => self.error = Some(e.to_string()),
                }
            }
        });
        // The figures of the level, from a lock of it.
        if let Ok(id) = w.peek_fresh(self.recv_bits) {
            let lock = w.vault(id).lock.clone();
            let tries = lock.owner_tries();
            let fee = self.fee().unwrap_or(1.0);
            ui.label(format!(
                "Forgery bound 2^{:.2} a try · signer's expected tries 2^{:.2}{} · a spend is {} vB, {} at {:.1} sat/vB",
                lock.forgery_bound().log2(),
                tries.log2(),
                match self.rate() {
                    Some(r) => format!(" ≈ {} on this machine", duration(tries / r)),
                    None => String::new(),
                },
                lock.spend_vsize(&[34]),
                sats(spend_cost(&lock, fee)),
                fee
            ));
        }
        if let Some(f) = figures(self.recv_bits) {
            let rating = Safety::of(self.recv_bits);
            let worth = btc_estimate(forgery_worth_btc(f.bound));
            let advice = match rating {
                Safety::Unsafe => format!(
                    "Unsafe: once a quantum computer can break the ordinary key, forging a spend of this vault costs about {worth} of mining. Not offered."
                ),
                Safety::Minimum => format!(
                    "Minimum: a forgery costs about {worth} of mining. Keep well below that in one vault, or pick 87 or 88 bits."
                ),
                Safety::Recommended => format!(
                    "Recommended: a forgery costs about {worth} of mining. Keep less than that in one vault; split larger amounts."
                ),
                Safety::Overcautious => format!(
                    "Overcautious: a forgery costs about {worth} of mining, but signing takes days. 87 or 88 bits are enough for most amounts."
                ),
            };
            ui.colored_label(safety_color(rating), advice);
        }
        ui.add_space(10.0);
        if let Some(id) = self.recv {
            let v = w.vault(id);
            let addr = v.address.to_string();
            ui.group(|ui| {
                ui.label(format!("Vault {} bits / {}", id.bits, id.index));
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&addr).monospace().size(15.0));
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(addr.clone());
                    }
                });
                if v.used() {
                    ui.colored_label(
                        theme::DANGER,
                        format!(
                            "Do not send to this address: it already has a transaction ({}). It is shown for its details only; \
                             use New address to receive.",
                            v.status()
                        ),
                    );
                } else {
                    qr(ui, &addr.to_uppercase(), 220.0);
                    ui.colored_label(
                        theme::WARN,
                        "Send exactly one payment to this address, of more than its spend cost. It is never handed out again.",
                    );
                }
                if w.beyond_gap(id) {
                    ui.colored_label(theme::DANGER, format!("This address is past the {} unused addresses a restore scans: fund earlier ones first, or raise the gap limit in Settings.", w.gap));
                }
                if v.used() {
                    ui.colored_label(theme::OK, format!("Received: {}", v.status()));
                }
            });
            egui::CollapsingHeader::new(RichText::new("Test a spend of this vault (dry run)").strong())
                .id_salt(("dryrun", id.bits, id.index))
                .default_open(!matches!(self.dry, DryRun::Idle) || !self.dry_funding.is_empty())
                .show(ui, |ui| self.dry_run_ui(ui, id, &w));
            script_ui(ui, &v.lock, &addr, id);
            if self.recv_trace.as_ref().is_none_or(|(t, _)| *t != id) {
                match w.trace(id) {
                    Ok(t) => self.recv_trace = Some((id, Arc::new(t))),
                    Err(e) => self.error = Some(format!("{e:#}")),
                }
            }
            if let Some((_, t)) = &self.recv_trace {
                let (lock, t) = (v.lock.clone(), t.clone());
                egui::CollapsingHeader::new(RichText::new("How this address is made: keys, secrets and their derivation").strong())
                    .id_salt(("details", id.bits, id.index))
                    .default_open(cfg!(feature = "autopilot"))
                    .show(ui, |ui| vault_details_ui(ui, &lock, &t, &v.address.to_string(), &mut self.show_secrets));
            }
            if network == Network::Regtest {
                ui.horizontal(|ui| {
                    ui.label("nigiri faucet");
                    ui.add(egui::TextEdit::singleline(&mut self.faucet_url).desired_width(200.0));
                    ui.add(egui::TextEdit::singleline(&mut self.faucet_btc).desired_width(60.0));
                    ui.label("BTC");
                    if ui.button("Fund").clicked() {
                        let (url, btc, tx) = (self.faucet_url.clone(), self.faucet_btc.parse::<f64>().unwrap_or(0.01), self.tx.clone());
                        let a = addr.clone();
                        let wallet = wallet.clone();
                        let chain = chain.clone();
                        self.busy = Some("faucet".into());
                        std::thread::spawn(move || match chain::nigiri_faucet(&url, &a, btc) {
                            Ok(r) => {
                                let _ = tx.send(Msg::Log(format!("faucet: {r}")));
                                // Wait for the indexer, then sync.
                                for _ in 0..40 {
                                    std::thread::sleep(Duration::from_millis(500));
                                    let mut w = wallet.lock().unwrap();
                                    if w.sync(chain.as_ref(), &|_| {}).is_ok() && w.vault(id).used() {
                                        break;
                                    }
                                }
                                let _ = tx.send(Msg::Synced(None));
                            }
                            Err(e) => {
                                let _ = tx.send(Msg::Error(format!("{e:#}")));
                            }
                        });
                    }
                });
            }
        }
    }

    /// The dry run: paste a transaction that pays this vault, give an address, and get a spend of that whole coin,
    /// searched and checked like a real one, to test on one's own node. Nothing is broadcast or reserved.
    fn dry_run_ui(&mut self, ui: &mut egui::Ui, id: VaultId, w: &Wallet) {
        let network = w.network;
        let v = w.vault(id);
        match &self.dry {
            DryRun::Searching(p, expected, at) if *at == id => {
                search_progress_ui(ui, p, *expected);
                return;
            }
            DryRun::Searching(_, _, at) => {
                ui.label(format!("A dry run of vault {} bits / {} is searching. Open that vault to follow it.", at.bits, at.index));
                return;
            }
            DryRun::Found(f, at, funding, value) if *at == id => {
                let (tx, funding, value) = (f.tx.clone(), funding.clone(), *value);
                let fee = value.saturating_sub(tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>());
                ui.colored_label(theme::OK, format!("Spend found in {} tries, {:.1} s, and checked here.", f.tries, f.seconds));
                egui::Grid::new("dry-found").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                    ui.label("spends");
                    ui.label(RichText::new(format!("{}:{} · {}", funding.compute_txid(), tx.input[0].previous_output.vout, sats(value))).monospace());
                    ui.end_row();
                    for o in &tx.output {
                        ui.label(RichText::new("pays").strong());
                        let a = Address::from_script(&o.script_pubkey, network).map(|a| a.to_string()).unwrap_or_default();
                        ui.label(format!("{} to {a}", sats(o.value.to_sat())));
                        ui.end_row();
                    }
                    ui.label("fee");
                    ui.label(format!("{} ({} vB, {:.2} sat/vB)", sats(fee), tx.vsize(), fee as f64 / tx.vsize() as f64));
                    ui.end_row();
                    ui.label("checks");
                    ui.label(format!(
                        "Bitcoin Core consensus: accepted · one satoshi less: refused · relay limits: hold · no RBF · a forger is left {} arrangements",
                        f.arrangements
                    ));
                    ui.end_row();
                });
                ui.add_space(6.0);
                ui.colored_label(
                    theme::DANGER,
                    "This is a real, signed transaction. If it is broadcast, it moves the coin to the address above. It also \
                     shows 9 of this vault's openings: keep it private. Check it only with testmempoolaccept, which sends nothing.",
                );
                let (package, alone) = crate::dryrun::node_commands(&funding, &tx);
                hex_box(ui, "Funding transaction", &bitcoin::consensus::encode::serialize_hex(funding.as_ref()));
                hex_box(ui, "Spend of the vault", &bitcoin::consensus::encode::serialize_hex(&tx));
                ui.add_space(4.0);
                ui.label("Check both on your own Bitcoin Core node (22 or later):");
                hex_box(ui, "If the funding transaction is not broadcast yet: both together", &package);
                hex_box(ui, "If it is already in the mempool or a block: the spend alone", &alone);
                ui.label(RichText::new("Each result should say \"allowed\": true.").weak());
                if ui.button("New dry run").clicked() {
                    self.dry = DryRun::Idle;
                }
                return;
            }
            _ => {}
        }
        ui.label(
            RichText::new(
                "Paste a transaction that pays this vault. It can be one you have not broadcast. The wallet then \
                 searches a spend of that whole coin to an address you choose, the same way as a real spend. Nothing \
                 is broadcast: you get both transactions to check on your own node.",
            )
            .weak(),
        );
        egui::Grid::new("dry-form").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("Funding transaction (hex)");
            ui.add(egui::TextEdit::multiline(&mut self.dry_funding).desired_rows(3).desired_width(520.0).font(egui::TextStyle::Monospace));
            ui.end_row();
            if network == Network::Regtest {
                ui.label("");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.faucet_btc).desired_width(60.0));
                    ui.label("BTC");
                    let btc = self.faucet_btc.trim().parse::<f64>().ok().filter(|b| *b > 0.0 && b.is_finite());
                    if ui
                        .add_enabled(btc.is_some() && self.busy.is_none(), egui::Button::new("Make one with nigiri"))
                        .on_hover_text(format!(
                            "nigiri's Bitcoin Core wallet ({}) makes and signs a payment to this vault. It is not \
                             broadcast and no block is mined.",
                            chain::NIGIRI_RPC
                        ))
                        .clicked()
                    {
                        let (tx, addr, btc) = (self.tx.clone(), v.address.to_string(), btc.unwrap());
                        self.busy = Some("nigiri: making a payment".into());
                        std::thread::spawn(move || {
                            let _ = match chain::core_unbroadcast_payment(chain::NIGIRI_RPC, chain::NIGIRI_RPC_AUTH, &addr, btc) {
                                Ok(hex) => tx.send(Msg::DryRunFunding(hex)),
                                Err(e) => tx.send(Msg::Error(format!("nigiri: {e:#}"))),
                            };
                        });
                    }
                    ui.label(RichText::new("signed by nigiri's node, not broadcast").weak());
                });
                ui.end_row();
            }
            ui.label("Pay to");
            ui.add(egui::TextEdit::singleline(&mut self.dry_to).desired_width(520.0).hint_text("address"));
            ui.end_row();
            ui.label("Fee rate (sat/vB)");
            ui.add(egui::TextEdit::singleline(&mut self.fee_rate).desired_width(80.0));
            ui.end_row();
        });
        if self.dry_funding.trim().is_empty() {
            return;
        }
        let funding = match crate::dryrun::parse_funding(&self.dry_funding, &v.spk) {
            Ok(f) => f,
            Err(e) => {
                ui.colored_label(theme::DANGER, format!("{e:#}"));
                return;
            }
        };
        let to = match Address::from_str(self.dry_to.trim()).map_err(|e| e.to_string()).and_then(|a| a.require_network(network).map_err(|e| e.to_string())) {
            Ok(a) => a,
            Err(_) if self.dry_to.trim().is_empty() => {
                ui.label(format!("Pays this vault {} (output {}). Now enter the address to pay.", sats(funding.value), funding.vout));
                return;
            }
            Err(e) => {
                ui.colored_label(theme::DANGER, format!("address: {e}"));
                return;
            }
        };
        let Some(fee_rate) = self.fee() else {
            ui.colored_label(theme::DANGER, "enter a fee rate of at least 1 sat/vB");
            return;
        };
        let to_spk = to.script_pubkey();
        let sweep = match crate::dryrun::plan(&v.lock, &funding, &to_spk, fee_rate) {
            Ok(s) => s,
            Err(e) => {
                ui.colored_label(theme::DANGER, format!("{e:#}"));
                return;
            }
        };
        ui.group(|ui| {
            ui.label(format!(
                "Spend {} (output {}): pay {} · fee {} for {} vB · no change",
                sats(funding.value),
                funding.vout,
                sats(sweep.send),
                sats(sweep.fee),
                sweep.vsize
            ));
            if funding.outputs_to_vault > 1 {
                ui.colored_label(theme::WARN, format!("This transaction pays the vault {} times; the dry run spends the first.", funding.outputs_to_vault));
            }
            if let Some(o) = w.vaults.values().find(|x| x.spk == to_spk) {
                ui.colored_label(theme::WARN, format!("The address to pay is vault {} bits / {} of this wallet.", o.id.bits, o.id.index));
            }
            ui.label(format!(
                "Search: 2^{:.2} expected tries{}",
                v.lock.owner_tries().log2(),
                match self.rate() {
                    Some(r) => format!(", about {} here", duration(v.lock.owner_tries() / r)),
                    None => String::new(),
                }
            ));
        });
        self.engine_picker(ui);
        let send_busy = matches!(self.send, SendState::Searching(..));
        if send_busy {
            ui.label(RichText::new("A spend on the Send page is searching: wait for it, or cancel it, first.").weak());
        }
        if ui.add_enabled(!send_busy, primary("Find dry-run spend")).clicked() || std::mem::take(&mut self.press_dry) {
            let engine = self.session.as_ref().unwrap().engine();
            let (lock, spk, value, plan) = (v.lock.clone(), v.spk.clone(), funding.value, sweep.plan);
            let funding_tx = Box::new(funding.tx);
            let p = Arc::new(Progress::default());
            self.dry = DryRun::Searching(p.clone(), lock.owner_tries(), id);
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let mut e = engine.lock().unwrap();
                let res = search::search(&lock, &plan, e.as_mut(), &p).and_then(|f| verify::all(&f.tx, &spk, value).map(|_| f));
                let _ = match res {
                    Ok(f) => tx.send(Msg::DryRunFound(Box::new(f), id, funding_tx, value)),
                    Err(err) => tx.send(Msg::DryRunFailed(format!("{err:#}"))),
                };
            });
        }
    }

    fn send_ui(&mut self, ui: &mut egui::Ui) {
        let Some(s) = &self.session else { return };
        let (wallet, chain) = (s.wallet.clone(), s.chain.clone());
        ui.heading("Send");
        // Searching, found, sent: their own panels.
        match &self.send {
            SendState::Searching(p, expected) => {
                search_progress_ui(ui, p, *expected);
                return;
            }
            SendState::Found(f, id, fee) => {
                let (id, fee) = (*id, *fee);
                let tx = f.tx.clone();
                // Which outputs pay this wallet's own vaults: the change always does.
                let (net, own): (_, Vec<Option<VaultId>>) = {
                    let w = wallet.lock().unwrap();
                    let own = tx
                        .output
                        .iter()
                        .map(|o| w.vaults.values().find(|v| v.spk == o.script_pubkey).map(|v| v.id))
                        .collect();
                    (w.network, own)
                };
                ui.colored_label(theme::OK, format!("Spend found in {} tries, {:.1} s.", f.tries, f.seconds));
                egui::Grid::new("found").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                    ui.label("txid");
                    ui.label(RichText::new(tx.compute_txid().to_string()).monospace());
                    ui.end_row();
                    // The draft puts the payment first and the change, when there is any, second.
                    let n = tx.output.len();
                    for (i, o) in tx.output.iter().enumerate() {
                        let change = n == 2 && i == 1;
                        if change {
                            ui.label(RichText::new("change").strong().color(theme::INFO));
                        } else {
                            ui.label(RichText::new("pays").strong());
                        }
                        let a = Address::from_script(&o.script_pubkey, net).map(|a| a.to_string()).unwrap_or_default();
                        let whose = match (own[i], change) {
                            (Some(v), true) => format!("  ·  back to you: fresh vault {} bits / {}", v.bits, v.index),
                            (Some(v), false) => format!("  ·  your own vault {} bits / {}", v.bits, v.index),
                            (None, _) => String::new(),
                        };
                        ui.horizontal(|ui| {
                            ui.label(format!("{} to", sats(o.value.to_sat())));
                            ui.label(RichText::new(a).monospace());
                            if !whose.is_empty() {
                                ui.label(RichText::new(whose).color(if change { theme::INFO } else { theme::WARN }));
                            }
                        });
                        ui.end_row();
                    }
                    ui.label("fee");
                    ui.label(format!("{} ({} vB, {:.2} sat/vB){}", sats(fee), tx.vsize(), fee as f64 / tx.vsize() as f64,
                        if f.bump > 0 { format!(", {} of it from the search's nonce", sats(f.bump)) } else { String::new() }));
                    ui.end_row();
                    ui.label("checks");
                    ui.label(format!(
                        "Bitcoin Core consensus: accepted · one satoshi less: refused · relay limits: hold · no RBF (sequence 0xffffffff) · a forger is left {} arrangements",
                        f.arrangements
                    ));
                    ui.end_row();
                });
                {
                    let lock = wallet.lock().unwrap().vault(id).lock.clone();
                    egui::CollapsingHeader::new(RichText::new("The openings this spend selected").strong())
                        .id_salt("selected")
                        .default_open(true)
                        .show(ui, |ui| selection_ui(ui, &lock, f, &mut self.show_secrets));
                }
                ui.label(RichText::new("Nothing is public until you broadcast: discarding shows no opening.").weak());
                if net == Network::Bitcoin {
                    ui.checkbox(&mut self.confirm_mainnet, "I understand this is experimental software spending real bitcoin");
                }
                ui.horizontal(|ui| {
                    let ok = net != Network::Bitcoin || self.confirm_mainnet;
                    if ui.add_enabled(ok && self.busy.is_none(), primary("Broadcast")).clicked() {
                        self.busy = Some("broadcasting".into());
                        let (tx_, wallet, chain) = (self.tx.clone(), wallet.clone(), chain.clone());
                        std::thread::spawn(move || {
                            // The vault must still be unspent and not yet broadcast from: never two different spends.
                            {
                                let w = wallet.lock().unwrap();
                                if w.broadcast_from.contains(&id) {
                                    let _ = tx_.send(Msg::Error("a spend of this vault was already broadcast".into()));
                                    return;
                                }
                            }
                            match chain.broadcast(&tx) {
                                Ok(txid) => {
                                    wallet.lock().unwrap().mark_broadcast(id);
                                    let _ = tx_.send(Msg::Broadcast(txid));
                                }
                                Err(e) => {
                                    let _ = tx_.send(Msg::Error(format!("broadcast: {e:#}")));
                                }
                            }
                        });
                    }
                    if ui.button("Discard").clicked() {
                        self.send = SendState::Idle;
                    }
                });
                return;
            }
            SendState::Sent(txid) => {
                ui.colored_label(theme::OK, format!("Broadcast: {txid}"));
                if ui.button("New payment").clicked() {
                    self.send = SendState::Idle;
                    self.from = None;
                    self.amount.clear();
                    self.to.clear();
                }
                return;
            }
            SendState::Idle => {}
        }

        let Ok(mut w) = wallet.try_lock() else {
            ui.spinner();
            return;
        };
        let network = w.network;
        let coins = w.spendable();
        if coins.is_empty() {
            ui.label("No funded vault yet.");
            return;
        }
        ui.label(RichText::new("A spend takes one vault's coin. Any change goes to a fresh vault of the same level.").weak());
        egui::Grid::new("send").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("From");
            let label = |id: &VaultId, v: u64, h: Option<u32>| {
                format!("{} bits / {} — {}{}", id.bits, id.index, sats(v), if h.is_none() { " (unconfirmed)" } else { "" })
            };
            let sel = self
                .from
                .and_then(|(id, op)| coins.iter().find(|(i, u)| *i == id && u.outpoint == op))
                .map(|(id, u)| label(id, u.value, u.height))
                .unwrap_or("choose a vault".into());
            egui::ComboBox::from_id_salt("from").width(380.0).selected_text(sel).show_ui(ui, |ui| {
                for (id, u) in &coins {
                    ui.selectable_value(&mut self.from, Some((*id, u.outpoint)), label(id, u.value, u.height));
                }
            });
            ui.end_row();
            ui.label("To");
            ui.add(egui::TextEdit::singleline(&mut self.to).desired_width(520.0).hint_text("address"));
            ui.end_row();
            ui.label("Amount (sats)");
            ui.horizontal(|ui| {
                ui.add_enabled(!self.max, egui::TextEdit::singleline(&mut self.amount).desired_width(160.0));
                ui.checkbox(&mut self.max, "send everything (no change)");
            });
            ui.end_row();
            ui.label("Fee rate (sat/vB)");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.fee_rate).desired_width(80.0));
                if ui.button("estimate").clicked() {
                    match chain.fee_rate(6) {
                        Ok(Some(f)) => self.fee_rate = format!("{:.1}", f.max(1.0)),
                        Ok(None) => self.error = Some("the server has no fee estimate".into()),
                        Err(e) => self.error = Some(format!("{e:#}")),
                    }
                }
            });
            ui.end_row();
        });
        let Some((id, op)) = self.from else { return };
        if w.vault(id).spent_from {
            ui.checkbox(&mut self.override_reuse, "spend from this vault although its openings are public (reduced security)");
        }
        // Check the draft on every frame; reserve the change vault only when the search starts.
        let to = Address::from_str(self.to.trim()).map_err(|e| e.to_string()).and_then(|a| a.require_network(network).map_err(|e| e.to_string()));
        let amount = if self.max { Ok(None) } else { self.amount.trim().replace(['_', ','], "").parse::<u64>().map(Some).map_err(|_| "enter an amount in sats".to_string()) };
        let fee = self.fee().ok_or("enter a fee rate of at least 1 sat/vB".to_string());
        let draft = match (&to, &amount, &fee) {
            (Ok(to), Ok(amount), Ok(fee)) => w.draft(id, op, to, *amount, *fee, self.override_reuse, false).map_err(|e| e.to_string()),
            (Err(e), _, _) if self.to.trim().is_empty() => Err(format!("enter an address ({e})")).map_err(|_: String| "enter an address".to_string()),
            (Err(e), _, _) => Err(format!("address: {e}")),
            (_, Err(e), _) | (_, _, Err(e)) => Err(e.clone()),
        };
        ui.add_space(8.0);
        match draft {
            Err(e) => {
                ui.colored_label(theme::DANGER, e);
            }
            Ok(d) => {
                let lock = w.vault(id).lock.clone();
                ui.group(|ui| {
                    ui.label(format!("Pay {} · fee {} for {} vB", sats(d.amount), sats(d.fee), d.vsize));
                    if d.change > 0 {
                        ui.label(format!(
                            "Change {} to fresh vault {} bits / {} (spending it later costs about {})",
                            sats(d.change),
                            d.change_vault.unwrap().bits,
                            d.change_vault.unwrap().index,
                            sats(d.change_spend_cost)
                        ));
                    } else {
                        ui.label("No change.");
                    }
                    ui.label(format!(
                        "Search: 2^{:.2} expected tries{}; the fee may rise by up to {} if it runs past 2^32 tries a round.",
                        lock.owner_tries().log2(),
                        match self.rate() {
                            Some(r) => format!(", about {} here", duration(lock.owner_tries() / r)),
                            None => String::new(),
                        },
                        sats(d.nonce_room)
                    ));
                    for wn in &d.warnings {
                        ui.colored_label(theme::WARN, wn);
                    }
                });
                self.engine_picker(ui);
                let dry_busy = matches!(self.dry, DryRun::Searching(..));
                if dry_busy {
                    ui.label(RichText::new("A dry run on the Receive page is searching: wait for it, or cancel it, first.").weak());
                }
                if ui.add_enabled(!dry_busy, primary("Find spend")).clicked() {
                    let engine = self.session.as_ref().unwrap().engine();
                    let (to, amount, fee) = (to.clone().unwrap(), amount.clone().unwrap(), fee.clone().unwrap());
                    match w.draft(id, op, &to, amount, fee, self.override_reuse, true) {
                        Ok(d) => {
                            let p = Arc::new(Progress::default());
                            let expected = lock.owner_tries();
                            self.send = SendState::Searching(p.clone(), expected);
                            let (tx, spk, value) = (self.tx.clone(), w.vault(id).spk.clone(), d.utxo.value);
                            std::thread::spawn(move || {
                                let mut e = engine.lock().unwrap();
                                let res = search::search(&lock, &d.plan, e.as_mut(), &p)
                                    .and_then(|f| verify::all(&f.tx, &spk, value).map(|_| f));
                                let _ = match res {
                                    Ok(f) => tx.send(Msg::Found(Box::new(f), id, value)),
                                    Err(err) => tx.send(Msg::SearchFailed(format!("{err:#}"))),
                                };
                            });
                        }
                        Err(e) => self.error = Some(e.to_string()),
                    }
                }
            }
        }
    }

    #[cfg(feature = "autopilot")]
    fn find_spend_for_pilot(&mut self) {
        let s = self.session.as_ref().unwrap();
        let (wallet, engine) = (s.wallet.clone(), s.engine());
        let mut w = wallet.lock().unwrap();
        let (id, op) = self.from.unwrap();
        let to = Address::from_str(&self.to).unwrap().require_network(w.network).unwrap();
        let d = w.draft(id, op, &to, Some(self.amount.parse().unwrap()), self.fee().unwrap(), false, true).unwrap();
        let lock = w.vault(id).lock.clone();
        let p = Arc::new(Progress::default());
        self.send = SendState::Searching(p.clone(), lock.owner_tries());
        let (tx, spk, value) = (self.tx.clone(), w.vault(id).spk.clone(), d.utxo.value);
        std::thread::spawn(move || {
            let mut e = engine.lock().unwrap();
            let res = search::search(&lock, &d.plan, e.as_mut(), &p).and_then(|f| verify::all(&f.tx, &spk, value).map(|_| f));
            let _ = match res {
                Ok(f) => tx.send(Msg::Found(Box::new(f), id, value)),
                Err(err) => tx.send(Msg::SearchFailed(format!("{err:#}"))),
            };
        });
    }

    fn history_ui(&mut self, ui: &mut egui::Ui) {
        let Some(s) = &self.session else { return };
        let Ok(w) = s.wallet.try_lock() else {
            ui.spinner();
            return;
        };
        ui.heading("History");
        ui.label(RichText::new("Every transaction that pays or spends one of the vaults, as of the last sync. Click a txid to copy it.").weak());
        ui.add_space(6.0);
        let history = w.history();
        if history.is_empty() {
            ui.label("No transactions yet.");
            return;
        }
        let (network, tip) = (w.network, w.tip);
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("history").striped(true).num_columns(6).spacing([14.0, 6.0]).show(ui, |ui| {
                for h in ["status", "txid", "amount", "fee", "vaults", "other side"] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for e in &history {
                    match e.height {
                        Some(h) => ui.label(format!("{} conf. (block {h})", tip.saturating_sub(h) + 1)),
                        None => ui.colored_label(theme::WARN, "unconfirmed"),
                    };
                    let t = e.txid.to_string();
                    let short = format!("{}…{}", &t[..10], &t[t.len() - 6..]);
                    if ui
                        .add(egui::Label::new(RichText::new(short).monospace()).sense(egui::Sense::click()))
                        .on_hover_text(&t)
                        .clicked()
                    {
                        ui.ctx().copy_text(t.clone());
                    }
                    let net = e.net();
                    if e.spent > 0 && e.received > 0 && net < 0 {
                        ui.colored_label(theme::DANGER, format!("−{} (change {})", sats(net.unsigned_abs()), sats(e.received)));
                    } else if net < 0 {
                        ui.colored_label(theme::DANGER, format!("−{}", sats(net.unsigned_abs())));
                    } else if e.spent > 0 {
                        ui.label(format!("+{} (between vaults)", sats(net as u64)));
                    } else {
                        ui.colored_label(theme::OK, format!("+{}", sats(net as u64)));
                    }
                    ui.label(match (e.fee, e.spent) {
                        (Some(f), s) if s > 0 => sats(f),
                        _ => String::new(),
                    });
                    ui.label(e.vaults.iter().map(|v| format!("{}/{}", v.bits, v.index)).collect::<Vec<_>>().join(", "))
                        .on_hover_text("level bits / index");
                    let others: Vec<String> = e
                        .external
                        .iter()
                        .map(|(spk, v)| {
                            let a = Address::from_script(spk, network).map(|a| a.to_string()).unwrap_or_else(|_| "non-standard".into());
                            format!("{a} ({})", sats(*v))
                        })
                        .collect();
                    if e.spent > 0 {
                        ui.label(RichText::new(others.join("\n")).monospace().size(11.0));
                    } else {
                        ui.label(RichText::new("received").weak());
                    }
                    ui.end_row();
                }
            });
        });
    }

    fn engine_ui(&mut self, ui: &mut egui::Ui) {
        let Some(s) = &self.session else { return };
        let network = s.network;
        ui.heading("Search engine");
        self.engine_picker(ui);
        ui.horizontal(|ui| {
            if ui.add_enabled(self.busy.is_none(), egui::Button::new("Measure the rate")).clicked() {
                self.benchmark();
            }
            if let Some(r) = self.rate() {
                ui.label(format!("{:.1} million tries a second", r / 1e6));
            }
        });
        ui.add_space(8.0);
        egui::Grid::new("levels").striped(true).num_columns(8).spacing([16.0, 4.0]).show(ui, |ui| {
            for h in ["level", "rating", "a forgery pays above", "positions / pins", "forger's bound a try", "signer's tries", "expected here", "spend size"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for lv in levels_for(network) {
                let Some(f) = figures(lv.bits) else { continue };
                ui.label(format!("{} bits", lv.bits));
                safety_label(ui, lv.bits);
                ui.label(btc_estimate(forgery_worth_btc(f.bound)));
                ui.label(format!("{} / {}, {} commitments", f.h, f.k, f.n));
                ui.label(format!("2^{:.2}", f.bound.log2()));
                ui.label(format!("2^{:.2}", f.tries.log2()));
                ui.label(self.rate().map(|r| duration(f.tries / r)).unwrap_or("measure first".into()));
                ui.label(format!("{} vB", f.vsize));
                ui.end_row();
            }
        });
        ui.add_space(10.0);
        ui.label(
            RichText::new(
                "A try is one nLockTime: the input is final (sequence 0xffffffff, no RBF), so the locktime binds nothing and \
                 all 2^32 values are free. After 2^32 tries the fee rises by one satoshi and the search goes on.",
            )
            .weak(),
        );
        ui.add_space(6.0);
        ui.label(RichText::new(SAFETY_NOTE).weak());
    }
}

const SAFETY_NOTE: &str = "Ratings: a level's bits bound a forger who sees a spend before it is mined and has a quantum \
    computer to break its ordinary key; until then, and while unspent, every vault has about 150-bit security. \
    'A forgery pays above' is the PQSB paper's estimate of scale: the forger's tries priced as mining at today's \
    difficulty (2^79.04 hashes a block, 3.125 BTC). A vault holding more than that is worth attacking. Not a proof.";

/// A running search: its engine, tries against the expected number, rate, and a Cancel button.
fn search_progress_ui(ui: &mut egui::Ui, p: &Progress, expected: f64) {
    let tries = p.tries.load(Ordering::Relaxed) as f64;
    let rate = p.rate();
    ui.label(format!("Searching on {}", p.engine.lock().unwrap()));
    ui.add(egui::ProgressBar::new((tries / expected).min(1.0) as f32).text(format!(
        "{:.2e} of {:.2e} expected tries ({:.0}%)",
        tries,
        expected,
        100.0 * tries / expected
    )));
    ui.label(format!(
        "{:.1} million tries/s · {} reports checked · expected about {} in all{}",
        rate / 1e6,
        p.reports.load(Ordering::Relaxed),
        duration(expected / rate.max(1.0)),
        match p.bump.load(Ordering::Relaxed) {
            0 => String::new(),
            b => format!(" · fee +{b} sats (nonce)"),
        }
    ));
    ui.label(RichText::new("A search may take several times the expected tries, or far fewer: each try is a fresh chance.").weak());
    if ui.button("Cancel").clicked() {
        p.cancel.store(true, Ordering::Relaxed);
    }
    ui.ctx().request_repaint_after(Duration::from_millis(250));
}

/// A long hex string in a read-only box that wraps, with a Copy button.
fn hex_box(ui: &mut egui::Ui, label: &str, hex: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).strong());
        if ui.button("Copy").clicked() {
            ui.ctx().copy_text(hex.to_string());
        }
    });
    let mut shown = hex.to_string();
    egui::ScrollArea::vertical().id_salt(label).max_height(90.0).show(ui, |ui| {
        ui.add(egui::TextEdit::multiline(&mut shown).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).interactive(true));
    });
}

fn safety_color(s: Safety) -> Color32 {
    match s {
        Safety::Unsafe => theme::DANGER,
        Safety::Minimum => theme::WARN,
        Safety::Recommended => theme::OK,
        Safety::Overcautious => theme::INFO,
    }
}

fn safety_label(ui: &mut egui::Ui, bits: u32) {
    let s = Safety::of(bits);
    ui.colored_label(safety_color(s), s.label());
}

/// An estimate in BTC, to two significant figures.
fn btc_estimate(btc: f64) -> String {
    if btc < 0.01 {
        format!("≈ {}", sats((btc * 1e8).round() as u64))
    } else if btc < 10.0 {
        format!("≈ {btc:.2} BTC")
    } else {
        let digits = btc.log10().floor() as i32 - 1;
        let r = (btc / 10f64.powi(digits)).round() * 10f64.powi(digits);
        format!("≈ {} BTC", crate::wallet::fmt_sats(r as u64))
    }
}

// ------------------------------------------------------------------------------------------------ information

fn information_ui(ui: &mut egui::Ui, logo: &theme::Logo) {
    let link = |ui: &mut egui::Ui, label: &str, url: &str| {
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{label}:")).color(theme::MUTED));
            ui.hyperlink_to(url, url);
        });
    };
    let card = |ui: &mut egui::Ui, add: &mut dyn FnMut(&mut egui::Ui)| {
        egui::Frame::new()
            .fill(theme::CARD)
            .stroke(egui::Stroke::new(1.0_f32, theme::PRIMARY_MILD))
            .corner_radius(12)
            .inner_margin(16)
            .show(ui, |ui| {
                ui.set_width(ui.available_width().min(860.0));
                add(ui)
            });
        ui.add_space(12.0);
    };
    ui.horizontal(|ui| {
        ui.add(egui::Image::new(&logo.large).fit_to_exact_size(egui::vec2(96.0, 96.0)));
        ui.vertical(|ui| {
            ui.add_space(14.0);
            ui.label(title(theme::NAME, 30.0));
            ui.label(RichText::new(format!("version {}", theme::VERSION)).color(theme::MUTED));
        });
    });
    ui.add_space(10.0);

    card(ui, &mut |ui| {
        ui.label(title("Thank you, Espresso Systems", 22.0));
        ui.label(
            "This wallet is built on PQSB, Practical Quantum Safe Bitcoin, by Espresso Systems: hash-based one-time \
             signatures checked by today's Bitcoin Script, with no soft fork. Every lock this wallet makes is their SegWit \
             construction, the P2WSH lock with pins, ported line by line from their reference implementation and checked \
             against it byte for byte. Thank you for the research, the paper, and for publishing all of it in the open.",
        );
        ui.add_space(4.0);
        link(ui, "Repository", "https://github.com/EspressoSystems/PQSB");
        link(ui, "Paper", "https://github.com/EspressoSystems/PQSB/tree/main/Paper");
        link(ui, "Website", "https://www.espressosys.com");
        ui.label(
            RichText::new(
                "\"Practical Quantum Safe Bitcoin. Introspection Signatures: Hash-Based One-Time Signatures for Bitcoin Script\", \
                 Espresso Systems, December 2026.",
            )
            .italics()
            .color(theme::MUTED),
        );
    });

    card(ui, &mut |ui| {
        ui.label(title("Peach Bitcoin", 22.0));
        ui.label(
            "Peach is a non-custodial, peer-to-peer marketplace to buy and sell bitcoin without KYC, on iOS, Android and \
             the web.",
        );
        ui.add_space(4.0);
        link(ui, "Website", "https://peachbitcoin.com");
        link(ui, "Web app", "https://web.peachbitcoin.com");
        link(ui, "Docs", "https://docs.peachbitcoin.com");
        link(ui, "iOS", "https://apps.apple.com/app/peach-bitcoin-wallet/id6759166906");
        link(ui, "Android", "https://play.google.com/store/apps/details?id=com.peachbitcoin.peach.mainnet");
        link(ui, "GitHub", "https://github.com/Peach2Peach");
        ui.add_space(6.0);
        ui.label(RichText::new("Follow Peach").strong());
        link(ui, "X", "https://x.com/peachbitcoin");
        link(ui, "Nostr", "https://snort.social/p/npub15369wu3wzzar5fclhecyqfv683x69n6nhlg7rxqnsg2dydgxflpq3apswl");
        link(ui, "Instagram", "https://www.instagram.com/peachbitcoin/");
        link(ui, "YouTube", "https://www.youtube.com/@peachbitcoin");
        link(ui, "Telegram", "https://t.me/+vhBVLv6zoLgyYjlk");
        link(ui, "Discord", "https://discord.gg/ypeHz3SW54");
    });

    card(ui, &mut |ui| {
        ui.label(title("Before you use it", 22.0));
        ui.colored_label(
            theme::DANGER,
            "Experimental software. Neither PQSB nor this wallet has been audited. Use regtest first, then small amounts.",
        );
        ui.label(
            "Nothing is written to disk: the seed is asked for each time and every vault is found again by scanning. \
             No RBF, no address reuse, one vault a spend, and change below its own spend cost is refused.",
        );
    });

    card(ui, &mut |ui| {
        ui.label(title("Built with", 22.0));
        ui.label(
            "rust-bitcoin, Bitcoin Core's consensus library (libbitcoinconsensus), egui, wgpu (Metal, Vulkan, DirectX 12), \
             electrum-client, esplora-client, and the Baloo 2 typeface (SIL Open Font License).",
        );
    });
}

// ------------------------------------------------------------------------------------------------ details

/// The whole witness script of a vault, to copy and check elsewhere, with its decoding.
fn script_ui(ui: &mut egui::Ui, lock: &PinLock, address: &str, id: VaultId) {
    let hex_text = hex::encode(&lock.script);
    let asm = bitcoin::Script::from_bytes(&lock.script).to_asm_string();
    let program = hex::encode(&lock.script_pubkey().as_bytes()[2..]);
    egui::CollapsingHeader::new(RichText::new(format!("The address's script: {} bytes", lock.script.len())).strong())
        .id_salt(("script", id.bits, id.index))
        .default_open(true)
        .show(ui, |ui| {
            ui.label(
                RichText::new(
                    "This is a P2WSH address (BIP 141): bech32 of witness version 0 and SHA256(script). Anyone can check it: \
                     Bitcoin Core's `bitcoin-cli decodescript <hex>` prints this address under \"segwit\" / \"address\" \
                     (testnet or regtest form on those networks), and any SHA256 tool on the hex bytes gives the program below.",
                )
                .weak()
                .size(12.0),
            );
            ui.horizontal(|ui| {
                if ui.button("Copy script (hex)").clicked() {
                    ui.ctx().copy_text(hex_text.clone());
                }
                if ui.button("Copy script (ASM)").clicked() {
                    ui.ctx().copy_text(asm.clone());
                }
                if ui.button("Copy address").clicked() {
                    ui.ctx().copy_text(address.to_string());
                }
            });
            ui.horizontal(|ui| {
                ui.label("SHA256(script)");
                ui.label(RichText::new(&program).monospace().size(11.5));
            });
            ui.horizontal(|ui| {
                ui.label("address");
                ui.label(RichText::new(address).monospace().size(11.5));
            });
            ui.label(RichText::new("hex").strong());
            ui.add(
                egui::TextEdit::multiline(&mut hex_text.as_str())
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .desired_rows(4),
            );
            egui::CollapsingHeader::new("as opcodes (ASM)").id_salt(("asm", id.bits, id.index)).show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut asm.as_str())
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(4),
                );
            });
        });
}

const HIDDEN: &str = "•••••••• hidden (tick \"show secrets\")";

/// A value in monospace that copies itself when clicked; secret values stay hidden unless `show`.
fn value(ui: &mut egui::Ui, text: &str, secret: bool, show: bool) {
    if secret && !show {
        ui.label(RichText::new(HIDDEN).weak());
        return;
    }
    let mut rt = RichText::new(text).monospace().size(11.5);
    if secret {
        rt = rt.color(theme::SECRET);
    }
    let r = ui.add(egui::Label::new(rt).sense(egui::Sense::click()));
    if r.on_hover_text("click to copy").clicked() {
        ui.ctx().copy_text(text.to_string());
    }
}

/// A hex value broken into lines of `width` characters.
fn wrapped(hex: &str, width: usize) -> String {
    hex.as_bytes().chunks(width).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n")
}

fn big_hex(x: &num_bigint::BigUint) -> String {
    format!("{x:064x}")
}

fn draw_text(d: &crate::derive::Draw) -> String {
    let r = match d.rejected {
        0 => String::new(),
        1 => ", 1 draw rejected".into(),
        n => format!(", {n} draws rejected"),
    };
    format!("bytes {}–{}{r}", d.start, d.end - 1)
}

fn secrets_toggle(ui: &mut egui::Ui, show: &mut bool) {
    ui.horizontal(|ui| {
        ui.checkbox(show, "show secrets");
        ui.colored_label(
            theme::DANGER,
            "Secret values (orange) are enough to spend this vault. Never share them, paste them anywhere or show them on a recording.",
        );
    });
}

/// Every key and secret of one vault and how spec v1 derives it from the seed.
fn vault_details_ui(ui: &mut egui::Ui, lock: &PinLock, t: &crate::derive::Trace, address: &str, show: &mut bool) {
    use crate::lock::{bounds, R};
    secrets_toggle(ui, show);
    let show = *show;
    let note = |ui: &mut egui::Ui, s: &str| {
        ui.label(RichText::new(s).weak().size(12.0));
    };
    ui.add_space(4.0);
    egui::Grid::new("derivation").num_columns(2).spacing([14.0, 6.0]).striped(true).show(ui, |ui| {
        ui.label(RichText::new("1. seed").strong());
        ui.vertical(|ui| {
            note(ui, "BIP 39: PBKDF2-HMAC-SHA512 of your words and passphrase, 2048 rounds -> 64-byte seed -> BIP 32 master key");
            ui.horizontal(|ui| {
                ui.label("master fingerprint");
                value(ui, &hex::encode(t.master_fingerprint), false, show);
            });
        });
        ui.end_row();

        ui.label(RichText::new("2. BIP 32 node").strong());
        ui.vertical(|ui| {
            note(ui, "path m / purpose' / coin' / level' / index', every step hardened (coin 0 on mainnet, 1 elsewhere; level = the lock's bits)");
            value(ui, &t.path, false, show);
            ui.horizontal(|ui| {
                ui.label("node public key");
                value(ui, &hex::encode(t.node_pubkey), false, show);
            });
            ui.horizontal(|ui| {
                ui.label("node private key");
                value(ui, &hex::encode(t.node_key), true, show);
            });
            ui.horizontal(|ui| {
                ui.label("node chain code");
                value(ui, &hex::encode(t.node_chain_code), true, show);
            });
            note(ui, "The node's public key is not used by the lock: only its private key and chain code, through step 3.");
        });
        ui.end_row();

        ui.label(RichText::new("3. vault key").strong());
        ui.vertical(|ui| {
            note(ui, &format!("HMAC-SHA512(key = \"{}\", data = node private key || node chain code)", crate::derive::VAULT_KEY_LABEL));
            value(ui, &wrapped(&hex::encode(t.vault_key), 64), true, show);
        });
        ui.end_row();

        ui.label(RichText::new("4. byte stream").strong());
        ui.vertical(|ui| {
            note(ui, "block i = HMAC-SHA512(key = vault key, data = \"stream\" || i as 8 bytes big-endian), bytes taken in order");
            note(ui, "randbelow(m): take ceil(bits(m)/8) bytes big-endian, clear the bits above bits(m), keep it if below m, else draw again");
            let rejected: u32 = t.swaps.iter().map(|x| x.2.rejected).chain(t.offsets.iter().map(|x| x.1.rejected)).sum::<u32>()
                + t.key_draw.rejected;
            ui.label(format!(
                "This vault took {} bytes from {} blocks; {} draws were rejected.",
                t.key_draw.end,
                t.blocks,
                rejected
            ));
        });
        ui.end_row();

        let l = bounds(*lock.d.iter().max().unwrap()).1;
        ui.label(RichText::new("5. windows").strong());
        ui.vertical(|ui| {
            note(ui, &format!(
                "L = the largest u a {}-byte T accepts; lo = L + 1; hi = (q − 1)/2 − L; width = (hi − lo + 1) / n; spread = width − 2L − 1. \
                 Each scalar lies in its own cell, so every two acceptance windows stay more than 2L apart.",
                lock.d.iter().max().unwrap()
            ));
            egui::Grid::new("windows").num_columns(2).spacing([10.0, 2.0]).show(ui, |ui| {
                for (k, v) in [("L", &l), ("lo", &t.lo), ("width", &t.width), ("spread", &t.spread)] {
                    ui.label(k);
                    value(ui, &big_hex(v), false, show);
                    ui.end_row();
                }
                ui.label("n");
                ui.label(lock.n.to_string());
                ui.end_row();
            });
        });
        ui.end_row();

        ui.label(RichText::new("6. shuffle").strong());
        ui.vertical(|ui| {
            note(ui, "Fisher–Yates over the cells 0 … n−1: for i from n−1 down to 1, j = randbelow(i + 1), swap cells i and j");
            let text = t.swaps.iter().map(|(i, j, _)| format!("{i}<->{j}")).collect::<Vec<_>>().join("  ");
            egui::CollapsingHeader::new(format!("{} swaps", t.swaps.len())).id_salt("swaps").show(ui, |ui| {
                value(ui, &text, true, show);
            });
        });
        ui.end_row();

        ui.label(RichText::new("7. secrets").strong());
        note(ui, "s_j = lo + cell_j · width + randbelow(spread), for j in order. The opening Σ_j is the DER signature (r, s_j) \
                  with sighash byte 01; the script commits to C_j = HASH160(Σ_j); a pin shows tag_j = SHA256(Σ_j). The table is below.");
        ui.end_row();

        ui.label(RichText::new("8. public nonce").strong());
        ui.vertical(|ui| {
            note(ui, "Every opening shares r = x(kG) mod q with k = (q + 1)/2: public, the same in every lock (from the PQSB paper).");
            value(ui, &format!("{:042x}", &*R), false, show);
        });
        ui.end_row();

        ui.label(RichText::new("9. ordinary key").strong());
        ui.vertical(|ui| {
            note(ui, &format!("private key = 1 + randbelow(q − 1), drawn after the secrets ({}); public key = private key · G, compressed. \
                               It signs the script's final OP_CHECKSIG.", draw_text(&t.key_draw)));
            ui.horizontal(|ui| {
                ui.label("public key");
                value(ui, &hex::encode(lock.pubkey), false, show);
            });
            ui.horizontal(|ui| {
                ui.label("private key");
                value(ui, &big_hex(&lock.key), true, show);
            });
        });
        ui.end_row();

        ui.label(RichText::new("10. script").strong());
        ui.vertical(|ui| {
            note(ui, &format!(
                "{} bytes, {} counted operations: {} commitments, {} positions (T of {} bytes), the first {} pinned, then <public key> OP_CHECKSIG",
                lock.script.len(),
                crate::script::count_ops(&lock.script),
                lock.n,
                lock.h,
                lock.d.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", "),
                lock.k
            ));
            note(ui, "The whole script, in hex and as opcodes, is in \"The address's script\" above.");
            ui.horizontal(|ui| {
                ui.label("SHA256(script), the witness program");
                let spk = lock.script_pubkey();
                value(ui, &hex::encode(&spk.as_bytes()[2..]), false, show);
            });
            ui.horizontal(|ui| {
                ui.label("address = bech32(version 0, program)");
                value(ui, address, false, show);
            });
        });
        ui.end_row();
    });

    ui.add_space(8.0);
    ui.label(RichText::new(format!("The {} secrets", lock.n)).strong());
    note(ui, "Commitment C_j sits in the script at place j (C_1 nearest the top). A spend shows one opening a position and tags for its pins; the others never leave this computer.");
    egui::ScrollArea::horizontal().id_salt("secrets").show(ui, |ui| {
        egui::Grid::new("secrets").striped(true).num_columns(8).spacing([12.0, 3.0]).show(ui, |ui| {
            for h in ["C", "cell", "offset = randbelow(spread)", "from the stream", "s = lo + cell·width + offset", "opening Σ = DER(r, s) || 01", "C = HASH160(Σ)", "tag = SHA256(Σ)"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            let secret = |ui: &mut egui::Ui, text: String| {
                if show {
                    value(ui, &text, true, true);
                } else {
                    ui.label(RichText::new("•••").weak());
                }
            };
            for j in 0..lock.n {
                let (off, draw) = &t.offsets[j];
                ui.label(format!("C_{}", j + 1));
                secret(ui, t.cells[j].to_string());
                secret(ui, format!("{off:x}"));
                ui.label(draw_text(draw));
                secret(ui, big_hex(&lock.s[j]));
                secret(ui, hex::encode(&lock.openings[j]));
                value(ui, &hex::encode(lock.coms[j]), false, show);
                value(ui, &hex::encode(lock.tags[j]), false, show);
                ui.end_row();
            }
        });
    });
}

/// The openings a found spend shows, position by position, and what stays secret.
fn selection_ui(ui: &mut egui::Ui, lock: &PinLock, f: &Found, show: &mut bool) {
    use crate::lock::picks;
    let entries: Vec<usize> = f.selection.iter().map(|c| c.0).collect();
    let Some((idx, tags)) = picks(lock.n, lock.k, &entries) else {
        ui.colored_label(theme::DANGER, "the pins cannot be met (this should not happen)");
        return;
    };
    ui.label(RichText::new(format!(
        "nLockTime {} gave digests D_0 … D_{} (BIP 143, one per OP_CODESEPARATOR) for which one secret passes at every position. \
         Position i uses z1 = D_i and z0 = D_(i+1): d = 2(z0 − z1) mod q, and opening s passes with sign e when \
         t = d + e·s, folded to u = min(t, q − t), makes T = (r, u) exactly D_i bytes long.",
        f.tx.lock_time.to_consensus_u32(),
        lock.h
    )).weak().size(12.0));
    secrets_toggle(ui, show);
    let show = *show;
    egui::ScrollArea::horizontal().id_salt("selection").show(ui, |ui| {
        egui::Grid::new("selection").striped(true).num_columns(7).spacing([12.0, 3.0]).show(ui, |ui| {
            for h in ["position", "T length", "opening", "sign e", "index pushed", "pin: tag shown", "s (secret until broadcast)"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for (i, &(j, e)) in f.selection.iter().enumerate() {
                ui.label(i.to_string());
                ui.label(format!("{} bytes", lock.d[i]));
                ui.label(format!("C_{}", j + 1));
                ui.label(if e == 1 { "+1" } else { "−1" });
                ui.label(idx[i].to_string());
                ui.label(if i < lock.k { format!("tag of C_{}", tags[i] + 1) } else { "—".into() });
                value(ui, &big_hex(&lock.s[j]), true, show);
                ui.end_row();
            }
        });
    });
    let shown: std::collections::BTreeSet<usize> = entries.iter().chain(tags.iter()).copied().collect();
    ui.label(format!(
        "On broadcast: {} openings ({}) and {} tags ({}) become public, with a signature by the ordinary key over D_{}. \
         The other {} openings stay secret{}.",
        lock.h,
        entries.iter().map(|j| format!("C_{}", j + 1)).collect::<Vec<_>>().join(", "),
        lock.k,
        tags.iter().map(|j| format!("C_{}", j + 1)).collect::<Vec<_>>().join(", "),
        lock.h,
        lock.n - lock.h,
        if shown.len() > lock.h { format!(" ({} of them with only their tag shown)", shown.len() - lock.h) } else { String::new() }
    ));
    egui::CollapsingHeader::new("the digests").id_salt("digests").show(ui, |ui| {
        for (i, d) in f.digests.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(format!("D_{i}"));
                value(ui, &hex::encode(d), false, show);
            });
        }
    });
}

/// The figures of a level: they depend on its layout, not on the secrets, so a lock with public spaced scalars
/// gives them. Computed once.
#[derive(Clone, Copy)]
struct Figures {
    h: usize,
    k: usize,
    n: usize,
    bound: f64,
    tries: f64,
    vsize: u64,
}

fn figures(bits: u32) -> Option<Figures> {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static CACHE: OnceLock<Mutex<HashMap<u32, Figures>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(f) = cache.lock().unwrap().get(&bits) {
        return Some(*f);
    }
    let lv = level(bits)?;
    let (lo, width, _) = crate::lock::cells(lv.limits, lv.n);
    let s: Vec<_> = (0..lv.n).map(|i| &lo + num_bigint::BigUint::from(i) * &width).collect();
    let l = PinLock::new(lv, s, num_bigint::BigUint::from(1u32)).ok()?;
    let f = Figures { h: l.h, k: l.k, n: l.n, bound: l.forgery_bound(), tries: l.owner_tries(), vsize: l.spend_vsize(&[22]) };
    cache.lock().unwrap().insert(bits, f);
    Some(f)
}

fn qr(ui: &mut egui::Ui, text: &str, size: f32) {
    let Ok(code) = qrcode::QrCode::new(text.as_bytes()) else { return };
    let n = code.width();
    let colors = code.to_colors();
    let quiet = 2;
    let cells = n + 2 * quiet;
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, Color32::WHITE);
    let cell = size / cells as f32;
    for y in 0..n {
        for x in 0..n {
            if colors[y * n + x] == qrcode::Color::Dark {
                let min = rect.min + egui::vec2((x + quiet) as f32 * cell, (y + quiet) as f32 * cell);
                painter.rect_filled(egui::Rect::from_min_size(min, egui::vec2(cell + 0.5, cell + 0.5)), 0.0, Color32::BLACK);
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.pump();
        #[cfg(feature = "autopilot")]
        self.autopilot(ctx);
        if self.busy.is_some() || self.opening {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        if let Some(e) = self.error.clone() {
            egui::TopBottomPanel::bottom("error").show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.colored_label(theme::DANGER, e);
                    if ui.small_button("dismiss").clicked() {
                        self.error = None;
                    }
                });
            });
        }
        if self.session.is_none() {
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| self.unlock_ui(ui));
            });
            return;
        }
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(4.0);
            self.top_bar(ui);
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Vaults, "Vaults");
                ui.selectable_value(&mut self.tab, Tab::Receive, "Receive");
                ui.selectable_value(&mut self.tab, Tab::Send, "Send");
                ui.selectable_value(&mut self.tab, Tab::History, "History");
                ui.selectable_value(&mut self.tab, Tab::Engine, "Engine");
                ui.selectable_value(&mut self.tab, Tab::Settings, "Settings");
                ui.selectable_value(&mut self.tab, Tab::Information, "Information");
            });
            ui.add_space(2.0);
        });
        egui::TopBottomPanel::bottom("log").resizable(false).show(ctx, |ui| {
            ui.horizontal(|ui| match &self.busy {
                Some(b) => {
                    ui.spinner();
                    ui.label(RichText::new(b).color(theme::MUTED).size(12.0));
                }
                None => {
                    ui.label(RichText::new(self.log.last().cloned().unwrap_or_default()).weak().size(11.0));
                }
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Vaults => self.vaults_ui(ui),
            Tab::Receive => {
                egui::ScrollArea::vertical().show(ui, |ui| self.receive_ui(ui));
            }
            Tab::Send => {
                egui::ScrollArea::vertical().show(ui, |ui| self.send_ui(ui));
            }
            Tab::History => self.history_ui(ui),
            Tab::Engine => self.engine_ui(ui),
            Tab::Settings => {
                egui::ScrollArea::vertical().show(ui, |ui| self.settings_ui(ui));
            }
            Tab::Information => {
                egui::ScrollArea::vertical().show(ui, |ui| information_ui(ui, &self.logo));
            }
        });
    }
}

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("{} {}", theme::NAME, theme::VERSION))
            .with_icon(Arc::new(theme::icon())).with_inner_size([1000.0, 720.0]).with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(theme::NAME, options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}
