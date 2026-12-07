# Peach Quantum Wallet

<img src="assets/logo-512.png" width="128" alt="Peach Quantum Wallet">

## Watch: how it works

[![Peach Quantum Wallet, explained (YouTube)](https://img.youtube.com/vi/P56DuENd8fk/maxresdefault.jpg)](https://www.youtube.com/watch?v=P56DuENd8fk)

▶ [Watch on YouTube](https://www.youtube.com/watch?v=P56DuENd8fk)

## Download

The apps for Windows, macOS and Linux are on the **[latest release page](https://github.com/AlexBrou/peach-quantum-wallet/releases/latest)**
(all versions: [releases](https://github.com/AlexBrou/peach-quantum-wallet/releases)). Pick the file for your computer:

| Computer | File |
|---|---|
| Windows 10 or 11 (64-bit) | `Peach-Quantum-Wallet-<version>-windows-x64.zip` |
| Mac with Apple Silicon (M1 or later) | `Peach-Quantum-Wallet-<version>-macos-arm64.zip` |
| Linux on Intel or AMD | `peach-quantum-wallet-<version>-linux-x64.tar.gz` |
| Linux on ARM | `peach-quantum-wallet-<version>-linux-arm64.tar.gz` |

**Experimental, unaudited software:** try it on regtest or with small amounts first.

The apps are not signed, so the first start needs one extra step:

* **Windows:** SmartScreen warns. Click "More info", then "Run anyway".
* **macOS:** unzip, move the app to Applications and double-click it. macOS says it cannot verify the app: click
  **Done** (not "Move to Trash"). Then open System Settings → Privacy & Security, scroll down to "Peach Quantum Wallet
  was blocked", click **Open Anyway** and confirm with your password. This is needed once. (Right-click → Open no
  longer works since macOS 15.) Or, in Terminal: `xattr -dr com.apple.quarantine "/Applications/Peach Quantum Wallet.app"`.
* **Linux:** unpack the archive and run `./install.sh` to add the app to your applications menu, or run
  `./peach-quantum-wallet` directly. Needs Ubuntu 20.04, Debian 11 or newer.

## About

A desktop wallet for **SegWit PQSB**, the quantum-safe P2WSH lock with pins from
[EspressoSystems/PQSB](https://github.com/EspressoSystems/PQSB) (`pqai-btc-everything/implementation-app`, `qsb2/p2wsh_pins.py`).
It takes a 12- or 24-word BIP 39 seed, derives every lock's secrets from it deterministically, finds its spends on the GPU
(Metal on macOS, Vulkan or DirectX 12 on Linux and Windows, all cores of the CPU otherwise), and talks to Electrum or Esplora,
on regtest (nigiri) or mainnet.

**Experimental software.** The PQSB paper's own warning applies: nothing here has been audited. Use regtest first, then small
amounts.

Built on PQSB by [Espresso Systems](https://www.espressosys.com), with thanks; in the colours of
[Peach Bitcoin](https://peachbitcoin.com). The Information tab links both.

## Build and run

Rust 1.88 or later, and a C++ compiler (for Bitcoin Core's consensus library, built from source by `bitcoinconsensus`).

```sh
cargo build --release
./target/release/peach-quantum-wallet          # peach-quantum-wallet.exe on Windows
```

Linux needs the usual windowing libraries (`libxkbcommon-dev libgl1-mesa-dev libx11-dev libwayland-dev` on Debian or Ubuntu)
and a Vulkan driver for the GPU search. Windows uses DirectX 12. Nothing is written to disk: the seed is asked for each time.

### Regtest with nigiri

```sh
nigiri start
```

The wallet opens on **Mainnet** by default. For regtest, choose **Regtest (nigiri)**: the server becomes Electrum at
`tcp://localhost:50000` or Esplora at `http://localhost:3000`.
The Receive tab has a **Fund** button that calls nigiri's faucet, which pays the address and mines a block. Mine further blocks
with `nigiri rpc -generate 1`.

### Mainnet

The default network. Servers: Electrum `ssl://electrum.blockstream.info:50002`, Esplora `https://blockstream.info/api`. A public server learns which
addresses are yours; point the wallet at your own Electrum server or Esplora for privacy. Broadcasting asks for a
confirmation.

### Apps to share

`tools/make_macos_app.sh` builds `dist/Peach Quantum Wallet.app` (Apple Silicon) and a zip of it to send. It is signed ad hoc, not
notarized, so macOS blocks the first open of a downloaded copy: try to open it, click Done, then System Settings →
Privacy & Security → Open Anyway. Alternatively: `xattr -dr com.apple.quarantine "Peach Quantum Wallet.app"`. Only a
Developer ID signature plus Apple notarization (paid Apple Developer Program) removes the warning.

`tools/make_windows_linux.sh` cross-builds in Docker (`tools/cross/Dockerfile`) and writes to `dist/`:

* `Peach-Quantum-Wallet-<version>-windows-x64.zip`: one `.exe` with the icon inside and no extra DLLs. It is unsigned, so
  Windows SmartScreen warns on the first start: click "More info", then "Run anyway".
* `peach-quantum-wallet-<version>-linux-x64.tar.gz` and `-linux-arm64.tar.gz`: the program, an icon, a `.desktop` launcher
  and `install.sh`, which installs for the current user. It needs glibc 2.29 or newer (Ubuntu 20.04, Debian 11 and later).

## How it works

How a vault's secrets come from the words, step by step, and why no two vaults share them: [DETERMINISTIC_SECRET_GENERATION.md](DETERMINISTIC_SECRET_GENERATION.md).

### The lock

Each address is one lock: 79 or 88 commitments `HASH160(Σ_j)` to openings `Σ_j = (r, s_j)` (DER signatures with the public
nonce `k = (q+1)/2`), nine or eight positions, four or six of them pinned, and an ordinary key for a last `OP_CHECKSIG`.
`src/lock.rs` is a line-by-line port of `predicate.py`, `p2wsh.py` and `p2wsh_pins.py`, at the levels of their `LEVELS`
table. The wallet offers, scans and spends the four below. The reference's 64 and 72 bits are unsafe (a forgery would
cost about 20,000 sats and 0.05 BTC of mining) and stay in `lock::LEVELS` only for the cross-checks and test vectors.

| level | rating | a forgery pays above | positions / pins | commitments | forger's bound a try | signer's tries | spend |
|---|---|---|---|---|---|---|---|
| 80 | minimum: small amounts | ≈ 13 BTC | 9 / 4 | 79 | 2^-80.09 | 2^31.79 | 1,061 vB |
| 87 | recommended | ≈ 1,600 BTC | 8 / 6 | 88 | 2^-87.00 | 2^37.79 | 1,077 vB |
| 88 | recommended | ≈ 3,300 BTC | 9 / 4 | 79 | 2^-88.09 | 2^39.79 | 1,060 vB |
| 95 | overcautious: days to sign | ≈ 400,000 BTC | 8 / 6 | 88 | 2^-95.00 | 2^45.79 | 1,077 vB |

**Ratings.** A level's bits bound a forger who sees a spend between its broadcast and its block, and who also has a
quantum computer to break the lock's ordinary ECDSA key (against a classical attacker that key alone protects the coins).
Before the spend no opening is public and every vault has about 150-bit security. "A forgery pays above" is the PQSB
paper's estimate of scale ("Interpreting the security level"): a forgery's expected tries priced as Bitcoin mining at
2^79.04 hashes and 3.125 BTC a block, two hashes a try. A vault holding more than that is worth attacking. The paper
suggests about 90 bits may be enough for some uses and that larger amounts be split across addresses. The ratings and
the estimate are in `src/wallet.rs` (`Safety`, `forgery_worth_btc`) and shown wherever a level is chosen.

`tools/xcheck_reference.py` checks this port against the reference: for derived locks at levels 64, 80, 87 and 95 the Python
code rebuilds the same script byte for byte (and its `check_setup` accepts the derived scalars), gives the same picks and
arrangements for 300 random choices of entries each, and the same signer's tries, forgery bound and spend size.

### Deterministic secrets (spec v1)

1. `seed = BIP39(mnemonic, passphrase)`; `master` = its BIP 32 master key.
2. `node = master / 8780' / coin' / level' / index'` (coin 0 on mainnet, 1 elsewhere; level in bits). All hardened.
3. `vault = HMAC-SHA512("PQSB/p2wsh-pins/v1", node.privkey || node.chaincode)`.
4. A stream: block `i` = `HMAC-SHA512(vault, "stream" || i as u64 big-endian)`, bytes taken in order.
5. `randbelow(m)`: `ceil(bits(m)/8)` bytes big-endian, bits above `bits(m)` cleared, rejected if `>= m`.
6. As `p2wsh.Lock.generate`: the cells `0..n` shuffled by Fisher–Yates (`i` from `n-1` down to 1, `j = randbelow(i+1)`), then
   `s_j = lo + cell_j * width + randbelow(spread)`, so every two acceptance windows stay more than `2L` apart.
7. The ordinary key: `1 + randbelow(q - 1)`.

The Receive tab shows the address's whole witness script, in hex and as opcodes, to copy and check elsewhere:
`bitcoin-cli decodescript <hex>` prints the same P2WSH address under "segwit". The Vaults tab opens any vault there: "receive" for one with no transaction (handing it out), "details"
for one that has had a transaction (no QR code, and a warning not to send to it again).

The Receive tab also shows all of this for the address on display ("How this address is made"): the node, the vault key,
the windows, the shuffle, every secret with the stream bytes it came from, its opening, commitment and tag, the
ordinary key and the script. Secret values stay hidden until "show secrets" is ticked. `Root::lock_traced` records the
steps from the same code that derives the lock, and the wallet checks the result against the vault. A found spend
lists the opening it selected at each position, its sign, the index pushed and the tag each pin shows.

Every level has its own index chain. Opening the wallet scans each level until 20 unused vaults in a row (the gap limit,
changeable in Settings), so the seed alone restores everything.

### The search, on the GPU

A spend needs a transaction whose BIP 143 digests let one opening pass at every position. A try is one **nLockTime**. The
engine computes the strictest position's two digests from SHA-256 midstates (only the last one or two blocks of each preimage
hold the locktime), `d = 2(z0 - z1) mod q`, and a binary search among the signed scalars. The host re-checks every report
against the whole lock (every position, distinct openings, the pins, at most `(h-k)!` arrangements left to a forger) before it
builds the witness, as `qsb2/solver.py` does.

Each job compiles its own WGSL kernel with the midstates, tail blocks and bounds as constants and the 64 rounds unrolled.
wgpu runs it on Metal, Vulkan or DirectX 12. Measured on an Apple M5 Pro (16-core GPU): **about 235–248 million tries a
second**, so level 80 takes about 15 s on average, 88 about an hour; all 14 CPU cores do about 13.5 million. The Engine and Send tabs switch between the GPU and the CPU at any time
the wallet is not searching, to compare them. The GPU and CPU
engines report the same locktimes for every offset the locktime can take in a block (`cargo run --release --example offsets`).

### The wallet's rules

* **No RBF.** The input's sequence is `0xffffffff`: final, no BIP 125 signal. That also disables nLockTime, which every
  signature hash still commits to, so all 2^32 locktimes are free nonces and none delays the transaction. When they run out,
  the fee rises by one satoshi and the search goes on (the outer nonce). The reference implementation uses the sequence
  number as its outer nonce with bit 31 set; those values are below `0xfffffffe` and signal RBF, so this wallet does not.
* **No address reuse.** A receive or change address is always one with no history that this session has not handed out. A
  vault whose script was spent from once has shown its openings: it is never offered again, and spending a second payment
  to it needs an explicit override (reduced security). A vault is never searched or broadcast twice in a session.
* **Moving between vaults.** Change goes to a fresh vault at the level of the vault spent from, and never to the address
  being paid or the vault spent from. Paying one of your own vaults is allowed only if it has no history; that vault is
  then marked handed out, so it is offered neither for receiving nor as change.
* **One vault a transaction.** The search is over input 0's digests, so a spend has exactly one PQSB input. A payment larger
  than any one vault needs several transactions.
* **Dust.** Change below what it would cost to spend it later (a whole ~1,073 vB PQSB spend at the current fee rate, plus the
  search's fee room) is refused: send everything instead, or move the amount. A vault worth less than its own spend is
  flagged.
* **Checks before broadcast.** Bitcoin Core's consensus library (libbitcoinconsensus) accepts the spend; the same witness
  paying one satoshi less is refused; the standard P2WSH relay limits hold (items of at most 80 bytes, a script under 3,600
  bytes); no input signals RBF. Nothing is public until you broadcast: discarding a found spend shows no opening.
* **Dry run (Receive page).** To see that a vault can be spent before trusting it with coins: paste a transaction that
  pays the vault (it need not be broadcast) and an address. The wallet searches a spend of that whole coin, runs the
  checks above, and shows both transactions with the `bitcoin-cli testmempoolaccept` command for your own node (Bitcoin
  Core 22 or later). That command validates without relaying. Both together if the payment is not broadcast yet;
  the spend alone once it is. Nothing is broadcast or reserved. The spend is real and signed, though: if broadcast, it
  moves the coin, and it shows 9 of the vault's openings, so keep it private.

## Tests

```sh
cargo test --release                                                   # no GPU, no network: under a second
cargo test --release --test gpu -- --ignored                           # with a GPU
cargo test --release --test regtest -- --ignored --test-threads=1      # with nigiri running
```

| file | what it checks |
|---|---|
| `tests/reference.rs` | seven spends **signed by the reference implementation** (`tests/fixtures/reference_spends.json`, levels 64, 72 and 80): from the seed alone this wallet derives the same lock, chooses the same openings and writes the same witness byte for byte, and Bitcoin Core's consensus library accepts each |
| `tests/derivation.rs` | 72 pinned addresses (two seeds, both networks, every level, indexes 0, 1 and 1000): the backup format must never change; BIP 39's own seed vector; the setup rules of every derived lock; 12 or 24 words only |
| `tests/spend.rs` | whole spends on the CPU engine accepted by consensus, final with no RBF, 51 witness items, 120 arrangements left, deterministic; every witness item altered, positions exchanged, items added or dropped, one satoshi less, another locktime, an RBF sequence, another payee, another vault, another amount: all refused |
| `tests/dryrun.rs` | the dry run: a pasted transaction (spaces and line breaks ignored) found to pay the vault, its whole coin spent with no change and accepted by consensus, the node commands; not hex, a partial transaction, trailing bytes, a payment to another vault, paying the vault itself, a fee rate below 1 and a coin too small: all refused |
| `tests/wallet.rs` | against an in-memory chain: fresh addresses never reused (handed out, funded or reserved for change), the 20-address gap of a restore, statuses and balances, the dust rule at its edge, one coin a spend, a vault paid twice needing the override after its first spend, no second broadcast, no payment to itself, change never the recipient and no payment to an own vault with history, mainnet levels, the history (amounts, fees, order), the ratings and the paper's 88-bit figure |
| `tests/gpu.rs` (ignored) | the GPU reports exactly the CPU's locktimes at all 64 offsets of the locktime and on real jobs of every level; a level-80 spend on the GPU |
| `tests/properties.rs` | random seeds, passphrases, coins, levels and indexes: every property the Lean spec proves, checked on the Rust derivation, and no secret shared with neighbouring vaults |
| `tests/regtest.rs` (ignored) | over Electrum and Esplora: receive, pay with change, a restore from the seed, sweep the change; every spend relayed by Bitcoin Core and mined; level 80 on both; the dry run judged by Bitcoin Core: a payment signed by the node's wallet and never broadcast, plus the dry-run spend, allowed together by `testmempoolaccept`, the spend one satoshi short refused, and the spend alone allowed once the payment is mined |
| `src/*` unit tests | the paper's `r`, script numbers, the BIP 143 preimage against rust-bitcoin's, arrangements |

The wallet-rule tests were checked by breaking the rules: with the dust threshold or the hand-out mark removed from
`src/wallet.rs`, they fail.

Against the reference implementation directly (needs a checkout of it and Python 3.12+):

```sh
cargo run --release --example xcheck > /tmp/x.json && python3 -I tools/xcheck_reference.py $PQSB/pqai-btc-everything/implementation-app /tmp/x.json
cargo run --release --example refspend > /tmp/r.json && python3 -I tools/refspend_check.py $PQSB/pqai-btc-everything/implementation-app /tmp/r.json
python3 -I tools/make_reference_fixtures.py $PQSB/pqai-btc-everything/implementation-app /tmp/r.json tests/fixtures/reference_spends.json
```

`xcheck` compares the locks (scripts, picks, arrangements, figures); `refspend_check` has the reference sign and
interpret this wallet's spends; `make_reference_fixtures` regenerates the fixture of `tests/reference.rs`.
`cargo run --release --example mainnet_ping` asks the default mainnet servers for the tip only.

Not tested: a mainnet spend, and builds on Windows and Linux (`.github/workflows/build.yml` builds, tests and lints
on all three; it has not run yet).

## Layout

| file | what it is |
|---|---|
| `src/lock.rs` | the predicate, the pinned script, picks, arrangements, the signer's choice, the witness, the figures |
| `src/derive.rs` | BIP 39 → BIP 32 → each vault's scalars and key |
| `lean/` | the derivation in Lean 4, with proofs (`PqsbSpec/Proofs.lean`) and `pqsb-derive`, which prints vaults for `tools/compare_lean.sh` to compare with Rust's |
| `src/txbuild.rs` | the spend transaction and its BIP 143 preimages |
| `src/search/` | the job, the GPU engine (`gpu.rs`, WGSL), the CPU engine, the driver |
| `src/verify.rs` | the checks before broadcast |
| `src/chain.rs` | Electrum and Esplora |
| `src/wallet.rs` | scanning, vault states, the spend rules |
| `src/app.rs` | the egui interface: Vaults, Receive, Send, History, Engine, Settings (server, gap limit), Information |
| `src/theme.rs` | the look: peachbitcoin.com's colours, the Baloo 2 typeface, the logo |
| `assets/` | `logo.svg` (the Peach app icon with "QW", for Quantum Wallet, where it says "WALLET") and its PNGs from `cargo run --example make_logo`; Baloo 2 (SIL OFL, `assets/fonts/OFL.txt`) |
