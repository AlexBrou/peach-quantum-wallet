//! Property tests of the derivation (DETERMINISTIC_SECRET_GENERATION.md), on random seeds, passphrases, coins, levels
//! and indexes. They check, on the Rust code, the properties the Lean spec proves (lean/PqsbSpec/Proofs.lean), and the
//! one it cannot: that different vaults share no secret.
//!
//! PQSB_CASES sets the number of random cases (default 64).

use bitcoin::secp256k1::rand::{thread_rng, Rng};
use num_bigint::BigUint;
use pqsb::derive::{new_mnemonic, Root};
use pqsb::lock::{bounds, cells, Level, PinLock, LEVELS};
use pqsb::secp::N;
use std::collections::HashSet;

const MAX_INDEX: u32 = (1 << 31) - 1;

fn cases() -> usize {
    std::env::var("PQSB_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(64)
}

fn random_passphrase(rng: &mut impl Rng) -> String {
    const CHARS: &[char] = &['a', 'Z', '7', ' ', 'é', 'ß', 'Ω', '中', '🍑'];
    let len = rng.gen_range(0..12);
    (0..len).map(|_| CHARS[rng.gen_range(0..CHARS.len())]).collect()
}

/// L of a level: the largest accepted u at its loosest position.
fn l_of(level: Level) -> BigUint {
    bounds(*level.limits.iter().max().unwrap()).1
}

/// Every property of one vault that the Lean spec proves (`vault_sound`), checked on the Rust derivation.
fn check_vault(root: &Root, coin: u32, level: Level, index: u32) -> PinLock {
    let (lock, t) = root.lock_traced(coin, level, index).unwrap();
    let n = level.n;
    let l = l_of(level);
    let (lo, width, spread) = cells(level.limits, n);
    let half = (&*N - 1u32) >> 1;
    let ctx = format!("coin {coin}, level {}, index {index}", level.bits);

    // Deterministic: the same inputs give the same vault.
    let again = root.lock(coin, level, index).unwrap();
    assert_eq!(again.s, lock.s, "{ctx}: secrets");
    assert_eq!(again.key, lock.key, "{ctx}: ordinary key");
    assert_eq!(again.script, lock.script, "{ctx}: script");

    // The cell layout: the buffer fits and the spread is wide (`levels_sound`).
    assert_eq!(&spread + (&l << 1) + 1u32, width, "{ctx}: spread + 2L + 1 = width");
    assert!(spread >= BigUint::from(1u32) << 200, "{ctx}: spread at least 2^200");

    // n secrets, the cells a permutation of 0 .. n − 1 (`vault_secrets_length`, `vault_cells_perm`).
    assert_eq!(lock.s.len(), n, "{ctx}: n secrets");
    let mut sorted_cells = t.cells.clone();
    sorted_cells.sort();
    assert_eq!(sorted_cells, (0..n).collect::<Vec<_>>(), "{ctx}: the cells are a permutation");

    // Each secret is lo + cell × width + offset with offset < spread (step 9), within [L + 1, (q − 1)/2 − L]
    // (`vault_secrets_in_range`).
    for j in 0..n {
        let off = &t.offsets[j].0;
        assert!(off < &spread, "{ctx}: offset {j} below the spread");
        assert_eq!(lock.s[j], &lo + BigUint::from(t.cells[j]) * &width + off, "{ctx}: secret {j} from its cell");
        assert!(lock.s[j] > l, "{ctx}: secret {j} above L");
        assert!(&lock.s[j] + &l <= half, "{ctx}: secret {j} + L within (q − 1) / 2");
    }

    // Any two secrets more than 2L + 1 apart, so all distinct (`vault_secrets_spaced`, `vault_secrets_nodup`):
    // checking neighbours in sorted order covers every pair.
    let mut s = lock.s.clone();
    s.sort();
    let gap = (&l << 1) + 1u32;
    for w in s.windows(2) {
        assert!(&w[0] + &gap < w[1], "{ctx}: neighbouring secrets more than 2L + 1 apart");
    }

    // The ordinary key in [1, q − 1] (`vault_key_range`).
    assert!(lock.key >= BigUint::from(1u32) && lock.key < *N, "{ctx}: ordinary key in range");
    lock
}

/// No secret of `a` is a secret of `b`, and their ordinary keys and scripts differ.
fn disjoint(a: &PinLock, b: &PinLock, what: &str) {
    let sa: HashSet<&BigUint> = a.s.iter().collect();
    assert!(b.s.iter().all(|x| !sa.contains(x)), "{what}: a secret is shared");
    assert_ne!(a.key, b.key, "{what}: the same ordinary key");
    assert_ne!(a.script, b.script, "{what}: the same script");
}

#[test]
fn random_vaults_have_every_proved_property_and_share_no_secret() {
    let mut rng = thread_rng();
    for _ in 0..cases() {
        let words = if rng.gen_bool(0.5) { 12 } else { 24 };
        let mnemonic = new_mnemonic(words).unwrap();
        let passphrase = random_passphrase(&mut rng);
        let root = Root::from_mnemonic(&mnemonic, &passphrase).unwrap();
        let coin = rng.gen_range(0..2);
        let level = LEVELS[rng.gen_range(0..LEVELS.len())];
        // Mostly small indexes, as a wallet uses them, and sometimes anywhere up to the last hardened index.
        let index = if rng.gen_bool(0.7) { rng.gen_range(0..1000) } else { rng.gen_range(0..MAX_INDEX) };

        let lock = check_vault(&root, coin, level, index);

        // Neighbouring vaults share nothing with it: the next index, the other coin, another level, another
        // passphrase.
        let next = check_vault(&root, coin, level, index + 1);
        disjoint(&lock, &next, "the next index");
        let other_coin = check_vault(&root, 1 - coin, level, index);
        disjoint(&lock, &other_coin, "the other coin");
        let other_level = LEVELS.iter().copied().find(|l| l.bits != level.bits && l.n == level.n).unwrap();
        disjoint(&lock, &check_vault(&root, coin, other_level, index), "another level");
        let other_root = Root::from_mnemonic(&mnemonic, &format!("{passphrase}x")).unwrap();
        disjoint(&lock, &check_vault(&other_root, coin, level, index), "another passphrase");
    }
}

#[test]
fn the_first_vaults_of_one_wallet_share_no_secret() {
    // Every secret of the first 25 vaults at every level and both coins: all different.
    let root = Root::from_mnemonic(&new_mnemonic(12).unwrap(), "").unwrap();
    let mut seen = HashSet::new();
    let mut count = 0;
    for coin in 0..2 {
        for level in LEVELS {
            for index in 0..25 {
                for s in root.lock(coin, level, index).unwrap().s {
                    assert!(seen.insert(s), "a secret repeats: coin {coin}, level {}, index {index}", level.bits);
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 2 * 25 * (4 * 79 + 2 * 88));
}

#[test]
fn the_last_hardened_index_derives() {
    let root = Root::from_mnemonic(&new_mnemonic(24).unwrap(), "").unwrap();
    for level in LEVELS {
        check_vault(&root, 0, level, MAX_INDEX);
    }
}
