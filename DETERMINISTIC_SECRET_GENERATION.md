# Deterministic secret generation

How Peach Quantum Wallet turns 12 or 24 words into the secrets of every vault, step by step, and why two vaults do not
end up with the same secrets.

The wallet stores nothing. Every vault is recomputed from the words (and the optional passphrase) each time the wallet
opens. The code is in [`src/derive.rs`](src/derive.rs) (steps 1 to 10) and [`src/lock.rs`](src/lock.rs) (the cells
and step 11). The Receive page's details panel shows every intermediate value below for any vault.

Throughout, the example is **vault 80 bits / index 3 on mainnet**.

## Part 1: how one vault's secrets are made

### Step 1. Words → seed

The words and the passphrase go through the standard BIP 39 function, the same one every Bitcoin wallet uses. Out comes
a **64-byte seed**.

- The same words and passphrase always give the same seed.
- One different word, or one different letter of the passphrase, gives a completely different seed.

### Step 2. Seed → master key

The seed goes through standard BIP 32, giving a **master private key** and a **chain code** (32 bytes each). This is
the root of the wallet's key tree.

### Step 3. Master key → the vault's node

From the master key the wallet walks a path of four steps:

```
m / 8780' / 0' / 80' / 3'
     │       │    │    └─ index: which vault of this level (0, 1, 2, 3 …)
     │       │    └────── level: the security bits (80, 87, 88 or 95)
     │       └─────────── coin: 0 on mainnet, 1 on testnet and regtest
     └─────────────────── purpose: 8780, this wallet's own branch of the tree
```

Each step is a one-way hash (HMAC-SHA512) of the parent key and the step's number. The result is a **node**, with its
own private key and chain code.

Every step is **hardened** (the `'`): it uses the parent's *private* key. So:

- No one can compute these nodes from public information. There is no extended public key ("xpub") for this tree.
- Seeing one vault's node tells nothing about another vault's node, or about the master key.

The node also has a public key, which the details panel shows. **The secrets are not computed from that public key.**
They come from the node's private key and chain code, which never leave the wallet.

### Step 4. Node → vault key

The node's private key and chain code (64 bytes together) are hashed once more, with a fixed label:

```
vault key = HMAC-SHA512( key = "PQSB/p2wsh-pins/v1",  data = node private key ‖ node chain code )
```

The label is a *domain separator*. Even if the same node were ever used for something else, these 64 bytes would not
match anything that other use produces. If the scheme ever changes, a new label (`…/v2`) gives entirely new secrets.

### Step 5. Vault key → a stream of random-looking bytes

From the vault key the wallet makes as many bytes as it needs, in blocks of 64:

```
block 0 = HMAC-SHA512( key = vault key, data = "stream" ‖ 0 )
block 1 = HMAC-SHA512( key = vault key, data = "stream" ‖ 1 )
block 2 = …
```

(The block number is written as 8 bytes, big-endian.) Glued together, these blocks are the vault's **byte stream**: it
looks random, but it is fully fixed by the vault key. Every step below takes bytes from the front of this stream, in
order, and never uses a byte twice.

### Step 6. Bytes → fair random numbers ("randbelow")

Often the wallet needs "a random number from 0 up to, but not including, m". It works like this:

1. Take just enough bytes to cover m. For example, for m = 79 that is 1 byte, of which 7 bits are kept.
2. If the number is below m, use it.
3. If not, **throw it away and take the next bytes** (*rejection sampling*).

Throwing numbers away matters: a shortcut like "divide and keep the remainder" would make some numbers slightly more
likely than others. With rejection, every value from 0 to m − 1 is exactly as likely.

### Step 7. The number line is split into cells

A secret is a number below q, the size of Bitcoin's curve (about 2²⁵⁶). A lock needs **n secrets**: 79 at levels 80 and
88, 88 at levels 87 and 95.

The usable part of the number line is cut into **n equal cells**, with a fixed margin at both ends that the lock's
arithmetic needs. At level 80 each cell is about **2²⁴⁸·⁷ wide**.

| Level | Secrets (n) | Cell width | Spread (values a secret can take) | Smallest gap between two secrets |
|------:|------------:|-----------:|----------------------------------:|---------------------------------:|
| 80    | 79          | ≈ 2²⁴⁸·⁷   | ≈ 2²⁴⁷·³                          | ≈ 2²⁴⁸                           |
| 87    | 88          | ≈ 2²⁴⁸·⁵   | ≈ 2²⁴⁶·⁸                          | ≈ 2²⁴⁸                           |
| 88    | 79          | ≈ 2²⁴⁸·⁷   | ≈ 2²⁴⁷·³                          | ≈ 2²⁴⁸                           |
| 95    | 88          | ≈ 2²⁴⁸·⁵   | ≈ 2²⁴⁶·⁸                          | ≈ 2²⁴⁸                           |

### Step 8. Shuffle which secret goes in which cell

The cells are numbered 0 … n − 1 and **shuffled** with the standard Fisher–Yates method, using randbelow for every swap
(for i from n − 1 down to 1: j = randbelow(i + 1), swap i and j). After this, secret #0 might live in cell 51, secret #1
in cell 7, and so on.

So the order of the commitments in the script says nothing about which secret is the smallest number. This follows the
PQSB reference implementation (`p2wsh.Lock.generate`) exactly.

### Step 9. Pick each secret inside its cell

For each secret j, in order:

```
s_j = (start of the cells) + (its cell number × cell width) + randbelow(spread)
```

The **spread** is the part of a cell a secret may land in: about **2²⁴⁷** values at level 80. The rest of the cell is a
buffer, so two neighbouring secrets are always at least about 2²⁴⁸ apart, a spacing the lock needs.

These s_j are the **secrets** listed in the Receive page's details.

### Step 10. One more number: the ordinary key

Last, the wallet draws one ordinary private key, `1 + randbelow(q − 1)`. That is a normal Bitcoin-style key, which every
spend also signs with.

### Step 11. Secrets → what goes on the blockchain

Each secret becomes an *opening* `Σ_j = DER(r, s_j) ‖ 01`: a byte string shaped like a Bitcoin signature, where r is a
fixed public number (the same for everyone) and s_j is the secret. Then:

- The script contains only `HASH160(Σ_j)`, a commitment that hides s_j.
- The script is hashed into the P2WSH address.

So an address shows nothing about its secrets until the vault is spent. A spend reveals only the few openings the search
selected: 9 at level 80.

### The whole chain

```
words + passphrase → seed → master → m/8780'/coin'/level'/index' → vault key → byte stream
   → shuffle cells → n secrets (+ 1 ordinary key) → commitments → script → address
```

Every arrow is a fixed, public calculation with no outside randomness. That is why the same words always rebuild the same
vaults, on any computer.

## Part 2: why two vaults do not share secrets

### Reason 1: different vaults start from different nodes

Two vaults differ in at least one of coin, level or index, so their paths differ (for example `…/80'/3'` and `…/80'/4'`).

- Each path step hashes in its number, so the two nodes are unrelated 64-byte values.
- The vault keys (step 4), and so the whole byte streams (step 5), are unrelated too.
- Two different vaults getting the *same* vault key is like two random 64-byte numbers matching: about 1 chance in 2⁵¹².
  In practice that never happens.

The same holds between **different wallets**: different words give different seeds, and everything after them is
unrelated.

### Reason 2: even sharing a single secret is hopelessly unlikely

Suppose the question is narrower: could secret #5 of one vault equal *some* secret of another vault?

- Two secrets can only be equal if both land in **the same cell**.
- Inside a cell, each secret is spread evenly over about **2²⁴⁷ values** (level 80).
- So any one pair of secrets in the same cell matches with a probability of about **1 in 2²⁴⁷**.

How many pairs could there be? Imagine a million vaults for every person on Earth, about 2⁵⁵ vaults with 79 secrets each.
Counting every possible pair (the "birthday" count), the chance that *any two anywhere* share a secret is below
1 in 2¹³⁰. That is far less likely than guessing a Bitcoin private key on the first try.

### Reason 3: inside one vault, all secrets are always different

This one needs no probability at all. Each secret sits in its **own cell**, the cells do not overlap, and the buffer
inside each cell keeps any two of a vault's secrets at least about 2²⁴⁸ apart. So the secrets of one vault are always
distinct.

### What is shared, and why that is fine

- **r** is the same public number for every vault in the world. It is not secret: all the secrecy is in the s_j.
- **The cell layout** (where each cell starts, its width and its spread) is the same for every vault of a level, and
  public too. What is secret is which cell each secret got and where inside its cell it landed: about 2²⁴⁷ choices per
  secret.

## How this is checked

Three independent checks, each catching what the others cannot.

### 1. Fixed test vectors

- `deterministic_and_distinct` in [`src/derive.rs`](src/derive.rs) checks that the same seed and path always give the
  same lock, and that different paths give different ones.
- `the_trace_is_the_derivation` checks that the step-by-step values shown in the app are exactly the ones the
  derivation uses.
- [`tests/derivation.rs`](tests/derivation.rs) pins 72 known addresses: two seeds, both networks, every level,
  indexes 0, 1 and 1000. If anything in this chain changed by a single bit, those tests would fail. That is the
  guarantee that the same words will always rebuild the same vaults.

### 2. Property tests on random wallets

[`tests/properties.rs`](tests/properties.rs) derives vaults from random 12- and 24-word seeds, random passphrases
(including non-ASCII ones), both coins, every level and random indexes up to the last hardened one (2³¹ − 1). For each
vault it checks, on the real Rust code:

- the same inputs give the same vault;
- there are exactly n secrets, and the cells are a permutation of 0 … n − 1;
- each secret is `lo + cell × width + offset` with the offset below the spread;
- every secret s satisfies L < s and s + L ≤ (q − 1) / 2;
- any two secrets are more than 2L + 1 apart;
- the ordinary key is between 1 and q − 1;
- the next index, the other coin, another level and another passphrase each give a vault that shares no secret,
  ordinary key or script with it.

A second test checks that all 24,600 secrets of the first 25 vaults, at every level and on both coins, are different.
It runs 64 random cases by default; `PQSB_CASES=1000 cargo test --release --test properties` runs more.

### 3. A Lean specification, with proofs, compared with Rust

[`lean/`](lean) is a second, independent implementation of the whole derivation, in the Lean 4 theorem prover, with
no dependencies beyond Lean itself. It includes its own SHA-512, HMAC-SHA512, PBKDF2 (BIP 39) and BIP 32 hardened
derivation, then steps 4 to 10 exactly as above.

**Proved in Lean** ([`lean/PqsbSpec/Proofs.lean`](lean/PqsbSpec/Proofs.lean)), for every seed, passphrase, coin and
index, at every level of the wallet (theorem `vault_sound`):

- a vault has exactly n secrets, and its cells are a permutation of 0 … n − 1;
- any two of its secrets are more than 2L + 1 apart, so they are all different;
- every secret s satisfies L < s and s + L ≤ (q − 1) / 2;
- the ordinary key is between 1 and q − 1.

Along the way: randbelow(m) always returns a number below m, and the shuffle only reorders. The numbers of each level
(the buffer fits, the spread is at least 2²⁰⁰, the cells fit below hi) are checked by Lean's kernel itself
(`levels_sound`). The proofs use only Lean's three standard axioms: no `sorry`, no `native_decide`.

**Not proved**, because it cannot be: that different vaults get unrelated secrets. That rests on HMAC-SHA512 behaving
like a random function, which is a cryptographic assumption, not a theorem. The property tests check it on many
neighbouring vaults instead.

**Compared with Rust:** a proof about the Lean model says nothing about the Rust code on its own.
[`tools/compare_lean.sh`](tools/compare_lean.sh) closes that gap. It derives the first 100 vaults of every level with
the Rust wallet ([`examples/dump_vaults.rs`](examples/dump_vaults.rs)) and with the Lean program, and checks that the
outputs are byte for byte identical. It compares the seed, then for each vault the BIP 32 node, the vault key, the
shuffled cells, every secret and the ordinary key. It runs three cases: two seeds, mainnet and testnet, with and
without a passphrase, so 1,800 vaults in all.

The three checks catch different mistakes. For example, a Fisher–Yates shuffle that draws from one position too few
is a well-known bug that biases the shuffle. It still produces a permutation, so the proofs hold, but the comparison
fails on the very first vault.

To run the comparison, install Lean once (`brew install elan-init`; the version is pinned in `lean/lean-toolchain` and
installed automatically), then:

```sh
tools/compare_lean.sh            # 100 vaults per level, three cases
tools/compare_lean.sh 1000       # more vaults
tools/compare_lean.sh 100 "<mnemonic>" "<passphrase>" <coin>
```

`cd lean && lake build` alone checks every proof.
