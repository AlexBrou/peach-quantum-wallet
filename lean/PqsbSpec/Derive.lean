import PqsbSpec.Bip

/-! Steps 4 to 10 of the spec: the vault key, the byte stream, randbelow, the cells, the shuffle, the secrets and the
ordinary key. A line-by-line model of `src/derive.rs` and `lock::cells` in `src/lock.rs`. -/

namespace PqsbSpec

/-- Step 4's label. -/
def vaultLabel : String := "PQSB/p2wsh-pins/v1"

/-- Step 4: vault key = HMAC-SHA512("PQSB/p2wsh-pins/v1", node key ‖ node chain code). -/
def vaultKey (node : Node) : ByteArray := hmacSha512 vaultLabel.toUTF8 (natToBe 32 node.key ++ node.chain)

/-- Step 5: the byte stream, with the bytes made but not yet taken. -/
structure Stream where
  key : ByteArray
  counter : Nat
  buf : ByteArray

def Stream.new (key : ByteArray) : Stream := ⟨key, 0, .empty⟩

/-- Block i = HMAC-SHA512(vault key, "stream" ‖ i as 8 bytes big-endian). -/
def Stream.block (key : ByteArray) (i : Nat) : ByteArray := hmacSha512 key ("stream".toUTF8 ++ natToBe 8 i)

/-- The next `n` bytes, making as many blocks as needed first. -/
def Stream.take (s : Stream) (n : Nat) : ByteArray × Stream :=
  let need := (n - s.buf.size + 63) / 64
  let (buf, counter) :=
    (List.range need).foldl (fun (acc : ByteArray × Nat) _ => (acc.1 ++ Stream.block s.key acc.2, acc.2 + 1))
      (s.buf, s.counter)
  (buf.extract 0 n, { s with counter := counter, buf := buf.extract n buf.size })

/-- The number of bits of m (0 for 0), as `BigUint::bits`. -/
def bitLen (m : Nat) : Nat := if m = 0 then 0 else Nat.log2 m + 1

/-- Step 6, one try: take ⌈bits(m) / 8⌉ bytes, keep the low bits(m) bits, accept if below m. -/
def randbelowOnce (s : Stream) (m : Nat) : Option Nat × Stream :=
  let r := s.take ((bitLen m + 7) / 8)
  let v := beToNat r.1 % 2 ^ bitLen m
  (if v < m then some v else none, r.2)

/-- Step 6: try again until a draw is accepted. Each try is accepted with probability above 1/2; `fuel` bounds the
tries so the function is total (Rust has no bound, and 256 rejections in a row come with probability below 2⁻²⁵⁶). -/
def randbelow (s : Stream) (m : Nat) : (fuel : Nat) → Option Nat × Stream
  | 0 => (none, s)
  | fuel + 1 =>
    match randbelowOnce s m with
    | (some v, s') => (some v, s')
    | (none, s') => randbelow s' m fuel

def fuel : Nat := 256

/-- A level of the lock: its bits, its positions' byte limits, and its number of secrets n. -/
structure Level where
  bits : Nat
  limits : List Nat
  n : Nat

/-- The levels of `lock::LEVELS`. -/
def levels : List Level := [
  ⟨64, [58, 59, 59, 59, 59, 59, 59, 59, 59], 79⟩,
  ⟨72, [57, 59, 59, 59, 59, 59, 59, 59, 59], 79⟩,
  ⟨80, [56, 59, 59, 59, 59, 59, 59, 59, 59], 79⟩,
  ⟨87, [55, 59, 59, 59, 59, 59, 59, 59], 88⟩,
  ⟨88, [55, 59, 59, 59, 59, 59, 59, 59, 59], 79⟩,
  ⟨95, [55, 58, 59, 59, 59, 59, 59, 59], 88⟩]

/-- L: the largest accepted u at a position of `d` bytes (`lock::bounds(d).1`). -/
def bound (d : Nat) : Nat := 2 ^ (8 * (d - 28) - 1) - 1

/-- The cell layout of a level, step 7 (`lock::cells`). -/
structure Cells where
  L : Nat
  lo : Nat
  hi : Nat
  width : Nat
  spread : Nat

def cells (lv : Level) : Cells :=
  let L := bound (lv.limits.foldl max 0)
  let lo := L + 1
  let hi := (q - 1) / 2 - L
  let width := (hi - lo + 1) / lv.n
  ⟨L, lo, hi, width, width - 2 * L - 1⟩

/-- Step 8: Fisher-Yates. `shuffle order s i` swaps position i with randbelow(i + 1), for i down to 1. -/
def shuffle (order : Array Nat) (s : Stream) : (i : Nat) → Option (Array Nat × Stream)
  | 0 => some (order, s)
  | i + 1 =>
    match randbelow s (i + 2) fuel with
    | (some j, s') => shuffle (order.swapIfInBounds (i + 1) j) s' i
    | (none, _) => none

/-- Step 9's draws: for each cell in order, the pair (cell, randbelow(spread)). -/
def offsets (s : Stream) (spread : Nat) : List Nat → Option (List (Nat × Nat) × Stream)
  | [] => some ([], s)
  | c :: cs =>
    match randbelow s spread fuel with
    | (some o, s') =>
      match offsets s' spread cs with
      | some (rest, s'') => some ((c, o) :: rest, s'')
      | none => none
    | (none, _) => none

/-- Step 9: secret = lo + cell × width + offset. -/
def secretOf (c : Cells) (p : Nat × Nat) : Nat := c.lo + p.1 * c.width + p.2

/-- Everything derived for one vault. -/
structure Vault where
  node : Node
  vaultKey : ByteArray
  cells : List Nat
  secrets : List Nat
  key : Nat

/-- Steps 3 to 10: the vault `m / 8780' / coin' / level' / index'`. -/
def deriveVault (m : Node) (coin : Nat) (lv : Level) (index : Nat) : Option Vault :=
  match derivePath m [8780, coin, lv.bits, index] with
  | none => none
  | some node =>
    let vk := vaultKey node
    match shuffle (Array.range lv.n) (Stream.new vk) (lv.n - 1) with
    | none => none
    | some (order, s) =>
      match offsets s (cells lv).spread order.toList with
      | none => none
      | some (pairs, s') =>
        match randbelow s' (q - 1) fuel with
        | (some k, _) =>
          some { node, vaultKey := vk, cells := order.toList, secrets := pairs.map (secretOf (cells lv)), key := k + 1 }
        | (none, _) => none

end PqsbSpec
