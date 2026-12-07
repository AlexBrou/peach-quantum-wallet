import PqsbSpec

open PqsbSpec

/-- The words of a string, split on whitespace. -/
def words (s : String) : List String :=
  let (ws, cur) := s.toList.foldl
    (fun (acc : List String × List Char) ch =>
      if ch.isWhitespace then
        (if acc.2.isEmpty then acc.1 else String.ofList acc.2.reverse :: acc.1, [])
      else (acc.1, ch :: acc.2))
    ([], [])
  (if cur.isEmpty then ws else String.ofList cur.reverse :: ws).reverse

def isAscii (s : String) : Bool := s.toList.all fun c => c.toNat < 128

/-- pqsb-derive "<mnemonic>" "<passphrase>" <coin> <count>: the seed, then one line per vault, index 0 to count - 1 at
every level, in the format of the Rust `dump_vaults` example. -/
def main (args : List String) : IO UInt32 := do
  let [mn, pass, coinS, countS] := args
    | IO.eprintln "usage: pqsb-derive \"<mnemonic>\" \"<passphrase>\" <coin> <count>"; return 2
  let some coin := coinS.toNat? | IO.eprintln "coin: a number"; return 2
  let some count := countS.toNat? | IO.eprintln "count: a number"; return 2
  if !(isAscii mn && isAscii pass) then
    IO.eprintln "ASCII only: this spec does not implement NFKD"; return 2
  let seed := bip39Seed (" ".intercalate (words mn)) pass
  IO.println s!"seed {hex seed}"
  let some m := master seed | IO.eprintln "invalid master key"; return 1
  for lv in levels do
    for index in [0:count] do
      match deriveVault m coin lv index with
      | none => IO.eprintln s!"{lv.bits} {index}: no vault (invalid node or fuel ran out)"; return 1
      | some v =>
        let cellsS := ",".intercalate (v.cells.map toString)
        let secretsS := ",".intercalate (v.secrets.map hex32)
        IO.println s!"{lv.bits} {index} node={hex32 v.node.key}{hex v.node.chain} vault={hex v.vaultKey} cells={cellsS} s={secretsS} key={hex32 v.key}"
  return 0
