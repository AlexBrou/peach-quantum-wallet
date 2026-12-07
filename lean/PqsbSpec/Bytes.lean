/-! Bytes and numbers: big-endian conversions and hex. -/

namespace PqsbSpec

/-- Big-endian bytes → number. -/
def beToNat (b : ByteArray) : Nat := b.foldl (fun acc x => acc * 256 + x.toNat) 0

/-- Number → exactly `len` big-endian bytes (the number is taken mod 256^len). -/
def natToBe (len x : Nat) : ByteArray :=
  ⟨((List.range len).map fun i => (x >>> (8 * (len - 1 - i))).toUInt8).toArray⟩

def hexDigit (n : Nat) : Char := "0123456789abcdef".toList.getD n '?'

/-- Lowercase hex of bytes. -/
def hex (b : ByteArray) : String :=
  b.foldl (fun s x => (s.push (hexDigit (x.toNat / 16))).push (hexDigit (x.toNat % 16))) ""

/-- A number as 32 big-endian bytes, in hex (64 digits). -/
def hex32 (x : Nat) : String := hex (natToBe 32 x)

end PqsbSpec
