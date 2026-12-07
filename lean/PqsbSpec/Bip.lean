import PqsbSpec.Sha512

/-! HMAC-SHA512, PBKDF2, the BIP 39 seed and BIP 32 hardened derivation: steps 1 to 3 of the spec. -/

namespace PqsbSpec

def hmacSha512 (key msg : ByteArray) : ByteArray :=
  let k := if key.size > 128 then Sha512.hash key else key
  let k := k ++ ⟨Array.replicate (128 - k.size) 0⟩
  let ipad : ByteArray := ⟨k.data.map (· ^^^ 0x36)⟩
  let opad : ByteArray := ⟨k.data.map (· ^^^ 0x5c)⟩
  Sha512.hash (opad ++ Sha512.hash (ipad ++ msg))

def xorBytes (a b : ByteArray) : ByteArray := ⟨(a.data.zip b.data).map fun (x, y) => x ^^^ y⟩

/-- PBKDF2-HMAC-SHA512 with one 64-byte output block. -/
def pbkdf2Sha512 (password salt : ByteArray) (iterations : Nat) : ByteArray := Id.run do
  let mut u := hmacSha512 password (salt ++ ⟨#[0, 0, 0, 1]⟩)
  let mut t := u
  for _ in [1:iterations] do
    u := hmacSha512 password u
    t := xorBytes t u
  return t

/-- Step 1, BIP 39: the seed of a mnemonic and passphrase. Both must already be in NFKD form; the executable takes
ASCII only, where NFKD changes nothing. -/
def bip39Seed (mnemonic passphrase : String) : ByteArray :=
  pbkdf2Sha512 mnemonic.toUTF8 ("mnemonic" ++ passphrase).toUTF8 2048

/-- The order of secp256k1, q. -/
def q : Nat := 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

/-- A BIP 32 private node. -/
structure Node where
  key : Nat
  chain : ByteArray

/-- Step 2: the BIP 32 master node of a seed. -/
def master (seed : ByteArray) : Option Node :=
  let i := hmacSha512 "Bitcoin seed".toUTF8 seed
  let k := beToNat (i.extract 0 32)
  if k = 0 ∨ k ≥ q then none else some ⟨k, i.extract 32 64⟩

/-- BIP 32 hardened child `index'`: HMAC-SHA512(chain, 0x00 ‖ key ‖ (index + 2^31)). -/
def hardenedChild (p : Node) (index : Nat) : Option Node :=
  let i := hmacSha512 p.chain (ByteArray.mk #[0] ++ natToBe 32 p.key ++ natToBe 4 (index + 2 ^ 31))
  let il := beToNat (i.extract 0 32)
  let k := (il + p.key) % q
  if il ≥ q ∨ k = 0 then none else some ⟨k, i.extract 32 64⟩

/-- Step 3: a path of hardened steps. -/
def derivePath (m : Node) (path : List Nat) : Option Node := path.foldlM hardenedChild m

end PqsbSpec
