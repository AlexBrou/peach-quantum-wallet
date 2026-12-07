#!/bin/sh
# Derives the same vaults with the Rust wallet (examples/dump_vaults.rs) and with the Lean spec (lean/, pqsb-derive),
# and checks the two outputs are byte for byte identical: the seed, then for every level and index the BIP 32 node,
# the vault key, the shuffled cells, every secret and the ordinary key.
#
#   tools/compare_lean.sh [count]          three cases: two seeds, both coins, with and without a passphrase
#   tools/compare_lean.sh count "<mnemonic>" "<passphrase>" <coin>
set -eu
cd "$(dirname "$0")/.."
COUNT=${1:-100}
OUT=target/compare-lean
mkdir -p "$OUT"

cargo build --release --quiet --example dump_vaults
(cd lean && lake build -q pqsb-derive)

fail=0
run() {
  name=$1 mn=$2 pass=$3 coin=$4
  target/release/examples/dump_vaults "$mn" "$pass" "$coin" "$COUNT" > "$OUT/$name.rust"
  lean/.lake/build/bin/pqsb-derive "$mn" "$pass" "$coin" "$COUNT" > "$OUT/$name.lean"
  vaults=$(($(wc -l < "$OUT/$name.rust") - 1))
  if cmp -s "$OUT/$name.rust" "$OUT/$name.lean"; then
    echo "identical  $name: $vaults vaults ($COUNT per level), sha256 $(shasum -a 256 "$OUT/$name.rust" | cut -c1-16)"
  else
    echo "DIFFERENT  $name: first difference:"
    diff "$OUT/$name.rust" "$OUT/$name.lean" | head -4 | cut -c1-200
    fail=1
  fi
}

if [ $# -ge 4 ]; then
  run custom "$2" "$3" "$4"
else
  A="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  B="legal winner thank year wave sausage worth useful legal winner thank yellow"
  run mainnet "$A" "" 0
  run testnet "$A" "" 1
  run passphrase "$B" "TREZOR" 0
fi
exit $fail
