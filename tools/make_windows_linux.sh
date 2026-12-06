#!/bin/sh
# Builds the Windows and Linux programs in Docker (tools/cross/Dockerfile) and packs them into dist/:
#   Peach-Quantum-Wallet-<version>-windows-x64.zip       the .exe, icon inside
#   Peach-Quantum-Wallet-<version>-linux-x64.tar.gz      the program, an icon and a .desktop launcher
#   Peach-Quantum-Wallet-<version>-linux-arm64.tar.gz    the same for 64-bit ARM
# Neither is signed: Windows SmartScreen warns on first start ("More info" → "Run anyway").
set -eu
cd "$(dirname "$0")/.."
BIN=peach-quantum-wallet
VERSION=$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -1)
IMAGE=pqw-cross

docker build -t "$IMAGE" tools/cross
# The build runs in its own target dir and keeps the cargo cache in a volume between runs.
docker run --rm -v "$PWD":/src -v pqw-cargo-registry:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/src/target/cross "$IMAGE" sh -c "
    set -e
    for t in x86_64-pc-windows-gnu x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
      cargo build --release --locked --bin $BIN --target \$t
    done"

mkdir -p dist
OUT=target/cross

W="dist/Peach Quantum Wallet (Windows)"
rm -rf "$W"; mkdir -p "$W"
cp "$OUT/x86_64-pc-windows-gnu/release/$BIN.exe" "$W/Peach Quantum Wallet.exe"
ZIP="dist/Peach-Quantum-Wallet-$VERSION-windows-x64.zip"
rm -f "$ZIP"; (cd dist && zip -qr "$(basename "$ZIP")" "$(basename "$W")")
rm -rf "$W"
echo "$ZIP"

for pair in x86_64-unknown-linux-gnu:x64 aarch64-unknown-linux-gnu:arm64; do
  t=${pair%%:*}; a=${pair##*:}
  D="dist/peach-quantum-wallet-$VERSION-linux-$a"
  rm -rf "$D"; mkdir -p "$D"
  cp "$OUT/$t/release/$BIN" "$D/$BIN"
  cp assets/logo-512.png "$D/peach-quantum-wallet.png"
  cat > "$D/peach-quantum-wallet.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Peach Quantum Wallet
Comment=Bitcoin wallet for post-quantum PQSB vaults
Exec=peach-quantum-wallet
Icon=peach-quantum-wallet
Categories=Finance;
Terminal=false
DESK
  cat > "$D/install.sh" <<'INST'
#!/bin/sh
# Installs for this user only: the program in ~/.local/bin, the launcher in the applications menu.
set -e
cd "$(dirname "$0")"
mkdir -p ~/.local/bin ~/.local/share/applications ~/.local/share/icons/hicolor/512x512/apps
install -m 755 peach-quantum-wallet ~/.local/bin/
install -m 644 peach-quantum-wallet.png ~/.local/share/icons/hicolor/512x512/apps/
sed "s|^Exec=.*|Exec=$HOME/.local/bin/peach-quantum-wallet|" peach-quantum-wallet.desktop > ~/.local/share/applications/peach-quantum-wallet.desktop
echo "Installed: find Peach Quantum Wallet in your applications menu, or run ~/.local/bin/peach-quantum-wallet"
INST
  chmod +x "$D/install.sh" "$D/$BIN"
  TGZ="$D.tar.gz"
  rm -f "$TGZ"; tar -C dist -czf "$TGZ" "$(basename "$D")"
  rm -rf "$D"
  echo "$TGZ"
done
