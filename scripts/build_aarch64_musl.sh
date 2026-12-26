#!/usr/bin/env bash
set -euo pipefail

TOOLCHAIN_BIN="/home/king/openwrt-nn6000/LibWrt-25.12-nss/staging_dir/toolchain-aarch64_cortex-a53_gcc-14.3.0_musl/bin"
MUSL_BIN="$HOME/musl-bin"

mkdir -p "$MUSL_BIN"

for tool in gcc g++ ar ranlib strip ld as nm objcopy objdump; do
    if [ -f "$TOOLCHAIN_BIN/aarch64-openwrt-linux-musl-$tool" ]; then
        ln -sf "$TOOLCHAIN_BIN/aarch64-openwrt-linux-musl-$tool" "$MUSL_BIN/aarch64-linux-musl-$tool"
        ln -sf "$TOOLCHAIN_BIN/aarch64-openwrt-linux-musl-$tool" "$MUSL_BIN/aarch64-openwrt-linux-$tool"
        ln -sf "$TOOLCHAIN_BIN/aarch64-openwrt-linux-musl-$tool" "$MUSL_BIN/aarch64-openwrt-linux-musl-$tool"
    fi
done

export PATH="$MUSL_BIN:$TOOLCHAIN_BIN:$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$TOOLCHAIN_BIN/aarch64-openwrt-linux-musl-gcc"
export CC_aarch64_unknown_linux_musl="$TOOLCHAIN_BIN/aarch64-openwrt-linux-musl-gcc"
export CXX_aarch64_unknown_linux_musl="$TOOLCHAIN_BIN/aarch64-openwrt-linux-musl-g++"
export AR_aarch64_unknown_linux_musl="$TOOLCHAIN_BIN/aarch64-openwrt-linux-musl-ar"

echo "=== Toolchain Verification ==="
"$CC_aarch64_unknown_linux_musl" --version | head -n 1
which aarch64-linux-musl-gcc
cargo --version
rustc --version

cd /mnt/g/shadowquic-main

echo "=== Starting Cargo Build for aarch64-unknown-linux-musl ==="
cargo build --package shadowquic --release --target aarch64-unknown-linux-musl

echo "=== Build Complete ==="
ls -lh target/aarch64-unknown-linux-musl/release/shadowquic
file target/aarch64-unknown-linux-musl/release/shadowquic || true
