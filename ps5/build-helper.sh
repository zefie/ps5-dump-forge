#!/usr/bin/env bash
# Builds target/ps5/ps4-fpkg-helper.elf in Docker: crates/ps4-fpkg-helper as a payload, which
# ps5-app-dumper embeds (its assets/fpkg/). Same toolchain and shims as build.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" != --inside ]]; then
  docker build -q -t ps5-dump-forge-ps5 ps5
  exec docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/work/target/ps5/cargo \
    -v "$PWD:/work" ps5-dump-forge-ps5 ps5/build-helper.sh --inside
fi
out=target/ps5
cc="$PS5_PAYLOAD_SDK/bin/prospero-clang"
mkdir -p "$out/shim"
for src in ps5/shim/freebsd11.c ps5/shim/syscalls.S ps5/compat.c ps5/helper_entry.c; do
  name=$(basename "${src%.*}")
  "$cc" -O2 -Wall -Wextra -Werror -c "$src" -o "$out/shim/$name.o"
done
# As build.sh, which says why.
export RUSTC_BOOTSTRAP=1 FORGE_HELPER=1 CARGO_TARGET_DIR="$out"
export CARGO_TARGET_X86_64_PS5_FREEBSD_RUSTFLAGS='--cfg libc_unstable_freebsd_version="11"'
export CARGO_TARGET_X86_64_PS5_FREEBSD_LINKER=/work/ps5/linker.sh
export CC_x86_64_ps5_freebsd="$cc" AR_x86_64_ps5_freebsd="$PS5_PAYLOAD_SDK/bin/prospero-ar"
export CFLAGS_x86_64_ps5_freebsd='--target=x86_64-sie-ps5 -mno-red-zone -femulated-tls'
export CXX_x86_64_ps5_freebsd="$PS5_PAYLOAD_SDK/bin/prospero-clang++"
export CXXFLAGS_x86_64_ps5_freebsd="$CFLAGS_x86_64_ps5_freebsd"
rm -f "$out"/x86_64-ps5-freebsd/release/deps/ps4_fpkg_helper-*
cargo build --release --locked -p ps4-fpkg-helper \
  --target ps5/x86_64-ps5-freebsd.json -Z json-target-spec \
  -Z build-std=std,panic_abort -Z build-std-features=panic-unwind
llvm-strip -o "$out/ps4-fpkg-helper.elf" "$out/x86_64-ps5-freebsd/release/ps4-fpkg-helper"
llvm-readelf -h -l -d "$out/ps4-fpkg-helper.elf" > "$out/ps4-fpkg-helper.elf.txt"
ls -l "$out/ps4-fpkg-helper.elf"
