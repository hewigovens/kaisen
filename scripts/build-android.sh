#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/27.3.13750724}"
output=android/app/src/main/jniLibs
# UniFFI 0.33 reads the ELF symbol table before Android packaging strips it.
CARGO_PROFILE_RELEASE_STRIP=debuginfo cargo ndk -t arm64-v8a -o "$output" --link-libcxx-shared build --release -p kaisen-ffi --lib --features native-tailscale
cargo run -p kaisen-ffi --features bindgen-cli --bin uniffi-bindgen -- generate \
    --library "$output/arm64-v8a/libkaisen_ffi.so" --language kotlin --config android/uniffi.toml --metadata-no-deps --no-format \
    --out-dir android/app/src/main/java
test -s android/app/src/main/java/uniffi/kaisen_ffi/kaisen_ffi.kt
