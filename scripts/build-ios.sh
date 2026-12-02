#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

IOS_DIR="$ROOT_DIR/ios"
GENERATED_DIR="$IOS_DIR/Generated"
HEADERS_DIR="$GENERATED_DIR/include"
XCFRAMEWORK_PATH="$IOS_DIR/Frameworks/KaisenFFI.xcframework"

mkdir -p "$GENERATED_DIR" "$HEADERS_DIR" "$IOS_DIR/Frameworks"

# Match Kaisen.xcodeproj deployment targets to avoid ld version-mismatch warnings.
export IPHONEOS_DEPLOYMENT_TARGET=17.0
export MACOSX_DEPLOYMENT_TARGET=14.0

echo "==> Building kaisen-ffi for aarch64-apple-ios (release, native-tailscale)..."
cargo build --release --target aarch64-apple-ios -p kaisen-ffi --lib --features native-tailscale

echo "==> Building kaisen-ffi for aarch64-apple-ios-sim (release, native-tailscale)..."
cargo build --release --target aarch64-apple-ios-sim -p kaisen-ffi --lib --features native-tailscale

echo "==> Building kaisen-ffi for aarch64-apple-darwin (release, native-tailscale)..."
cargo build --release --target aarch64-apple-darwin -p kaisen-ffi --lib --features native-tailscale

echo "==> Generating UniFFI Swift bindings..."
cargo run -p kaisen-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate \
  --library "$ROOT_DIR/target/aarch64-apple-ios/release/libkaisen_ffi.a" \
  --language swift \
  --out-dir "$GENERATED_DIR"

# Move C header and modulemap into a dedicated headers directory for xcodebuild -create-xcframework.
cp "$GENERATED_DIR/kaisen_ffiFFI.h" "$HEADERS_DIR/kaisen_ffiFFI.h"
cp "$GENERATED_DIR/kaisen_ffiFFI.modulemap" "$HEADERS_DIR/module.modulemap"

echo "==> Creating KaisenFFI.xcframework..."
rm -rf "$XCFRAMEWORK_PATH"
xcodebuild -create-xcframework \
  -library "$ROOT_DIR/target/aarch64-apple-ios/release/libkaisen_ffi.a" \
  -headers "$HEADERS_DIR" \
  -library "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libkaisen_ffi.a" \
  -headers "$HEADERS_DIR" \
  -library "$ROOT_DIR/target/aarch64-apple-darwin/release/libkaisen_ffi.a" \
  -headers "$HEADERS_DIR" \
  -output "$XCFRAMEWORK_PATH"

echo "==> Done!"
echo "    Swift bindings: $GENERATED_DIR/kaisen_ffi.swift"
echo "    XCFramework:    $XCFRAMEWORK_PATH"
