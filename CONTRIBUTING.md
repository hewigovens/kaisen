# Contributing to Kaisen (回線)

Thanks for your interest in contributing to **Kaisen**!

## Prerequisites

- **Rust** (stable toolchain)
- **iOS (optional):** macOS + Xcode + `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`
- **Android (optional):** Android SDK/NDK + `cargo-ndk` + `rustup target add aarch64-linux-android`

## Development Workflow

### 1. Run Rust Checks & Tests
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p kaisen-ffi --features native-tailscale
```

### 2. Build Mobile Targets
```bash
# iOS XCFramework + Swift bindings + Simulator build
./scripts/build-ios.sh
xcodebuild -project ios/Kaisen.xcodeproj -target KaisenApp -sdk iphonesimulator -arch arm64 -configuration Debug CODE_SIGNING_ALLOWED=NO build

# Android arm64-v8a .so + Kotlin bindings + Debug APK
./scripts/build-android.sh
cd android && ./gradlew assembleDebug
```

## Architecture & Coding Guidelines

Please review [DESIGN.md](DESIGN.md) and [AGENTS.md](AGENTS.md) before making architectural changes. Key principles:

- **Pure-Rust core:** Shared networking logic lives in `crates/` and stays 100% Rust across iOS and Android.
- **iOS 50 MB extension ceiling:** Keep `tokio` worker threads capped (`worker_threads(2)`), per-socket `smoltcp` buffers compact (`16 KiB`), `FakeIpPool` bounded (`4096`), and dependencies lean (`default-features = false` where possible).
- **Control plane vs. data plane:** UniFFI proc-macros handle lifecycle and config; raw IP packets flow directly over the OS TUN file descriptor (`AsyncFd`) and never cross FFI.
- **Android loop prevention:** Every outbound socket in `DirectOutbound` and `H2ProxyOutbound` must protect its fd via `SocketProtector::protect_fd` before `connect()`.
- **HTTP/2 proxy strictness:** Follow RFC 9110 §9.3.6 (`CONNECT` over ALPN `h2`, omitting `:scheme` and `:path`).
- **Modular layout:** Keep `lib.rs` / `mod.rs` thin and prefer one view/class per Swift and Kotlin file.

## Pull Request Checklist

- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass.
- [ ] `cargo test --workspace` passes (and `cargo test -p kaisen-ffi --features native-tailscale` if touching Tailscale or FFI).
- [ ] iOS and/or Android builds succeed if platform code was modified.
- [ ] No secrets (`.env`, auth keys, passwords) or generated build artifacts (`target/`, `ios/Frameworks/`, `ios/Generated/`, `android/app/src/main/jniLibs/`, `android/app/src/main/java/uniffi/`) are included.

## License

By contributing to Kaisen, you agree that your contributions will be licensed under the [MIT License](LICENSE).
