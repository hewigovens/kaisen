# AGENTS.md — Kaisen (回線) Contributor & Agent Guide

This document describes the architecture, non-negotiable constraints, build/test workflows, and conventions for working on **Kaisen**.

## Project Overview

Kaisen (`kaisen`, Japanese 回線) is a pure-Rust mobile VPN unifying:
- **Localhost loopback bridging** (`crates/local-dev`): `10.7.0.0/24` → `127.0.0.1:<port>` with optional port remapping.
- **Native Tailscale** (`crates/tailscale-outbound`): pure-Rust `tailscale` crate (`tailscale/tailscale-rs`), gated behind the `native-tailscale` Cargo feature, with Tailnet Lock unsigned-node detection.
- **HTTP/2 Native Proxy, Chaining & DoH** (`crates/proxy-h2`): strict RFC 9110 §9.3.6 `CONNECT` over TLS + ALPN `h2` (`tokio-rustls` + `h2`) with N-hop `dialer_proxy` chaining and optional RFC 8484 DoH (`DohClient`).
- **Rule Engine & Compact GeoIP** (`crates/vpn-core/src/rules`): ordered `DomainExact`, `DomainSuffix`, `IpCidr`, and `GeoIp` (`KGEO` v1 binary table) rules routing to `Direct`, `Tailnet`, `Proxy`, or `Reject`.

All platforms share the same Rust core (`crates/vpn-core` + `crates/ffi-bridge`).

## Hard Constraints (Do Not Violate)

1. **Pure-Rust core:** Keep the shared networking core 100% Rust across iOS and Android.
2. **iOS 50 MB `NEPacketTunnelProvider` memory ceiling:**
   - Keep `tokio` worker threads capped (`worker_threads(2)` in `crates/ffi-bridge/src/engine.rs`).
   - Keep per-socket `smoltcp` buffers compact (`16 KiB` RX/TX), `FakeIpPool` bounded (`4096` entries), `LazyDnsResolver` LRU bounded (`1024` entries), and GeoIP loading filtered to referenced countries (`< 150 KB` for CN+JP).
   - Keep in-memory diagnostics bounded (300 log lines, 80 recent connections / DNS queries).
   - Audit dependencies (`default-features = false` where possible) and never enable `bindgen-cli` on default features of `kaisen-ffi`.
3. **Control Plane vs. Data Plane split:**
   - **Control plane:** UniFFI proc-macros (`#[uniffi::export]`, no `.udl` files).
   - **Data plane:** Pass the raw OS TUN file descriptor (`i32`) once in `KaisenEngine::start(tun_fd)` and wrap it in `tokio::io::unix::AsyncFd`. **Never** pass individual IP packets across FFI.
   - `AsyncTun::from_raw_fd_dup` duplicates the incoming fd before taking `OwnedFd` ownership so iOS's `NEPacketTunnelFlow` descriptor is never closed prematurely.
4. **Platform TUN framing (`crates/vpn-core/src/tun.rs`):**
   - `ios` / `macos`: 4-byte big-endian BSD `utun` address family header (`AF_INET = 2`, `AF_INET6 = 30`).
   - `android` / `linux`: 0-byte raw IP framing (`IFF_NO_PI`).
5. **Android loop prevention & LAN discovery:**
   - Every outbound socket created in `DirectOutbound`, `H2ProxyOutbound`, and `LazyDnsResolver` must use `socket2::Socket` and call `SocketProtector::protect_fd(raw_fd)` **before** `connect()`.
   - Exclude LAN/multicast routes (`192.168.0.0/16`, `172.16.0.0/12`, `224.0.0.0/4`, `255.255.255.255/32`) on Android 13+ `VpnService.Builder` so local discovery (LocalSend / mDNS) continues working.
6. **HTTP/2 Proxy protocol strictness:**
   - Strict ALPN `h2` and `CONNECT` with `:method = CONNECT`, `:authority = host:port`, `Host` + browser `User-Agent`, and **omitted** `:scheme` and `:path`. Do not add HTTP/1.1 fallback, Shadowsocks, VMess, or VLESS.
   - Call `kaisen_proxy_h2::ensure_crypto_provider()` before initializing `tailscale-rs` or TLS so `rustls` has a process-level `ring` `CryptoProvider`.
7. **Unified `Outbound` trait (`crates/vpn-core/src/outbound.rs`):**
   - All egress transports implement `Outbound` so routing and `smoltcp` stay transport-agnostic.

## Workspace Layout

- `assets/geoip.bin` — Shared `KGEO` v1 GeoIP table (CN/JP), bundled by both Xcode and Gradle.
- `crates/vpn-core` — `Outbound` trait, `FakeIpPool` (`198.18.0.0/15`), `DnsDispatcher` (`198.18.0.2:53`), `rules/` (`GeoIpTable`, `CompiledRuleSet`, `LazyDnsResolver`, `DnsTransport`), ordered `Router`, `PacketDevice` (`AsyncTun` on Unix), and `smoltcp` stack loop + `TunnelStats`.
- `crates/proxy-h2` — Multiplexed `h2` `CONNECT` pool with `rustls` (`ring` + `webpki-roots`), optional upstream `dialer` chaining, RFC 8484 `DohClient`, flow-control tuning (2 MB stream / 4 MB connection), and `on_network_changed()` invalidation.
- `crates/local-dev` — Loopback bridge (`10.7.0.0/24` → `127.0.0.1:<port>`) + port forwards.
- `crates/tailscale-outbound` — `TailscaleOutbound` wrapping `tailscale::Device` behind `--features native-tailscale`.
- `crates/ffi-bridge` — UniFFI exports (`KaisenEngine`, `KaisenConfig`, `ProxyProfile`, `RoutingRuleConfig`, `TrafficDetails`, `validate_proxy`, `get_recent_logs`, `KaisenError`) + `start_with_device` for non-fd TUNs + `uniffi-bindgen` binary behind `--features bindgen-cli`.
- `crates/kaisen-cli` — `kaisen` developer CLI (`probe-proxy`, `probe-doh`, `probe-tailscale`, `tunnel` on macOS `utun` and Windows Wintun).
- `ios/` — Multiplatform SwiftUI app (iOS + macOS `MenuBarExtra` & `NavigationSplitView` in `ios/KaisenApp/{App,State,Views/{Tunnel,Settings}}`) + `NEPacketTunnelProvider` (`ios/KaisenPacketTunnel/`, `dev.hewig.kaisen.tunnel`, App Group `group.dev.hewig.kaisen` on iOS / `$(TeamIdentifierPrefix)group.dev.hewig.kaisen` on macOS).
- `android/` — Jetpack Compose app (`android/app/src/main/java/dev/hewig/kaisen/{data,vpn,ui}`) + `KaisenVpnService` (`dev.hewig.kaisen`, Gradle CLI build).
- `scripts/` — `build-ios.sh`, `gen-macos-icon.sh`, `build-android.sh`, and `build-geoip.sh`.

## Common Commands

```bash
# Rust checks & tests (macOS + Windows MSVC)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo xwin clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo test --workspace
cargo test -p kaisen-ffi --features native-tailscale

# iOS + macOS XCFramework, Swift bindings & builds
./scripts/build-ios.sh
xcodebuild -project ios/Kaisen.xcodeproj -target KaisenApp -sdk macosx -arch arm64 -configuration Debug -allowProvisioningUpdates build
xcodebuild -project ios/Kaisen.xcodeproj -target KaisenApp -sdk iphonesimulator -arch arm64 -configuration Debug CODE_SIGNING_ALLOWED=NO build

# Android .so + Kotlin bindings + Debug / Release APK
./scripts/build-android.sh
cd android && ./gradlew assembleDebug
cd android && ./gradlew assembleRelease
```

## Version Control & Hygiene

- This repository uses **Jujutsu (`jj`)** colocated with Git (`--no-pager` when running `jj` in non-interactive shells).
- **Never commit secrets:** `.env`, `android/keystore.properties`, `*.jks`, `*.keystore`, auth keys (`tskey-auth-...`), proxy passwords, or personal Tailnet hostnames/IPs must stay out of tracked files.
- **Do not commit build artifacts:** `target/`, `ios/Frameworks/`, `ios/Generated/`, `ios/build/`, `android/app/build/`, `android/app/src/main/jniLibs/`, and `android/app/src/main/java/uniffi/` are generated by the build scripts and gitignored.
- Keep `kaisen-ffi` `panic` strategy as default `unwind` (do **not** set `panic = "abort"` in `[profile.release]`) so UniFFI's FFI `catch_unwind` boundary remains sound.
