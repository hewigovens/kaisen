# Kaisen (回線)

> *Kaisen* (回線, *kai-sen*) — Japanese for **network line / link**.

A lightweight, pure-Rust all-in-one mobile VPN for **iOS** (`NEPacketTunnelProvider`) and **Android** (`VpnService`).

Mobile OSes allow only a single active personal VPN tunnel at a time. **Kaisen** unifies everyday developer networking tools inside one TUN interface backed by a userspace `smoltcp` stack:

1. **Localhost Loopback Bridge** — Routes a virtual subnet (default `10.7.0.0/24`) to `127.0.0.1:<port>` with optional port remapping for on-device iOS/Android debugging.
2. **Native Tailscale (`tailscale-rs`)** — Joins your Tailnet (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) directly in userspace, with device-specific hostnames (`kaisen-<device>`) and Tailnet Lock unsigned-node detection.
3. **HTTP/2 Native Proxy & Chaining** — Multiplexed RFC 9110 §9.3.6 `CONNECT` over TLS + ALPN `h2` (`tokio-rustls` + `h2`) with multiple named profiles, N-hop proxy-to-proxy chaining (`Relay Proxy`), and live in-app proxy validation.
4. **Fast Rule Engine & Compact GeoIP (`KGEO`)** — Ordered `Domain Exact`, `Domain Suffix`, `IP CIDR`, and `GeoIP` rules routing to `Direct`, `Tailnet`, `Proxy`, or `Reject`, with one-tap `Bypass China (CN)` / `Bypass Japan (JP)` presets backed by a ~150 KB binary GeoIP table.
5. **Live Diagnostics** — Real-time Traffic Details (`Active TCP`, `Recent`, `DNS Queries`) and an in-app 300-line ring-buffer Debug Logs viewer with copy & share.

## Architecture

```text
OS TUN (utun on iOS/macOS, tun on Android)
   │  zero-copy raw fd (AsyncFd)
   ▼
crates/vpn-core       smoltcp TCP stack, Fake-IP DNS (198.18.0.2), rule engine + KGEO GeoIP
   ├── crates/local-dev           10.7.0.0/24 -> 127.0.0.1:<port>
   ├── crates/tailscale-outbound  pure-Rust tailscale-rs (feature: native-tailscale)
   └── crates/proxy-h2            multiplexed TLS + HTTP/2 CONNECT pool (supports chaining)
   │
   ▼
crates/ffi-bridge     UniFFI proc-macro control plane (Swift + Kotlin) + raw tun_fd start()
   ├── ios/           SwiftUI app + NEPacketTunnelProvider (dev.hewig.kaisen)
   ├── android/       Jetpack Compose app + VpnService (dev.hewig.kaisen)
   └── crates/kaisen-cli          CLI for probing proxies, Tailnet peers, and macOS utun
```

See [DESIGN.md](DESIGN.md) for the full design specification and memory/threading constraints.

## Repository Layout

```text
kaisen/
├── Cargo.toml                  # Rust workspace root
├── DESIGN.md                   # Architecture & constraints
├── AGENTS.md                   # Coding agent & contributor guidelines
├── assets/
│   └── geoip.bin               # Shared KGEO v1 binary GeoIP database (CN/JP, ~153 KiB)
├── crates/
│   ├── vpn-core/               # smoltcp stack, Fake-IP DNS, rule engine + GeoIP, router, TUN
│   ├── proxy-h2/               # HTTP/2 native CONNECT proxy client + chaining
│   ├── local-dev/              # Localhost loopback & port-forward outbound
│   ├── tailscale-outbound/     # Native tailscale-rs outbound (optional feature)
│   ├── ffi-bridge/             # UniFFI bindings, KaisenEngine, proxy validator, ring-buffer logs
│   └── kaisen-cli/             # `kaisen` CLI (probe-proxy, probe-tailscale, tunnel)
├── ios/                        # Xcode project (KaisenApp + KaisenPacketTunnel)
├── android/                    # Gradle project (Jetpack Compose + KaisenVpnService)
└── scripts/
    ├── build-ios.sh            # Builds KaisenFFI.xcframework + Swift bindings
    ├── build-android.sh        # Builds arm64-v8a libkaisen_ffi.so + Kotlin bindings
    └── build-geoip.sh          # Builds compact KGEO v1 geoip.bin from APNIC or CIDR files
```

## Quick Start

### 1. Run Rust Checks & Tests
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p kaisen-ffi --features native-tailscale
```

### 2. Test on macOS with `kaisen-cli`
Create a `.env` file (gitignored) with your test credentials:
```dotenv
KAISEN_PROXY_HOST=proxy.example.com
KAISEN_PROXY_PORT=443
KAISEN_PROXY_USER=user
KAISEN_PROXY_PASS=pass
TS_AUTH_KEY=tskey-auth-...
```

```bash
# Probe an HTTP/2 proxy directly
cargo run -p kaisen-cli -- probe-proxy ifconfig.me:80

# Probe a Tailnet peer via pure-Rust tailscale-rs
cargo run -p kaisen-cli -- probe-tailscale peer.ts.net:22

# Run the full macOS utun stack (scoped to 198.18.0.0/15 and 10.7.0.0/24)
cargo build -p kaisen-cli
sudo -E ./target/debug/kaisen tunnel
```

### 3. Refresh GeoIP Database (Optional)
```bash
./scripts/build-geoip.sh --fetch-apnic --countries CN,JP --output assets/geoip.bin
```

### 4. Build iOS
Requires Xcode and Rust iOS targets (`rustup target add aarch64-apple-ios aarch64-apple-ios-sim`):
```bash
./scripts/build-ios.sh
open ios/Kaisen.xcodeproj
```
Select your Development Team on both `KaisenApp` and `KaisenPacketTunnel` targets (with Network Extension and App Group capabilities enabled).

### 5. Build Android
Requires Android SDK/NDK, `cargo-ndk`, and `rustup target add aarch64-linux-android`:
```bash
./scripts/build-android.sh
cd android && ./gradlew assembleDebug      # or ./gradlew assembleRelease
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
To sign release APKs with your own keystore, create a gitignored `android/keystore.properties` (with `storeFile`, `storePassword`, `keyAlias`, `keyPassword`) or pass `KAISEN_KEYSTORE_*` environment variables.

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for setup, guidelines, and PR checks.

## License

MIT — see [LICENSE](LICENSE).
