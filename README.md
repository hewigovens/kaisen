# Kaisen (回線)

> *Kaisen* (回線, *kai-sen*) — Japanese for **network line / link**.

A lightweight, pure-Rust all-in-one VPN for **iOS** (`NEPacketTunnelProvider`), **macOS** (`NEPacketTunnelProvider` + `MenuBarExtra`), **Android** (`VpnService`), and **Windows** (Wintun CLI).

Mobile OSes allow only a single active personal VPN tunnel at a time. **Kaisen** unifies everyday developer networking tools inside one TUN interface backed by a userspace `smoltcp` stack:

1. **Localhost Loopback Bridge** — Routes a virtual subnet (default `10.7.0.0/24`) to `127.0.0.1:<port>` with optional port remapping for on-device iOS/Android debugging. Always enabled on Android; on iOS it is off by default and available in Developer mode.
2. **Native Tailscale (`tailscale-rs`)** — Joins your Tailnet (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) directly in userspace, with device-specific hostnames (`kaisen-<device>`) and Tailnet Lock unsigned-node detection.
3. **HTTP/2 Native Proxy, Chaining & DoH** — Multiplexed RFC 9110 §9.3.6 `CONNECT` over TLS + ALPN `h2` (`tokio-rustls` + `h2`) with multiple named profiles, N-hop proxy-to-proxy chaining (`Relay Proxy`), optional per-proxy RFC 8484 DNS-over-HTTPS (`DoH URL`), and live in-app proxy validation.
4. **Fast Rule Engine & Compact GeoIP (`KGEO`)** — Ordered `Domain Exact`, `Domain Suffix`, `IP CIDR`, and `GeoIP` rules routing to `Direct`, `Tailnet`, `Proxy`, or `Reject`, with one-tap `Bypass China (CN)` / `Bypass Japan (JP)` presets backed by a ~150 KB binary GeoIP table.
5. **Live Diagnostics** — Real-time Traffic Details (`Active TCP`, `Recent`, `DNS Queries`) and an in-app 300-line ring-buffer Debug Logs viewer with copy & share.

## Architecture

```text
OS TUN (utun on iOS/macOS, tun on Android, Wintun on Windows)
   │  PacketDevice trait (AsyncFd on Unix, cancel-safe ring reader on Windows)
   ▼
crates/vpn-core       smoltcp TCP stack, Fake-IP DNS (198.18.0.2), rule engine + KGEO GeoIP
   ├── crates/localhost           10.7.0.0/24 -> 127.0.0.1:<port>
   ├── crates/tailscale-outbound  pure-Rust tailscale-rs (feature: native-tailscale)
   └── crates/proxy               multiplexed HTTP/2 & HTTP/3 (QUIC) CONNECT pools, chaining & DoH
   │
   ▼
crates/ffi-bridge     UniFFI proc-macro control plane (Swift + Kotlin) + PacketDevice start()
   ├── ios/           Multiplatform SwiftUI app (iOS + macOS MenuBarExtra) + NEPacketTunnelProvider
   ├── android/       Jetpack Compose app + VpnService (dev.hewig.kaisen)
   └── crates/kaisen-cli          CLI for probing proxies/DoH/Tailnet and macOS/Windows TUN tunnels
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
│   ├── proxy/                  # HTTP/2 & HTTP/3 (QUIC) CONNECT proxy client, chaining & RFC 8484 DoH
│   ├── localhost/              # Localhost loopback & port-forward outbound
│   ├── tailscale-outbound/     # Native tailscale-rs outbound (optional feature)
│   ├── ffi-bridge/             # UniFFI bindings, KaisenEngine, proxy validator, ring-buffer logs
│   └── kaisen-cli/             # `kaisen` CLI (probe-proxy, probe-doh, probe-tailscale, tunnel)
├── ios/                        # Multiplatform Xcode project (iOS + macOS KaisenApp & KaisenPacketTunnel)
├── android/                    # Gradle project (Jetpack Compose + KaisenVpnService)
└── scripts/
    ├── build-ios.sh            # Builds 3-slice KaisenFFI.xcframework (iOS/sim/macOS) + Swift bindings
    ├── gen-macos-icon.sh       # Generates macOS squircle AppIcon + template MenuBarIcon from AppIcon.png
    ├── build-android.sh        # Builds arm64-v8a libkaisen_ffi.so + Kotlin bindings
    └── build-geoip.sh          # Builds compact KGEO v1 geoip.bin from APNIC or CIDR files
```

## Quick Start

### 1. Run Rust Checks & Tests
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p kaisen-ffi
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

### 4. Build iOS & macOS
Requires Xcode and Apple Rust targets (`rustup target add aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin`):
```bash
./scripts/build-ios.sh
open ios/Kaisen.xcodeproj
```
Or build native macOS from the command line:
```bash
xcodebuild -project ios/Kaisen.xcodeproj -target KaisenApp -sdk macosx -arch arm64 -configuration Debug -allowProvisioningUpdates build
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

## Privacy

Kaisen does not collect, store, or transmit any personal data, analytics, crash reports, or browsing history to the developer or any third party.

- **Local-first configuration & optional iCloud Sync:** Proxy profiles, routing rules, and settings are stored on-device (Apple Keychain / App Group `UserDefaults` on iOS & macOS; Android Keystore / `SharedPreferences` on Android). On iOS & macOS, you can optionally opt in to **iCloud Sync** (off by default) to sync settings across your own Apple devices via your private iCloud Key-Value Store and end-to-end encrypted iCloud Keychain; the developer has no access to this data.
- **User-controlled traffic:** Network traffic is routed solely according to your own rules (local loopback, your own Tailscale tailnet, or your own HTTP/2 or HTTP/3 proxy servers). When GeoIP or IP CIDR rules are enabled without a configured DoH URL, Kaisen resolves hostnames via a plaintext UDP/53 lookup to `1.1.1.1` outside the tunnel to evaluate those rules; configure a DoH URL on your active default proxy profile to keep rule-evaluation lookups encrypted.
- **On-device diagnostics:** Debug logs and recent connection counters remain in memory / local device storage and are never uploaded.
- **Android update check:** The Android app asks the GitHub Releases API for a newer APK when you open it, and after finding itself up to date waits a day before asking again. It downloads one only when you tap **Update**. GitHub sees your IP address and that the request comes from Kaisen for Android, but nothing about your device or configuration. Turn it off under **Settings › Updates › Check automatically**.

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for setup, guidelines, and PR checks.

## License

MIT — see [LICENSE](LICENSE).
