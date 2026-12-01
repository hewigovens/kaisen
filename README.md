# Kaisen (回線)

> *Kaisen* (回線, *kai-sen*) — Japanese for **network line / link**.

A lightweight, pure-Rust all-in-one mobile VPN for **iOS** (`NEPacketTunnelProvider`) and **Android** (`VpnService`).

Mobile OSes allow only a single active personal VPN tunnel at a time. **Kaisen** unifies three everyday developer networking tools inside one TUN interface backed by a userspace `smoltcp` stack:

1. **Localhost Loopback Bridge** — Routes a virtual subnet (default `10.7.0.0/24`) to `127.0.0.1:<port>` with optional port remapping for on-device iOS/Android debugging.
2. **Native Tailscale (`tailscale-rs`)** — Joins your Tailnet (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) directly in userspace, traversing CGNAT / MAP-E cleanly.
3. **HTTP/2 Native Proxy** — Multiplexed RFC 9110 §9.3.6 `CONNECT` over HTTP/2 (`tokio-rustls` + `h2`) compatible with any standard HTTP/2 forward proxy, supporting multiple named proxy profiles.

## Architecture

```text
OS TUN (utun on iOS/macOS, tun on Android)
   │  zero-copy raw fd (AsyncFd)
   ▼
crates/vpn-core       smoltcp TCP stack, Fake-IP DNS (198.18.0.2), ordered rule router
   ├── crates/local-dev           10.7.0.0/24 -> 127.0.0.1:<port>
   ├── crates/tailscale-outbound  pure-Rust tailscale-rs (feature: native-tailscale)
   └── crates/proxy-h2            multiplexed TLS + HTTP/2 CONNECT pool
   │
   ▼
crates/ffi-bridge     UniFFI proc-macro control plane (Swift + Kotlin) + raw tun_fd start()
   ├── ios/           SwiftUI app + NEPacketTunnelProvider (dev.hewig.kaisen)
   └── android/       Jetpack Compose app + VpnService (dev.hewig.kaisen)
```

See [DESIGN.md](DESIGN.md) for the full design specification and memory/threading constraints.

## Repository Layout

```text
kaisen/
├── Cargo.toml                  # Rust workspace root
├── DESIGN.md                   # Architecture & constraints
├── AGENTS.md                   # Coding agent & contributor guidelines
├── crates/
│   ├── vpn-core/               # smoltcp stack, Fake-IP DNS, router, TUN framing, Outbound trait
│   ├── proxy-h2/               # HTTP/2 native CONNECT proxy client
│   ├── local-dev/              # Localhost loopback & port-forward outbound
│   ├── tailscale-outbound/     # Native tailscale-rs outbound (optional feature)
│   └── ffi-bridge/             # UniFFI bindings + KaisenEngine lifecycle
├── ios/                        # Xcode project (KaisenApp + KaisenPacketTunnel)
├── android/                    # Gradle project (Jetpack Compose + KaisenVpnService)
└── scripts/
    ├── build-ios.sh            # Builds KaisenFFI.xcframework + Swift bindings
    └── build-android.sh        # Builds arm64-v8a libkaisen_ffi.so + Kotlin bindings
```

## Quick Start

### 1. Run Rust Tests
```bash
cargo test --workspace
cargo test -p kaisen-ffi --features native-tailscale
```

### 2. Test on macOS (without a mobile device)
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
cargo run -p kaisen-proxy-h2 --example probe -- ifconfig.me:80

# Probe a Tailnet peer via pure-Rust tailscale-rs
cargo run -p kaisen-tailscale-outbound --features native-tailscale --example ts_probe -- peer.ts.net:22

# Run the full macOS utun stack (scoped to 198.18.0.0/15 and 10.7.0.0/24)
cargo build -p kaisen-ffi --example macos_tunnel
sudo -E ./target/debug/examples/macos_tunnel
```

### 3. Build iOS
Requires Xcode and Rust iOS targets (`rustup target add aarch64-apple-ios aarch64-apple-ios-sim`):
```bash
./scripts/build-ios.sh
open ios/Kaisen.xcodeproj
```
Select your Development Team on both `KaisenApp` and `KaisenPacketTunnel` targets (with Network Extension and App Group capabilities enabled).

### 4. Build Android
Requires Android SDK/NDK, `cargo-ndk`, and `rustup target add aarch64-linux-android`:
```bash
./scripts/build-android.sh
cd android && ./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for setup, guidelines, and PR checks.

## License

MIT — see [LICENSE](LICENSE).
