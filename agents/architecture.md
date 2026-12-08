# Architecture & Core Constraints

## Workspace Layout

- `assets/geoip.bin` — Shared `KGEO` v1 GeoIP table (CN/JP), bundled by Xcode and Gradle (`./scripts/build-geoip.sh`).
- `crates/vpn-core` — `Outbound` trait, `FakeIpPool` (`198.18.0.0/15`), `DnsDispatcher` (`198.18.0.2:53`), `rules/` (`GeoIpTable`, `CompiledRuleSet`, `LazyDnsResolver`, `DnsTransport`), ordered `Router`, `PacketDevice` (`AsyncTun` on Unix), `smoltcp` stack loop + `TunnelStats`, and the Localhost L3 reflector (`stack/packet.rs`).
- `crates/proxy` — Multiplexed HTTP/2 (`outbound.rs`, `h2`) and HTTP/3 (`h3/{mod,framing,outbound,stream}.rs`, `quinn`) `CONNECT` pools with BoringSSL for TLS over TCP and `rustls` (`ring`) for QUIC, both trusting `webpki-roots`, `ProxyProtocol`, upstream `dialer` chaining, RFC 8484 `DohClient`, and `on_network_changed()` invalidation; TLS over TCP (HTTP/2 proxy and DoH) goes only through `tls::TlsConnector` (`tls/connector.rs`), the one module to change when replacing the TLS library.
- `crates/localhost` — Loopback bridge (`10.7.0.0/24` → `127.0.0.1:<port>`) + port forwards.
- `crates/tailscale-outbound` — `TailscaleOutbound` wrapping `tailscale::Device` behind `--features native-tailscale`.
- `crates/ffi-bridge` — UniFFI 0.33 exports (`KaisenEngine`, `KaisenConfig`, `ProxyProfile`, `ProxyProtocol`, `RoutingRuleConfig`, `TrafficDetails`, `validate_proxy`, `get_recent_logs`, `KaisenError`), `start_with_device` for non-fd TUNs, and `uniffi-bindgen` behind `--features bindgen-cli`.
- `crates/kaisen-cli` — Developer CLI (`probe-proxy [--h3]`, `probe-doh`, `probe-tailscale`, `tunnel` on macOS `utun` and Windows Wintun).

## Hard Constraints

### 1. iOS 50 MB `NEPacketTunnelProvider` Memory Ceiling

- Keep `tokio` worker threads capped (`worker_threads(2)` in `crates/ffi-bridge/src/engine.rs`).
- Keep per-socket `smoltcp` buffers compact (`16 KiB` RX/TX), `FakeIpPool` bounded (`4096` entries), `LazyDnsResolver` LRU bounded (`1024` entries), and GeoIP loading filtered to referenced countries (`< 150 KB` for CN+JP).
- Keep in-memory diagnostics bounded (300 log lines, 80 recent connections / DNS queries).
- Audit dependencies (`default-features = false` where possible); never enable `bindgen-cli` on default features of `kaisen-ffi`.
- Keep `kaisen-ffi` `panic` strategy as default `unwind` (do **not** set `panic = "abort"` in `[profile.release]`) so UniFFI's `catch_unwind` boundary stays sound.

### 2. Control Plane vs. Data Plane & UniFFI 0.33

- **Control plane:** UniFFI 0.33 proc-macros (`#[uniffi::export]`, no `.udl` files).
  - Define domain enums/records once in core crates (e.g. `kaisen_proxy::ProxyProtocol`) and expose them in `crates/ffi-bridge/src/types.rs` via `#[uniffi::remote(Enum)]` / `#[uniffi::remote(Record)]`.
  - Never duplicate FFI enums in Rust, Swift, or Kotlin.
- **Data plane:** Pass the raw OS TUN file descriptor (`i32`) once in `KaisenEngine::start(tun_fd)` and wrap it in `tokio::io::unix::AsyncFd`. **Never** pass individual IP packets across FFI.
- `AsyncTun::from_raw_fd_dup` duplicates the incoming fd before taking `OwnedFd` ownership so iOS's `NEPacketTunnelFlow` descriptor is never closed prematurely.

### 3. Platform TUN Framing & Localhost L3 Reflector

- `ios` / `macos`: 4-byte big-endian BSD `utun` address family header (`AF_INET = 2`, `AF_INET6 = 30`).
- `android` / `linux`: 0-byte raw IP framing (`IFF_NO_PI`).
- **L3 reflector (`crates/vpn-core/src/stack/packet.rs`):** Reflects `{198.18.0.1, 10.7.0.2} ↔ 10.7.0.1` so on-device developer tools reach the device's own services through a real peer on iOS (`lockdownd` rejects `127.0.0.1`), alongside the secondary `10.7.0.2/24` `utun` IP.
- **Localhost is opt-in:** `KaisenConfig.localhost_cidr = None` leaves the `Router` without a Localhost outbound, which turns off the loopback bridge, port forwards, the `kaisen.local` name, and the L3 reflector together. iOS passes the CIDR (and adds the Localhost address to the TUN) only in Developer mode, because a loopback VPN that is on for everyone is an App Store review risk; Android always passes it, and the macOS app never does.

### 4. Loop Prevention & LAN Discovery

- Every outbound socket created in `DirectOutbound`, `H2ProxyOutbound`, `H3ProxyOutbound` (`bind_udp_protected`), and `LazyDnsResolver` must use `socket2::Socket` and call `SocketProtector::protect_fd(raw_fd)` **before** `connect()` / `bind()`.
- Exclude LAN/multicast routes (`192.168.0.0/16`, `172.16.0.0/12`, `224.0.0.0/4`; plus `255.255.255.255/32` on Android 13+) on iOS (`NEIPv4Settings.excludedRoutes`) and Android (`VpnService.Builder`) so local discovery (LocalSend / mDNS) keeps working.

### 5. HTTP/2 & HTTP/3 Proxy Protocol Strictness

- **HTTP/2 (`crates/proxy/src/h2/`):** Strict ALPN `h2` and RFC 9110 §9.3.6 `CONNECT` with `:method = CONNECT`, `:authority = host:port`, `Host` + browser `User-Agent`, and **omitted** `:scheme` and `:path`. Supports N-hop `dialer_proxy` chaining (topologically ordered with cycle detection in `crates/ffi-bridge/src/builder/proxies.rs`).
- **Chrome ClientHello (`crates/proxy/src/tls/`):** Every TLS-over-TCP handshake (HTTP/2 proxy and DoH) goes through `tls::TlsConnector`, which drives BoringSSL (`boring`) with Chromium's `SSLClientSocketImpl` settings so the ClientHello is Chrome's (JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99` for Chrome 159).
  - `tls::tests::client_hello_matches_chrome` pins the wire shape. When updating `boring` or following a new Chrome release, re-capture a real Chrome ClientHello and update the expected values, `trust_anchors.rs`, and `chrome_trust_anchors.pem` (Chrome Root Store `additional_certs` with `tls_trust_anchor: true`) together.
  - Certificates are verified by `rustls`'s WebPKI verifier inside BoringSSL's custom verify callback; never fall back to BoringSSL's own X.509 store or skip the callback.
  - BoringSSL is C++: Xcode targets that link `KaisenFFI` need `-lc++`, the Android build ships `libc++_shared.so` (`cargo ndk --link-libcxx-shared`), and building needs CMake (plus Ninja and NASM to cross-compile for Windows).
  - QUIC keeps `rustls`; its ClientHello and Initial packet are not Chrome's.
- **HTTP/3 (`crates/proxy/src/h3/`):** Direct `quinn` + compact RFC 9114 §4.4 / RFC 9204 static-only QPACK framing.
  - Do **not** depend on `h3` 0.0.8 — its `Pseudo::request()` illegally injects `:scheme: https` and `:path: /` on `CONNECT`, causing `H3_MESSAGE_ERROR` on `quic-go/http3` / Liner / Caddy.
  - Strictly omit `:scheme` and `:path`, advertise `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, and open `CONNECT` streams immediately after sending client Control + `SETTINGS` without waiting for server `SETTINGS` (0 extra RTT, matching `phuslu/liner`).
  - HTTP/3 profiles cannot set `dialer_proxy` (QUIC uses UDP), though HTTP/2 exits may chain over an HTTP/3 entry.
- Do not add HTTP/1.1 fallback, Shadowsocks, VMess, or VLESS.
- Call `kaisen_proxy::ensure_crypto_provider()` before initializing `tailscale-rs` or QUIC so `rustls` has a process-level `ring` `CryptoProvider`.

### 6. Native Tailscale Fork

- `crates/tailscale-outbound` pins `hewigovens/tailscale-rs` (`custom-tcp-dialer` branch) directly on `tailscale`, `ts_control`, and `ts_derp` (avoid `[patch.crates-io]`, which causes duplicate `ts_keys` crates) so controlplane and DERP relay traffic can dial through a configured HTTP proxy.

### 7. Unified `Outbound` Trait

- All egress transports implement `Outbound` (`crates/vpn-core/src/outbound/`) so `Router` and `smoltcp` stay transport-agnostic.

## Rust Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo xwin clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo test --workspace
cargo test -p kaisen-ffi
```
