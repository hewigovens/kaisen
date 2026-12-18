# Architecture & Core Constraints

## Workspace Layout

- `assets/geoip.bin` — Shared `KGEO` v1 GeoIP table (CN/JP), bundled by Xcode and Gradle (`./scripts/build-geoip.sh`).
- `crates/vpn-core` — `Outbound` trait, `ProxyFactory` (one per proxy protocol), `FakeIpPool` (`198.18.0.0/15`), `DnsDispatcher` (`198.18.0.2:53`), `rules/` (`GeoIpTable`, `CompiledRuleSet`, `LazyDnsResolver`, `DnsTransport`), ordered `Router`, `PacketDevice` (`AsyncTun` on Unix), `smoltcp` stack loop + `TunnelStats`, and the Localhost L3 reflector (`stack/packet.rs`).
- `crates/proxy` — Multiplexed HTTP/2 (`outbound.rs`, `h2`) and HTTP/3 (`h3/{mod,framing,outbound,stream}.rs`, `quinn`) `CONNECT` pools with `rustls` (`ring` + `webpki-roots`), a `ProxyFactory` per protocol (`factory.rs`), upstream `dialer` chaining, RFC 8484 `DohClient`, and `on_network_changed()` invalidation; TLS over TCP (HTTP/2 proxy and DoH) goes only through `tls::TlsConnector` (`tls/connector.rs`), the one module to change when replacing the TLS library.
- `crates/localhost` — Loopback bridge (`10.7.0.0/24` → `127.0.0.1:<port>`) + port forwards.
- `crates/tailscale-outbound` — `TailscaleOutbound` wrapping `tailscale::Device` behind `--features native-tailscale`.
- `crates/settings` — Settings shared between devices and the enums the apps share with the core, such as `ProxyProtocol` (`model.rs`), the encrypted file that carries them (`file.rs`: a random file key encrypts the payload with ChaCha20-Poly1305, and each unlock slot, a passphrase via Argon2id or a passkey via the PRF extension, wraps that key), and the sync rules (`sync.rs`). No app UI uses it yet.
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
  - Define domain enums/records once in core crates (e.g. `kaisen_settings::ProxyProtocol`) and expose them in `crates/ffi-bridge/src/types.rs` via `#[uniffi::remote(Enum)]` / `#[uniffi::remote(Record)]`.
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
- **HTTP/3 (`crates/proxy/src/h3/`):** Direct `quinn` + compact RFC 9114 §4.4 / RFC 9204 static-only QPACK framing.
  - Do **not** depend on `h3` 0.0.8 — its `Pseudo::request()` illegally injects `:scheme: https` and `:path: /` on `CONNECT`, causing `H3_MESSAGE_ERROR` on `quic-go/http3` / Liner / Caddy.
  - Strictly omit `:scheme` and `:path`, advertise `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, and open `CONNECT` streams immediately after sending client Control + `SETTINGS` without waiting for server `SETTINGS` (0 extra RTT, matching `phuslu/liner`).
  - HTTP/3 profiles cannot set `dialer_proxy` (QUIC uses UDP), though HTTP/2 exits may chain over an HTTP/3 entry.
- Do not add HTTP/1.1 fallback, Shadowsocks, VMess, or VLESS.
- Call `kaisen_proxy::ensure_crypto_provider()` before initializing `tailscale-rs` or TLS so `rustls` has a process-level `ring` `CryptoProvider`.

### 6. Native Tailscale Fork

- `crates/tailscale-outbound` pins `hewigovens/tailscale-rs` (`custom-tcp-dialer` branch) directly on `tailscale`, `ts_control`, and `ts_derp` (avoid `[patch.crates-io]`, which causes duplicate `ts_keys` crates) so controlplane and DERP relay traffic can dial through a configured HTTP proxy.

### 7. Unified `Outbound` Trait

- All egress transports implement `Outbound` (`crates/vpn-core/src/outbound/`) so `Router` and `smoltcp` stay transport-agnostic.
- A proxy protocol is a `ProxyFactory` that turns a `ProxyServer` into an `Outbound`. Protocols are compiled in, never loaded at run time (iOS may not run code that was not in the reviewed app): to add one, implement the trait in its own crate and list it in `factory()` in `crates/ffi-bridge/src/builder/proxies.rs`, behind a Cargo feature if a platform must ship without it. `validate_proxy` and the app-facing `ProxyProtocol` and `ProxyProfile` still assume HTTP `CONNECT`.

### 8. Encrypted Settings File

- Treat the storage as hostile: it can read, keep, alter, and put back any copy of the file. Check a file against `settings_file_max_bytes()` before reading it into memory.
- Creating a file or unlocking one by passphrase takes 64 MiB (Argon2id), so do it in the app, never in the iOS tunnel extension.
- Sync through `sync_settings_file` with the file as it is now; never keep an unlocked file around to write later. There are no clocks and no merging: a device writes its settings only if the file's have not changed since its last sync, and otherwise adopts the file's, dropping what it edited meanwhile. Letting the later edit win would let an offline device put back a password or key that another device changed or withdrew.
- A `SyncState` describes the settings a device holds, so the two and the file key change together: after a call, write the file if there is one, then store the returned settings, key and state as one recoverable step, also when nothing was written. Run one operation at a time per file. Never sync settings that failed to load, which would look like a deliberate reset.
- With its `SyncState` a device refuses a different file (`DifferentFile`), an older copy (`Outdated`), a file under a key that does not follow from the one it trusts (`UnrecognizedKey`: an old file put back, a payload written by someone who kept an old key, or a competing passphrase change), and a file that does not continue from the settings it last synced (`Diverged`: two devices wrote at the same moment, or one kept writing on top of an old copy the storage showed it). Passing no state joins a file and skips all four checks, so do it only after the user agreed to take that file's settings, and never as an automatic retry.
- When the stored key stops working (`WrongCredential`), ask for the passphrase or passkey and call again with the same `SyncState`.
- Known limits: a device that has never synced, or never saw a newer copy, cannot tell an old file from the current one. Cloud storage has no compare-and-swap, so a write can be lost to one made at the same moment; if it changed settings or the key, the device that lost it gets `Diverged`, but an added passkey can vanish without notice and has to be added again. A device 512 or more settings changes or key changes behind has to join again. A new key protects each device only once that device has accepted it: until then, whoever kept the old key can still feed it settings.
- A device that cannot read one of its own secrets names it in `LocalSettings` instead of sending it as empty, which would erase it for every device. The core takes the file's copy, but only while the proxy still points at the same host, port, user and SNI.
- The Tailscale key in the file is the one every device shares; `None` means each device keeps its own. Whether to share is a setting of its own, not whether the device happens to have a key.
- Settings with a reference to a missing proxy are refused, so the app must clear such references when a proxy is deleted.
- `rekey_settings_file` changes the passphrase or revokes passkeys: a new key, because anyone who could open the old file may have kept its key. Every other device then has to unlock the file again and take its settings before it can write. `create_settings_file` starts a new file, which other devices must join.
- Unknown fields are refused, not ignored, so an older build cannot erase a newer build's settings. Any change to `model.rs`, the header, the payload or the crypto therefore needs a new file version in `file.rs` that still reads the old ones; never regenerate `tests/data/v1.kaisen` once a build that writes files has shipped.
- A passkey slot must come from a real PRF result, confirmed by unlocking with a second assertion before the file is written. `settings_file_passkeys` returns unauthenticated hints.
- The generated Swift and Kotlin records hold passwords and keys; never log them.

## Rust Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo xwin clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo test --workspace
cargo test -p kaisen-ffi
```
