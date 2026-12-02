# Kaisen (回線) — Mobile VPN Architecture & Design

**Project Name:** `kaisen` (回線)  
**Platforms:** iOS (`NEPacketTunnelProvider`), Android (`VpnService`)  
**Core Language:** Pure Rust  
**Proxy Protocol:** Standard RFC 9110 §9.3.6 `CONNECT` over HTTP/2 (works with any compliant HTTP/2 forward proxy)

---

## 1. Problem Statement & Goals

Mobile OSes restrict apps to a single active personal VPN tunnel at a time. Developers routinely need three VPN functions simultaneously:
1. **Localhost Loopback Bridge:** Virtual subnet (`10.7.0.0/24` -> `127.0.0.1:<port>`) with optional port remapping for on-device debugging.
2. **Tailscale:** Direct access to private Tailnet nodes (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) via pure-Rust `tailscale-rs`.
3. **HTTP/2 Proxy:** Multiplexed HTTPS proxy (`CONNECT` over HTTP/2) for general outbound traffic, supporting multiple named profiles.

**Kaisen** unifies all three inside a single TUN interface backed by a lightweight, pure-Rust userspace network stack.

---

## 2. Hard Constraints & Non-Negotiables

1. **iOS Memory Ceiling:** `NEPacketTunnelProvider` enforces a strict **50 MB** hard limit (OOM kills typically occur at 35–40 MB).
   * Target steady-state RSS: **< 15 MB** (proxy/localhost), **< 30 MB** (with `tailscale-rs`).
   * Keep the shared core 100% pure Rust with lean dependency features.
2. **Tokio Runtime Cap:** Limit worker threads explicitly (`tokio::runtime::Builder::new_multi_thread().worker_threads(2)`) to minimize RAM and battery drain.
3. **Control Plane vs. Data Plane Split:**
   * **Control Plane (`uniffi-rs`):** Lifecycle (`start`/`stop`), config loading, routing rules, network path notifications, and stats. Use proc-macro style (`#[uniffi::export]`, no `.udl` files).
   * **Data Plane (Zero-Copy Raw FD):** Pass the OS TUN file descriptor (`int32_t`) from Swift/Kotlin to Rust via `start(tun_fd: i32)`, wrapped in `tokio::io::unix::AsyncFd`. **Never** pass individual IP packets across UniFFI.
4. **HTTP/2 Native Proxy Only:** Keep the proxy surface minimal and strictly compliant with RFC 9110 §9.3.6 (`CONNECT` over HTTP/2 with ALPN `h2`, omitting `:scheme` and `:path`).

---

## 3. Repository & Workspace Layout

```text
kaisen/
├── Cargo.toml                  # Workspace root
├── DESIGN.md                   # This document
├── crates/
│   ├── vpn-core/               # smoltcp TUN stack, DNS dispatcher, router, Outbound trait
│   ├── proxy-h2/               # tokio-rustls + h2 CONNECT connection pool
│   ├── local-dev/              # Localhost loopback & port-forward outbound
│   ├── tailscale-outbound/     # tailscale-rs implementing Outbound (feature: native-tailscale)
│   └── ffi-bridge/             # uniffi-rs (Swift + Kotlin) + raw TUN fd entry point
├── ios/                        # SwiftUI host app + NEPacketTunnelProvider (dev.hewig.kaisen)
│   ├── Kaisen.xcodeproj/
│   ├── KaisenApp/
│   ├── KaisenPacketTunnel/
│   └── Shared/
├── android/                    # Jetpack Compose app + VpnService (Gradle CLI build)
│   └── app/
└── scripts/
    ├── build-ios.sh            # aarch64-apple-ios(-sim) -> .xcframework + Swift UniFFI bindings
    └── build-android.sh        # cargo-ndk (arm64-v8a) -> .so + Kotlin UniFFI bindings
```

---

## 4. Core Architecture

### 4.1 Unified `Outbound` Trait (`crates/vpn-core`)
All egress traffic flows through a single `Outbound` abstraction so routing and `smoltcp` remain transport-agnostic.

### 4.2 Packet & Traffic Pipeline
1. **TUN Ingress/Egress:**
   * `AsyncFd` reads/writes raw IPv4/IPv6 packets from the OS TUN fd.
   * **Platform Framing Abstraction:**
     * `#[cfg(any(target_os = "ios", target_os = "macos"))]`: Strip/prepend the 4-byte BSD `utun` address family header (`AF_INET = 2`, `AF_INET6 = 30`, big-endian `u32`).
     * `#[cfg(not(any(target_os = "ios", target_os = "macos")))]`: Raw IP packets (`IFF_NO_PI`, 0-byte header).
2. **Userspace L3/L4 Stack (`smoltcp`):**
   * Reassembles TCP streams with compact 16 KiB buffers and 64 KiB per-session lossless backpressure.
3. **Unified DNS Dispatcher:**
   * Intercepts UDP/53 destined for the virtual TUN DNS IP (`198.18.0.2`).
   * **Fake-IP Pool (`198.18.0.0/15`, bounded to 4096 entries):**
     * Allocates Fake-IPs and records `FakeIP -> domain` so `Router` and outbounds receive the original hostname (for MagicDNS peer lookup or HTTP/2 `CONNECT host:port`).
     * Localhost domains resolve directly to configured local dev IPs.
4. **Router:**
   * Evaluates `(dst_ip, resolved_domain, dst_port)` against ordered rules:
     0. Reject TCP to `VIRTUAL_DNS_IP` (`198.18.0.2`, e.g. Android Private DNS DoT probes on `:853`) so the OS falls back to UDP/53 Fake-IP DNS immediately.
     1. `LocalDevOutbound`: Matches configured local CIDR (default `10.7.0.0/24`) or dev ports.
     2. `TailnetOutbound`: Matches `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, and `*.ts.net` (handled by `TailscaleOutbound` when enabled, or fallback outbound).
     3. `DirectOutbound`: LAN subnets (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, loopback, link-local) and explicit bypass domains.
     4. **Compiled Rule Engine (`CompiledRuleSet`)**: Evaluates ordered user rules (`DomainExact`, `DomainSuffix`, `IpCidr`, `GeoIp`) routing to `Direct`, `Tailnet`, `Proxy(name)`, or `Reject`.
     5. `ProxyOutbound`: Default internet traffic via `H2ProxyOutbound` (or direct when no proxy profile is selected).

---

## 5. Rule Engine, Compact GeoIP (`KGEO`), and Proxy Chaining

### 5.1 Compiled Rule Engine (`crates/vpn-core/src/rules/ruleset.rs`)
To stay fast and well inside iOS's 50 MB `NEPacketTunnelProvider` RSS limit, user rules are compiled once at engine startup into an immutable `CompiledRuleSet`:
* **Domain Matching (`O(labels)`):** Exact domains and domain suffixes are indexed into hash maps storing `(priority_index, RuleAction)`. Suffix matching walks dot-separated labels (`a.b.c` → `b.c` → `c`) with zero regexes and zero per-packet heap allocations.
* **IP CIDR Matching (`O(log N)`):** IPv4 (`u32`) and IPv6 (`u128`) CIDRs are stored as sorted `(start, end, priority_index, RuleAction)` arrays and queried via binary search.
* **Priority Preservation:** Across domain, CIDR, and GeoIP indexes, the lowest `priority_index` (first matching rule in user order) wins.
* **Supported Actions:** `Direct`, `Tailnet`, `Proxy(Option<name>)`, and `Reject`.

### 5.2 Compact `KGEO` v1 GeoIP Format (`crates/vpn-core/src/rules/geoip.rs`)
Instead of shipping a multi-megabyte MaxMind MMDB database and parser, Kaisen uses a custom compact binary format (`assets/geoip.bin`, generated by `scripts/build-geoip.sh`):
```text
Header (16 bytes, big-endian):
  [0..4]   Magic: "KGEO"
  [4]      Version: 1
  [5..8]   Reserved: 0
  [8..12]  v4_count: u32
  [12..16] v6_count: u32

IPv4 Records (10 bytes each, sorted & adjacent-merged):
  start: u32 | end: u32 | country: [u8; 2]

IPv6 Records (34 bytes each, sorted & adjacent-merged):
  start: u128 | end: u128 | country: [u8; 2]
```
* **Filtered Loading:** `GeoIpTable::from_file(path, Some(&referenced_countries))` retains only country codes referenced by active `GeoIp` rules. For `CN + JP` (APNIC delegated ranges), the merged table is ~153 KiB on disk and in RAM, with `O(log N)` binary-search lookup (< 200 ns).
* **Lazy DNS for Fake-IP + GeoIP (`crates/vpn-core/src/rules/dns_cache.rs`):** When a connection targets a Fake-IP domain and no fast domain rule matched, `LazyDnsResolver` performs a `SocketProtector`-protected UDP/53 `A` lookup (cached in a 1024-entry LRU with 300s TTL) solely to evaluate `GeoIp` / `IpCidr` rules. When no GeoIP rules are configured, the resolver is not instantiated.

### 5.3 HTTP/2 Proxy-to-Proxy Chaining (`crates/proxy-h2` + `crates/ffi-bridge`)
Because every outbound implements `Outbound`, `H2ProxyOutbound` accepts an optional `dialer: Option<Arc<dyn Outbound>>`:
* When `dialer` is `None`, `H2ProxyOutbound` opens a direct `SocketProtector`-protected TCP socket to the proxy host.
* When `dialer` is `Some(upstream)`, `H2ProxyOutbound` calls `upstream.dial_tcp(proxy_target)` and runs the TLS + ALPN `h2` handshake directly over the returned `AsyncReadWrite` tunnel stream (`Client → Proxy A → Proxy B → Target`), supporting arbitrary N-hop chains.
* At engine initialization (`crates/ffi-bridge/src/engine.rs`), `build_proxy_map` resolves `dialer_proxy` dependencies in topological order using 3-color DFS and rejects cycles or unknown proxy names with `KaisenError::InvalidConfig`.
* `on_network_changed()` cascades invalidation through the entire chain so stale sockets are dropped immediately on Wi-Fi ↔ Cellular transitions.
