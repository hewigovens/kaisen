# Kaisen (回線)

Pure-Rust mobile & desktop VPN unifying localhost loopback bridging, native Tailscale, HTTP/2 & HTTP/3 (QUIC) proxies, and compact GeoIP routing across iOS, macOS, Android, and Windows.

## Start Here

This file defines repository constraints for any coding agent. Load only the focused docs needed for the task; do not load the whole table by default.

Within the authorized scope, choose the approach from the code and evidence. Resolve routine implementation choices yourself; ask when missing information changes intended behavior, scope, or permission. Decisions already made earlier in the conversation or in a focused guide are settled; do not reopen or re-derive them unless new evidence contradicts them.

| Task | Load |
| --- | --- |
| Rust crates, UniFFI 0.33, 50 MB ceiling, TUN, HTTP/2 & HTTP/3, Tailscale, GeoIP | [Architecture](agents/architecture.md) |
| iOS & macOS SwiftUI app, PacketTunnel, Widget, On Demand, iCloud Sync | [Apple](agents/apple.md) |
| Android Compose app, VpnService, Widget, Kotlin UniFFI bindings | [Android](agents/android.md) |
| `jj` history, public repo push gate, sweep, secret/artifact hygiene | [Version Control](agents/version-control.md) |
| TestFlight / App Store Connect (`asc`), Android signed APK, GitHub Releases | [Release](agents/release.md) |

## Task Authority

- Investigation and diagnosis are read-only unless the user also asks for implementation. Report the cause, evidence, and smallest viable fix without changing files "while here."
- Code review is findings-only by default. Fix only when asked.
- **Public repository push gate:** `hewigovens/kaisen` is public. Implementation does **not** authorize `jj git push`, bookmark movement on `origin/main`, GitHub Releases, or App Store/TestFlight uploads. Keep changes local until the user has reviewed/swept and explicitly asked to publish.
- Report evidence as separate claims: Rust checks/tests, UniFFI binding generation, platform builds, and live proxy/device probes. Name the exact command and target behind each claim, and list anything skipped or blocked.

## Feature Loop

Order: understand → implement → focused validation → cleanup → revalidate affected behavior → prove → describe.

### Do not snapshot unless you mean to

`jj st`, `jj log`, `jj diff`, `jj describe`, `jj commit`, and `jj new` can snapshot the working copy; running two in parallel in one workspace creates divergent `@` commits.

- Read files directly instead of ritual-running `jj st`/`log`/`diff`; use `jj --no-pager --ignore-working-copy …` for non-snapshotting reads.
- Always pass `--no-pager` to `jj` in non-interactive shells.
- Serialize every `jj` command per workspace.

### Inner loop

Choose the smallest validation that exercises the changed behavior:

```bash
cargo test -p <crate>                                           # focused Rust crate tests
cargo test -p kaisen-ffi                                        # FFI default features (no Tailscale)
cargo test -p kaisen-proxy --test live -- --ignored            # live proxy tests from .env; ignored in CI
cargo run -p kaisen-cli -- probe-proxy [--h3] ifconfig.me:80    # live HTTP/2 or HTTP/3 probe
./scripts/build-ios.sh                                          # only when UniFFI / Rust FFI changed
./scripts/build-android.sh                                      # only when UniFFI / Rust FFI changed
```

Reserve workspace-wide checks (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and full Xcode/Gradle builds) for wrapping up or before publishing.

### Two cleanup rounds before you say done

Re-read the **whole diff**, not just the last edit, and run two rounds:

1. **Dedupe and simplify:** delete dead code/imports/flags; reuse nearby helpers/patterns; flatten nesting; delete every comment (including doc comments) that is not a non-obvious *why*.
2. **Repeat on the result** as if reviewing a stranger's patch. Stop when a round changes nothing, then re-run affected validation.

### Sweep & divergent check

- **Sweep:** run the two cleanup rounds above, then fold fixes into the logical change (`jj --no-pager squash --into <change> <paths>`).
- Before declaring done after concurrent work or history edits, check `jj --no-pager --ignore-working-copy log -r 'divergent()'`.

## Principles

1. **Pure-Rust core** — Networking, routing, DNS, proxy framing, and Tailscale live in Rust (`crates/`). Native shells (SwiftUI / Jetpack Compose) render state and manage OS VPN lifecycles.
2. **Single source of truth across FFI** — Define domain enums/records once in core crates (e.g. `kaisen_settings::ProxyProtocol`) and expose them via UniFFI 0.33 `#[uniffi::remote(Enum)]` / `#[uniffi::remote(Record)]` in `crates/ffi-bridge`. Extend generated types directly in Swift and Kotlin instead of duplicating enums.
3. **Respect the 50 MB iOS ceiling** — Keep `NEPacketTunnelProvider` memory compact: bounded pools/caches, minimal dependencies (`default-features = false`), and `worker_threads(2)`.
4. **No comments unless there is a *why* to keep** — Leave no code comments by default, including doc comments (`///`, `//!`, `/** */`), field descriptions, section headers, and test narratives. Prefer named constants over comments that explain magic numbers. Add or keep a comment only when it explains a non-obvious *why* the code cannot express on its own (OS/platform quirks, RFC or wire-format constraints, `SAFETY:` proofs, subtle security or concurrency invariants, non-obvious trade-offs). Never summarize *what* code does, restate names/types, or narrate fixes.
5. **Test behavior, essentials only** — Add focused unit/integration tests for protocol framing, routing, and FFI wiring; verify live transports with `kaisen-cli` when protocol wire format changes.

## Code Organization

- **Rust:** Prefer folder modules over long single files (e.g. `crates/proxy/src/h3/{mod,framing,outbound,stream}.rs`). Keep `mod.rs` and `lib.rs` thin (module declarations and `pub use` only). Put all `use` declarations at module top. Use `pub(crate)` / `pub(super)`, never path-scoped `pub(in ...)`.
- **Swift:** Keep shared settings/constants in `ios/Shared/` and organize views under `ios/KaisenApp/Views/{Tunnel,Settings}/`. Guard FFI-only extensions with `#if !KAISEN_WIDGET` since `KaisenWidget` does not link `KaisenFFI`.
- **Kotlin:** Keep data/serialization in `data/`, VPN lifecycle in `vpn/`, and Compose screens/dialogs in `ui/`.

## Version Control

This repo is **public** (`hewigovens/kaisen`) and uses **Jujutsu (`jj`)** colocated with Git. Never use `git commit`, `git add`, `git push`, `git stash`, or `git branch`. Never add AI attribution trailers unless explicitly asked. Load [Version Control](agents/version-control.md) before history, bookmark, or push operations.
