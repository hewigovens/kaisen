# Version Control & Hygiene

## Public Repository Push Gate

- `hewigovens/kaisen` is a **public** repository.
- **Never push to `origin/main` without explicit user approval.** Keep changes local in `jj` until the user has reviewed/swept them and asked to push.
- Never add AI attribution trailers (`Generated with`, `Co-Authored-By`, etc.) unless explicitly requested.

## Jujutsu (`jj`) Workflow

- This repository uses **Jujutsu (`jj`)** colocated with Git. Never use `git commit`, `git add`, `git push`, `git stash`, `git branch`, or `git worktree`.
- Always pass `--no-pager` to `jj` commands in non-interactive shells.
- Use `--ignore-working-copy` for read-only inspection (`jj --no-pager --ignore-working-copy log -r 'divergent()'`).
- Serialize `jj` commands per workspace so parallel snapshots do not create divergent `@` commits.

## Sweep & Ready to Publish

1. Run two cleanup rounds over the entire diff (`jj --no-pager diff`), removing dead code, unused imports, and any comment that is not a non-obvious *why*.
2. Fold fixes into the logical change (`jj --no-pager squash --into <change> <paths>`).
3. Verify no unintended divergence: `jj --no-pager --ignore-working-copy log -r 'divergent()'`.
4. Confirm all checks pass (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and relevant Apple/Android builds).
5. Only after explicit user approval: set `main` bookmark and `jj --no-pager git push --bookmark main`.

## Secrets & Build Artifacts

- **Never commit secrets:** `.env`, `android/keystore.properties`, `*.jks`, `*.keystore`, Tailscale auth keys (`tskey-auth-...`), proxy passwords, App Store Connect API keys, or personal Tailnet hostnames/IPs.
- **Do not commit generated/build artifacts:** `target/`, `ios/Frameworks/`, `ios/Generated/`, `ios/build/`, `android/app/build/`, `android/app/src/main/jniLibs/`, and `android/app/src/main/java/uniffi/` are gitignored.
