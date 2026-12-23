# ZenFind Launch & Release Runbook (`v0.7.0`)

## 1. Local Pre-Flight Check

```bash
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo doc --no-deps --workspace
cargo build --locked --release --workspace
```

## 2. Create Public GitHub Repository & Push `main`

```bash
gh repo create PedroACFerreira/ZenFind --public \
  --description "Instant whole-disk Linux file search (Everything parity, fd CLI, live fanotify/inotify daemon, & ZenGrep integration)" \
  --source=. --remote=origin

git push -u origin main
```

In GitHub repository settings:
1. Enable **Private Vulnerability Reporting** (`Settings -> Code security -> Private vulnerability reporting`) so the link in `SECURITY.md` accepts private reports.
2. Enable **Discussions** (`Settings -> General -> Features -> Discussions`).

## 3. Cut & Push `v0.7.0` Release Tag

Wait for `ci.yml` on `main` to turn green, then tag and push:

```bash
git tag -a v0.7.0 -m "ZenFind 0.7.0"
git push origin v0.7.0
```

`.github/workflows/release.yml` automatically:
1. Runs the full test suite and strict clippy gate.
2. Builds 4 Linux release archives (`x86_64-unknown-linux-gnu` with GUI, `aarch64-unknown-linux-gnu` with GUI, static `x86_64-unknown-linux-musl` headless, static `aarch64-unknown-linux-musl` headless) with shell completions, systemd units, desktop icon, and `install.sh`.
3. Verifies static linkage on `musl` targets, generates normalized `SHA256SUMS`, extracts the `0.7.0` notes from `CHANGELOG.md`, and publishes the GitHub Release.

## 4. Smoke-Test Public One-Line Installer

```bash
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.sh | bash
zf --version && zf --status
```
