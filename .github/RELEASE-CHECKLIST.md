# ZenFind Launch & Release Runbook (`v0.9.1`)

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
  --description "Instant whole-disk file search for Linux, macOS, and Windows (Everything parity, fd/find/plocate shims, live watcher daemon, & ZenGrep integration)" \
  --source=. --remote=origin

git push -u origin main
```

In GitHub repository settings:
1. Enable **Private Vulnerability Reporting** (`Settings -> Code security -> Private vulnerability reporting`) so the link in `SECURITY.md` accepts private reports.
2. Enable **Discussions** (`Settings -> General -> Features -> Discussions`).

## 3. Cut & Push `v0.9.1` Release Tag

Wait for `ci.yml` on `main` to turn green, then tag and push:

```bash
git tag -a v0.9.1 -m "ZenFind 0.9.1"
git push origin v0.9.1
```

`.github/workflows/release.yml` automatically:
1. Runs `shellcheck scripts/install.sh`, the full test suite, and the strict clippy gate.
2. Builds 8 cross-platform release archives:
   - Linux: `x86_64-unknown-linux-gnu` (with GUI), `aarch64-unknown-linux-gnu` (with GUI), static `x86_64-unknown-linux-musl` (headless), and static `aarch64-unknown-linux-musl` (headless) — with shell completions, systemd units, desktop icon, and `install.sh`.
   - macOS: `x86_64-apple-darwin` (Intel, with GUI) and `aarch64-apple-darwin` (Apple Silicon, with GUI) — ad-hoc codesigned with shell completions and `install.sh`.
   - Windows: `x86_64-pc-windows-msvc` (x64, with GUI) and `aarch64-pc-windows-msvc` (ARM64, with GUI) — statically linked CRT `.zip` archives with shell completions and `install.ps1`.
3. Verifies static linkage on `musl` targets, generates normalized `SHA256SUMS` across all 8 archives, extracts the `0.9.1` notes from `CHANGELOG.md`, and publishes the GitHub Release.

## 4. Smoke-Test Public One-Line Installers

Linux & macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.sh | bash
zf --version && zf --status
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenFind/main/scripts/install.ps1 | iex
zf --version; zf --status
```
