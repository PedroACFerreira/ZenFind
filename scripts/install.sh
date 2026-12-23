#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="PedroACFerreira/ZenFind"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
USER_SYSTEMD_DIR="${HOME}/.config/systemd/user"
BASH_COMP_DIR="${HOME}/.local/share/bash-completion/completions"
ZSH_COMP_DIR="${HOME}/.local/share/zsh/site-functions"
FISH_COMP_DIR="${HOME}/.config/fish/completions"

UNINSTALL=0
SYSTEM_SERVICE=0
WITH_GUI=1
WIRE_AGENTS=0
VERSION=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --system-service) SYSTEM_SERVICE=1 ;;
        --no-gui) WITH_GUI=0 ;;
        --wire-agents|--auto) WIRE_AGENTS=1 ;;
        --mode)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "Missing value for --mode (expected: full or standard)" >&2
                exit 2
            fi
            shift
            case "$1" in
                full) WIRE_AGENTS=1 ;;
                standard|user) WIRE_AGENTS=0 ;;
                *)
                    echo "Unknown --mode value: $1 (expected: full or standard)" >&2
                    exit 2
                    ;;
            esac
            ;;
        --uninstall) UNINSTALL=1 ;;
        --version)
            if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
                echo "Missing version argument after --version (example: --version v0.7.0)" >&2
                exit 2
            fi
            shift
            VERSION="$1"
            ;;
        -h|--help)
            cat <<'EOF'
ZenFind Installer

Usage:
  install.sh                    Install zf, zfd, zf-shim, zenfindd, zenfind-ui + completions + user service
  install.sh --wire-agents      Also wire find/fd/plocate PATH shims & coding-agent skills (alias: --mode full)
  install.sh --no-gui           Install headless CLI + daemon only (zf, zfd, zf-shim, zenfindd)
  install.sh --system-service   Also install privileged systemd service (fanotify + Btrfs B-tree)
  install.sh --version v0.7.0   Download a specific GitHub Release version
  install.sh --uninstall        Restore shims and remove installed binaries, completions, icon, and services
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1 (run with --help)" >&2
            exit 2
            ;;
    esac
    shift
done

if [[ "$UNINSTALL" -eq 1 ]]; then
    if [[ -x "${BIN_DIR}/zf" ]]; then
        "${BIN_DIR}/zf" --unwire-agents 2>/dev/null || true
    fi
    systemctl --user disable --now zenfindd-user.service 2>/dev/null || true
    rm -f "${BIN_DIR}/zf" "${BIN_DIR}/zfd" "${BIN_DIR}/zf-shim" "${BIN_DIR}/zenfindd" "${BIN_DIR}/zenfind-ui"
    rm -f "${APP_DIR}/zenfind.desktop" "${ICON_DIR}/zenfind.svg"
    rm -f "${USER_SYSTEMD_DIR}/zenfindd-user.service"
    rm -f "${BASH_COMP_DIR}/zf" "${ZSH_COMP_DIR}/_zf" "${FISH_COMP_DIR}/zf.fish"
    systemctl --user daemon-reload 2>/dev/null || true

    if [[ "$SYSTEM_SERVICE" -eq 1 || -f /etc/systemd/system/zenfindd.service || -f /usr/local/bin/zenfindd ]]; then
        if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
            systemctl disable --now zenfindd.service 2>/dev/null || true
            rm -f /etc/systemd/system/zenfindd.service /usr/local/bin/zenfindd
            systemctl daemon-reload 2>/dev/null || true
        elif [[ "$SYSTEM_SERVICE" -eq 1 ]]; then
            sudo systemctl disable --now zenfindd.service 2>/dev/null || true
            sudo rm -f /etc/systemd/system/zenfindd.service /usr/local/bin/zenfindd
            sudo systemctl daemon-reload 2>/dev/null || true
        else
            echo "Note: a privileged system service is also installed. Remove it with:"
            echo "  install.sh --uninstall --system-service"
        fi
    fi

    CACHE_DIR="${XDG_CACHE_HOME:-${HOME}/.cache}/zenfind"
    CFG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/zenfind"
    echo "ZenFind uninstalled cleanly."
    if [[ -d "$CACHE_DIR" || -d "$CFG_DIR" ]]; then
        echo "Optional cleanup (index cache & saved UI preferences): rm -rf \"${CACHE_DIR}\" \"${CFG_DIR}\""
    fi
    exit 0
fi

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "ZenFind supports Linux only." >&2
    exit 1
fi

install_bin() {
    local src="$1" name="$2"
    if [[ ! -f "$src" ]]; then
        echo "Missing expected binary: $src" >&2
        exit 1
    fi
    install -m 0755 "$src" "${BIN_DIR}/${name}.new"
    mv -f "${BIN_DIR}/${name}.new" "${BIN_DIR}/${name}"
}

install_completions() {
    mkdir -p "${BASH_COMP_DIR}" "${ZSH_COMP_DIR}" "${FISH_COMP_DIR}"
    "${BIN_DIR}/zf" --completions bash > "${BASH_COMP_DIR}/zf" 2>/dev/null || true
    "${BIN_DIR}/zf" --completions zsh > "${ZSH_COMP_DIR}/_zf" 2>/dev/null || true
    "${BIN_DIR}/zf" --completions fish > "${FISH_COMP_DIR}/zf.fish" 2>/dev/null || true
}

SCRIPT_DIR="$(
    if cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null; then
        pwd
    fi
)"
LOCAL_REPO=""
if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/../Cargo.toml" && -d "${SCRIPT_DIR}/../crates/zenfind-core" ]]; then
    LOCAL_REPO="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi

mkdir -p "${BIN_DIR}" "${USER_SYSTEMD_DIR}"

if [[ -n "$LOCAL_REPO" && -z "$VERSION" ]]; then
    echo "Building ZenFind release binaries from local checkout..."
    TARGET_ROOT="${CARGO_TARGET_DIR:-${LOCAL_REPO}/target}"
    if [[ "$WITH_GUI" -eq 1 ]]; then
        cargo build --release --manifest-path "${LOCAL_REPO}/Cargo.toml" --workspace
        BINS=(zf zfd zf-shim zenfindd zenfind-ui)
    else
        cargo build --release --manifest-path "${LOCAL_REPO}/Cargo.toml" -p zenfind-cli -p zenfind-daemon
        BINS=(zf zfd zf-shim zenfindd)
    fi
    for bin in "${BINS[@]}"; do
        install_bin "${TARGET_ROOT}/release/${bin}" "$bin"
    done
    if [[ "$WITH_GUI" -eq 1 ]]; then
        mkdir -p "${APP_DIR}" "${ICON_DIR}"
        install -m 0644 "${LOCAL_REPO}/scripts/zenfind.svg" "${ICON_DIR}/zenfind.svg"
        sed "s|%h|${HOME}|g" "${LOCAL_REPO}/scripts/zenfind.desktop" > "${APP_DIR}/zenfind.desktop"
        chmod 0644 "${APP_DIR}/zenfind.desktop"
    fi
    install -m 0644 "${LOCAL_REPO}/systemd/zenfindd-user.service" "${USER_SYSTEMD_DIR}/zenfindd-user.service"
    SYSTEM_UNIT_SRC="${LOCAL_REPO}/systemd/zenfindd.service"
    DAEMON_BIN_SRC="${TARGET_ROOT}/release/zenfindd"
else
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64|amd64) ARCH="x86_64" ;;
        aarch64|arm64) ARCH="aarch64" ;;
        *)
            echo "Unsupported architecture: $ARCH" >&2
            exit 1
            ;;
    esac
    # Install static musl binaries for zf, zfd, zf-shim, and zenfindd so they work across every Linux distro & glibc version.
    MUSL_TARGET="${ARCH}-unknown-linux-musl"
    GNU_TARGET="${ARCH}-unknown-linux-gnu"

    if [[ -z "$VERSION" ]]; then
        VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO_SLUG}/releases/latest" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
        if [[ -z "$VERSION" ]]; then
            echo "Could not determine latest ZenFind release; pass --version v0.7.0 or install from source." >&2
            exit 1
        fi
    elif [[ "$VERSION" != v* ]]; then
        VERSION="v${VERSION}"
    fi
    VER_NUM="${VERSION#v}"
    MUSL_ARCHIVE="zenfind-${VER_NUM}-${MUSL_TARGET}.tar.gz"
    BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"

    CACHE_PARENT="${XDG_CACHE_HOME:-${HOME}/.cache}"
    mkdir -p "$CACHE_PARENT"
    TMP_BASE="$(mktemp -d "${CACHE_PARENT}/zenfind-install.XXXXXX")"
    trap 'rm -rf "$TMP_BASE"' EXIT

    echo "Downloading ${MUSL_ARCHIVE} (static Linux CLI, shim, & daemon)..."
    curl -fsSL "${BASE_URL}/${MUSL_ARCHIVE}" -o "${TMP_BASE}/${MUSL_ARCHIVE}"
    curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_BASE}/SHA256SUMS"
    (cd "$TMP_BASE" && grep "  ${MUSL_ARCHIVE}$" SHA256SUMS | sha256sum -c -)
    tar xzf "${TMP_BASE}/${MUSL_ARCHIVE}" -C "$TMP_BASE"
    EXTRACTED="${TMP_BASE}/zenfind-${VER_NUM}-${MUSL_TARGET}"

    for bin in zf zfd zf-shim zenfindd; do
        install_bin "${EXTRACTED}/${bin}" "$bin"
    done
    install -m 0644 "${EXTRACTED}/systemd/zenfindd-user.service" "${USER_SYSTEMD_DIR}/zenfindd-user.service"
    SYSTEM_UNIT_SRC="${EXTRACTED}/systemd/zenfindd.service"
    DAEMON_BIN_SRC="${EXTRACTED}/zenfindd"

    if [[ "$WITH_GUI" -eq 1 ]]; then
        GNU_ARCHIVE="zenfind-${VER_NUM}-${GNU_TARGET}.tar.gz"
        echo "Downloading ${GNU_ARCHIVE} (desktop UI)..."
        curl -fsSL "${BASE_URL}/${GNU_ARCHIVE}" -o "${TMP_BASE}/${GNU_ARCHIVE}"
        (cd "$TMP_BASE" && grep "  ${GNU_ARCHIVE}$" SHA256SUMS | sha256sum -c -)
        tar xzf "${TMP_BASE}/${GNU_ARCHIVE}" -C "$TMP_BASE"
        GUI_EXTRACTED="${TMP_BASE}/zenfind-${VER_NUM}-${GNU_TARGET}"
        install_bin "${GUI_EXTRACTED}/zenfind-ui" "zenfind-ui"
        mkdir -p "${APP_DIR}" "${ICON_DIR}"
        install -m 0644 "${GUI_EXTRACTED}/share/zenfind.svg" "${ICON_DIR}/zenfind.svg"
        sed "s|%h|${HOME}|g" "${GUI_EXTRACTED}/share/zenfind.desktop" > "${APP_DIR}/zenfind.desktop"
        chmod 0644 "${APP_DIR}/zenfind.desktop"
    fi
fi

install_completions
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" 2>/dev/null || true
fi
systemctl --user daemon-reload 2>/dev/null || true
if systemctl --user is-active --quiet zenfindd-user.service 2>/dev/null; then
    systemctl --user restart zenfindd-user.service 2>/dev/null || true
    echo "Restarted running zenfindd-user.service to pick up the upgraded binary."
fi

if [[ "$WIRE_AGENTS" -eq 1 ]]; then
    "${BIN_DIR}/zf" --audit-agents --fix || true
fi

echo "Installed ZenFind to ${BIN_DIR}"
echo "Start the background daemon with: systemctl --user enable --now zenfindd-user.service"

if [[ "$SYSTEM_SERVICE" -eq 1 ]]; then
    echo "Installing privileged system service (fanotify whole-drive + direct Btrfs reader)..."
    sudo install -m 0755 "${DAEMON_BIN_SRC}" /usr/local/bin/zenfindd
    sudo install -m 0644 "${SYSTEM_UNIT_SRC}" /etc/systemd/system/zenfindd.service
    sudo systemctl daemon-reload
    sudo systemctl enable --now zenfindd.service
    echo "System daemon zenfindd.service enabled and running."
fi
