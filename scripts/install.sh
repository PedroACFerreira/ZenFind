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
OS="$(uname -s)"
LAUNCHD_LABEL="io.zenfind.zenfindd"
LAUNCHD_PLIST="${HOME}/Library/LaunchAgents/${LAUNCHD_LABEL}.plist"

UNINSTALL=0
SYSTEM_SERVICE=0
ENABLE_FANOTIFY=0
WITH_GUI=1
WIRE_AGENTS=1
AUTO_UPDATE=1
VERSION=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --system-service) SYSTEM_SERVICE=1 ;;
        --enable-fanotify|--fanotify) ENABLE_FANOTIFY=1 ;;
        --no-gui) WITH_GUI=0 ;;
        --wire-agents|--auto) WIRE_AGENTS=1 ;;
        --no-wire-agents) WIRE_AGENTS=0 ;;
        --auto-update) AUTO_UPDATE=1 ;;
        --no-auto-update) AUTO_UPDATE=0 ;;
        --mode)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
                echo "Missing value for --mode (expected: full, standard, or side-by-side)" >&2
                exit 2
            fi
            shift
            case "$1" in
                full) WIRE_AGENTS=1 ;;
                standard|user|side-by-side) WIRE_AGENTS=0 ;;
                *)
                    echo "Unknown --mode value: $1 (expected: full, standard, or side-by-side)" >&2
                    exit 2
                    ;;
            esac
            ;;
        --uninstall) UNINSTALL=1 ;;
        --version)
            if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
                echo "Missing version argument after --version (example: --version v0.9.1)" >&2
                exit 2
            fi
            shift
            VERSION="$1"
            ;;
        -h|--help)
            cat <<'EOF'
ZenFind Installer

Usage:
  install.sh                    Install zf, zfd, zf-shim, zenfindd, zenfind-ui + wire find/fd/plocate shims & agent skills
  install.sh --no-wire-agents   Install side-by-side without wiring PATH shims or agent skills (alias: --mode side-by-side)
  install.sh --no-gui           Install headless CLI + daemon only (zf, zfd, zf-shim, zenfindd)
  install.sh --no-auto-update   Disable automatic 24h GitHub Release updates (can also toggle via zf --auto-update off)
  install.sh --enable-fanotify  Grant file capabilities so user-mode zenfindd uses 1 whole-drive fanotify watch/mount
  install.sh --system-service   Also install privileged systemd service + /usr/local/bin symlinks (fanotify + Btrfs B-tree)
  install.sh --version v0.9.1   Download a specific GitHub Release version
  install.sh --uninstall        Restore shims and remove installed binaries, completions, icon, and services

On macOS the user service is a launchd agent that starts right away; --enable-fanotify and
--system-service are for Linux only.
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

SYS_BIN_DIR="${ZF_SYS_BIN_DIR:-/usr/local/bin}"
CFG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/zenfind"
USR_LOCAL_MANIFEST="${CFG_DIR}/usr_local_manifest.tsv"
ETC_MANIFEST="${ZF_ETC_MANIFEST:-/etc/zenfind/usr_local_manifest.tsv}"

is_zenfind_entry() {
    local p="$1" target
    if [[ -L "$p" ]]; then
        target="$(readlink "$p" 2>/dev/null || true)"
        case "${target##*/}" in
            zf|zfd|zf-shim|zenfind-shim) return 0 ;;
        esac
    fi
    [[ -f "$p" ]] && LC_ALL=C grep -qa "ZENFIND_SHIM_BINARY_MARKER_V01" "$p" 2>/dev/null
}

passwd_home_of_uid() {
    local uid="$1" pw_home=""
    if command -v getent >/dev/null 2>&1; then
        pw_home="$(getent passwd "$uid" 2>/dev/null | awk -F: '{print $6}' | head -n 1 || true)"
    fi
    if [[ -z "$pw_home" && -r /etc/passwd ]]; then
        pw_home="$(awk -F: -v u="$uid" '$3 == u {print $6; exit}' /etc/passwd 2>/dev/null || true)"
    fi
    printf '%s' "$pw_home"
}

can_run_user_systemctl() {
    [[ "$OS" == "Linux" ]] || return 1
    [[ -z "${ZF_SKIP_SYSTEMCTL:-}" ]] || return 1
    [[ -n "${XDG_RUNTIME_DIR:-}" && -S "${XDG_RUNTIME_DIR}/bus" ]] || return 1
    command -v systemctl >/dev/null 2>&1 || return 1
    local pw_home
    pw_home="$(passwd_home_of_uid "$(id -u)")"
    if [[ -n "$pw_home" && "${HOME%/}" != "${pw_home%/}" ]]; then
        return 1
    fi
    return 0
}

EFFECTIVE_EUID="${ZF_EFFECTIVE_EUID:-${EUID:-$(id -u)}}"
ZF_BIN_SRC=""

maybe_wire_usr_local_links() {
    local sys_parent priv=() install_owner=() zf_src zf_dest cmd dest tgt
    local placed=()
    sys_parent="$(dirname "$SYS_BIN_DIR")"
    if [[ "$SYSTEM_SERVICE" -ne 1 ]]; then
        [[ "$EFFECTIVE_EUID" -eq 0 && ( -w "$SYS_BIN_DIR" || ( ! -e "$SYS_BIN_DIR" && -w "$sys_parent" ) ) ]] || return 0
    fi
    if [[ "$EFFECTIVE_EUID" -ne 0 && ! -w "$SYS_BIN_DIR" && ! ( ! -e "$SYS_BIN_DIR" && -w "$sys_parent" ) ]]; then
        priv=(sudo)
    fi
    if [[ "${EUID:-$(id -u)}" -eq 0 || "${#priv[@]}" -gt 0 ]]; then
        install_owner=(-o 0 -g 0)
    fi
    zf_src="${ZF_BIN_SRC:-${BIN_DIR}/zf}"
    [[ -f "$zf_src" ]] || return 0
    ${priv[@]+"${priv[@]}"} mkdir -p "$SYS_BIN_DIR"

    # H4: NEVER symlink `/usr/local/bin/*` into user-writable `$HOME/.local/bin`.
    # Always install a root-owned (`0:0`, `0755`) standalone binary copy of `zf` inside
    # `$SYS_BIN_DIR`, with intra-directory symlinks pointing only within `$SYS_BIN_DIR`.
    zf_dest="${SYS_BIN_DIR}/zf"
    if [[ -d "$zf_dest" && ! -L "$zf_dest" ]]; then
        return 0
    fi
    if [[ -e "$zf_dest" || -L "$zf_dest" ]] && ! is_zenfind_entry "$zf_dest"; then
        echo "Note: keeping existing non-ZenFind binary at ${zf_dest}"
        return 0
    fi
    ${priv[@]+"${priv[@]}"} rm -f "${zf_dest}.zf-new"
    ${priv[@]+"${priv[@]}"} install ${install_owner[@]+"${install_owner[@]}"} -m 0755 "$zf_src" "${zf_dest}.zf-new"
    ${priv[@]+"${priv[@]}"} mv -f "${zf_dest}.zf-new" "$zf_dest"
    placed+=("$zf_dest")

    local cmds=(zfd zf-shim)
    if [[ "$WIRE_AGENTS" -eq 1 ]]; then
        cmds+=(find fd fdfind)
    fi
    for cmd in "${cmds[@]}"; do
        dest="${SYS_BIN_DIR}/${cmd}"
        [[ ! -d "$dest" || -L "$dest" ]] || continue
        if [[ -e "$dest" || -L "$dest" ]] && ! is_zenfind_entry "$dest"; then
            echo "Note: keeping existing non-ZenFind binary at ${dest}"
            continue
        fi
        case "$cmd" in
            zfd|zf-shim) tgt="zf" ;;
            *) tgt="zf-shim" ;;
        esac
        ${priv[@]+"${priv[@]}"} rm -f "${dest}.zf-new"
        ${priv[@]+"${priv[@]}"} ln -s "$tgt" "${dest}.zf-new"
        ${priv[@]+"${priv[@]}"} mv -f "${dest}.zf-new" "$dest"
        placed+=("$dest")
    done
    if [[ "${#placed[@]}" -gt 0 ]]; then
        mkdir -p "$CFG_DIR"
        { [[ -f "$USR_LOCAL_MANIFEST" ]] && cat "$USR_LOCAL_MANIFEST"; printf '%s\n' "${placed[@]}"; } | sort -u > "${USR_LOCAL_MANIFEST}.tmp"
        chmod 0600 "${USR_LOCAL_MANIFEST}.tmp" 2>/dev/null || true
        mv -f "${USR_LOCAL_MANIFEST}.tmp" "$USR_LOCAL_MANIFEST"
        local etc_dir
        etc_dir="$(dirname "$ETC_MANIFEST")"
        if [[ "${#priv[@]}" -gt 0 || -w "$etc_dir" || ( ! -e "$etc_dir" && -w "$(dirname "$etc_dir")" ) ]]; then
            ${priv[@]+"${priv[@]}"} mkdir -p "$etc_dir"
            { [[ -f "$ETC_MANIFEST" ]] && cat "$ETC_MANIFEST"; printf '%s\n' "${placed[@]}"; } | sort -u | ${priv[@]+"${priv[@]}"} tee "${ETC_MANIFEST}.tmp" >/dev/null
            ${priv[@]+"${priv[@]}"} mv -f "${ETC_MANIFEST}.tmp" "$ETC_MANIFEST"
        fi
    fi
}

unwire_usr_local_links() {
    local manifest_entries=() entry priv=() need_root=0
    local m
    for m in "$USR_LOCAL_MANIFEST" "$ETC_MANIFEST"; do
        [[ -f "$m" ]] || continue
        while IFS= read -r entry || [[ -n "$entry" ]]; do
            [[ -n "$entry" ]] && manifest_entries+=("$entry")
        done < "$m"
    done
    if [[ "${#manifest_entries[@]}" -gt 0 ]]; then
        for entry in "${manifest_entries[@]}"; do
            [[ -e "$entry" || -L "$entry" ]] || continue
            if [[ ! -w "$(dirname "$entry")" ]]; then
                need_root=1
                break
            fi
        done
        if [[ "$need_root" -eq 1 ]]; then
            if [[ "$EFFECTIVE_EUID" -eq 0 ]]; then
                priv=()
            elif [[ "$SYSTEM_SERVICE" -eq 1 ]]; then
                priv=(sudo)
            else
                echo "Note: system links in ${SYS_BIN_DIR} require --system-service (or root) to remove."
                return 0
            fi
        fi
        for entry in "${manifest_entries[@]}"; do
            if is_zenfind_entry "$entry"; then
                ${priv[@]+"${priv[@]}"} rm -f "$entry"
            fi
        done
        ${priv[@]+"${priv[@]}"} rmdir "$(dirname "$SYS_BIN_DIR")/libexec/zenfind" 2>/dev/null || true
        if [[ -f "$ETC_MANIFEST" && ( "${#priv[@]}" -gt 0 || -w "$(dirname "$ETC_MANIFEST")" ) ]]; then
            ${priv[@]+"${priv[@]}"} rm -f "$ETC_MANIFEST"
            ${priv[@]+"${priv[@]}"} rmdir "$(dirname "$ETC_MANIFEST")" 2>/dev/null || true
        fi
    fi
    rm -f "$USR_LOCAL_MANIFEST"
}

# Where launchd keeps this user's agents: the desktop session, or without one (over ssh) the user's own.
launchd_domain() {
    if launchctl print "gui/$(id -u)" >/dev/null 2>&1; then
        echo "gui/$(id -u)"
    else
        echo "user/$(id -u)"
    fi
}

if [[ "$UNINSTALL" -eq 1 ]]; then
    if [[ -x "${BIN_DIR}/zf" ]]; then
        "${BIN_DIR}/zf" --unwire-agents 2>/dev/null || true
    fi
    unwire_usr_local_links
    if [[ "$OS" == "Darwin" ]]; then
        launchctl bootout "$(launchd_domain)/${LAUNCHD_LABEL}" 2>/dev/null || true
        rm -f "$LAUNCHD_PLIST"
    fi
    if can_run_user_systemctl; then
        systemctl --user disable --now zenfindd-user.service 2>/dev/null || true
    fi
    rm -f "${BIN_DIR}/zf" "${BIN_DIR}/zfd" "${BIN_DIR}/zf-shim" "${BIN_DIR}/zenfindd" "${BIN_DIR}/zenfind-ui"
    rm -f "${APP_DIR}/zenfind.desktop" "${ICON_DIR}/zenfind.svg"
    rm -f "${USER_SYSTEMD_DIR}/zenfindd-user.service"
    rm -f "${USER_SYSTEMD_DIR}/zenfindd-user.service.d/80-fanotify-caps.conf"
    rm -f "${BASH_COMP_DIR}/zf" "${ZSH_COMP_DIR}/_zf" "${FISH_COMP_DIR}/zf.fish"
    rm -f "${CFG_DIR}/autoupdate" "${XDG_CACHE_HOME:-${HOME}/.cache}/zenfind/autoupdate.stamp"
    if can_run_user_systemctl; then
        systemctl --user daemon-reload 2>/dev/null || true
    fi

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
    echo "ZenFind uninstalled cleanly."
    if [[ -d "$CACHE_DIR" || -d "$CFG_DIR" ]]; then
        echo "Optional cleanup (index cache & saved UI preferences): rm -rf \"${CACHE_DIR}\" \"${CFG_DIR}\""
    fi
    exit 0
fi

case "$OS" in
    Linux) ;;
    Darwin)
        if [[ "$SYSTEM_SERVICE" -eq 1 || "$ENABLE_FANOTIFY" -eq 1 ]]; then
            echo "--system-service and --enable-fanotify are for Linux only." >&2
            exit 2
        fi
        ;;
    *)
        echo "This installer supports Linux and macOS (on Windows use scripts/install.ps1)." >&2
        exit 1
        ;;
esac

install_bin() {
    local src="$1" name="$2"
    if [[ ! -f "$src" ]]; then
        echo "Missing expected binary: $src" >&2
        exit 1
    fi
    install -m 0755 "$src" "${BIN_DIR}/${name}.new"
    mv -f "${BIN_DIR}/${name}.new" "${BIN_DIR}/${name}"
}

# `zf` also does the work of `zfd` and `zf-shim` when started under those names, so they are links to it:
# one file on disk and in memory. A hard link where possible, else a symlink.
link_to_zf() {
    local link="$1"
    ln -f "${BIN_DIR}/zf" "${BIN_DIR}/${link}.new" 2>/dev/null || ln -sf "zf" "${BIN_DIR}/${link}.new"
    mv -f "${BIN_DIR}/${link}.new" "${BIN_DIR}/${link}"
}

# Whether the installed `zf` goes by the name it is started as. Releases up to v0.7.0 do not.
zf_answers_to_links() {
    [[ "$(exec -a zfd "${BIN_DIR}/zf" --version 2>/dev/null)" == "zfd "* ]]
}

install_completions() {
    mkdir -p "${BASH_COMP_DIR}" "${ZSH_COMP_DIR}" "${FISH_COMP_DIR}"
    "${BIN_DIR}/zf" --completions bash > "${BASH_COMP_DIR}/zf" 2>/dev/null || true
    "${BIN_DIR}/zf" --completions zsh > "${ZSH_COMP_DIR}/_zf" 2>/dev/null || true
    "${BIN_DIR}/zf" --completions fish > "${FISH_COMP_DIR}/zf.fish" 2>/dev/null || true
}

# Build from the checkout around this script and install what comes out.
build_and_install_bins() {
    BINS=(zf zenfindd)
    if [[ "$WITH_GUI" -eq 1 ]]; then
        BINS+=(zenfind-ui)
    fi
    if [[ -n "${ZF_PREBUILT_DIR:-}" ]]; then
        ZF_BIN_SRC="${ZF_PREBUILT_DIR}/zf"
        DAEMON_BIN_SRC="${ZF_PREBUILT_DIR}/zenfindd"
        for bin in "${BINS[@]}"; do
            install_bin "${ZF_PREBUILT_DIR}/${bin}" "$bin"
        done
    else
        TARGET_ROOT="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-${LOCAL_REPO}/target}}"
        PROFILE_DIR="${TARGET_ROOT}${CARGO_BUILD_TARGET:+/${CARGO_BUILD_TARGET}}/release"
        PACKAGES=(-p zenfind-cli -p zenfind-daemon)
        if [[ "$WITH_GUI" -eq 1 ]]; then
            PACKAGES+=(-p zenfind-ui)
        fi
        CACHE_PARENT="${XDG_CACHE_HOME:-${HOME}/.cache}"
        mkdir -p "$CACHE_PARENT"
        CARGO_MSG_LOG="$(mktemp "${CACHE_PARENT}/zenfind-build-artifacts.XXXXXX")"
        cargo build --release --target-dir "${TARGET_ROOT}" --message-format=json-render-diagnostics --manifest-path "${LOCAL_REPO}/Cargo.toml" "${PACKAGES[@]}" "${BINS[@]/#/--bin=}" >"$CARGO_MSG_LOG"
        ZF_BIN_SRC="${PROFILE_DIR}/zf"
        DAEMON_BIN_SRC="${PROFILE_DIR}/zenfindd"
        for bin in "${BINS[@]}"; do
            built_bin="$(grep '"reason":"compiler-artifact"' "$CARGO_MSG_LOG" 2>/dev/null | grep '"kind":\["bin"\]' | grep "\"name\":\"${bin}\"" | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | tail -n 1 || true)"
            [[ -n "$built_bin" ]] || built_bin="${PROFILE_DIR}/${bin}"
            install_bin "$built_bin" "$bin"
            [[ "$bin" != "zf" ]] || ZF_BIN_SRC="$built_bin"
            [[ "$bin" != "zenfindd" ]] || DAEMON_BIN_SRC="$built_bin"
        done
        rm -f "$CARGO_MSG_LOG"
    fi
    for link in zfd zf-shim; do
        link_to_zf "$link"
    done
}

detect_arch() {
    ARCH="$(uname -m)"
    case "$ARCH" in
        x86_64|amd64) ARCH="x86_64" ;;
        aarch64|arm64) ARCH="aarch64" ;;
        *)
            echo "Unsupported architecture: $ARCH" >&2
            exit 1
            ;;
    esac
    if [[ "$OS" == "Darwin" && "$ARCH" == "x86_64" ]] && [[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" == "1" ]]; then
        ARCH="aarch64"
    fi
}

resolve_version() {
    if [[ -z "$VERSION" ]]; then
        local eff_url=""
        eff_url="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO_SLUG}/releases/latest" 2>/dev/null || true)"
        eff_url="${eff_url%%\?*}"
        eff_url="${eff_url%%#*}"
        if [[ "$eff_url" == *"/releases/tag/v"* ]]; then
            VERSION="v${eff_url##*/releases/tag/v}"
            VERSION="${VERSION%/}"
        fi
        if [[ -z "$VERSION" ]]; then
            VERSION="$(curl -fsSL --proto '=https' --tlsv1.2 "https://api.github.com/repos/${REPO_SLUG}/releases/latest" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
        fi
        if [[ -z "$VERSION" ]]; then
            echo "Could not determine latest ZenFind release; pass --version v0.9.1 or install from source." >&2
            exit 1
        fi
    elif [[ "$VERSION" != v* ]]; then
        VERSION="v${VERSION}"
    fi
    if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        echo "Invalid release version tag: ${VERSION}" >&2
        exit 1
    fi
    VER_NUM="${VERSION#v}"
}

prepare_download() {
    BASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"

    CACHE_PARENT="${XDG_CACHE_HOME:-${HOME}/.cache}"
    mkdir -p "$CACHE_PARENT"
    TMP_BASE="$(mktemp -d "${CACHE_PARENT}/zenfind-install.XXXXXX")"
    trap 'rm -rf "$TMP_BASE"' EXIT
    curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/SHA256SUMS" -o "${TMP_BASE}/SHA256SUMS"
}

# Download an archive of the release, check it and unpack it into TMP_BASE.
fetch_archive() {
    local archive="$1" want got listing verbose
    curl -fsSL --proto '=https' --tlsv1.2 "${BASE_URL}/${archive}" -o "${TMP_BASE}/${archive}"
    want="$(awk -v f="$archive" '
        length($1) == 64 && substr($0, 65, 1) == " " && (substr($0, 66, 1) == " " || substr($0, 66, 1) == "*") && substr($0, 67) == f {
            print tolower($1)
            exit
        }
    ' "${TMP_BASE}/SHA256SUMS")"
    if [[ -z "$want" ]]; then
        echo "SHA256SUMS has no entry for ${archive}" >&2
        exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        got="$(sha256sum "${TMP_BASE}/${archive}" | awk '{print tolower($1)}')"
    elif command -v shasum >/dev/null 2>&1; then
        got="$(shasum -a 256 "${TMP_BASE}/${archive}" | awk '{print tolower($1)}')"
    elif command -v sha256 >/dev/null 2>&1; then
        got="$(sha256 -q "${TMP_BASE}/${archive}" | awk '{print tolower($1)}')"
    else
        echo "No SHA-256 tool found (expected sha256sum, shasum, or sha256)." >&2
        exit 1
    fi
    if [[ "$got" != "$want" ]]; then
        echo "SHA-256 verification failed for ${archive}" >&2
        exit 1
    fi
    listing="$(tar -tzf "${TMP_BASE}/${archive}")"
    verbose="$(tar -tvzf "${TMP_BASE}/${archive}")"
    if [[ -z "$listing" ]] \
        || printf '%s\n' "$listing" | LC_ALL=C grep -Eq '(^/|\\|:|(^|/)\.\.(/|$))' \
        || printf '%s\n' "$verbose" | LC_ALL=C grep -Eq '^[^-dh]' \
        || ! printf '%s\n' "$verbose" | LC_ALL=C awk '/^h/ { sub(/^.* link to /, ""); if ($0 ~ /(^\/|\\|:|(^|\/)\.\.(\/|$))/) exit 1 }'; then
        echo "Refusing release archive with unsafe path or link entries: ${archive}" >&2
        exit 1
    fi
    tar -xzf "${TMP_BASE}/${archive}" -C "$TMP_BASE"
}

# A path may hold what XML reads as markup.
xml_text() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

# Start zenfindd now and at every login. As with `Restart=on-failure` on Linux, it is started again after
# a crash but not after `zf --stop-daemon`.
install_launchd_agent() {
    local domain daemon log
    daemon="$(xml_text "${BIN_DIR}/zenfindd")"
    log="$(xml_text "${HOME}/Library/Logs/zenfindd.log")"
    mkdir -p "${HOME}/Library/LaunchAgents" "${HOME}/Library/Logs"
    cat > "$LAUNCHD_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>${daemon}</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>$(xml_text "${BIN_DIR}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>${log}</string>
    <key>StandardErrorPath</key>
    <string>${log}</string>
</dict>
</plist>
EOF
    chmod 0644 "$LAUNCHD_PLIST"
    domain="$(launchd_domain)"
    launchctl bootout "${domain}/${LAUNCHD_LABEL}" 2>/dev/null || true
    # One started by hand would keep the new one from starting.
    "${BIN_DIR}/zf" --stop-daemon >/dev/null 2>&1 || true
    # The old agent may take a moment to go, and until then the new one is refused.
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if launchctl bootstrap "$domain" "$LAUNCHD_PLIST" 2>/dev/null; then
            launchctl kickstart "${domain}/${LAUNCHD_LABEL}" >/dev/null 2>&1 || true
            echo "Started zenfindd; it also starts at every login (log: ${HOME}/Library/Logs/zenfindd.log)."
            return
        fi
        sleep 1
    done
    echo "Warning: launchd did not accept ${LAUNCHD_PLIST}; start the daemon with: zf --daemon" >&2
}

install_macos() {
    mkdir -p "$BIN_DIR"
    if [[ -n "$LOCAL_REPO" && -z "$VERSION" ]]; then
        echo "Building ZenFind release binaries from local checkout..."
        build_and_install_bins
    else
        local stage bin
        detect_arch
        # A shell running under Rosetta takes an Apple Silicon Mac for an Intel one.
        if [[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" == "1" ]]; then
            ARCH="aarch64"
        fi
        resolve_version
        prepare_download
        stage="zenfind-${VER_NUM}-${ARCH}-apple-darwin"
        echo "Downloading ${stage}.tar.gz..."
        fetch_archive "${stage}.tar.gz"
        for bin in zf zenfindd; do
            install_bin "${TMP_BASE}/${stage}/${bin}" "$bin"
        done
        link_to_zf zfd
        link_to_zf zf-shim
        if [[ "$WITH_GUI" -eq 1 ]]; then
            install_bin "${TMP_BASE}/${stage}/zenfind-ui" zenfind-ui
        fi
    fi
    install_completions
    install_launchd_agent
    maybe_wire_usr_local_links
    if [[ "$WIRE_AGENTS" -eq 1 ]]; then
        "${BIN_DIR}/zf" --audit-agents --fix || true
    fi
    if [[ "$AUTO_UPDATE" -eq 1 ]]; then
        "${BIN_DIR}/zf" --auto-update on >/dev/null 2>&1 || true
    else
        "${BIN_DIR}/zf" --auto-update off >/dev/null 2>&1 || true
    fi
    echo "Installed ZenFind to ${BIN_DIR}"
    case ":${PATH}:" in
        *":${BIN_DIR}:"*) ;;
        *) echo "Note: ${BIN_DIR} is not on your PATH yet; add it in ~/.zprofile." ;;
    esac
    echo "To search protected folders too, allow ${BIN_DIR}/zenfindd under System Settings > Privacy & Security > Full Disk Access."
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

if [[ "$OS" == "Darwin" ]]; then
    install_macos
    exit 0
fi

mkdir -p "${BIN_DIR}" "${USER_SYSTEMD_DIR}"

# File capabilities belong to the file, so replacing `zenfindd` below drops them. Note them first.
# `getcap` is often in a folder that is only on root's PATH.
HAD_FANOTIFY_CAPS=0
if PATH="${PATH}:/usr/sbin:/sbin" command -v getcap >/dev/null 2>&1; then
    case "$(PATH="${PATH}:/usr/sbin:/sbin" getcap "${BIN_DIR}/zenfindd" 2>/dev/null || true)" in
        *cap_sys_admin*|*cap_dac_read_search*) HAD_FANOTIFY_CAPS=1 ;;
    esac
fi
if [[ -f "${USER_SYSTEMD_DIR}/zenfindd-user.service.d/80-fanotify-caps.conf" ]]; then
    HAD_FANOTIFY_CAPS=1
fi

if [[ -n "$LOCAL_REPO" && -z "$VERSION" ]]; then
    echo "Building ZenFind release binaries from local checkout..."
    build_and_install_bins
    if [[ "$WITH_GUI" -eq 1 ]]; then
        mkdir -p "${APP_DIR}" "${ICON_DIR}"
        install -m 0644 "${LOCAL_REPO}/scripts/zenfind.svg" "${ICON_DIR}/zenfind.svg"
        awk -v h="$HOME" '{gsub(/%h/, h); print}' "${LOCAL_REPO}/scripts/zenfind.desktop" > "${APP_DIR}/zenfind.desktop"
        chmod 0644 "${APP_DIR}/zenfind.desktop"
    fi
    install -m 0644 "${LOCAL_REPO}/systemd/zenfindd-user.service" "${USER_SYSTEMD_DIR}/zenfindd-user.service"
    SYSTEM_UNIT_SRC="${LOCAL_REPO}/systemd/zenfindd.service"
else
    detect_arch
    # Install static musl binaries for zf, zfd, zf-shim, and zenfindd so they work across every Linux distro & glibc version.
    MUSL_TARGET="${ARCH}-unknown-linux-musl"
    GNU_TARGET="${ARCH}-unknown-linux-gnu"

    resolve_version
    MUSL_ARCHIVE="zenfind-${VER_NUM}-${MUSL_TARGET}.tar.gz"
    prepare_download

    echo "Downloading ${MUSL_ARCHIVE} (static Linux CLI, shim, & daemon)..."
    fetch_archive "$MUSL_ARCHIVE"
    EXTRACTED="${TMP_BASE}/zenfind-${VER_NUM}-${MUSL_TARGET}"

    for bin in zf zenfindd; do
        install_bin "${EXTRACTED}/${bin}" "$bin"
    done
    for link in zfd zf-shim; do
        if zf_answers_to_links; then
            link_to_zf "$link"
        else
            install_bin "${EXTRACTED}/${link}" "$link"
        fi
    done
    install -m 0644 "${EXTRACTED}/systemd/zenfindd-user.service" "${USER_SYSTEMD_DIR}/zenfindd-user.service"
    SYSTEM_UNIT_SRC="${EXTRACTED}/systemd/zenfindd.service"
    ZF_BIN_SRC="${EXTRACTED}/zf"
    DAEMON_BIN_SRC="${EXTRACTED}/zenfindd"

    if [[ "$WITH_GUI" -eq 1 ]]; then
        GNU_ARCHIVE="zenfind-${VER_NUM}-${GNU_TARGET}.tar.gz"
        echo "Downloading ${GNU_ARCHIVE} (desktop UI)..."
        fetch_archive "$GNU_ARCHIVE"
        GUI_EXTRACTED="${TMP_BASE}/zenfind-${VER_NUM}-${GNU_TARGET}"
        chmod +x "${GUI_EXTRACTED}/zenfind-ui" 2>/dev/null || true
        if "${GUI_EXTRACTED}/zenfind-ui" --version >/dev/null 2>&1; then
            install_bin "${GUI_EXTRACTED}/zenfind-ui" "zenfind-ui"
            mkdir -p "${APP_DIR}" "${ICON_DIR}"
            install -m 0644 "${GUI_EXTRACTED}/share/zenfind.svg" "${ICON_DIR}/zenfind.svg"
            awk -v h="$HOME" '{gsub(/%h/, h); print}' "${GUI_EXTRACTED}/share/zenfind.desktop" > "${APP_DIR}/zenfind.desktop"
            chmod 0644 "${APP_DIR}/zenfind.desktop"
        else
            echo "Warning: prebuilt zenfind-ui requires a newer system glibc than this OS provides; skipping zenfind-ui (static zf, zfd, zf-shim, and zenfindd are installed and working; build from source with cargo for zenfind-ui on older distros)." >&2
        fi
    fi
fi

install_completions
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${HOME}/.local/share/icons/hicolor" 2>/dev/null || true
fi
if can_run_user_systemctl; then
    systemctl --user daemon-reload 2>/dev/null || true
    if systemctl --user is-active --quiet zenfindd-user.service 2>/dev/null; then
        systemctl --user restart zenfindd-user.service 2>/dev/null || true
        for _ in $(seq 1 40); do
            "${BIN_DIR}/zf" --status 2>/dev/null | grep -q 'daemon PID' && break
            sleep 0.1
        done
        echo "Restarted running zenfindd-user.service to pick up the upgraded binary."
    fi
fi

if [[ "$WIRE_AGENTS" -eq 1 ]]; then
    "${BIN_DIR}/zf" --audit-agents --fix || true
fi
if [[ "$AUTO_UPDATE" -eq 1 ]]; then
    "${BIN_DIR}/zf" --auto-update on >/dev/null 2>&1 || true
else
    "${BIN_DIR}/zf" --auto-update off >/dev/null 2>&1 || true
fi
maybe_wire_usr_local_links

echo "Installed ZenFind to ${BIN_DIR}"
if command -v systemctl >/dev/null 2>&1; then
    echo "Start the background daemon with: systemctl --user enable --now zenfindd-user.service"
else
    echo "Start the background daemon with: zf --daemon"
fi

if [[ "$ENABLE_FANOTIFY" -eq 0 && "$HAD_FANOTIFY_CAPS" -eq 1 ]]; then
    chmod 0700 "${BIN_DIR}/zenfindd"
    echo "Note: re-run with --enable-fanotify to re-apply fanotify file capabilities onto the upgraded zenfindd binary."
fi

if [[ "$ENABLE_FANOTIFY" -eq 1 ]]; then
    if awk -F' - ' '$2 ~ /^btrfs / { split($1, a, " "); if ((a[5] == "/" || a[5] == "/home") && a[4] != "/") { f=1; exit } } END { exit !f }' /proc/self/mountinfo 2>/dev/null; then
        echo "Note: / or /home uses a Btrfs subvolume, where Linux kernel fanotify rejects whole-filesystem marks (EXDEV)."
        echo "Keeping fast user-mode inotify so /home stays 100% watched live without blocking external drive unmounts."
    else
        echo "Enabling user-mode whole-drive fanotify capabilities on ${BIN_DIR}/zenfindd..."
        chmod 0700 "${BIN_DIR}/zenfindd"
        if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
            setcap 'cap_sys_admin,cap_dac_read_search+ep' "${BIN_DIR}/zenfindd"
        else
            sudo setcap 'cap_sys_admin,cap_dac_read_search+ep' "${BIN_DIR}/zenfindd"
        fi
        grep -Ev '^[[:space:]]*NoNewPrivileges=' "${USER_SYSTEMD_DIR}/zenfindd-user.service" > "${USER_SYSTEMD_DIR}/zenfindd-user.service.tmp.$$"
        chmod 0644 "${USER_SYSTEMD_DIR}/zenfindd-user.service.tmp.$$"
        mv -f "${USER_SYSTEMD_DIR}/zenfindd-user.service.tmp.$$" "${USER_SYSTEMD_DIR}/zenfindd-user.service"
        rm -f "${USER_SYSTEMD_DIR}/zenfindd-user.service.d/80-fanotify-caps.conf"
        if can_run_user_systemctl; then
            systemctl --user daemon-reload 2>/dev/null || true
            systemctl --user enable --now zenfindd-user.service 2>/dev/null || true
            systemctl --user restart zenfindd-user.service 2>/dev/null || true
        fi
        echo "Whole-drive fanotify enabled for zenfindd-user.service (stop zenfindd-user.service before unmounting removable drives)."
    fi
fi

if [[ "$SYSTEM_SERVICE" -eq 1 ]]; then
    if ! command -v systemctl >/dev/null 2>&1; then
        echo "--system-service requires systemd (systemctl not found); start the daemon directly with: zf --daemon" >&2
        exit 2
    fi
    echo "Installing privileged system service (fanotify whole-drive + direct Btrfs reader)..."
    sys_priv=()
    [[ "${EUID:-$(id -u)}" -eq 0 ]] || sys_priv=(sudo)
    ${sys_priv[@]+"${sys_priv[@]}"} install -o 0 -g 0 -m 0755 "${DAEMON_BIN_SRC}" /usr/local/bin/zenfindd
    ${sys_priv[@]+"${sys_priv[@]}"} install -o 0 -g 0 -m 0644 "${SYSTEM_UNIT_SRC}" /etc/systemd/system/zenfindd.service
    ${sys_priv[@]+"${sys_priv[@]}"} systemctl daemon-reload
    ${sys_priv[@]+"${sys_priv[@]}"} systemctl enable --now zenfindd.service
    echo "System daemon zenfindd.service enabled and running."
fi
