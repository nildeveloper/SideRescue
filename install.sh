#!/bin/sh
# Install or update the official ARM64 Linux release. No account or pairing data is touched.
set -eu

fail() { printf 'SideRescue: %s\n' "$*" >&2; exit 1; }

main() {
    [ "$#" -le 1 ] || fail "usage: install.sh [latest|vVERSION]"
    version=${1:-latest}
    case "$version" in
        latest) base=https://github.com/nildeveloper/SideRescue/releases/latest/download ;;
        v[0-9]*)
            case "$version" in *[!A-Za-z0-9._-]*) fail "invalid release tag" ;; esac
            base="https://github.com/nildeveloper/SideRescue/releases/download/$version"
            ;;
        *) fail "use latest or a version tag, for example v0.1.0" ;;
    esac
    [ "$(uname -s)" = Linux ] || fail "ARM64 Linux is required (Pocket Distro)."
    case "$(uname -m)" in aarch64|arm64) ;; *) fail "ARM64 Linux is required (Pocket Distro)." ;; esac
    for cmd in curl tar sha256sum awk mktemp chmod mv; do
        command -v "$cmd" >/dev/null 2>&1 || fail "missing command: $cmd"
    done
    : "${HOME:?HOME is required}"
    install_dir=${SIDERESCUE_INSTALL_DIR:-}
    if [ -z "$install_dir" ]; then
        if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
            install_dir=/usr/local/bin
        else
            install_dir="$HOME/.local/bin"
        fi
    fi
    doc_dir="$HOME/.local/share/siderescue"
    mkdir -p "$install_dir" "$doc_dir"
    [ ! -d "$install_dir/siderescue" ] || fail "installation target is a directory"
    umask 077
    temp=$(mktemp -d "$install_dir/.siderescue-install.XXXXXXXX")
    doc_temp=
    trap 'rm -rf "$temp"; if [ -n "$doc_temp" ]; then rm -f "$doc_temp"; fi' EXIT
    trap 'exit 1' HUP INT TERM
    asset=siderescue-linux-arm64.tar.gz
    printf 'Downloading SideRescue (%s)...\n' "$version"
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 -o "$temp/$asset" "$base/$asset"
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 -o "$temp/SHA256SUMS" "$base/SHA256SUMS"
    expected=$(awk -v name="$asset" '$2 == name { print $1; n++ } END { if (n != 1) exit 1 }' "$temp/SHA256SUMS") || fail "missing or duplicate checksum"
    [ "${#expected}" -eq 64 ] || fail "invalid checksum"
    case "$expected" in *[!0-9a-fA-F]*) fail "invalid checksum" ;; esac
    (cd "$temp" && printf '%s  %s\n' "$expected" "$asset" | sha256sum -c -) || fail "checksum mismatch; existing installation unchanged"

    # Extract just the two named files, not arbitrary archive paths.
    tar -xOzf "$temp/$asset" siderescue > "$temp/siderescue"
    tar -xOzf "$temp/$asset" LICENSES.txt > "$temp/LICENSES.txt"
    [ -s "$temp/siderescue" ] && [ -s "$temp/LICENSES.txt" ] || fail "incomplete release archive"
    chmod 755 "$temp/siderescue"
    "$temp/siderescue" doctor || fail "runtime self-check failed; existing installation unchanged"
    doc_temp=$(mktemp "$doc_dir/.licenses.XXXXXXXX")
    cat "$temp/LICENSES.txt" > "$doc_temp"
    chmod 644 "$doc_temp"
    mv -f "$doc_temp" "$doc_dir/LICENSES.txt"
    doc_temp=
    # Staged in the same filesystem so a failed download never replaces a working installation.
    mv -f "$temp/siderescue" "$install_dir/siderescue"
    printf '\nInstalled: %s/siderescue\n' "$install_dir"
    case ":${PATH:-}:" in
        *":$install_dir:"*) printf 'Run: siderescue\n' ;;
        *) printf 'Run: "%s/siderescue"\n' "$install_dir" ;;
    esac
    printf 'If already running, stop the old process before starting the new version.\n'
    printf 'Open Ports -> 8765 in Pocket Distro.\n'
    printf 'Licenses: %s/LICENSES.txt\n' "$doc_dir"
    printf 'Source: %s/siderescue-source.tar.gz\n' "$base"
}

main "$@"
