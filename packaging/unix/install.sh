#!/usr/bin/env bash
# Zero-quarantine macOS & Linux installer for kb-rag-agent (zero sudo).
# Downloads via curl (avoiding macOS browser com.apple.quarantine) or installs a co-located
# extracted binary, verifies SHA-256 on downloads, installs to ~/.local/bin/kb-rag-agent,
# and runs `kb-rag-agent setup`.
set -euo pipefail

DEFAULT_REPO="knowledge-base-rag/kb-rag-agent"
DEFAULT_SERVER="https://kb-rag.syzroy.com"
INSTALL_DIR="${KB_RAG_INSTALL_DIR:-$HOME/.local/bin}"
REPO="${KB_RAG_AGENT_REPO:-$DEFAULT_REPO}"
VERSION="${KB_RAG_AGENT_VERSION:-latest}"
VERSION_EXPLICIT="false"
SERVER="${KB_RAG_SERVER:-$DEFAULT_SERVER}"
TOKEN="${KB_RAG_TOKEN:-}"
VAULT_PATH="${KB_RAG_VAULT_PATH:-}"
ARCHIVE_URL=""
SHA256_EXPECTED=""
NO_SETUP="false"
NO_SERVICE="false"
INSTALL_SERVICE="false"
SKIP_LLM="false"
ASK_SERVER="false"
NON_INTERACTIVE="false"
PRINT_PLATFORM="false"

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Zero-sudo macOS & Linux installer for kb-rag-agent.

Options:
  --server URL          KB-RAG server URL (default: https://kb-rag.syzroy.com)
  --ask-server          Prompt for the KB-RAG server URL during setup
  --token TOKEN         One-time kbr_live_... token (passed to setup via env)
  --path DIR            Local Obsidian vault directory
  --version TAG         Release tag (e.g. v0.9.0 or agent-v0.9.0) or "latest" (default: latest)
  --repo OWNER/REPO     GitHub repository for releases (default: knowledge-base-rag/kb-rag-agent)
  --install-dir DIR     Binary install directory (default: ~/.local/bin)
  --archive-url URL     Download tarball directly from a custom URL (optional)
  --sha256 HEX          Expected SHA-256 digest when using --archive-url
  --skip-llm            Skip optional local LLM relay setup
  --install-service     Automatically install and start the background service
  --no-service          Do not install the background service
  --non-interactive     Fail instead of prompting during setup
  --no-setup            Only install the binary; skip running `kb-rag-agent setup`
  --print-platform      Print detected release platform (e.g. macos-aarch64) and exit
  -h, --help            Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --server)
            SERVER="${2:-}"
            shift 2
            ;;
        --ask-server)
            ASK_SERVER="true"
            shift
            ;;
        --token)
            TOKEN="${2:-}"
            shift 2
            ;;
        --path|--vault)
            VAULT_PATH="${2:-}"
            shift 2
            ;;
        --version)
            VERSION="${2:-}"
            VERSION_EXPLICIT="true"
            shift 2
            ;;
        --repo)
            REPO="${2:-}"
            shift 2
            ;;
        --install-dir)
            INSTALL_DIR="${2:-}"
            shift 2
            ;;
        --archive-url)
            ARCHIVE_URL="${2:-}"
            shift 2
            ;;
        --sha256)
            SHA256_EXPECTED="${2:-}"
            shift 2
            ;;
        --skip-llm)
            SKIP_LLM="true"
            shift
            ;;
        --install-service)
            INSTALL_SERVICE="true"
            shift
            ;;
        --no-service)
            NO_SERVICE="true"
            shift
            ;;
        --non-interactive)
            NON_INTERACTIVE="true"
            shift
            ;;
        --no-setup)
            NO_SETUP="true"
            shift
            ;;
        --print-platform)
            PRINT_PLATFORM="true"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

detect_platform() {
    local os_raw arch_raw os arch
    os_raw="$(uname -s)"
    arch_raw="$(uname -m)"

    case "$os_raw" in
        Darwin)
            os="macos"
            # If running under Rosetta 2 on Apple Silicon, prefer native aarch64.
            if [ "$arch_raw" = "x86_64" ] && [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
                arch_raw="arm64"
            fi
            ;;
        Linux)
            os="linux"
            ;;
        *)
            echo "Error: unsupported OS '$os_raw'. Use Windows installer for Windows." >&2
            exit 1
            ;;
    esac

    case "$arch_raw" in
        arm64|aarch64)
            arch="aarch64"
            ;;
        x86_64|amd64)
            arch="x86_64"
            ;;
        *)
            echo "Error: unsupported CPU architecture '$arch_raw'." >&2
            exit 1
            ;;
    esac

    printf '%s-%s\n' "$os" "$arch"
}

compute_sha256() {
    local file="$1"
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print tolower($1)}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print tolower($1)}'
    else
        echo "Error: neither shasum nor sha256sum is available to verify download integrity." >&2
        exit 1
    fi
}

resolve_latest_release_tag() {
    local repo="$1"
    local archive_name="$2"
    local api_json
    api_json="$(curl -fsSL --proto '=https' --tlsv1.2 \
        -H "Accept: application/vnd.github+json" \
        -H "User-Agent: kb-rag-agent-installer" \
        "https://api.github.com/repos/${repo}/releases?per_page=10" 2>/dev/null || true)"
    if [ -z "$api_json" ]; then
        return 1
    fi
    # Find the first non-draft release whose assets contain the requested archive name.
    printf '%s\n' "$api_json" | awk -v asset="$archive_name" '
        /"tag_name"[[:space:]]*:/ {
            line = $0
            sub(/.*"tag_name"[[:space:]]*:[[:space:]]*"/, "", line)
            sub(/".*/, "", line)
            tag = line
            draft = 0
            found = 0
        }
        /"draft"[[:space:]]*:[[:space:]]*true/ { draft = 1 }
        index($0, "\"" asset "\"") > 0 { found = 1 }
        found && !draft && tag != "" { print tag; exit 0 }
    '
}

PLATFORM="$(detect_platform)"
if [ "$PRINT_PLATFORM" = "true" ]; then
    echo "$PLATFORM"
    exit 0
fi

# When extracted from a release tarball (`kb-rag-agent` co-located beside `install.sh`),
# install the bundled binary directly unless the caller explicitly asked for a remote download.
LOCAL_BIN=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [ -z "$ARCHIVE_URL" ] && [ "$VERSION_EXPLICIT" != "true" ] && [ -f "${SCRIPT_DIR}/kb-rag-agent" ]; then
        LOCAL_BIN="${SCRIPT_DIR}/kb-rag-agent"
    fi
fi

TMP_DIR=""
cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

SOURCE_BIN=""
if [ -n "$LOCAL_BIN" ]; then
    echo "Installing bundled kb-rag-agent from ${LOCAL_BIN}..."
    SOURCE_BIN="$LOCAL_BIN"
else
    for tool in curl tar; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "Error: required command '$tool' is not installed." >&2
            exit 1
        fi
    done

    ARCHIVE_NAME="kb-rag-agent-${PLATFORM}.tar.gz"
    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kb-rag-agent-install.XXXXXX")"
    ARCHIVE_PATH="${TMP_DIR}/${ARCHIVE_NAME}"

    if [ -n "$ARCHIVE_URL" ]; then
        DOWNLOAD_URL="$ARCHIVE_URL"
        SUMS_URL=""
        echo "Downloading kb-rag-agent (${PLATFORM})..."
        curl -fsSL --proto '=https' --tlsv1.2 "$DOWNLOAD_URL" -o "$ARCHIVE_PATH"
    else
        if [ "$VERSION" = "latest" ]; then
            RELEASE_BASE="https://github.com/${REPO}/releases/latest/download"
            echo "Downloading kb-rag-agent (${PLATFORM})..."
            if ! curl -fsSL --proto '=https' --tlsv1.2 "${RELEASE_BASE}/${ARCHIVE_NAME}" -o "$ARCHIVE_PATH" 2>/dev/null; then
                # Prerelease-only repositories return 404 on /releases/latest; fall back to recent non-draft releases.
                RESOLVED_TAG="$(resolve_latest_release_tag "$REPO" "$ARCHIVE_NAME" || true)"
                if [ -z "$RESOLVED_TAG" ]; then
                    echo "Error: unable to find a published ${ARCHIVE_NAME} release in ${REPO}." >&2
                    exit 1
                fi
                echo "Resolved latest published release tag: ${RESOLVED_TAG}"
                RELEASE_BASE="https://github.com/${REPO}/releases/download/${RESOLVED_TAG}"
                curl -fsSL --proto '=https' --tlsv1.2 "${RELEASE_BASE}/${ARCHIVE_NAME}" -o "$ARCHIVE_PATH"
            fi
        else
            RELEASE_BASE="https://github.com/${REPO}/releases/download/${VERSION}"
            echo "Downloading kb-rag-agent (${PLATFORM}, ${VERSION})..."
            curl -fsSL --proto '=https' --tlsv1.2 "${RELEASE_BASE}/${ARCHIVE_NAME}" -o "$ARCHIVE_PATH"
        fi
        SUMS_URL="${RELEASE_BASE}/SHA256SUMS.txt"
    fi

    if [ -n "$SHA256_EXPECTED" ]; then
        EXPECTED="$(printf '%s' "$SHA256_EXPECTED" | tr '[:upper:]' '[:lower:]')"
        ACTUAL="$(compute_sha256 "$ARCHIVE_PATH")"
        if [ "$ACTUAL" != "$EXPECTED" ]; then
            echo "Error: SHA-256 mismatch for ${ARCHIVE_NAME} (expected ${EXPECTED}, got ${ACTUAL})." >&2
            exit 1
        fi
        echo "Verified SHA-256 checksum."
    elif [ -n "$SUMS_URL" ]; then
        SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"
        echo "Verifying SHA-256 checksum from SHA256SUMS.txt..."
        curl -fsSL --proto '=https' --tlsv1.2 "$SUMS_URL" -o "$SUMS_PATH"
        EXPECTED="$(awk -v name="$ARCHIVE_NAME" '$2 == name || $2 == "*"name || $2 == "./"name { print tolower($1); exit }' "$SUMS_PATH")"
        if [ -z "$EXPECTED" ]; then
            echo "Error: ${ARCHIVE_NAME} not found in SHA256SUMS.txt; refusing unverified binary." >&2
            exit 1
        fi
        ACTUAL="$(compute_sha256 "$ARCHIVE_PATH")"
        if [ "$ACTUAL" != "$EXPECTED" ]; then
            echo "Error: SHA-256 mismatch for ${ARCHIVE_NAME} (expected ${EXPECTED}, got ${ACTUAL})." >&2
            exit 1
        fi
        echo "Verified SHA-256 checksum."
    fi

    EXTRACT_DIR="${TMP_DIR}/extract"
    mkdir -p "$EXTRACT_DIR"
    tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

    if [ ! -f "${EXTRACT_DIR}/kb-rag-agent" ]; then
        echo "Error: archive did not contain 'kb-rag-agent' binary." >&2
        exit 1
    fi
    SOURCE_BIN="${EXTRACT_DIR}/kb-rag-agent"
fi

mkdir -p "$INSTALL_DIR"
STAGED_BIN="${INSTALL_DIR}/.kb-rag-agent.tmp.$$"
cp "$SOURCE_BIN" "$STAGED_BIN"
chmod 0755 "$STAGED_BIN"

if [ "$(uname -s)" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
    xattr -d com.apple.quarantine "$STAGED_BIN" >/dev/null 2>&1 || true
fi

mv -f "$STAGED_BIN" "${INSTALL_DIR}/kb-rag-agent"
INSTALLED_BIN="${INSTALL_DIR}/kb-rag-agent"

echo "Installed kb-rag-agent to ${INSTALLED_BIN}"
"$INSTALLED_BIN" --version || true

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo ""
        echo "Note: ${INSTALL_DIR} is not currently in your PATH."
        echo "Add it to your shell profile (~/.zshrc or ~/.bashrc):"
        echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac

if [ "$NO_SETUP" = "true" ]; then
    echo ""
    echo "Skipping setup (--no-setup). Run '${INSTALLED_BIN} setup' when ready."
    exit 0
fi

SETUP_ARGS=(setup --server "$SERVER")
if [ "$ASK_SERVER" = "true" ]; then
    SETUP_ARGS+=(--ask-server)
fi
if [ -n "$VAULT_PATH" ]; then
    SETUP_ARGS+=(--path "$VAULT_PATH")
fi
if [ "$SKIP_LLM" = "true" ]; then
    SETUP_ARGS+=(--skip-llm)
fi
if [ "$INSTALL_SERVICE" = "true" ]; then
    SETUP_ARGS+=(--install-service)
elif [ "$NO_SERVICE" = "true" ]; then
    SETUP_ARGS+=(--no-service)
fi
if [ "$NON_INTERACTIVE" = "true" ]; then
    SETUP_ARGS+=(--non-interactive)
fi

echo ""
if [ -n "$TOKEN" ]; then
    export KB_RAG_TOKEN="$TOKEN"
fi

# Only attach /dev/tty when piped (`curl ... | bash`) AND a real controlling terminal can be opened.
if [ "$NON_INTERACTIVE" != "true" ] && [ ! -t 0 ] && (: </dev/tty) 2>/dev/null; then
    "$INSTALLED_BIN" "${SETUP_ARGS[@]}" </dev/tty
else
    "$INSTALLED_BIN" "${SETUP_ARGS[@]}"
fi
