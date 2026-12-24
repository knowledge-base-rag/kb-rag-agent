#!/usr/bin/env bash
# Zero-byte stubs unused C-ABI staticlib/cdylib outputs of dual-crate-type Rust
# dependencies (e.g. pdf_oxide, office_oxide) when a sibling lib<name>-<hash>.rlib
# exists in the same Cargo deps/ directory, preserving mtimes so Cargo's
# fingerprint treats them as Fresh while shrinking Swatinem/rust-cache archives.
set -euo pipefail

target_dir="${CARGO_TARGET_DIR:-target}"
while [ $# -gt 0 ]; do
    case "$1" in
        --target-dir)
            [ $# -ge 2 ] || { echo "error: --target-dir requires an argument" >&2; exit 2; }
            target_dir="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: scripts/ci-stub-unused-dep-libs.sh [--target-dir <dir>]"
            exit 0
            ;;
        *)
            echo "error: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

if [ ! -d "$target_dir" ]; then
    echo "ci-stub-unused-dep-libs: target dir '${target_dir}' missing; skipping"
    exit 0
fi

file_size_bytes() {
    local path="$1"
    if stat -c '%s' "$path" >/dev/null 2>&1; then
        stat -c '%s' "$path"
    else
        stat -f '%z' "$path"
    fi
}

ref_tmp="$(mktemp)"
trap 'rm -f "$ref_tmp"' EXIT

stubbed_count=0
reclaimed_bytes=0

stub_if_rlib_sibling() {
    local file="$1"
    local rlib="$2"
    if [ -f "$rlib" ] && [ -s "$file" ]; then
        local sz
        sz="$(file_size_bytes "$file")"
        touch -r "$file" "$ref_tmp"
        : > "$file"
        touch -r "$ref_tmp" "$file"
        stubbed_count=$((stubbed_count + 1))
        reclaimed_bytes=$((reclaimed_bytes + sz))
    fi
}

# Only scan Cargo `deps/` directories (never `build/<crate>/out` C build-script libs
# or top-level release binaries). Proc-macros never emit a sibling `.rlib`.
while IFS= read -r -d '' deps_dir; do
    # Unix staticlib/cdylib outputs: lib<name>-<hash>.{a,so,dylib} alongside lib<name>-<hash>.rlib
    while IFS= read -r -d '' f; do
        stub_if_rlib_sibling "$f" "${f%.*}.rlib"
    done < <(find "$deps_dir" -maxdepth 1 -type f \( -name 'lib*.a' -o -name 'lib*.so' -o -name 'lib*.dylib' \) -print0)

    # Windows MSVC cdylib/staticlib outputs: <name>-<hash>.{dll,dll.lib,lib} alongside lib<name>-<hash>.rlib
    while IFS= read -r -d '' f; do
        base="$(basename "$f")"
        case "$base" in
            *.dll.lib) stem="${base%.dll.lib}" ;;
            *.dll)     stem="${base%.dll}" ;;
            *.lib)     stem="${base%.lib}" ;;
            *)         continue ;;
        esac
        stub_if_rlib_sibling "$f" "${deps_dir}/lib${stem}.rlib"
    done < <(find "$deps_dir" -maxdepth 1 -type f \( -name '*.dll' -o -name '*.dll.lib' -o -name '*.lib' \) -print0)
done < <(find "$target_dir" -type d -name deps -print0)

reclaimed_mib=$((reclaimed_bytes / 1048576))
echo "ci-stub-unused-dep-libs: stubbed ${stubbed_count} unused dep C-ABI file(s) (~${reclaimed_mib} MiB reclaimed)"
