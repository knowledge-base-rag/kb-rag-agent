#!/usr/bin/env bash
# Zero-byte stubs unused C-ABI staticlib/cdylib outputs of dual-crate-type Rust
# dependencies (e.g. pdf_oxide, office_oxide) when a sibling .rlib exists in the
# same directory, preserving mtimes so Cargo's fingerprint treats them as Fresh
# while shrinking Swatinem/rust-cache archives.
#
# Supports both Cargo <=1.99 flat (`target/<profile>/deps/`) and Cargo >=1.100
# per-package (`target/<profile>/build/<pkg>/<hash>/out/`) layouts across Linux,
# macOS, and Windows.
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
    shift
    local rlib
    for rlib in "$@"; do
        if [ -f "$rlib" ] && [ -s "$file" ]; then
            local sz
            sz="$(file_size_bytes "$file")"
            touch -r "$file" "$ref_tmp"
            : > "$file"
            touch -r "$ref_tmp" "$file"
            stubbed_count=$((stubbed_count + 1))
            reclaimed_bytes=$((reclaimed_bytes + sz))
            return 0
        fi
    done
}

# Single recursive pass over target/: proc-macros never emit a sibling .rlib, and
# C build-script libs in build/*/out never have a matching .rlib alongside them.
# Only dual-crate-type Rust deps (e.g. pdf_oxide, office_oxide) emit staticlib/
# cdylib outputs beside their .rlib.
while IFS= read -r -d '' f; do
    base="$(basename "$f")"
    case "$base" in
        lib*.a|lib*.so|lib*.dylib)
            stub_if_rlib_sibling "$f" "${f%.*}.rlib"
            ;;
        *.dll.lib)
            dir="$(dirname "$f")"
            stem="${base%.dll.lib}"
            stub_if_rlib_sibling "$f" "${dir}/lib${stem}.rlib" "${dir}/${stem}.rlib"
            ;;
        *.dll|*.lib)
            dir="$(dirname "$f")"
            stem="${base%.*}"
            stub_if_rlib_sibling "$f" "${dir}/lib${stem}.rlib" "${dir}/${stem}.rlib"
            ;;
    esac
done < <(find "$target_dir" -type f \( -name 'lib*.a' -o -name 'lib*.so' -o -name 'lib*.dylib' -o -name '*.dll' -o -name '*.lib' \) -print0)

reclaimed_mib=$((reclaimed_bytes / 1048576))
echo "ci-stub-unused-dep-libs: stubbed ${stubbed_count} unused dep C-ABI file(s) (~${reclaimed_mib} MiB reclaimed)"
