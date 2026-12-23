#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${1:-${ROOT_DIR}/dist}"
FNPACK_VER="1.3.4"
FNPACK_BIN="${FNPACK_BIN:-}"

mkdir -p "${DIST_DIR}"
DIST_DIR="$(cd "${DIST_DIR}" && pwd)"

if [ -z "${FNPACK_BIN}" ]; then
    if command -v fnpack >/dev/null 2>&1; then
        FNPACK_BIN="$(command -v fnpack)"
    else
        FNPACK_BIN="/tmp/fnpack-${FNPACK_VER}-linux-amd64"
        if [ ! -x "${FNPACK_BIN}" ]; then
            echo "Downloading fnpack ${FNPACK_VER}..."
            curl -fsSL --connect-timeout 15 --max-time 60 --retry 2 "https://static2.fnnas.com/fnpack/fnpack-${FNPACK_VER}-linux-amd64" -o "${FNPACK_BIN}"
            chmod +x "${FNPACK_BIN}"
        fi
    fi
fi

VERSION="$(awk -F'"' '/^version = "/ {print $2; exit}' "${ROOT_DIR}/Cargo.toml")"
if [ -z "${VERSION}" ]; then
    echo "Could not parse version from Cargo.toml" >&2
    exit 1
fi

WORK_TMP="$(mktemp -d)"
trap 'rm -rf "${WORK_TMP}"' EXIT

SIGN_ARGS=(--nosign)
if [ -n "${FNOS_DEVELOPER_KEY:-}" ] && [ -n "${FNOS_DEVELOPER_CRT:-}" ]; then
    KEY_FILE="${WORK_TMP}/developer.key"
    CRT_FILE="${WORK_TMP}/developer.crt"
    printf '%s\n' "${FNOS_DEVELOPER_KEY}" > "${KEY_FILE}"
    printf '%s\n' "${FNOS_DEVELOPER_CRT}" > "${CRT_FILE}"
    chmod 600 "${KEY_FILE}" "${CRT_FILE}"
    SIGN_ARGS=(--key "${KEY_FILE}" --cert "${CRT_FILE}")
    echo "Building SIGNED fnOS .fpk packages (version=${VERSION})..."
else
    echo "Building UNSIGNED fnOS .fpk packages (--nosign, version=${VERSION})..."
fi

build_arch_fpk() {
    local fn_platform="$1"
    local src_bin="$2"
    local out_fpk="$3"

    if [ ! -f "${src_bin}" ]; then
        echo "Skipping ${out_fpk}: binary not found at ${src_bin}" >&2
        return 0
    fi

    local stage="${WORK_TMP}/stage-${fn_platform}"
    rm -rf "${stage}"
    mkdir -p "${stage}"
    cp -R "${ROOT_DIR}/fnos/." "${stage}/"
    find "${stage}" -name '.DS_Store' -delete 2>/dev/null || true

    # Normalize LF line endings and executable permissions
    sed -i 's/\r$//' "${stage}/manifest" "${stage}/cmd/"* "${stage}/config/"* "${stage}/app/ui/config" "${stage}/wizard/"* 2>/dev/null || true
    sed -i -E "s/^version=.*/version=${VERSION}/" "${stage}/manifest"
    sed -i -E "s/^platform=.*/platform=${fn_platform}/" "${stage}/manifest"

    mkdir -p "${stage}/app/server"
    install -m 0755 "${src_bin}" "${stage}/app/server/chmlfrp-lite"
    chmod 0755 "${stage}/cmd/"*

    (
        cd "${WORK_TMP}"
        rm -f "${WORK_TMP}/chmlfrp-lite.fpk"
        "${FNPACK_BIN}" build "${SIGN_ARGS[@]}" --directory "${stage}"
        mv "${WORK_TMP}/chmlfrp-lite.fpk" "${out_fpk}"
    )
    echo "Built: ${out_fpk}"
}

build_arch_fpk "x86" "${DIST_DIR}/chmlfrp-lite-linux-amd64" "${DIST_DIR}/chmlfrp-lite-fnos-amd64.fpk"
build_arch_fpk "arm" "${DIST_DIR}/chmlfrp-lite-linux-arm64" "${DIST_DIR}/chmlfrp-lite-fnos-arm64.fpk"
