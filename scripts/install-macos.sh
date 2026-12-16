#!/usr/bin/env bash
set -euo pipefail

# Zero-Rust installer for macOS (Apple Silicon & Intel) using GitHub Releases + launchd.
# Usage: bash install-macos.sh [owner/repo] [mirror_prefix] [github_token]

REPO="${1:-innboom/chmlfrp-lite}"
MIRROR_PREFIX="${2:-}"
GITHUB_TOKEN="${3:-}"
INSTALL_DIR="${HOME}/Library/Application Support/chmlfrp-lite"
PLIST_PATH="${HOME}/Library/LaunchAgents/com.chmlfrp.lite.plist"
LABEL="com.chmlfrp.lite"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "此脚本仅适用于 macOS，请改用 Linux 安装脚本。"
  exit 1
fi

if [[ "${REPO}" != */* ]]; then
  echo "用法: bash $0 [owner/repo] [mirror_prefix] [github_token]"
  echo "示例: bash $0 innboom/chmlfrp-lite https://gh-proxy.com/"
  exit 1
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  arm64|aarch64) ASSET="chmlfrp-lite-darwin-arm64" ;;
  x86_64|amd64) ASSET="chmlfrp-lite-darwin-amd64" ;;
  *)
    echo "暂不支持的 macOS 架构: ${ARCH}"
    exit 1
    ;;
esac

API_URL="https://api.github.com/repos/${REPO}/releases/latest"
AUTH_HDR=()
if [[ -n "${GITHUB_TOKEN}" ]]; then
  AUTH_HDR=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi

echo "[1/5] 查询 ${REPO} 最新 Release (${ASSET})..."
REL_JSON="$(curl -fsSL -H "Accept: application/vnd.github+json" "${AUTH_HDR[@]}" "${API_URL}")"

download_asset() {
  local name="$1"
  local dest="$2"
  local field="browser_download_url"
  if [[ -n "${GITHUB_TOKEN}" ]]; then
    field="url"
  fi
  local target_url
  target_url="$(printf '%s' "${REL_JSON}" | python3 -c '
import json, sys
target, field = sys.argv[1], sys.argv[2]
data = json.load(sys.stdin)
for a in data.get("assets", []):
    if a.get("name") == target:
        print(a.get(field, ""))
        break
' "${name}" "${field}")"
  if [[ -z "${target_url}" ]]; then
    return 1
  fi
  if [[ -n "${GITHUB_TOKEN}" ]]; then
    curl -fsSL -L -H "Accept: application/octet-stream" "${AUTH_HDR[@]}" "${target_url}" -o "${dest}"
  else
    if [[ -n "${MIRROR_PREFIX}" ]]; then
      target_url="${MIRROR_PREFIX%/}/${target_url}"
    fi
    curl -fsSL -L "${target_url}" -o "${dest}"
  fi
}

TMP_BIN="$(mktemp)"
TMP_SUM="$(mktemp)"
trap 'rm -f "${TMP_BIN}" "${TMP_SUM}"' EXIT

echo "[2/5] 下载 ${ASSET}..."
if ! download_asset "${ASSET}" "${TMP_BIN}"; then
  echo "未在 ${REPO} 最新 Release 中找到 ${ASSET}"
  exit 1
fi

if download_asset "SHA256SUMS.txt" "${TMP_SUM}"; then
  EXPECTED_HASH="$(grep -E "[ *]${ASSET}\$" "${TMP_SUM}" | awk '{print $1}' | head -n 1 || true)"
  if [[ -n "${EXPECTED_HASH}" ]]; then
    ACTUAL_HASH="$(shasum -a 256 "${TMP_BIN}" | awk '{print $1}')"
    if [[ "$(echo "${EXPECTED_HASH}" | tr '[:upper:]' '[:lower:]')" != "$(echo "${ACTUAL_HASH}" | tr '[:upper:]' '[:lower:]')" ]]; then
      echo "SHA256 校验失败: 期望 ${EXPECTED_HASH}, 实际 ${ACTUAL_HASH}"
      exit 1
    fi
    echo "SHA256 校验通过: ${ACTUAL_HASH}"
  fi
fi

echo "[3/5] 安装到 ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/data" "${HOME}/Library/LaunchAgents"
install -m 0755 "${TMP_BIN}" "${INSTALL_DIR}/chmlfrp-lite"
xattr -d com.apple.quarantine "${INSTALL_DIR}/chmlfrp-lite" >/dev/null 2>&1 || true

if [[ ! -f "${INSTALL_DIR}/data/config.json" ]]; then
  cat > "${INSTALL_DIR}/data/config.json" <<EOF
{
  "listen_addr": "127.0.0.1:9090",
  "update": {
    "github_repo": "${REPO}",
    "github_token": "${GITHUB_TOKEN}",
    "mirror_prefix": "${MIRROR_PREFIX}",
    "auto_update": false,
    "check_interval_hours": 6
  }
}
EOF
  chmod 0600 "${INSTALL_DIR}/data/config.json"
fi

echo "[4/5] 写入并启动 LaunchAgent (${PLIST_PATH})..."
cat > "${PLIST_PATH}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${INSTALL_DIR}/chmlfrp-lite</string>
    <string>--config</string>
    <string>${INSTALL_DIR}/data/config.json</string>
    <string>--listen</string>
    <string>127.0.0.1:9090</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${INSTALL_DIR}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>RUST_LOG</key>
    <string>info</string>
    <key>GOGC</key>
    <string>20</string>
    <key>GOMEMLIMIT</key>
    <string>12MiB</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${INSTALL_DIR}/data/stdout.log</string>
  <key>StandardErrorPath</key>
  <string>${INSTALL_DIR}/data/stderr.log</string>
</dict>
</plist>
EOF

GUI_DOMAIN="gui/$(id -u)"
launchctl bootout "${GUI_DOMAIN}/${LABEL}" >/dev/null 2>&1 || launchctl unload "${PLIST_PATH}" >/dev/null 2>&1 || true
if ! launchctl bootstrap "${GUI_DOMAIN}" "${PLIST_PATH}" >/dev/null 2>&1; then
  launchctl load -w "${PLIST_PATH}"
fi

echo "[5/5] 安装完成！"
if ! command -v frpc >/dev/null 2>&1 && [[ ! -f "${INSTALL_DIR}/frpc" ]]; then
  echo ""
  echo "[提示] 尚未检测到 frpc，请前往 https://panel.chmlfrp.cn/ 下载 macOS 版 frpc (${ARCH})，放入："
  echo "       ${INSTALL_DIR}/frpc"
  echo "       并执行: chmod +x \"${INSTALL_DIR}/frpc\" && xattr -d com.apple.quarantine \"${INSTALL_DIR}/frpc\" 2>/dev/null || true"
fi

echo ""
echo "管理面板地址: http://127.0.0.1:9090"
echo "查看运行日志: tail -f \"${INSTALL_DIR}/data/stdout.log\" \"${INSTALL_DIR}/data/stderr.log\""
