#!/usr/bin/env bash
set -euo pipefail

# Zero-Rust installer for Debian / Ubuntu using GitHub Releases.
# Usage: sudo bash install-from-release.sh <owner/repo> [mirror_prefix] [github_token]

if [[ $EUID -ne 0 ]]; then
  echo "请使用 sudo 或 root 运行: sudo bash $0 <owner/repo> [mirror_prefix] [github_token]"
  exit 1
fi

REPO="${1:-}"
MIRROR_PREFIX="${2:-}"
GITHUB_TOKEN="${3:-}"
INSTALL_DIR="/opt/chmlfrp-lite"

if [[ -z "${REPO}" ]] || [[ "${REPO}" != */* ]]; then
  echo "用法: sudo bash $0 <owner/repo> [mirror_prefix] [github_token]"
  echo "示例: sudo bash $0 yourname/chmlfrp-lite https://ghfast.top/"
  exit 1
fi

if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  echo "[1/5] 安装 curl / ca-certificates / python3..."
  apt-get update -qq && apt-get install -y -qq curl ca-certificates python3
fi

ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) ASSET="chmlfrp-lite-linux-amd64" ;;
  aarch64|arm64) ASSET="chmlfrp-lite-linux-arm64" ;;
  *)
    echo "暂不支持的架构: ${ARCH}"
    exit 1
    ;;
esac

API_URL="https://api.github.com/repos/${REPO}/releases/latest"
AUTH_HDR=()
if [[ -n "${GITHUB_TOKEN}" ]]; then
  AUTH_HDR=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi

echo "[2/5] 查询 ${REPO} 最新 Release (${ASSET})..."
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

echo "[3/5] 下载 ${ASSET}..."
if ! download_asset "${ASSET}" "${TMP_BIN}"; then
  echo "未在 ${REPO} 最新 Release 中找到 ${ASSET}"
  exit 1
fi

if download_asset "SHA256SUMS.txt" "${TMP_SUM}"; then
  EXPECTED_HASH="$(grep -E "[ *]${ASSET}\$" "${TMP_SUM}" | awk '{print $1}' | head -n 1 || true)"
  if [[ -n "${EXPECTED_HASH}" ]]; then
    ACTUAL_HASH="$(sha256sum "${TMP_BIN}" | awk '{print $1}')"
    if [[ "${EXPECTED_HASH,,}" != "${ACTUAL_HASH,,}" ]]; then
      echo "SHA256 校验失败: 期望 ${EXPECTED_HASH}, 实际 ${ACTUAL_HASH}"
      exit 1
    fi
    echo "SHA256 校验通过: ${ACTUAL_HASH}"
  fi
fi

echo "[4/5] 安装到 ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/data"
systemctl stop chmlfrp-lite >/dev/null 2>&1 || true
install -m 0755 "${TMP_BIN}" "${INSTALL_DIR}/chmlfrp-lite"

if [[ ! -f "${INSTALL_DIR}/data/config.json" ]]; then
  cat > "${INSTALL_DIR}/data/config.json" <<EOF
{
  "listen_addr": "0.0.0.0:9090",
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

cat > /etc/systemd/system/chmlfrp-lite.service <<'EOF'
[Unit]
Description=ChmlFrp Lite Ultra-Low-Memory Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/chmlfrp-lite
ExecStart=/opt/chmlfrp-lite/chmlfrp-lite --config /opt/chmlfrp-lite/data/config.json --listen 0.0.0.0:9090
Restart=always
RestartSec=3
MemoryMax=96M
Environment=RUST_LOG=info
Environment=GOGC=20
Environment=GOMEMLIMIT=12MiB

[Install]
WantedBy=multi-user.target
EOF

echo "[5/5] 启动 systemd 服务..."
systemctl daemon-reload
systemctl enable --now chmlfrp-lite

if ! command -v frpc >/dev/null 2>&1 && [[ ! -f "${INSTALL_DIR}/frpc" ]]; then
  echo ""
  echo "[提示] 尚未检测到 frpc，请下载 ChmlFrp 官方 Linux frpc 放入 ${INSTALL_DIR}/frpc 并执行 chmod +x ${INSTALL_DIR}/frpc"
fi

IP_HINT="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo ""
echo "安装完成！管理面板地址: http://${IP_HINT:-<Debian-IP>}:9090"
echo "查看运行日志: journalctl -u chmlfrp-lite -f"
