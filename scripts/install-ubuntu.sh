#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/chmlfrp-lite"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo $0)"
  exit 1
fi

if [[ ! -f "${REPO_ROOT}/target/release/chmlfrp-lite" ]]; then
  echo "Release binary not found; running build first..."
  bash "${REPO_ROOT}/scripts/build-ubuntu.sh"
fi

mkdir -p "${INSTALL_DIR}/data"
cp "${REPO_ROOT}/target/release/chmlfrp-lite" "${INSTALL_DIR}/chmlfrp-lite"
chmod +x "${INSTALL_DIR}/chmlfrp-lite"

if ! command -v frpc >/dev/null 2>&1 && [[ ! -f "${INSTALL_DIR}/frpc" ]]; then
  echo "[WARN] 'frpc' binary not found in PATH or ${INSTALL_DIR}/frpc."
  echo "       Please download ChmlFrp frpc for your architecture from https://panel.chmlfrp.net/"
  echo "       and place it at ${INSTALL_DIR}/frpc or /usr/local/bin/frpc."
fi

cp "${REPO_ROOT}/deploy/chmlfrp-lite.service" /etc/systemd/system/chmlfrp-lite.service
systemctl daemon-reload
systemctl enable --now chmlfrp-lite

echo "Installed and started chmlfrp-lite!"
echo "Web UI: http://<your-ubuntu-ip>:9090"
echo "Logs:   journalctl -u chmlfrp-lite -f"
