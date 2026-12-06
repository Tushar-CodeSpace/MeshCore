#!/usr/bin/env bash
set -euo pipefail

INSTALL_BIN="/usr/local/bin/meshcore-agent"
INSTALL_UNIT="/etc/systemd/system/meshcore-agent.service"
SERVICE_NAME="meshcore-agent.service"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "error: MeshCore uninstallation script is for Linux" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run this uninstallation script as root (e.g. sudo ./scripts/uninstall.sh)" >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    echo "Stopping ${SERVICE_NAME}..."
    systemctl stop "${SERVICE_NAME}"
  fi
  if systemctl is-enabled --quiet "${SERVICE_NAME}" 2>/dev/null; then
    echo "Disabling ${SERVICE_NAME}..."
    systemctl disable "${SERVICE_NAME}"
  fi
fi

if [[ -f "${INSTALL_UNIT}" ]]; then
  rm -f "${INSTALL_UNIT}"
  echo "Removed ${INSTALL_UNIT}"
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload
fi

if [[ -f "${INSTALL_BIN}" ]]; then
  rm -f "${INSTALL_BIN}"
  echo "Removed ${INSTALL_BIN}"
fi

echo ""
echo "MeshCore agent uninstalled."
echo "Preserved by default (remove manually only if no longer needed):"
echo "  - Configuration: /etc/meshcore"
echo "  - Keys & state:  /var/lib/meshcore"
echo "  - Network interfaces: no WireGuard interfaces were deleted"

