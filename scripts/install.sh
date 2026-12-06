#!/usr/bin/env bash
set -euo pipefail

BINARY_SRC="${BINARY_SRC:-./bin/meshcore-agent}"
UNIT_SRC="${UNIT_SRC:-./deployments/systemd/meshcore-agent.service}"
INSTALL_BIN="/usr/local/bin/meshcore-agent"
INSTALL_UNIT="/etc/systemd/system/meshcore-agent.service"
MESHCORE_USER="meshcore"
MESHCORE_GROUP="meshcore"
CONFIG_DIR="/etc/meshcore"
CONFIG_FILE="${CONFIG_DIR}/agent.json"
STATE_DIR="/var/lib/meshcore"
KEYS_DIR="${STATE_DIR}/keys"
RUN_DIR="/run/meshcore"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "error: MeshCore agent installation is only supported on Linux" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run this installation script as root (e.g. sudo ./scripts/install.sh)" >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "error: systemd (systemctl) is required" >&2
  exit 1
fi

if [[ ! -d /sys/module/wireguard ]] && ! modprobe -n wireguard >/dev/null 2>&1; then
  echo "warning: kernel WireGuard module was not detected; ensure kernel WireGuard support is available" >&2
fi

if [[ ! -x "${BINARY_SRC}" ]]; then
  echo "error: binary not found or not executable at ${BINARY_SRC} (run 'make build' first)" >&2
  exit 1
fi

if [[ ! -f "${UNIT_SRC}" ]]; then
  echo "error: systemd unit template not found at ${UNIT_SRC}" >&2
  exit 1
fi

if ! getent group "${MESHCORE_GROUP}" >/dev/null 2>&1; then
  groupadd --system "${MESHCORE_GROUP}"
fi

if ! id -u "${MESHCORE_USER}" >/dev/null 2>&1; then
  useradd --system --gid "${MESHCORE_GROUP}" --home-dir "${STATE_DIR}" --shell /usr/sbin/nologin --comment "MeshCore Agent" "${MESHCORE_USER}"
fi

install -d -m 0750 -o root -g "${MESHCORE_GROUP}" "${CONFIG_DIR}"
install -d -m 0700 -o "${MESHCORE_USER}" -g "${MESHCORE_GROUP}" "${STATE_DIR}"
install -d -m 0700 -o "${MESHCORE_USER}" -g "${MESHCORE_GROUP}" "${KEYS_DIR}"
install -d -m 0750 -o "${MESHCORE_USER}" -g "${MESHCORE_GROUP}" "${RUN_DIR}"

install -m 0755 -o root -g root "${BINARY_SRC}" "${INSTALL_BIN}"
install -m 0644 -o root -g root "${UNIT_SRC}" "${INSTALL_UNIT}"

systemctl daemon-reload

if [[ -f "${CONFIG_FILE}" ]]; then
  chown root:"${MESHCORE_GROUP}" "${CONFIG_FILE}"
  chmod 0640 "${CONFIG_FILE}"
  echo "Validating existing configuration at ${CONFIG_FILE}..."
  "${INSTALL_BIN}" validate --config "${CONFIG_FILE}"
else
  echo "No configuration found at ${CONFIG_FILE}."
fi

echo ""
echo "MeshCore agent files installed successfully."
echo "Next steps:"
echo "  1. Generate local keys (if not already created):"
echo "     sudo -u ${MESHCORE_USER} ${INSTALL_BIN} keygen --out-dir ${KEYS_DIR}"
echo "  2. Create and validate ${CONFIG_FILE} (mode 0640, root:${MESHCORE_GROUP}):"
echo "     sudo ${INSTALL_BIN} validate --config ${CONFIG_FILE}"
echo "  3. Enable and start the service when ready:"
echo "     sudo systemctl enable --now meshcore-agent.service"

