#!/usr/bin/env bash
# P4 isolated docker runner for Linux/macOS host (owner: D / P4)
# Usage:
#   ./deploy/p4-net/run_docker.sh "https://example.com/a"
#   ./deploy/p4-net/run_docker.sh "/samples/qr.png" "/path/to/local/samples"
#   PROXY="http://host.docker.internal:7890" ./deploy/p4-net/run_docker.sh "/samples/qr.png" "/path/to/samples"
set -euo pipefail

TARGET="${1:?Usage: run_docker.sh <URL or container image path like /samples/qr.png> [host_sample_dir]}"
SAMPLE_DIR="${2:-}"
PROXY_URL="${PROXY:-}"
BUDGET="${BUDGET:-20.0}"
IMAGE_NAME="${IMAGE_NAME:-qrguard-p4}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

echo "[1/2] Building isolated image ${IMAGE_NAME} ..."
docker build -f "${SCRIPT_DIR}/Dockerfile" -t "${IMAGE_NAME}" "${REPO_ROOT}"

echo "[2/2] Running target inside isolated container ..."
RUN_ARGS=(
  run --rm
  --cap-drop=ALL
  --security-opt=no-new-privileges
  --read-only
  --tmpfs /tmp:rw,noexec,nosuid,size=16m
  --pids-limit 64
  --memory 256m
  --cpus 1.0
  --add-host host.docker.internal:host-gateway
)

if [[ -n "${SAMPLE_DIR}" ]]; then
  SAMPLE_DIR="$(cd "${SAMPLE_DIR}" && pwd)"
  RUN_ARGS+=(-v "${SAMPLE_DIR}:/samples:ro")
fi
if [[ -n "${PROXY_URL}" ]]; then
  RUN_ARGS+=(-e "QRGUARD_PROXY=${PROXY_URL}")
fi

RUN_ARGS+=("${IMAGE_NAME}" "${TARGET}" --budget "${BUDGET}")
exec docker "${RUN_ARGS[@]}"
