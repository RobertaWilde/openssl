#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"
PYTHON="${PYTHON:-python3}"

echo "[1/5] Python syntax check"
"${PYTHON}" -m py_compile esr.py test_esr.py

echo "[2/5] Automated correctness, resume, concurrency and ten-run tests"
"${PYTHON}" test_esr.py

WORK_DIR="$(mktemp -d /tmp/esr-accept-XXXXXX)"
cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

KEY_HEX="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

echo "[3/5] CLI init, rebuild, verify and compare"
"${PYTHON}" esr.py init \
  --dir "${WORK_DIR}/src" \
  --blocks 1024 \
  --payload-size 4096 \
  --seed 82212 \
  --key-id 1 \
  --key-hex "${KEY_HEX}" \
  --force
"${PYTHON}" esr.py rebuild \
  --source "${WORK_DIR}/src" \
  --dest "${WORK_DIR}/dst" \
  --workers 8 \
  --checkpoint-every 32
"${PYTHON}" esr.py verify --dir "${WORK_DIR}/dst"
"${PYTHON}" esr.py compare \
  --source "${WORK_DIR}/src" \
  --dest "${WORK_DIR}/dst"

echo "[4/5] Real SIGKILL interruption and resume"
"${PYTHON}" esr.py init \
  --dir "${WORK_DIR}/crash-src" \
  --blocks 512 \
  --payload-size 4096 \
  --seed 82213 \
  --key-id 1 \
  --key-hex "${KEY_HEX}" \
  --force

set +e
"${PYTHON}" esr.py rebuild \
  --source "${WORK_DIR}/crash-src" \
  --dest "${WORK_DIR}/crash-dst" \
  --workers 1 \
  --checkpoint-every 16 \
  --kill-after-blocks 123 \
  --force \
  >"${WORK_DIR}/kill.out" 2>"${WORK_DIR}/kill.err"
kill_rc=$?
set -e
if [[ "${kill_rc}" -ne 137 ]]; then
  echo "expected SIGKILL exit 137, got ${kill_rc}" >&2
  cat "${WORK_DIR}/kill.out" "${WORK_DIR}/kill.err" >&2 || true
  exit 1
fi
"${PYTHON}" esr.py rebuild \
  --source "${WORK_DIR}/crash-src" \
  --dest "${WORK_DIR}/crash-dst" \
  --workers 4 \
  --checkpoint-every 16
"${PYTHON}" esr.py compare \
  --source "${WORK_DIR}/crash-src" \
  --dest "${WORK_DIR}/crash-dst"

echo "[5/5] Ten consecutive CLI rebuilds and throughput threshold"
for iteration in $(seq 1 10); do
  dest="${WORK_DIR}/ten-${iteration}"
  workers=$((1 + (iteration % 8)))
  "${PYTHON}" esr.py rebuild \
    --source "${WORK_DIR}/src" \
    --dest "${dest}" \
    --workers "${workers}" \
    --checkpoint-every 16 \
    --force >/dev/null
  "${PYTHON}" esr.py compare \
    --source "${WORK_DIR}/src" \
    --dest "${dest}" >/dev/null
done
"${PYTHON}" esr.py bench

echo "ACCEPTANCE_OK"
