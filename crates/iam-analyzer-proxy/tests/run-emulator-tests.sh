#!/usr/bin/env bash
# Start AWS Emulator, run the proxy's emulator test suite against it, and
# stop it again. Needs the `aws-emulator` command on PATH (Linux package or
# a container that provides it; see the AWS Emulator User Guide).
#
# The emulator runs with authentication off because the proxy forwards the
# client's own signature, which the emulator's per-run keys did not make.
# It listens on 127.0.0.1 only.
set -euo pipefail

PORT="${AWS_EMULATOR_PORT:-9297}"
ENDPOINT="https://127.0.0.1:${PORT}"
CA_BUNDLE="${HOME}/.aws/emulator/${PORT}/ca.pem"
LOG="$(mktemp)"

aws-emulator --port "${PORT}" --telemetry off --auth off >"${LOG}" 2>&1 &
EMULATOR_PID=$!
trap 'kill "${EMULATOR_PID}" 2>/dev/null || true; rm -f "${LOG}"' EXIT

for _ in $(seq 1 60); do
  if [ -f "${CA_BUNDLE}" ] &&
    curl --silent --fail --noproxy '*' --cacert "${CA_BUNDLE}" \
      --output /dev/null "${ENDPOINT}/__admin/health"; then
    READY=1
    break
  fi
  if ! kill -0 "${EMULATOR_PID}" 2>/dev/null; then
    break
  fi
  sleep 0.5
done
if [ -z "${READY:-}" ]; then
  echo "AWS Emulator did not become healthy on ${ENDPOINT}:" >&2
  cat "${LOG}" >&2
  exit 1
fi

AWS_EMULATOR_ENDPOINT="${ENDPOINT}" AWS_EMULATOR_CA_BUNDLE="${CA_BUNDLE}" \
  cargo test -p iam-analyzer-proxy --test emulator_tests -- --ignored "$@"
