#!/usr/bin/env bash
# Start AWS Emulator, run the proxy's emulator tests and the conformance
# crate's live tests against it, and stop it again. Needs the `aws-emulator` command on PATH (Linux package or
# a container that provides it; see the AWS Emulator User Guide).
#
# The emulator keeps authentication on: the proxy signs each forwarded
# request with the keys the emulator writes at startup. It listens on
# 127.0.0.1 only.
set -euo pipefail

PORT="${AWS_EMULATOR_PORT:-9297}"
ENDPOINT="https://127.0.0.1:${PORT}"
CA_BUNDLE="${HOME}/.aws/emulator/${PORT}/ca.pem"
CREDENTIALS="${HOME}/.aws/emulator/${PORT}/emulator_credentials"
LOG="$(mktemp)"

aws-emulator --port "${PORT}" --telemetry off >"${LOG}" 2>&1 &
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
  AWS_EMULATOR_CREDENTIALS_FILE="${CREDENTIALS}" \
  cargo test -p iam-analyzer-proxy --test emulator_tests -- --ignored "$@"

# The live conformance tool, pointed at the emulator with the SDK's own settings.
AWS_ENDPOINT_URL="${ENDPOINT}" SSL_CERT_FILE="${CA_BUNDLE}" \
  AWS_SHARED_CREDENTIALS_FILE="${CREDENTIALS}" AWS_EC2_METADATA_DISABLED=true \
  cargo test -p iam-analyzer-conformance --test live_tests -- --ignored
