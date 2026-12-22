#!/usr/bin/env bash
# Installs a built package in a clean container of its own distribution family,
# runs its binary, then removes it. The package must match the Docker host's
# architecture.
#
#   packaging/test-install.sh dist/iam-analyzer_2026.12.1_amd64.deb
set -euo pipefail

package="$1"
dir="$(cd "$(dirname "$package")" && pwd)"
name="$(basename "$package")"

case "$name" in
iam-analyzer-proxy[-_]*) binary=iam-analyzer-proxy ;;
iam-analyzer[-_]*) binary=iam-analyzer ;;
*)
  echo "unexpected package: $name" >&2
  exit 1
  ;;
esac

case "$name" in
*.rpm)
  image=almalinux:9
  # The signature is checked separately with rpmkeys; a dry-run RPM has none.
  install="dnf install -y -q --nogpgcheck /pkg/$name"
  remove="dnf remove -y -q $binary"
  ;;
*.deb)
  image=debian:13
  install="apt-get update -qq && apt-get install -y -qq /pkg/$name"
  remove="apt-get remove -y -qq $binary"
  ;;
*)
  echo "unsupported package: $name" >&2
  exit 1
  ;;
esac

docker run --rm --volume "$dir:/pkg:ro" --env DEBIAN_FRONTEND=noninteractive "$image" sh -euc "
  $install
  $binary --version
  $remove
  test ! -e /usr/bin/$binary
"
