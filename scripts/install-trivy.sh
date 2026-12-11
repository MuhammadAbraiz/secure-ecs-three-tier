#!/usr/bin/env bash
# Installs a pinned Trivy release after checking its SHA-256 against the value
# in this file. Not through trivy-action: in March 2026 attackers force-pushed
# 76 of 77 of its tags to a credential stealer (GHSA-69fq-xp46-6x23).
# v0.77.0 is a GitHub immutable release; the hashes below match its
# trivy_0.77.0_checksums.txt.
set -euo pipefail

VERSION=0.77.0
case "$(uname -m)" in
  x86_64)  ASSET="trivy_${VERSION}_Linux-64bit.tar.gz";  SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;;
  aarch64) ASSET="trivy_${VERSION}_Linux-ARM64.tar.gz";  SHA256=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

dir="${RUNNER_TEMP:-/tmp}/trivy"
mkdir -p "$dir"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  -o "$dir/$ASSET" "https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/${ASSET}"
echo "${SHA256}  $dir/$ASSET" | sha256sum --check --strict -
tar -xzf "$dir/$ASSET" -C "$dir" trivy
"$dir/trivy" --version
echo "$dir" >> "${GITHUB_PATH:-/dev/null}"
