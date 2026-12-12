#!/usr/bin/env bash
# Builds the migration function's package in .build/ before the plan
# (scripts/plan-stacks.sh runs this). The plan job carries .build/ to the
# apply job, pinned by SHA-256, so apply uploads exactly what was planned.
#
#   - the driver, every package matching a SHA-256 in requirements.txt
#   - the handler and the SQL files from app/api/sql (one source of truth)
#   - AWS's RDS certificate bundle, pinned by SHA-256 like the API image's
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
fn="$here/functions/db_migrate"
pkg="$here/.build/db_migrate"

RDS_CA_URL=https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
RDS_CA_SHA256=90a6f1a7978a1b1b096dca6c57511ca48d3b8cf052f8e704baf358f34ea2f21b

rm -rf "$here/.build"
mkdir -p "$pkg/sql"

python3 -m pip install --quiet --disable-pip-version-check --no-deps --no-compile \
  --require-hashes --only-binary=:all: \
  --platform manylinux2014_aarch64 --python-version 3.13 --implementation cp \
  --target "$pkg" -r "$fn/requirements.txt"

cp "$fn/handler.py" "$pkg/"
cp "$here/../../app/api/sql/"*.sql "$pkg/sql/"

curl --fail --silent --show-error --proto '=https' --tlsv1.2 \
  -o "$pkg/rds-global-bundle.pem" "$RDS_CA_URL"
echo "${RDS_CA_SHA256}  $pkg/rds-global-bundle.pem" | sha256sum --check --quiet
