#!/usr/bin/env bash
# Applies the plans the plan job stored, in the order it planned them, and
# only if every SHA-256 matches. Any mismatch or an old plan stops the run
# before anything is applied.
#
# Needs: STATE_BUCKET, KMS_KEY_ARN, MANIFEST_KEY, MANIFEST_SHA256,
# PLAN_CREATED_AT, MAX_PLAN_AGE_SECONDS, RUNNER_TEMP.
set -euo pipefail

age=$(( $(date -u +%s) - PLAN_CREATED_AT ))
if [ "$age" -gt "$MAX_PLAN_AGE_SECONDS" ]; then
  echo "::error::The plans are ${age}s old. Re-run the workflow for fresh plans and approval."
  exit 1
fi

manifest="$RUNNER_TEMP/manifest"
aws s3 cp "s3://${STATE_BUCKET}/${MANIFEST_KEY}" "$manifest" --only-show-errors
echo "${MANIFEST_SHA256}  ${manifest}" | sha256sum -c --strict -

# Fetch and verify every plan first, so a bad one stops the run before any
# stack changes.
while read -r stack key plan_sha build_key build_sha; do
  if ! [[ "$stack" =~ ^infra/[a-z-]+$ ]]; then
    echo "::error::Unexpected stack in manifest: ${stack}"
    exit 1
  fi
  terraform -chdir="$stack" init -no-color -lockfile=readonly \
    -backend-config="bucket=${STATE_BUCKET}" \
    -backend-config="kms_key_id=${KMS_KEY_ARN}" < /dev/null > /dev/null
  aws s3 cp "s3://${STATE_BUCKET}/${key}" "$stack/tfplan" --only-show-errors < /dev/null
  echo "${plan_sha}  ${stack}/tfplan" | sha256sum -c --strict -

  # Build outputs the plan was made from (Lambda zips), verified before use.
  # The plan itself also pins each zip's hash (source_code_hash).
  if [ "${build_key:--}" != "-" ]; then
    archive="$RUNNER_TEMP/${stack##*/}.build.tgz"
    aws s3 cp "s3://${STATE_BUCKET}/${build_key}" "$archive" --only-show-errors < /dev/null
    echo "${build_sha}  ${archive}" | sha256sum -c --strict -
    # Only a .build/ directory may come out of the archive: no other top-level
    # path, no absolute path, no ".." segment.
    members=$(tar -tzf "$archive")
    if grep -qvE '^\.build(/|$)' <<<"$members" || grep -qE '(^/|(^|/)\.\.(/|$))' <<<"$members"; then
      echo "::error::Unexpected path in the build archive for ${stack}"
      exit 1
    fi
    tar -C "$stack" -xzf "$archive"
  fi
done < "$manifest"

while read -r stack _; do
  echo "::group::apply ${stack}"
  set +e
  terraform -chdir="$stack" apply -no-color -lock-timeout=5m tfplan < /dev/null > "$RUNNER_TEMP/apply.log" 2>&1
  code=$?
  set -e
  grep -A3 -E '^(Apply complete|Error|│ Error)' "$RUNNER_TEMP/apply.log" || true
  echo "::endgroup::"
  if [ "$code" -ne 0 ]; then
    echo "::error::terraform apply failed for ${stack}. Later stacks were not applied."
    exit "$code"
  fi
done < "$manifest"
