#!/usr/bin/env bash
# Plans every stack in $STACKS, in order, scans each plan with Checkov and
# writes one sanitized summary. The raw plans never reach the log.
#
# usage: plan-stacks.sh pr|main <title> <commit-sha>
#
#   pr    Preview only: no state lock, nothing stored.
#   main  Takes the lock, and stores each changed plan plus a manifest of their
#         SHA-256 sums in the state bucket for the apply job.
#
# Needs: STACKS, STATE_BUCKET, KMS_KEY_ARN, RUNNER_TEMP, GITHUB_OUTPUT,
# GITHUB_STEP_SUMMARY; main mode also GITHUB_RUN_ID and GITHUB_RUN_ATTEMPT.
set -euo pipefail

mode="$1"
title="$2"
sha="$3"

case "$mode" in
  pr | main) ;;
  *) echo "::error::mode must be pr or main" >&2; exit 2 ;;
esac

# The domain is kept out of the repo. Mask it in the log and strip it from
# the summary, in case a resource address or check ever contains it.
domain=""
if [ -n "${TF_VAR_hosted_zone_id:-}" ]; then
  domain=$(aws route53 get-hosted-zone --id "$TF_VAR_hosted_zone_id" \
    --query 'HostedZone.Name' --output text)
  domain="${domain%.}"
  echo "::add-mask::${domain}"
fi

bash scripts/install-checkov.sh > /dev/null
checkov="$RUNNER_TEMP/checkov/bin/checkov"

work="$RUNNER_TEMP/plans"
mkdir -p "$work"
: > "$work/manifest"
failed_scan=0
changed=0

{
  echo "<!-- taskapp-plan -->"
  echo "## Terraform plans: ${title}"
  echo
} > summary.md

for stack in $STACKS; do
  name="${stack##*/}"

  # PAUSED_STACKS (repo variable) lists stacks torn down on purpose to save
  # money. They are not planned: a plan would recreate them, and the stacks
  # after them can't look up what they provide. Teardown ignores this list.
  if [ "${PLAN_DESTROY:-false}" != true ]; then
    case " ${PAUSED_STACKS:-} " in
      *" ${stack} "*)
        echo "paused: ${stack} (not planned)"
        printf '### %s\n\nPaused: torn down on purpose, not planned.\n\n' "$stack" >> summary.md
        continue
        ;;
    esac
  fi

  echo "::group::${stack}"

  # A stack that packages code with dependencies builds it into .build/
  # first (infra/data/build.sh); .build/ then travels with the plan.
  if [ -f "$stack/build.sh" ]; then
    bash "$stack/build.sh"
  fi

  terraform -chdir="$stack" init -no-color -lockfile=readonly \
    -backend-config="bucket=${STATE_BUCKET}" \
    -backend-config="kms_key_id=${KMS_KEY_ARN}" > /dev/null

  # Exit code 2 means "changes present" with -detailed-exitcode.
  if [ "$mode" = pr ]; then lock="-lock=false"; else lock="-lock-timeout=5m"; fi
  # PLAN_DESTROY=true (teardown.yml) plans removal of the listed stacks.
  destroy=()
  [ "${PLAN_DESTROY:-false}" = true ] && destroy=(-destroy)
  set +e
  terraform -chdir="$stack" plan -no-color "$lock" "${destroy[@]}" -detailed-exitcode \
    -out=tfplan > "$work/${name}.log" 2>&1
  code=$?
  set -e
  if [ "$code" -ne 0 ] && [ "$code" -ne 2 ]; then
    echo "::error::terraform plan failed for ${stack}"
    grep -A3 -E '^(Error|│ Error)' "$work/${name}.log" | head -n 20
    exit "$code"
  fi
  grep -E '^(Plan:|No changes)' "$work/${name}.log" || true

  terraform -chdir="$stack" show -json tfplan > "$work/${name}.json"

  set +e
  "$checkov" -f "$work/${name}.json" --framework terraform_plan \
    --repo-root-for-plan-enrichment "$stack" \
    --quiet --compact -o json > "$work/${name}.checkov.json" 2> "$work/${name}.checkov.err"
  scan=$?
  set -e
  [ "$scan" -ne 0 ] && failed_scan=1

  bash scripts/plan-summary.sh "$work/${name}.json" "$work/${name}.checkov.json" \
    "$stack" "$sha" | grep -v '^<!-- taskapp-plan -->$' >> summary.md
  echo >> summary.md

  if [ "$mode" = main ] && [ "$code" -eq 2 ]; then
    changed=1
    plan_sha=$(sha256sum "$stack/tfplan" | cut -d' ' -f1)
    key="plans/${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}/${name}.tfplan"
    aws s3 cp "$stack/tfplan" "s3://${STATE_BUCKET}/${key}" --only-show-errors
    # Files the plan was built from but git doesn't hold (Lambda zips made by
    # archive_file) travel with the plan, pinned by their own SHA-256.
    build_key="-"
    build_sha="-"
    if [ -d "$stack/.build" ]; then
      tar -C "$stack" -czf "$work/${name}.build.tgz" .build
      build_sha=$(sha256sum "$work/${name}.build.tgz" | cut -d' ' -f1)
      build_key="plans/${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}/${name}.build.tgz"
      aws s3 cp "$work/${name}.build.tgz" "s3://${STATE_BUCKET}/${build_key}" --only-show-errors
    fi
    echo "${stack} ${key} ${plan_sha} ${build_key} ${build_sha}" >> "$work/manifest"
  fi
  echo "::endgroup::"
done

if [ -n "$domain" ]; then
  # Literal match: escape the dots for sed.
  sed -i "s/${domain//./\\.}/<domain>/g" summary.md
fi
cat summary.md >> "$GITHUB_STEP_SUMMARY"

if [ "$failed_scan" -ne 0 ]; then
  echo "::error::Checkov found failed checks in a plan. Nothing will be applied."
  exit 1
fi

if [ "$mode" = main ]; then
  if [ "$changed" -eq 1 ]; then
    # The apply job trusts this manifest only if its SHA-256 matches the value
    # passed between jobs, and each plan only if it matches the manifest.
    manifest_key="plans/${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}/manifest"
    aws s3 cp "$work/manifest" "s3://${STATE_BUCKET}/${manifest_key}" --only-show-errors
    {
      echo "has_changes=true"
      echo "manifest_key=${manifest_key}"
      echo "manifest_sha256=$(sha256sum "$work/manifest" | cut -d' ' -f1)"
      echo "plan_created_at=$(date -u +%s)"
    } >> "$GITHUB_OUTPUT"
    {
      echo
      echo "**Plans to apply, in this order:**"
      echo
      echo "| Stack | Plan SHA-256 |"
      echo "| --- | --- |"
      awk '{ printf "| %s | `%s` |\n", $1, $3 }' "$work/manifest"
      echo
      echo "Approve the **production** deployment to apply exactly these plans."
    } >> "$GITHUB_STEP_SUMMARY"
  else
    echo "has_changes=false" >> "$GITHUB_OUTPUT"
  fi
fi
