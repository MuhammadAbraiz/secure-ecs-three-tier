#!/usr/bin/env bash
# Installs Checkov into its own virtualenv. --require-hashes makes pip refuse
# any package whose SHA-256 is not in the lock file, so a re-published or
# tampered release fails the job instead of running.
set -euo pipefail
python3 -m venv "$RUNNER_TEMP/checkov"
"$RUNNER_TEMP/checkov/bin/pip" install --quiet --require-hashes --no-deps -r tools/checkov/requirements.txt
"$RUNNER_TEMP/checkov/bin/checkov" --version
