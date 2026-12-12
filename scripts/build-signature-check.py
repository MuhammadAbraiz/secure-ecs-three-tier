"""Builds the signature check's Lambda package for the bootstrap.

Installs the hash-pinned arm64 wheels for Lambda's Python 3.13 into
bootstrap/.build/signature_check and copies the handler and the pinned AWS
Signer root next to them. Runs on any OS: pip downloads Linux wheels only,
nothing is compiled.

Usage: python scripts/build-signature-check.py
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "bootstrap" / "functions" / "signature_check"
OUT = ROOT / "bootstrap" / ".build" / "signature_check"
FIXED_TIME = 315532800  # 1980-01-01, so the zip doesn't change between builds


def main() -> None:
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    subprocess.run(
        [
            sys.executable, "-m", "pip", "install", "--quiet",
            "--target", str(OUT),
            "--platform", "manylinux_2_28_aarch64",
            "--platform", "manylinux2014_aarch64",
            "--implementation", "cp",
            "--python-version", "3.13",
            "--only-binary=:all:",
            "--require-hashes", "--no-deps", "--no-compile",
            "-r", str(SOURCE / "requirements.txt"),
        ],
        check=True,
    )
    for name in ("handler.py", "aws-signer-notation-root.pem"):
        shutil.copy2(SOURCE / name, OUT / name)
    for path in OUT.rglob("*"):
        if path.name == "__pycache__":
            shutil.rmtree(path, ignore_errors=True)
    for path in sorted(OUT.rglob("*"), reverse=True):
        os.utime(path, (FIXED_TIME, FIXED_TIME))
    print(f"built {OUT}")


if __name__ == "__main__":
    main()
