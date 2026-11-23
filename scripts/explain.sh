#!/usr/bin/env bash
# Why a case or a file came out the way it did.
#
#   cd <case folder> && ~/malware-scanner/scripts/explain.sh
#   ./scripts/explain.sh bin/dontstarve_steam.exe
#   ./scripts/explain.sh ~/static-triage-results 'bin/steam*.dll'
#
# With no file it says what drove the verdict. With a file it lists every
# capa rule and its score, which rules combined to raise the file, any
# YARA or ClamAV hit, the signature, and the strings worth a look.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="$ROOT/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  PYTHON="python3"
fi

PYTHONPATH="$ROOT/src" exec "$PYTHON" -m static_triage.explain "$@"
