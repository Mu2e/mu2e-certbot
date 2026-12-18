#!/usr/bin/env bash
# Development setup: venv in ./venv, install the package editable with test deps, run the tests.
# The gateways do not need this; they get the package from tools/mu2e-certbot-deploy.
#   ./bootstrap.sh            create/update venv and run pytest
#   ./bootstrap.sh --no-test  create/update venv only
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
"$PY" -c 'import sys; assert sys.version_info >= (3, 9), "needs Python >= 3.9"'
[ -d venv ] || "$PY" -m venv venv
venv/bin/python -m pip install -q --upgrade pip
venv/bin/python -m pip install -q -e '.[dev]'
[ "${1:-}" = "--no-test" ] || venv/bin/python -m pytest -q
