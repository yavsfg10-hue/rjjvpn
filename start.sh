#!/usr/bin/env bash
# Ubuntu launcher: no sudo, firewall, DNS, or server changes on the local machine.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
command -v python3 >/dev/null || { echo 'Нужен Python 3.10+.' >&2; exit 1; }
if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv || { echo 'Установите python3-venv и повторите.' >&2; exit 1; }
fi
.venv/bin/python -m pip install -r requirements.txt
if [ "$#" -eq 0 ]; then
    set -- --experimental-install
fi
exec .venv/bin/python cascade.py "$@"
