#!/bin/bash
set -euo pipefail
[[ -f /run/qa-named-live && $(cat /proc/1/comm) == systemd && ! -e /home ]]
export PYTHONPATH=/qa
if [[ ${0##*/} == mole-live-validator ]]; then
    exec /usr/bin/python3 -B /qa/tests/acceptance/live_named.py validator
fi
exec /usr/bin/python3 -B -m mole_pkg.cli "$@"
