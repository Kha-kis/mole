#!/bin/bash
set -euo pipefail
exec /usr/bin/python3 -B /qa/tests/acceptance/multi_instance.py "$@"
