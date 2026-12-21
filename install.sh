#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec python3 -I "$(dirname "$(readlink -f "$0")")/install.py" "$@"
