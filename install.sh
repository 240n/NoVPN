#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
# This read-only probe also works before Python and other dependencies exist.
# Disabled services and old installations count. Uninstall keeps novpn.conf.
if [[ $# == 1 && $1 == --state ]]; then
    for file in /etc/systemd/system/novpn-{route,dns,mark@,steam@}.service \
                /etc/systemd/user/novpn-anchor.service \
                /usr/local/bin/{novpn,novpn-desktop,viavpn,novpn-manager} \
                /usr/local/lib/novpn/novpn-{route,bpf,core,diagnose,net-watch,first,steam-watch,steam-rs,dns-rules,steam-shell} \
                /etc/NetworkManager/dispatcher.d/50-novpn; do
        if [[ -f $file ]]; then
            echo installed
            exit 0
        fi
    done
    if [[ -f /etc/novpn.conf ]]; then echo config; else echo fresh; fi
    exit 0
fi

exec python3 -I "$(dirname "$(readlink -f "$0")")/install.py" "$@"
