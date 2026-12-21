#!/usr/bin/env bash
# Remove novpn:  sudo ./uninstall.sh
# Patched .desktop entries are user files; undo them first as the user:
#   novpn-desktop list
#   novpn-desktop remove <name>

set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "Run with sudo: sudo ./uninstall.sh" >&2; exit 1; }

echo ":: stopping units"
for link in /etc/systemd/system/user@*.service.wants/novpn-mark@*.service; do
    [[ -e $link || -L $link ]] || continue
    unit=${link##*/}
    systemctl disable --now "$unit"
done
systemctl stop 'novpn-mark@*.service' 2>/dev/null
for link in /etc/systemd/system/user@*.service.wants/novpn-steam@*.service; do
    [[ -e $link || -L $link ]] || continue
    systemctl disable --now "${link##*/}"
done
systemctl stop 'novpn-steam@*.service' 2>/dev/null

# Stop the anchor in every running user manager.
for dir in /run/user/*; do
    uid=${dir##*/}
    [[ $uid =~ ^[0-9]+$ ]] || continue
    systemctl is-active --quiet "user@$uid.service" || continue
    user=$(id -nu "$uid" 2>/dev/null) || continue
    systemctl --user -M "$user@" stop novpn-anchor.service 2>/dev/null
done
systemctl --global disable novpn-anchor.service
systemctl disable --now novpn-dns.service
systemctl disable --now novpn-route.service

echo ":: removing files"
rm -f /usr/local/lib/novpn/novpn-dns-rules \
    /usr/local/lib/novpn/novpn-steam-shell \
    /usr/local/lib/novpn/steam-bridge \
    /etc/systemd/system/novpn-dns.service \
    /etc/novpn-dns.conf \
    /usr/local/lib/novpn/novpn-route \
    /usr/local/lib/novpn/novpn-bpf \
    /usr/local/lib/novpn/novpn-steam-watch \
    /etc/systemd/system/novpn-steam@.service \
    /usr/local/bin/novpn \
    /usr/local/bin/viavpn \
    /usr/local/bin/novpn-desktop \
    /etc/systemd/system/novpn-route.service \
    /etc/systemd/system/novpn-mark@.service \
    /etc/systemd/user/novpn.slice \
    /etc/systemd/user/novpn-anchor.service \
    /etc/NetworkManager/dispatcher.d/50-novpn
rmdir /usr/local/lib/novpn 2>/dev/null
rm -f /sys/fs/bpf/novpn-* /sys/fs/bpf/nvsteam/* 2>/dev/null
rmdir /sys/fs/bpf/nvsteam 2>/dev/null
rm -f /run/novpn/steam-* 2>/dev/null

systemctl daemon-reload
for dir in /run/user/*; do
    uid=${dir##*/}
    [[ $uid =~ ^[0-9]+$ ]] || continue
    systemctl is-active --quiet "user@$uid.service" || continue
    user=$(id -nu "$uid" 2>/dev/null) || continue
    systemctl --user -M "$user@" daemon-reload 2>/dev/null
done

echo "Done. /etc/novpn.conf was kept; delete it by hand if not needed."
