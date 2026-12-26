#!/usr/bin/env bash
# Remove novpn:  sudo ./uninstall.sh
# Patched .desktop entries are user files; undo them first as the user:
#   novpn-desktop list
#   novpn-desktop remove <name>

set -uo pipefail

[[ $EUID -eq 0 ]] || { echo "Run with sudo: sudo ./uninstall.sh" >&2; exit 1; }

exec 9>/run/novpn-install.lock || exit 1
flock -n 9 || { echo "Уже выполняется установка или настройка NoVPN." >&2; exit 1; }

echo ":: stopping units"
for link in /etc/systemd/system/user@*.service.wants/novpn-{traffic,torrent}@*.socket; do
    [[ -e $link || -L $link ]] || continue
    systemctl disable --now "${link##*/}"
done
systemctl stop 'novpn-traffic@*.service' 'novpn-torrent@*.service' 2>/dev/null
systemctl disable --now novpn-network.service novpn-resume.service 2>/dev/null
if [[ -f /etc/systemd/system/novpn-maintain.timer ]]; then
    systemctl disable --now novpn-maintain.timer 2>/dev/null
fi
systemctl stop novpn-maintain.service novpn-domains.service 2>/dev/null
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

for unit in novpn-route.service novpn-dns.service; do
    if systemctl is-active --quiet "$unit"; then
        echo "Не удалось остановить $unit. Системные файлы оставлены на месте." >&2
        exit 1
    fi
done
echo ":: removing files"
rm -f /usr/local/lib/novpn/{rules.py,VERSION} /usr/local/bin/novpn-manager \
    /usr/local/lib/novpn/{gh,GitHub-CLI-LICENSE.txt} \
    /usr/local/share/applications/novpn-manager.desktop /usr/local/share/icons/hicolor/scalable/apps/novpn-manager.svg
rm -f /etc/systemd/system/novpn-torrent@.{service,socket} /usr/local/lib/novpn/torrent.py
rm -f /etc/systemd/system/novpn-traffic@.{service,socket} /usr/local/lib/novpn/traffic.py /usr/local/lib/novpn/game_state.py
rm -f /etc/systemd/system/novpn-{network.service,domains.service,maintain.timer,maintain.service,resume.service} \
      /usr/local/lib/novpn/novpn-net-watch /run/novpn/{network-event,domains.next} \
      /etc/systemd/user/novpn-systemdns.slice /usr/local/lib/novpn/network.py \
      /run/novpn/{network.lock,domains.json,dns.conf,iface,policy.json,nft.created} /run/novpn/mark-*
rm -f /usr/local/lib/novpn/novpn-dns-rules \
    /usr/local/lib/novpn/novpn-steam-shell \
    /usr/local/lib/novpn/steam-bridge \
    /etc/systemd/system/novpn-dns.service \
    /usr/local/lib/novpn/novpn-route \
    /usr/local/lib/novpn/novpn-bpf \
    /usr/local/lib/novpn/novpn-steam-watch \
    /usr/local/lib/novpn/novpn-core \
    /usr/local/lib/novpn/novpn-first \
    /usr/local/lib/novpn/novpn-steam-rs \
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

echo "Готово. Сохранены /etc/novpn.conf, /etc/novpn-dns.conf и резервные копии."
