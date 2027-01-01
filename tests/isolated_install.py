"""Black-box installer tests in a disposable, offline Bubblewrap filesystem."""

import argparse
import os
import subprocess as sp
import tempfile
from pathlib import Path

SYSTEM = """#!/usr/bin/python3 -I
from pathlib import Path
import sys
args = [s for s in sys.argv[1:] if s not in ('--global','--user','--quiet','-M','demo@','other@','--now')]
action,*units=args
if Path('/run/read-only').exists() and action not in ('is-active','is-enabled'):
    Path('/run/unexpected-change').touch()
    sys.exit(71)
if action in ('daemon-reload', 'reset-failed'):
    sys.exit(0)
if action=="stop":
    units=[p.name for pattern in units for p in Path("/run").glob(pattern)]
if action=="is-active" and "*" in units[0]:
    sys.exit(0 if any(Path("/run").glob(units[0])) else 3)
for unit in units:
    path=Path('/run')/unit
    enabled=Path('/run')/(unit+'.enabled')
    if action=='is-active' and not path.exists(): sys.exit(3)
    if action=='is-enabled' and not enabled.exists(): sys.exit(1)
    if action in ('start','restart'):
        if Path('/run/fail').exists() and unit=='novpn-dns.service':
            Path('/run/fail').unlink()
            sys.exit(7)
        path.touch()
    if action=='enable': enabled.touch()
    if action=='disable': enabled.unlink(missing_ok=True)
    if action=='stop' or '--now' in sys.argv: path.unlink(missing_ok=True)
"""
IP = """#!/bin/sh
case "$*" in
    *"link show"*) echo '[{"ifname":"lab0","flags":["UP"],"operstate":"UP","link_type":"ether"}]' ;;
    *"main default"*) echo '[{"dev":"lab0","dst":"default","gateway":"192.0.2.1"}]' ;;
    *) echo '[]' ;;
esac
"""
USER = """#!/bin/sh
[ "$1" = -u ] && [ "$2" = demo ] && [ "$3" = -- ] || exit 3
shift 3
export HOME=/home/demo
exec "$@"
"""
# The synthetic login has no real user mapping. Only relay the mock
# systemctl calls and model the empty reviewed-app list. The persistent
# disk suite exercises the real setpriv, logins, sockets and refusal.
SESSION = """#!/usr/bin/python3 -I
import os,sys
uid=sys.argv[1].removeprefix('--reuid=')
assert uid in ('1000','1001')
assert sys.argv[2:7]==['--regid='+uid,'--clear-groups','/usr/bin/env','-i','PATH=/usr/bin:/bin']
args=sys.argv[7:]
if args==['LANG=C.UTF-8','/usr/local/bin/novpn','--apps','check-idle']:
    assert os.path.isfile('/usr/local/bin/novpn')
    sys.exit(0)
assert args[:4]==['XDG_RUNTIME_DIR=/run/user/'+uid,'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/'+uid+'/bus','/usr/bin/systemctl','--user']
os.execv(args[2],args[2:])
"""
CHECK = r"""
set -eu
[ ! -e /etc/novpn.conf ]
[ -z "$(ls /usr/local)" ]
[ "$(id -u)" = 0 ]
export HOME=/home/demo NOVPN_UID=1000
mkdir -p /home/demo /sys/class/net/lab0/device /sys/fs/cgroup /etc/systemd/system
touch /sys/fs/cgroup/cgroup.controllers /run/{user@1000,NetworkManager,systemd-resolved}.service
printf 'root:x:0:0:root:/root:/bin/bash\ndemo:x:1000:1000:demo:/home/demo:/bin/bash\n' >/etc/passwd
printf 'root:x:0:\ndemo:x:1000:\n' >/etc/group
bash /installer --check
[ ! -e /etc/novpn.conf ]
if flock /run/novpn-install.lock bash /installer --confirmed-state fresh > /run/blocked 2>&1; then exit 1; fi
grep -q 'Уже выполняется' /run/blocked
[ ! -e /etc/novpn.conf ]
bash /installer --confirmed-state fresh
grep -qx 'NOVPN_IFACE=lab0' /etc/novpn.conf
grep -qx 'NOVPN_AUTO_IFACE=1' /etc/novpn.conf
grep -qx 'NOVPN_DNS_TLS=0' /etc/novpn.conf
grep -qx 'NOVPN_ADAPTER_DNS_TLS=0' /etc/novpn.conf
grep -qx 'NOVPN_HAPP_DNS=0' /etc/novpn.conf
grep -Fxq 'NOVPN_HAPP_DIRECT_DNS=""' /etc/novpn.conf
/usr/local/lib/novpn/novpn-core --supports-happ-dns | grep -Fx happ-dot-v1
test -x /usr/local/bin/novpn-manager
for name in gh GitHub-CLI-LICENSE.txt support.installed; do
    test ! -e "/usr/local/lib/novpn/$name"
done
echo "PASS new installation requires no GitHub CLI"
test -x /usr/local/lib/novpn/novpn-core
test -f /usr/local/lib/novpn/integrity.json
/usr/local/lib/novpn/novpn-diagnose --version | grep -Fx "NoVPN Diagnostics $(cat /usr/local/lib/novpn/VERSION)"
/usr/local/bin/novpn --diagnose --help | grep -F 'novpn --diagnose'
# An overlong comment is still a valid literal config for the GUI parser.
# Require the new native parser to reject it before any unit is touched.
cp /etc/novpn.conf /tmp/original
python3 -I -c "print('\n#'+'x'*262144)" >>/etc/novpn.conf
sha256sum /etc/novpn.conf /usr/local/lib/novpn/novpn-core > /tmp/confirm
touch /run/read-only
if bash /installer --reinstall --confirmed-state installed >/tmp/preflight 2>&1; then exit 1; fi
grep -q -- '--check-config' /tmp/preflight
test ! -e /run/unexpected-change
test -e /run/novpn-network.service
test -e /run/novpn-dns.service
sha256sum -c /tmp/confirm
mv /run/read-only /tmp/checked
mv /tmp/original /etc/novpn.conf
echo 'PASS native config rejection before any service or payload changes'
for name in network.py traffic.py torrent.py game_state.py novpn-bpf; do
    test ! -e "/usr/local/lib/novpn/$name"
done
! grep -E '^Exec.*python' /etc/systemd/system/novpn-*.service
/usr/local/lib/novpn/novpn-core --version | grep -Fx "NoVPN Core $(cat /usr/local/lib/novpn/VERSION)"
test -e /etc/systemd/system/novpn-traffic@.socket
test -e /etc/systemd/system/novpn-torrent@.socket
test -e /etc/systemd/system/novpn-torrent@.service
test ! -e /usr/local/lib/novpn/torrent.py
test -e /run/novpn-torrent@1000.socket
test -x /home/demo/.local/bin/novpn-steam-shell
test ! -e /run/novpn-maintain.timer
test -e /run/novpn-network.service
test -e /run/novpn-network.service.enabled
test -x /usr/local/lib/novpn/novpn-net-watch
test -x /usr/local/bin/viavpn
head -1 /usr/local/bin/viavpn | grep -Fx '#!/usr/local/lib/novpn/novpn-first --via'
/usr/local/bin/viavpn --help 2>&1 | grep -F 'usage: viavpn'
grep -qx 'WatchdogSec=6s' /etc/systemd/system/novpn-network.service
grep -qx 'WatchdogSignal=SIGKILL' /etc/systemd/system/novpn-network.service
grep -qx 'Restart=always' /etc/systemd/system/novpn-network.service
test -e /etc/systemd/system/novpn-domains.service
/usr/local/lib/novpn/novpn-net-watch --version | grep -Fx "NoVPN Network $(cat /usr/local/lib/novpn/VERSION)"
test -e /run/novpn-traffic@1000.socket
test -e /run/novpn-mark@1000.service
test -e /run/novpn-steam@1000.service
/usr/local/bin/novpn-manager --version
/usr/local/lib/novpn/novpn-steam-rs --version | grep -F "NoVPN Steam $(cat /usr/local/lib/novpn/VERSION)"
mkdir -p /usr/local/share/applications
cat >/usr/local/share/applications/demo.desktop <<'ENTRY'
[Desktop Entry]
Type=Application
Name=Demo
Exec=/usr/bin/true
ENTRY
/usr/local/bin/novpn-desktop add demo --dns=system
grep -q 'Exec=/usr/local/bin/novpn --dns=system /usr/bin/true' /home/demo/.local/share/applications/demo.desktop
/usr/local/bin/novpn-desktop list | grep demo.desktop
/usr/local/bin/novpn-desktop remove demo
[ ! -e /home/demo/.local/share/applications/demo.desktop ]
echo 'NOVPN_STEAM_FIRST_SOCKET=0' >>/etc/novpn.conf
sed -i 's/^NOVPN_STEAM_VIA_VPN=.*/NOVPN_STEAM_VIA_VPN="42"/' /etc/novpn.conf
if bash /installer --confirmed-state fresh ; then exit 1; fi
touch /run/read-only
bash /installer --with-desktop </dev/null >/tmp/same 2>&1
grep -q 'Обновление не требуется' /tmp/same
test ! -e /run/unexpected-change
mv /run/read-only /tmp/checked-version
if bash /installer --reinstall </dev/null ; then exit 1; fi
echo 'PASS same installer exits before approval and service changes, explicit repair can be cancelled'
[ "$(ls /var/backups/novpn | wc -l)" = 1 ]
echo 'server=/lab.invalid/127.0.0.53' >> /etc/novpn-dns.conf
echo 'custom bridge' >/home/demo/.local/bin/novpn-steam-shell
mkdir -p /run/user/1001
echo 'other:x:1001:1001:other:/home/other:/bin/bash' >>/etc/passwd
touch /run/user@1001.service /run/novpn-mark@1001.service /run/novpn-steam@1001.service
bash /installer --confirmed-state installed --iface lab0
test -e /run/novpn-mark@1001.service
test -e /run/novpn-steam@1001.service
test ! -e /run/novpn-traffic@1001.socket
grep -qx 'custom bridge' /home/demo/.local/bin/novpn-steam-shell
grep -qx 'server=/lab.invalid/127.0.0.53' /etc/novpn-dns.conf
grep -qx 'NOVPN_AUTO_IFACE=0' /etc/novpn.conf
grep -qx 'NOVPN_STEAM_FIRST_SOCKET=0' /etc/novpn.conf
grep -qx 'NOVPN_STEAM_VIA_VPN="42"' /etc/novpn.conf
[ "$(ls /var/backups/novpn | wc -l)" = 2 ]
echo 'sentinel previous version' >/usr/local/lib/novpn/VERSION
echo 'sentinel local change' >>/usr/local/bin/novpn
touch /run/fail
if bash /installer --confirmed-state installed > /run/rollback 2>&1; then exit 1; fi
grep -q 'Возвращаю предыдущие' /run/rollback
grep -q '^sentinel previous version' /usr/local/lib/novpn/VERSION
grep -q '^sentinel local change' /usr/local/bin/novpn
test -e /run/novpn-dns.service
test -e /run/novpn-route.service
test -e /run/novpn-mark@1000.service
test -e /run/novpn-traffic@1000.socket
test -e /run/novpn-mark@1001.service
test -e /run/novpn-steam@1001.service
test ! -e /run/novpn-traffic@1001.socket
bash /installer --uninstall
[ ! -e /usr/local/lib/novpn/integrity.json ]
[ ! -e /usr/local/lib/novpn/novpn-diagnose ]
[ ! -e /usr/local/bin/novpn ]
[ ! -e /usr/local/bin/novpn-manager ]
[ ! -e /usr/local/lib/novpn/novpn-steam-rs ]
[ ! -e /usr/local/lib/novpn/novpn-first ]
[ ! -e /usr/local/lib/novpn/novpn-core ]
[ ! -e /usr/local/lib/novpn/traffic.py ]
[ ! -e /usr/local/lib/novpn/torrent.py ]
[ ! -e /etc/systemd/system/novpn-torrent@.socket ]
[ ! -e /etc/systemd/system/novpn-torrent@.service ]
[ ! -e /usr/local/lib/novpn/game_state.py ]
[ ! -e /usr/local/lib/novpn/rules.py ]
[ ! -e /etc/systemd/system/novpn-route.service ]
[ ! -e /etc/systemd/system/novpn-maintain.timer ]
[ ! -e /etc/systemd/system/novpn-network.service ]
[ ! -e /etc/systemd/system/novpn-domains.service ]
[ ! -e /usr/local/lib/novpn/novpn-net-watch ]
[ ! -e /run/novpn-network.service.enabled ]
[ ! -e /etc/systemd/user/novpn-systemdns.slice ]
[ -f /etc/novpn.conf ]
grep -qx 'NOVPN_STEAM_VIA_VPN="42"' /etc/novpn.conf
grep -qx 'server=/lab.invalid/127.0.0.53' /etc/novpn-dns.conf
echo 'PASS: fresh, locking, cancellation, multi-user update, rollback, CLI, uninstall'
"""


UPGRADE = (
    CHECK.split("bash /installer --check")[0]
    + r"""
bash /previous --confirmed-state fresh
grep -qx 'v2.0.0-rc.1' /usr/local/lib/novpn/VERSION
test ! -e /usr/local/lib/novpn/novpn-steam-rs
test ! -e /usr/local/lib/novpn/novpn-first
mkdir -p /home/demo/.local/share/novpn/steam /usr/local/share/applications
printf 'vpn\n' >/home/demo/.local/share/novpn/steam/570
printf 'server=/lab.invalid/127.0.0.53\n' >>/etc/novpn-dns.conf
cat >/usr/local/share/applications/steam.desktop <<'ENTRY'
[Desktop Entry]
Type=Application
Name=Steam
Exec=steam %U
Categories=Game;
ENTRY
cat >/usr/local/share/applications/qbit.desktop <<'ENTRY'
[Desktop Entry]
Type=Application
Name=qBittorrent
Exec=qbittorrent %U
MimeType=x-scheme-handler/magnet;
ENTRY
/usr/local/bin/novpn-desktop add steam
sha256sum /home/demo/.local/share/applications/steam.desktop /home/demo/.local/share/novpn/steam/570 /etc/novpn-dns.conf >/tmp/expected
cp /etc/novpn.conf /tmp/original.conf
{ cat /tmp/original.conf; printf 'NOVPN_DNS_TLS=0\nNOVPN_ADAPTER_DNS_TLS=0\nNOVPN_HAPP_DNS=0\nNOVPN_HAPP_DIRECT_DNS=""\n'; } >/tmp/expected.conf
sha256sum /usr/local/lib/novpn/novpn-steam-watch /usr/local/bin/novpn /usr/local/bin/novpn-manager >/tmp/old
touch /run/fail
if bash /installer --confirmed-state installed >/tmp/failed 2>&1; then exit 1; fi
grep -q 'Возвращаю предыдущие' /tmp/failed
sha256sum -c /tmp/old
sha256sum -c /tmp/expected
cmp /tmp/original.conf /etc/novpn.conf
test ! -e /usr/local/lib/novpn/novpn-steam-rs
test ! -e /usr/local/lib/novpn/novpn-first
test ! -e /usr/local/lib/novpn/torrent.py
test ! -e /etc/systemd/system/novpn-torrent@.socket
test ! -e /run/novpn-torrent@1000.socket
test -e /run/novpn-steam@1000.service
bash /installer --confirmed-state installed
sha256sum -c /tmp/expected
cmp /tmp/expected.conf /etc/novpn.conf
grep -Fqx "$TEST_VERSION" /usr/local/lib/novpn/VERSION
/usr/local/lib/novpn/novpn-first --version | grep -Fqx "NoVPN First $TEST_VERSION"
grep -Fq 'novpn-first" --steam' /usr/local/lib/novpn/novpn-steam-shell
test -x /usr/local/lib/novpn/novpn-core
for name in network.py traffic.py torrent.py game_state.py novpn-bpf; do
    test ! -e "/usr/local/lib/novpn/$name"
done
cmp /home/demo/.local/bin/novpn-steam-shell /usr/local/lib/novpn/steam-bridge
test -e /run/novpn-torrent@1000.socket
test -x /usr/local/lib/novpn/novpn-steam-rs
/usr/local/bin/novpn-desktop category torrents --mode=torrent | grep -q qbit.desktop
test ! -e /home/demo/.local/share/applications/qbit.desktop
echo "PASS v2.0 migration, rollback to original observer and service files, retained Steam shortcuts, rules and DNS"
"""
)


PATCH_UPGRADE = (
    CHECK.split("bash /installer --check")[0]
    + r"""
bash /previous21 --confirmed-state fresh
grep -qx 'v2.1.0-rc.2' /usr/local/lib/novpn/VERSION
test -e /run/novpn-maintain.timer
test -e /run/novpn-maintain.timer.enabled
sha256sum /etc/systemd/system/novpn-maintain.timer >/tmp/timer
mkdir -p /home/demo/.local/share/applications /home/demo/.local/share/novpn/steam
cat >/home/demo/.local/share/applications/qbit.desktop <<'ENTRY'
[Desktop Entry]
Type=Application
Name=qBittorrent
Exec=/usr/local/bin/novpn --torrent qbittorrent %U
X-Novpn=true
ENTRY
echo vpn >/home/demo/.local/share/novpn/steam/570
printf 'server=/lab.invalid/127.0.0.53\n' >>/etc/novpn-dns.conf
sha256sum /home/demo/.local/share/applications/qbit.desktop /home/demo/.local/share/novpn/steam/570 /etc/novpn-dns.conf >/tmp/content
cp /etc/novpn.conf /tmp/original.conf
{ cat /tmp/original.conf; printf 'NOVPN_DNS_TLS=0\nNOVPN_ADAPTER_DNS_TLS=0\nNOVPN_HAPP_DNS=0\nNOVPN_HAPP_DIRECT_DNS=""\n'; } >/tmp/expected.conf
sha256sum /usr/local/lib/novpn/novpn-steam-rs /usr/local/bin/novpn-manager /usr/local/bin/viavpn >/tmp/old
touch /run/fail
if bash /installer --confirmed-state installed >/tmp/failed 2>&1; then exit 1; fi
grep -q 'Возвращаю предыдущие' /tmp/failed
sha256sum -c /tmp/content
cmp /tmp/original.conf /etc/novpn.conf
sha256sum -c /tmp/old
sha256sum -c /tmp/timer
test -e /run/novpn-maintain.timer
test -e /run/novpn-maintain.timer.enabled
test ! -e /run/novpn-network.service
test ! -e /run/novpn-network.service.enabled
test ! -e /usr/local/lib/novpn/novpn-net-watch
test ! -e /usr/local/lib/novpn/novpn-first
grep -qx 'v2.1.0-rc.2' /usr/local/lib/novpn/VERSION
bash /installer --confirmed-state installed
sha256sum -c /tmp/content
cmp /tmp/expected.conf /etc/novpn.conf
test ! -e /etc/systemd/system/novpn-maintain.timer
test ! -e /run/novpn-maintain.timer
test ! -e /run/novpn-maintain.timer.enabled
test -e /run/novpn-network.service
test -e /run/novpn-network.service.enabled
/usr/local/lib/novpn/novpn-net-watch --version | grep -Fqx "NoVPN Network $TEST_VERSION"
head -1 /usr/local/bin/viavpn | grep -Fx '#!/usr/local/lib/novpn/novpn-first --via'
/usr/local/bin/viavpn --help 2>&1 | grep -F 'usage: viavpn'
grep -Fqx "$TEST_VERSION" /usr/local/lib/novpn/VERSION
/usr/local/lib/novpn/novpn-first --version | grep -Fqx "NoVPN First $TEST_VERSION"
grep -Fq 'novpn-first" --steam' /usr/local/lib/novpn/novpn-steam-shell
test -x /usr/local/lib/novpn/novpn-core
for name in network.py traffic.py torrent.py game_state.py novpn-bpf; do
    test ! -e "/usr/local/lib/novpn/$name"
done
/usr/local/lib/novpn/novpn-steam-rs --version | grep -F "NoVPN Steam $TEST_VERSION ("
/usr/local/bin/novpn-manager --version | grep -Fqx "NoVPN Desktop $TEST_VERSION"
test -e /run/novpn-torrent@1000.socket
test -e /run/novpn-steam@1000.service
echo "PASS v2.1.0-rc.2 rollback and patch upgrade, preserved torrent shortcut, Steam preference and DNS"
"""
)


# The previous stable installer predates VERSION and the Qt manager.
PROMOTION = (
    CHECK.split("bash /installer --check")[0]
    + r"""
bash /previous --confirmed-state fresh
printf '# Test administrator policy\n' >/etc/novpn-release-signers
chmod 644 /etc/novpn-release-signers
if [[ $1 == v1.0.0 ]]; then
    test ! -e /usr/local/lib/novpn/VERSION
    test ! -e /usr/local/bin/novpn-manager
    test -x /usr/local/lib/novpn/novpn-bpf
else
    grep -Fxq "$1" /usr/local/lib/novpn/VERSION
    /usr/local/bin/novpn-manager --version | grep -Fx "NoVPN Desktop $1"
fi
mkdir -p /home/demo/.local/share/novpn/steam /usr/local/share/applications
printf 'vpn\n' >/home/demo/.local/share/novpn/steam/570
printf 'server=/lab.invalid/127.0.0.53\n' >>/etc/novpn-dns.conf
cat >/usr/local/share/applications/steam.desktop <<'ENTRY'
[Desktop Entry]
Type=Application
Name=Steam
Exec=steam %U
Categories=Game;
ENTRY
/usr/local/bin/novpn-desktop add steam
sha256sum /home/demo/.local/share/applications/steam.desktop /home/demo/.local/share/novpn/steam/570 /etc/novpn-dns.conf /etc/novpn-release-signers >/tmp/settings
if [[ $1 == v2.3.1 || $1 == v2.3.2 || $1 == v2.4.[01] || $1 == v2.5.[01] ]]; then
    # Keep both the existing NoVPN command and a plain desktop action intact.
    mkdir -p /home/demo/.config/autostart
    grep -Fq '/usr/local/bin/novpn ' /home/demo/.local/share/applications/steam.desktop
    cp /home/demo/.local/share/applications/steam.desktop /home/demo/.config/autostart/steam.desktop
    printf '\n[Desktop Action Store]\nName=Store\nExec=steam steam://store\n' >>/home/demo/.config/autostart/steam.desktop
    sha256sum /home/demo/.config/autostart/steam.desktop /usr/local/share/applications/steam.desktop >>/tmp/settings
fi
if [[ $1 == v2.3.2 || $1 == v2.4.[01] || $1 == v2.5.[01] ]]; then
    # The existing split preference must survive a failed upgrade as well
    # as a successful one. No check runs just because an update was applied.
    install -d -m 700 /home/demo/.config/novpn-joy
    printf 'v1 1 on\n570=vpn 777=direct\n' >/home/demo/.config/novpn-joy/steam.conf
    chmod 600 /home/demo/.config/novpn-joy/steam.conf
    sha256sum /home/demo/.config/novpn-joy/steam.conf >>/tmp/settings
    # Exercise the actual upgrade and its rollback with encrypted DNS in Auto.
    sed -i 's/^NOVPN_ADAPTER_DNS_TLS=0$/NOVPN_ADAPTER_DNS_TLS=1/' /etc/novpn.conf
    grep -Fxq 'NOVPN_ADAPTER_DNS_TLS=1' /etc/novpn.conf
    grep -Fxq 'NOVPN_HAPP_DNS=0' /etc/novpn.conf
fi
cp /etc/novpn.conf /tmp/migrated.conf
if [[ $1 == v1.0.0 ]]; then
    # Existing values must not change. Only missing defaults are appended.
    printf 'NOVPN_AUTO_IFACE=1\nNOVPN_DNS_TLS=0\nNOVPN_ADAPTER_DNS_TLS=0\nNOVPN_HAPP_DNS=0\nNOVPN_HAPP_DIRECT_DNS=""\nNOVPN_VIA_VPN_DOMAINS=""\n' >>/tmp/migrated.conf
elif [[ $1 != v2.3.2 && $1 != v2.4.[01] && $1 != v2.5.[01] ]]; then
    printf 'NOVPN_DNS_TLS=0\nNOVPN_ADAPTER_DNS_TLS=0\nNOVPN_HAPP_DNS=0\nNOVPN_HAPP_DIRECT_DNS=""\n' >>/tmp/migrated.conf
fi
sha256sum /etc/novpn.conf /usr/local/bin/{novpn,viavpn} /usr/local/lib/novpn/novpn-steam-watch >/tmp/old
if [[ $1 == v2.5.[01] ]]; then
    # Rollback must restore the three original units as a group.
    sha256sum /etc/systemd/system/novpn-{traffic,torrent,apps}@.socket >>/tmp/old
fi
if [[ $1 == v1.0.0 ]]; then
    sha256sum /usr/local/lib/novpn/novpn-bpf >>/tmp/old
else
    sha256sum /usr/local/lib/novpn/{VERSION,novpn-core,novpn-first,novpn-steam-rs,novpn-net-watch} /usr/local/bin/novpn-manager >>/tmp/old
fi
# The old ZIP could have installed its own copy of gh. Both a failed update
# and successful retirement must leave the user's independent GitHub data intact.
mkdir -p "$HOME/.config/gh"
printf 'fixture\n' > "$HOME/.config/gh/hosts.yml"
sha256sum "$HOME/.config/gh/hosts.yml" >>/tmp/settings
if [[ -f /usr/local/lib/novpn/gh ]]; then
    sha256sum /usr/local/lib/novpn/{gh,GitHub-CLI-LICENSE.txt} >>/tmp/old
    if [[ -f /usr/local/lib/novpn/support.installed ]]; then
        sha256sum /usr/local/lib/novpn/support.installed >>/tmp/old
    fi
elif [[ "$1" == v2.5.1 && -f /support/gh ]]; then
    echo 'Previous CLI fixture not installed' >&2
    exit 1
fi
touch /run/fail
if bash /installer --confirmed-state installed >/tmp/failed 2>&1; then exit 1; fi
grep -q 'Возвращаю предыдущие' /tmp/failed
sha256sum -c /tmp/settings
sha256sum -c /tmp/old
if ! grep -q '/usr/local/lib/novpn/gh$' /tmp/old; then
    test ! -e /usr/local/lib/novpn/gh
fi
test -e /run/novpn-dns.service
if [[ $1 == v1.0.0 ]]; then
    test ! -e /usr/local/lib/novpn/VERSION
    test ! -e /usr/local/lib/novpn/novpn-core
    test ! -e /usr/local/bin/novpn-manager
fi
mkdir /tmp/from-manager
cp /installer /tmp/from-manager/NoVPN-Linux.sh
bash /tmp/from-manager/NoVPN-Linux.sh --confirmed-state installed
for name in gh GitHub-CLI-LICENSE.txt support.installed; do
    test ! -e "/usr/local/lib/novpn/$name"
done
if grep -q '/usr/local/lib/novpn/gh$' /tmp/old; then
    echo "PASS $1 restored private CLI on failure and retired it after successful upgrade"
fi
sha256sum -c /tmp/settings
cmp /tmp/migrated.conf /etc/novpn.conf
if [[ $1 == v2.5.[01] ]]; then
    for socket in /etc/systemd/system/novpn-{traffic,torrent,apps}@.socket; do
        grep -Fxq 'DefaultDependencies=no' "$socket"
        grep -Fxq 'Conflicts=shutdown.target' "$socket"
        grep -Eq '^Before=(.* )?shutdown\.target( |$)' "$socket"
    done
    echo "PASS previous socket files restored on rollback and replaced on upgrade"
fi
grep -Fxq "$TEST_VERSION" /usr/local/lib/novpn/VERSION
/usr/local/bin/novpn-manager --version | grep -Fx "NoVPN Desktop $TEST_VERSION"
/usr/local/lib/novpn/novpn-core --version | grep -Fx "NoVPN Core $TEST_VERSION"
/usr/local/lib/novpn/novpn-first --version | grep -Fx "NoVPN First $TEST_VERSION"
/usr/local/lib/novpn/novpn-net-watch --version | grep -Fx "NoVPN Network $TEST_VERSION"
/usr/local/lib/novpn/novpn-steam-rs --version | grep -F "NoVPN Steam $TEST_VERSION ("
test ! -e /usr/local/lib/novpn/novpn-bpf
test -e /run/novpn-network.service
test -e /run/novpn-dns.service
test -e /run/novpn-steam@1000.service
if [[ $1 == v2.3.1 || $1 == v2.3.2 || $1 == v2.4.[01] || $1 == v2.5.[01] ]]; then
    grep -Fxq 'NOVPN_DNS_TLS=0' /etc/novpn.conf
    grep -Fxq 'ExecStart=/usr/local/lib/novpn/novpn-core dns serve' /etc/systemd/system/novpn-dns.service
    if [[ $1 == v2.3.2 || $1 == v2.4.[01] || $1 == v2.5.[01] ]]; then
        grep -Fxq 'NOVPN_ADAPTER_DNS_TLS=1' /etc/novpn.conf
        grep -Fxq 'NOVPN_HAPP_DNS=0' /etc/novpn.conf
        echo "PASS automatic encrypted DNS preserved through ${1#v} rollback and upgrade, DNS service active"
        sed -i 's/^NOVPN_ADAPTER_DNS_TLS=1$/NOVPN_ADAPTER_DNS_TLS=0/' /etc/novpn.conf
    fi
    sed -i 's/^NOVPN_DNS_TLS=0$/NOVPN_DNS_TLS=1/' /etc/novpn.conf
    cp /etc/novpn.conf /tmp/tls.conf
    bash /installer --confirmed-state installed
    cmp /tmp/tls.conf /etc/novpn.conf
    before=$(ls /var/backups/novpn | wc -l)
    bash /installer --reinstall --confirmed-state installed
    test "$(ls /var/backups/novpn | wc -l)" -gt "$before"
    cmp /tmp/tls.conf /etc/novpn.conf
    sha256sum -c /tmp/settings
    echo "PASS previous DNS settings retain default-off, explicit opt-in survives same-version update"
    sed -i -e 's/^NOVPN_DNS_TLS=1$/NOVPN_DNS_TLS=0/' \
           -e 's/^NOVPN_ADAPTER_DNS_TLS=0$/NOVPN_ADAPTER_DNS_TLS=1/' \
           -e 's/^NOVPN_HAPP_DNS=0$/NOVPN_HAPP_DNS=1/' \
           -e 's/^NOVPN_HAPP_DIRECT_DNS=""$/NOVPN_HAPP_DIRECT_DNS="full:one.test ru vk.com"/' /etc/novpn.conf
    cp /etc/novpn.conf /tmp/split.conf
    grep -Fxq 'NOVPN_HAPP_DNS=1' /tmp/split.conf
    grep -Fxq 'NOVPN_HAPP_DIRECT_DNS="full:one.test ru vk.com"' /tmp/split.conf
    bash /installer --reinstall --confirmed-state installed
    cmp /tmp/split.conf /etc/novpn.conf
    echo "PASS explicit Happ split and snapshot survive a same-version reinstall"
    sed -i 's/^NOVPN_HAPP_DNS=1$/NOVPN_HAPP_DNS=0/' /etc/novpn.conf
    cp /etc/novpn.conf /tmp/auto.conf
    grep -Fxq 'NOVPN_ADAPTER_DNS_TLS=1' /tmp/auto.conf
    grep -Fxq 'NOVPN_HAPP_DNS=0' /tmp/auto.conf
    grep -Fxq 'NOVPN_HAPP_DIRECT_DNS="full:one.test ru vk.com"' /tmp/auto.conf
    bash /installer --reinstall --confirmed-state installed
    cmp /tmp/auto.conf /etc/novpn.conf
    echo "PASS automatic DNS and its dormant list survive a same-version reinstall"
    sha256sum -c /tmp/settings
    echo "PASS Steam menu, original shortcut, autostart and desktop action unchanged after rollback and upgrade"
fi
if [[ $1 == v2.3.2 || $1 == v2.4.[01] || $1 == v2.5.[01] ]]; then
    test ! -e /run/novpn/steam-preferred-1000
    /usr/local/lib/novpn/novpn-diagnose --help | grep -q 'direct steam-downloads'
    echo "PASS existing split preference retained without a manual check"
fi
echo "PASS $1 -> $TEST_VERSION migration, rollback, retained Steam shortcut, game rule and DNS"
"""
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installer", type=Path)
    parser.add_argument("--maintenance", action="store_true", help="Test signed repair and both removal modes offline")
    parser.add_argument("--stable-232", type=Path, help="v2.3.2 release installer")
    parser.add_argument("--stable-240", type=Path, help="v2.4.0 release installer")
    parser.add_argument("--stable-241", type=Path, help="v2.4.1 release installer")
    parser.add_argument("--stable-251", type=Path, help="v2.5.1 release installer, optionally next to support/")
    parser.add_argument("--stable-250", type=Path, help="v2.5.0 release installer")
    parser.add_argument("--stable-231", type=Path, help="v2.3.1 release installer")
    parser.add_argument("--stable-230", type=Path, help="v2.3.0 release installer")
    parser.add_argument("--stable-224", type=Path, help="v2.2.4 release installer")
    parser.add_argument(
        "legacy", nargs="*", type=Path, help="2.0 rc.1 then 2.1 rc.2, rc.4, rc.5, rc.6, rc.7, rc.8 in order"
    )
    parser.add_argument("--previous-stable", type=Path, help="v1.0.0 release installer")
    parser.add_argument("--candidate", type=Path, help="v2.2.0-rc.1 release installer")
    parser.add_argument("--stable-220", type=Path, help="v2.2.0 release installer")
    parser.add_argument("--stable-221", type=Path, help="v2.2.1 release installer")
    parser.add_argument("--stable-222", type=Path, help="v2.2.2 release installer")
    parser.add_argument("--stable-223", type=Path, help="v2.2.3 release installer")
    opts = parser.parse_args()
    if os.getuid() == 0 or len(opts.legacy) > 7:
        parser.error("Use an ordinary user and up to seven legacy installers")
    installer = opts.installer.resolve(strict=True)
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        args = [
            "bwrap",
            "--unshare-user",
            "--uid",
            "0",
            "--gid",
            "0",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--setenv",
            "TEST_VERSION",
            (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip(),
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            # The /usr mount itself must be owned by the new namespace's
            # root. Mounting the host /usr gives it the overflow uid.
            "--dir",
            "/usr",
            "--ro-bind",
            "/usr/bin",
            "/usr/bin",
            "--ro-bind",
            "/usr/lib",
            "/usr/lib",
            "--ro-bind",
            "/usr/share",
            "/usr/share",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/bin",
            "/sbin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/etc",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/usr/local",
            "--tmpfs",
            "/sys",
            "--dir",
            "/home",
            "--dir",
            "/var",
            "--chdir",
            "/",
            "--ro-bind",
            str(installer),
            "/installer",
        ]
        for tool, src in [("systemctl", SYSTEM), ("ip", IP), ("runuser", USER), ("setpriv", SESSION)]:
            file = tmp / tool
            file.write_text(src)
            file.chmod(0o755)
            args += ["--ro-bind", str(file), "/usr/bin/" + tool]
        if opts.maintenance:
            import sys
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import isolated_maintenance as guest

            auth = tmp / "pkexec"
            auth.write_text(guest.AUTH)
            auth.chmod(0o755)
            gui = installer.with_name("NoVPN-Desktop.sh")
            proof = installer.with_name(installer.name + ".sig")
            if proof.is_file() and not proof.is_symlink():
                args.extend(["--ro-bind", str(proof), "/publisher-proof"])
            common = [*args, "--ro-bind", str(gui), "/preview", "--ro-bind", str(auth), "/usr/bin/pkexec"]
            setup = CHECK.split("bash /installer --check")[0]
            sp.run([*common, "/usr/bin/bash", "-c", setup + guest.CHECK], check=True)
            if opts.stable_224:
                common.extend(["--ro-bind", str(opts.stable_224.resolve(strict=True)), "/previous"])
                tag = (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip()
                bundle = installer.with_name(f"NoVPN-{tag}-linux-x86_64.zip")
                signature = bundle.with_suffix(".zip.sig")
                if proof.is_file() and not proof.is_symlink() and bundle.is_file() and signature.is_file():
                    common.extend(["--ro-bind", str(bundle), "/bundle", "--ro-bind", str(signature), "/bundle.sig"])
                for source in ("manager", "kit"):
                    sp.run([*common, "/usr/bin/bash", "-c", setup + guest.MIGRATE_224, "test", source], check=True)
            return
        sp.run([*args, "/usr/bin/bash", "-c", CHECK], check=True)
        for path, version in (
            (opts.previous_stable, "v1.0.0"),
            (opts.candidate, "v2.2.0-rc.1"),
            (opts.stable_220, "v2.2.0"),
            (opts.stable_221, "v2.2.1"),
            (opts.stable_222, "v2.2.2"),
            (opts.stable_223, "v2.2.3"),
            (opts.stable_224, "v2.2.4"),
            (opts.stable_230, "v2.3.0"),
            (opts.stable_231, "v2.3.1"),
            (opts.stable_232, "v2.3.2"),
            (opts.stable_240, "v2.4.0"),
            (opts.stable_241, "v2.4.1"),
            (opts.stable_250, "v2.5.0"),
            (opts.stable_251, "v2.5.1"),
        ):
            if path:
                previous = path.resolve(strict=True)
                support = previous.parent / "support"
                legacy = ["--ro-bind", str(support), "/support"] if support.is_dir() else []
                sp.run(
                    [
                        *args, *legacy,
                        "--ro-bind",
                        str(previous),
                        "/previous",
                        "/usr/bin/bash",
                        "-c",
                        PROMOTION,
                        "test",
                        version,
                    ],
                    check=True,
                )
        if opts.legacy:
            previous = opts.legacy[0].resolve(strict=True)
            sp.run(
                [*args, "--ro-bind", str(previous), "/previous", "/usr/bin/bash", "-c", UPGRADE], check=True
            )

        versions = (
            "v2.1.0-rc.2",
            "v2.1.0-rc.4",
            "v2.1.0-rc.5",
            "v2.1.0-rc.6",
            "v2.1.0-rc.7",
            "v2.1.0-rc.8",
        )
        for path, version in zip(opts.legacy[1:], versions, strict=False):
            previous21 = Path(path).resolve(strict=True)
            check = PATCH_UPGRADE.replace("v2.1.0-rc.2", version)
            if version in ("v2.1.0-rc.5", "v2.1.0-rc.6", "v2.1.0-rc.7", "v2.1.0-rc.8"):
                check = check.replace(
                    "test ! -e /usr/local/lib/novpn/novpn-first",
                    f"/usr/local/lib/novpn/novpn-first --version | grep -qx 'NoVPN First {version}'",
                ).replace(
                    "sha256sum /usr/local/lib/novpn/novpn-steam-rs ",
                    "sha256sum /usr/local/lib/novpn/novpn-steam-rs /usr/local/lib/novpn/novpn-first ",
                )
            if version in ("v2.1.0-rc.7", "v2.1.0-rc.8"):
                check = check.replace(
                    "sha256sum /usr/local/lib/novpn/novpn-steam-rs ",
                    "sha256sum /usr/local/lib/novpn/{network.py,traffic.py,torrent.py,game_state.py,novpn-bpf} /usr/local/lib/novpn/novpn-steam-rs ",
                ).replace(
                    "sha256sum -c /tmp/old",
                    "sha256sum -c /tmp/old\ntest ! -e /usr/local/lib/novpn/novpn-core",
                )
                # The last release already has an event listener. On rollback
                # it must bring back both the old unit and the previous ELF.
                check = (
                    check.replace("test -e /run/novpn-maintain.timer", "test -e /run/novpn-network.service")
                    .replace(
                        "sha256sum /etc/systemd/system/novpn-maintain.timer",
                        "sha256sum /etc/systemd/system/novpn-network.service /usr/local/lib/novpn/novpn-net-watch",
                    )
                    .replace("test ! -e /run/novpn-network.service", "test -e /run/novpn-network.service")
                    .replace(
                        "test ! -e /usr/local/lib/novpn/novpn-net-watch",
                        "test -x /usr/local/lib/novpn/novpn-net-watch",
                    )
                )
            sp.run(
                [*args, "--ro-bind", str(previous21), "/previous21", "/usr/bin/bash", "-c", check],
                check=True,
            )


if __name__ == "__main__":
    main()
