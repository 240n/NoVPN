#!/usr/bin/env bash
# The desktop restores the invoking user's shortcuts without elevation.
# Standalone use only removes system components and keeps settings by default.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || fail 'Для удаления системных компонентов нужны права администратора.'
mode=--keep
expected=
if [[ $# -gt 0 ]]; then
    [[ $1 == --keep || $1 == --purge ]] || fail 'Выберите --keep или --purge.'
    mode=$1
    shift
fi
if [[ $# -gt 0 ]]; then
    [[ $# == 2 && $1 == --expected && $2 =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] ||
        fail 'Неверная установленная версия.'
    expected=$2
fi
exec 9>/run/novpn-install.lock
flock -n 9 || fail 'Уже выполняется установка или настройка NoVPN.'
lib=/usr/local/lib/novpn
units=/etc/systemd/system
for directory in "$lib" /run/novpn /sys/fs/bpf/nvsteam /etc/novpn-apps; do
    [[ ! -L $directory ]] || fail "Неожиданная ссылка — $directory"
done

# Deliberately independent of the installed inventory, which may be damaged.
files=(
    /usr/local/bin/{novpn,viavpn,novpn-desktop,novpn-manager}
    /usr/local/share/applications/novpn-manager.desktop
    /usr/local/share/icons/hicolor/scalable/apps/novpn-manager.svg
    /etc/NetworkManager/dispatcher.d/50-novpn
    "$lib"/{VERSION,integrity.json,NoVPN-Linux.sh,NoVPN-Linux.sh.sig,support.installed,gh,GitHub-CLI-LICENSE.txt}
    "$lib"/{novpn-route,novpn-dns-rules,novpn-steam-shell,steam-bridge,novpn-steam-watch}
    "$lib"/{novpn-bpf,novpn-net-watch,novpn-core,novpn-first,novpn-steam-rs,novpn-diagnose}
    "$lib"/{joy-boy,joy-shell,joy-dns}
    "$units"/novpn-{apps@,split-session@,split-resolver@}.service
    "$units"/novpn-apps@.socket
    /etc/systemd/user/novpn-games.{path,service}
    "$lib"/{rules.py,traffic.py,torrent.py,network.py,game_state.py}
    "$units"/novpn-{traffic@,torrent@}.{service,socket}
    "$units"/novpn-{network,domains,maintain,resume,route,dns,mark@,steam@}.service
    "$units"/novpn-maintain.timer
    /etc/systemd/user/{novpn.slice,novpn-systemdns.slice,novpn-anchor.service}
)
python3 -I - "$expected" "${files[@]}" <<'PY'
import json, stat, sys
from pathlib import Path
for name in sys.argv[2:]:
    p = Path(name)
    if p.is_symlink() or (p.exists() and not p.is_file()):
        sys.exit("Проверьте тип системного файла — " + name)
if sys.argv[1]:
    def read(name):
        p = Path("/usr/local/lib/novpn") / name
        info = p.lstat()
        if info.st_uid or info.st_mode & 0o022 or not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ValueError
        return p.read_text().strip()
    try:
        version = read("VERSION")
    except (OSError, ValueError):
        try:
            version = json.loads(read("integrity.json"))["version"]
        except (OSError, ValueError, KeyError, TypeError):
            version = ""
    if version != sys.argv[1]:
        sys.exit("Установленная версия изменилась. Удаление отменено.")
PY
userctl() {
    local uid=$1 user
    shift
    user=$(id -nu "$uid") || return 1
    # Use the session bus as its owner. This also works without machined or
    # a system bus bridge in minimal installations.
    if [[ -S /run/user/$uid/bus && -x /usr/bin/setpriv ]]; then
        /usr/bin/setpriv --reuid="$uid" --regid="$(id -g "$user")" --clear-groups \
            /usr/bin/env -i PATH="$PATH" XDG_RUNTIME_DIR="/run/user/$uid" \
            DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" /usr/bin/systemctl --user "$@"
    else
        systemctl --user -M "$user@" "$@"
    fi
}
# Record only restartable user/session components. Do not start a second
# transient traffic collector or an on-demand torrent service during rollback.
shopt -s nullglob
users=()
anchors=()
instances=()
active=()
enabled=()
global_anchor=0
global_watch=()
watching=()
for dir in /run/user/*; do
    uid=${dir##*/}
    [[ $uid =~ ^[0-9]+$ ]] || continue
    systemctl is-active --quiet "user@$uid.service" || continue
    users+=("$uid")
    instances+=("novpn-mark@$uid.service" "novpn-steam@$uid.service"
                "novpn-traffic@$uid.socket" "novpn-torrent@$uid.socket")
    instances+=("novpn-split-session@$uid.service")
    if userctl "$uid" is-active --quiet novpn-games.path; then watching+=("$uid"); fi
    if userctl "$uid" is-active --quiet novpn-anchor.service; then
        anchors+=("$uid")
    else
        code=$?
        [[ $code == 3 || $code == 4 ]] || fail 'Не удалось проверить пользовательскую службу NoVPN.'
    fi
done
# Include enabled instances for logged-out users.
for link in "$units"/user@*.service.wants/novpn-{traffic,torrent}@*.socket \
            "$units"/user@*.service.wants/novpn-{mark,steam,split-session}@*.service; do
    unit=${link##*/}
    [[ $unit =~ ^novpn-((traffic|torrent)@[0-9]+\.socket|(mark|steam|split-session)@[0-9]+\.service)$ ]] || continue
    instances+=("$unit")
done
declare -A seen=()
for unit in novpn-{route,dns,network,resume}.service novpn-maintain.timer "${instances[@]}"; do
    [[ -z ${seen[$unit]:-} ]] || continue
    seen[$unit]=1
    if systemctl is-enabled --quiet "$unit" 2>/dev/null; then enabled+=("$unit"); fi
    if systemctl is-active --quiet "$unit"; then active+=("$unit"); fi
done
if systemctl --global is-enabled --quiet novpn-anchor.service 2>/dev/null; then global_anchor=1; fi
for unit in novpn-games.path novpn-games.service; do
    if systemctl --global is-enabled --quiet "$unit" 2>/dev/null; then global_watch+=("$unit"); fi
done
restore_units() {
    local rc=$? problem=0 uid
    trap - EXIT
    set +e
    if (( ${#enabled[@]} )); then systemctl enable "${enabled[@]}" || problem=1; fi
    if (( global_anchor )); then systemctl --global enable novpn-anchor.service || problem=1; fi
    if (( ${#global_watch[@]} )); then systemctl --global enable "${global_watch[@]}" || problem=1; fi
    for uid in "${anchors[@]}"; do userctl "$uid" start novpn-anchor.service || problem=1; done
    if (( ${#active[@]} )); then systemctl start "${active[@]}" || problem=1; fi
    for uid in "${watching[@]}"; do userctl "$uid" start novpn-games.path || problem=1; done
    if (( problem )); then echo 'Не все службы удалось вернуть. Проверьте состояние NoVPN.' >&2; fi
    exit "$rc"
}
trap restore_units EXIT
trap 'exit 1' INT TERM
# Stop socket activation and the watcher before detaching the routing policy.
patterns=('novpn-traffic@*.socket' 'novpn-torrent@*.socket' 'novpn-traffic@*.service'
          'novpn-torrent@*.service' 'novpn-steam@*.service' 'novpn-mark@*.service')
for uid in "${users[@]}"; do
    for unit in novpn-games.path novpn-games.service; do
        if [[ -f /etc/systemd/user/$unit ]]; then userctl "$uid" stop "$unit" || fail "Не удалось остановить $unit."; fi
    done
done
systemctl stop 'novpn-apps@*.socket' 'novpn-apps@*.service' || fail 'Не удалось закрыть редактор правил.'
systemctl stop 'novpn-split-session@*.service' || fail 'Не удалось снять фильтры приложений.'
systemctl stop 'novpn-split-resolver@*.service' || fail 'Не удалось остановить DNS Steam.'
for path in /sys/fs/bpf/novpn_apps_*; do
    [[ ${path##*/} =~ ^novpn_apps_[0-9]+$ ]] || continue
    fail 'Фильтры приложений ещё действуют. Файлы программы оставлены на месте.'
done
patterns+=('novpn-apps@*.socket' 'novpn-apps@*.service' 'novpn-split-session@*.service' 'novpn-split-resolver@*.service')
for unit in novpn-network.service novpn-resume.service novpn-maintain.timer; do
    if [[ -f $units/$unit ]]; then systemctl stop "$unit" || fail "Не удалось остановить $unit."; fi
done
systemctl stop "${patterns[@]}" || fail 'Не удалось остановить службы пользователей.'
for uid in "${anchors[@]}"; do
    userctl "$uid" stop novpn-anchor.service || fail 'Не удалось остановить пользовательскую службу.'
done
for unit in novpn-{maintain,domains,dns,route}.service; do
    if [[ -f $units/$unit ]]; then systemctl stop "$unit" || fail "Не удалось остановить $unit."; fi
done
for unit in "${patterns[@]}" novpn-{network,dns,route,maintain,domains,resume}.service novpn-maintain.timer; do
    if systemctl is-active --quiet "$unit"; then
        fail "Ещё работает $unit. Файлы программы оставлены на месте."
    else
        code=$?
        [[ $code == 3 || $code == 4 ]] || fail 'Не удалось проверить остановку служб systemd.'
    fi
done
# ExecStop removes the owned nft tables and policy rules. Do not lose their
# ownership records or remove rules of unrelated clients if teardown failed.
for marker in /run/novpn/{nft.created,policy.json}; do
    [[ ! -e $marker ]] || fail 'Остались активные правила NoVPN. Сначала восстановите службу маршрутизации.'
done

if (( ${#enabled[@]} )); then
    systemctl disable "${enabled[@]}" || fail 'Не удалось отключить автозапуск служб NoVPN.'
fi
if (( global_anchor )); then
    systemctl --global disable novpn-anchor.service || fail 'Не удалось отключить пользовательскую службу.'
fi
if (( ${#global_watch[@]} )); then systemctl --global disable "${global_watch[@]}" || fail 'Не удалось отключить обновление игр.'; fi
trap - EXIT INT TERM
# Past this point, report partial removal instead of re-enabling broken shortcuts.
left() { printf 'LEFT %s\n' "$1"; }
for file in "${files[@]}"; do
    rm -f -- "$file" || left "$file"
done
for path in /sys/fs/bpf/novpn-* /sys/fs/bpf/novpn_local_* /sys/fs/bpf/nvsteam/u*-cg*; do
    if [[ ${path##*/} =~ ^(novpn-[0-9]+|novpn_local_[0-9]+|u[0-9]+-cg[0-9]+)$ ]]; then rm -f -- "$path" || left "$path"; fi
done
for path in /run/novpn/{network-event,domains.next,network.lock,domains.json,dns.conf,dns-switch.lock,resolv-direct,resolv-system,iface} \
            /run/novpn/{steam-*,mark-*,traffic-*.sock,torrent-*.sock,.steam-*.tmp}; do
    case ${path##*/} in
        steam-*|mark-*|*.sock|.steam-*.tmp)
            [[ ${path##*/} =~ ^(steam-[0-9]+(\.tsv)?|mark-[0-9]+|(traffic|torrent)-[0-9]+\.sock|\.steam-[0-9]+-[0-9]+\.tmp)$ ]] || continue ;;
    esac
    rm -f -- "$path" || left "$path"
done
for path in /run/novpn/{apps-,tunnel-,split-policy-,split-ready-,aliases-}*; do
    [[ ${path##*/} =~ ^(apps-[0-9]+\.(lock|sock)|tunnel-[0-9]+|split-policy-[0-9]+|split-ready-[0-9]+\.lock|aliases-[0-9]+(\.lock)?)$ ]] || continue
    rm -f -- "$path" || left "$path"
done
systemctl daemon-reload || left systemd
for uid in "${users[@]}"; do
    userctl "$uid" daemon-reload || left 'systemd --user'
done
if [[ $mode == --purge ]]; then
    # Delete only snapshot files the installer can have written. No recursive
    # rm, directory symlink traversal or changes to administrator trust policy.
    python3 -I - "${files[@]}" <<'PY' || left /var/backups/novpn
import os, re, sys
from pathlib import Path
base = Path("/var/backups/novpn")
configs = [Path("/etc/novpn.conf"), Path("/etc/novpn-dns.conf")]
profiles = Path("/etc/novpn-apps")
if profiles.exists():
    if profiles.is_symlink() or profiles.stat().st_uid or profiles.stat().st_mode & 0o077:
        sys.exit(1)
    for file in profiles.iterdir():
        if (re.fullmatch(r"[1-9][0-9]{0,9}\.(rules|steam|paths)", file.name) and not file.is_symlink()
            and file.is_file() and not file.stat().st_uid and file.stat().st_nlink==1):
            file.unlink()
    try:
        profiles.rmdir()
    except OSError:
        print("LEFT",profiles)
allowed = {Path(p).relative_to("/") for p in [*sys.argv[1:], *configs]}
for p in configs:
    try:
        p.unlink(missing_ok=True)
    except OSError:
        print("LEFT", p)
if base.is_symlink() or base.parent.is_symlink():
    sys.exit(1)
if base.exists():
    if base.stat().st_uid or base.stat().st_mode & 0o077:
        sys.exit(1)
    for folder in base.iterdir():
        if not re.fullmatch("before-[a-z0-9_]{8}", folder.name) or folder.is_symlink() or not folder.is_dir():
            continue
        if folder.stat().st_uid or folder.stat().st_mode & 0o077:
            continue
        for root, dirs, names, fd in os.fwalk(folder, topdown=False, follow_symlinks=False):
            for name in names:
                if (Path(root)/name).relative_to(folder) in allowed:
                    os.unlink(name, dir_fd=fd)
            for name in dirs:
                try:
                    os.rmdir(name, dir_fd=fd)
                except OSError:
                    pass
        try:
            folder.rmdir()
        except OSError:
            pass
    base.rmdir()
PY
    echo 'Настройки NoVPN и системные резервные копии проверены.'
else
    echo 'Сохранены настройки NoVPN, профили приложений и резервные копии.'
fi
for dir in "$lib" /run/novpn /sys/fs/bpf/nvsteam; do
    if [[ -d $dir ]]; then rmdir "$dir" 2>/dev/null || left "$dir"; fi
done
for link in "$units"/*.wants/novpn-* /etc/systemd/user/*.wants/novpn-*; do
    [[ ! -L $link ]] || left "$link"
done
if [[ $mode == --purge && /run/novpn-install.lock -ef /proc/self/fd/9 ]]; then
    rm -f /run/novpn-install.lock || left /run/novpn-install.lock
fi
echo NOVPN_REMOVED
