"""Install the systemd/NetworkManager edition of NoVPN."""
import argparse
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess as sp
import sys
import tempfile
from pathlib import Path

SRC = Path(__file__).resolve().parent
NET = Path('/sys/class/net')
CONF = Path('/etc/novpn.conf')
BACKUPS = Path('/var/backups/novpn')
NAME = re.compile(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}')
VIRTUAL = re.compile(r'^(?:lo$|amn|tun|tap|wg|awg|tailscale|docker|veth|virbr|br-|zt|vpn|ppp|ipsec)', re.I)


def output(*args):
    return sp.check_output(args, text=True).strip()


def select_interface(routes, links, physical, requested=None):
    """Use the lowest-metric live physical default route, never a VPN default."""
    devices = {link['ifname']: link for link in links}
    choices = {}
    for route in routes:
        name = route.get('dev', '')
        link = devices.get(name, {})
        if not NAME.fullmatch(name) or VIRTUAL.match(name) or name not in physical:
            continue
        if link.get('link_type') != 'ether' or link.get('linkinfo', {}).get('info_kind') not in (None, 'wireless'):
            continue
        if 'UP' not in link.get('flags', []) or link.get('operstate') != 'UP':
            continue
        if route.get('dst') not in ('default', '0.0.0.0/0') or route.get('type', 'unicast') != 'unicast':
            continue
        if {'linkdown', 'dead'}.intersection(route.get('flags', [])):
            continue
        try:
            gw = ipaddress.IPv4Address(route.get('gateway', ''))
        except ValueError:
            continue
        if gw.is_loopback or gw.is_unspecified or gw.is_multicast:
            continue
        metric = int(route.get('metric', 0))
        choices[name] = min(choices.get(name, metric), metric)
    if requested is not None:
        if requested not in choices:
            raise ValueError('Указанный интерфейс не имеет активного физического маршрута IPv4 со шлюзом.')
        return requested
    if not choices:
        raise ValueError('Не найден Ethernet или Wi-Fi со шлюзом IPv4. Проверьте сеть и таблицу main.')
    best = sorted(name for name, metric in choices.items() if metric == min(choices.values()))
    if len(best) != 1:
        raise ValueError('Одинаковая метрика. Выберите --iface из списка: ' + ', '.join(best))
    return best[0]


def detect(requested=None):
    routes = json.loads(output('ip', '-j', '-4', 'route', 'show', 'table', 'main', 'default'))
    links = json.loads(output('ip', '-j', '-d', 'link', 'show'))
    physical = {p.name for p in NET.iterdir() if (p/'device').exists()}
    return select_interface(routes, links, physical, requested)


def config(text, name):
    if not NAME.fullmatch(name):
        raise ValueError('Некорректное имя интерфейса')
    key = re.compile(r'(?m)^[ \t]*(?:export[ \t]+)?NOVPN_IFACE=.*$')
    if len(key.findall(text)) > 1:
        raise ValueError('В novpn.conf несколько значений NOVPN_IFACE. Оставьте одно.')
    if key.search(text):
        text = key.sub('NOVPN_IFACE=' + name, text)
    else:
        text = text.rstrip() + '\nNOVPN_IFACE=' + name + '\n'
    defaults = (SRC/'novpn.conf').read_text()
    for line in defaults.splitlines():
        if line.startswith('NOVPN_'):
            field = line.split('=', 1)[0]
            if not re.search(r'(?m)^[ \t]*(?:export[ \t]+)?' + field + '=', text):
                text = text.rstrip() + '\n' + line + '\n'
    return text


def payload(name, existing=None):
    cfg = config((SRC/'novpn.conf').read_text() if existing is None else existing, name)
    dns = (SRC/'novpn-dns.conf.in').read_text().replace('{{IFACE}}', name)
    files = {CONF: (cfg.encode(), 0o644), Path('/etc/novpn-dns.conf'): (dns.encode(), 0o644)}
    for tool in ('novpn', 'viavpn', 'novpn-desktop'):
        files[Path('/usr/local/bin')/tool] = ((SRC/'bin'/tool).read_bytes(), 0o755)
    for tool in ('novpn-route', 'novpn-bpf', 'novpn-dns-rules', 'novpn-steam-watch',
                 'novpn-steam-shell', 'steam-bridge'):
        files[Path('/usr/local/lib/novpn')/tool] = ((SRC/'bin'/tool).read_bytes(), 0o755)
    for folder, names in [('system', ['novpn-route.service', 'novpn-dns.service',
                                       'novpn-mark@.service', 'novpn-steam@.service']),
                          ('user', ['novpn.slice', 'novpn-anchor.service'])]:
        for unit in names:
            path = Path('systemd')/folder/unit
            files[Path('/etc')/path] = ((SRC/path).read_bytes(), 0o644)
    hook = Path('/etc/NetworkManager/dispatcher.d/50-novpn')
    files[hook] = ((SRC/'networkmanager'/hook.name).read_bytes(), 0o755)
    return files


def put(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def system(*args, check=True):
    return sp.run(['systemctl', *args], check=check).returncode == 0


def preflight(files):
    for p in files:
        if p.is_symlink() or (p.exists() and not p.is_file()):
            raise ValueError('Неожиданный тип файла: ' + str(p))
    if not Path('/sys/fs/cgroup/cgroup.controllers').exists():
        raise ValueError('Требуется cgroup v2.')
    if not system('is-active', '--quiet', 'systemd-resolved.service', check=False):
        raise ValueError('Для прямого DNS нужен работающий systemd-resolved.')
    if not system('is-active', '--quiet', 'NetworkManager.service', check=False):
        raise ValueError('Требуется NetworkManager.')
    if not system('is-active', '--quiet', 'novpn-dns.service', check=False):
        if output('ss', '-Hlnut', 'src 127.0.0.55 and sport = :53'):
            raise ValueError('Адрес прямого DNS уже занят.')
    dns = files[Path('/etc/novpn-dns.conf')][0]
    sp.run(['dnsmasq', '--test', '--conf-file=-'], input=dns, check=True)
    sp.run(['sh', '-n'], input=files[CONF][0], check=True)
    if not Path('/etc/systemd/system/novpn-route.service').exists():
        settings = files[CONF][0].decode()
        def number(field):
            value = re.search(r'(?m)^' + field + r'=(\d+)\s*$', settings)
            if not value:
                raise ValueError('Проверьте параметр ' + field)
            return int(value[1])
        prio, table = number('NOVPN_PRIO'), number('NOVPN_TABLE')
        if not (2 <= prio < 32765 and 1 <= table <= 251):
            raise ValueError('Выберите свободные NOVPN_PRIO и NOVPN_TABLE.')
        for af in ('-4', '-6'):
            if af == '-6' and not Path('/proc/sys/net/ipv6').exists():
                continue
            rules = json.loads(output('ip', '-j', '-N', af, 'rule', 'show'))
            routes = json.loads(output('ip', '-j', '-N', af, 'route', 'show', 'table', 'all'))
            if any(abs(r.get('priority', -10) - prio) <= 1 for r in rules):
                raise ValueError('Занят приоритет правил маршрутизации NoVPN.')
            if any(str(r.get('table')) == str(table) for r in rules + routes):
                raise ValueError('Таблица маршрутизации NoVPN уже используется.')


def apply(files, user):
    uid = user.pw_uid
    units = ['novpn-route.service', 'novpn-dns.service',
             f'novpn-mark@{uid}.service', f'novpn-steam@{uid}.service']
    anchor = 'novpn-anchor.service'
    session = ('--user', '-M', user.pw_name + '@')
    logged = system('is-active', '--quiet', f'user@{uid}.service', check=False)
    active = [u for u in units if system('is-active', '--quiet', u, check=False)]
    enabled = [u for u in units if system('is-enabled', '--quiet', u, check=False)]
    anchored = system('--global', 'is-enabled', '--quiet', anchor, check=False)
    running = logged and system(*session, 'is-active', '--quiet', anchor, check=False)
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    if BACKUPS.is_symlink() or BACKUPS.stat().st_uid != os.geteuid() or BACKUPS.stat().st_mode & 0o077:
        raise ValueError('Проверьте владельца и права каталога ' + str(BACKUPS))
    backup = Path(tempfile.mkdtemp(prefix='before-', dir=BACKUPS))
    for path in files:
        if path.exists():
            dest = backup/path.relative_to('/')
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
    print('Резервная копия системных файлов:', backup, flush=True)
    try:
        for u in reversed(active):
            system('stop', u)
        for path, (data, mode) in files.items():
            put(path, data, mode)
        system('daemon-reload')
        system('enable', *units)
        system('--global', 'enable', anchor)
        system('start', *units[:2])
        if logged:
            system(*session, 'daemon-reload')
            system(*session, 'start', anchor)
            system('start', *units[2:])
            system('is-active', '--quiet', units[2])
        system('is-active', '--quiet', units[0])
        system('is-active', '--quiet', units[1])
        # Install the bridge with the user's own permissions, never as root in HOME.
        sp.run(['runuser', '-u', user.pw_name, '--', 'install', '-D', '-m755',
                '--backup=numbered', '/usr/local/lib/novpn/steam-bridge',
                str(Path(user.pw_dir)/'.local/bin/novpn-steam-shell')], check=True)
    except (Exception, KeyboardInterrupt):
        print('Ошибка установки. Возвращаю предыдущие системные файлы.', file=sys.stderr)
        for u in reversed(units):
            system('stop', u, check=False)
            if u not in enabled:
                system('disable', u, check=False)
        if logged and not running:
            system(*session, 'stop', anchor, check=False)
        if not anchored:
            system('--global', 'disable', anchor, check=False)
        for path in files:
            old = backup/path.relative_to('/')
            if old.exists():
                put(path, old.read_bytes(), old.stat().st_mode & 0o777)
            else:
                path.unlink(missing_ok=True)
        system('daemon-reload', check=False)
        if logged:
            system(*session, 'daemon-reload', check=False)
        for u in active:
            system('start', u, check=False)
        raise


def main():
    parser = argparse.ArgumentParser(description='Установка или обновление NoVPN')
    parser.add_argument('--check', action='store_true', help='проверить без записи файлов')
    parser.add_argument('--iface', metavar='NAME', help='явно выбрать физический интерфейс')
    args = parser.parse_args()
    if not args.check and os.geteuid() != 0:
        parser.error('Используйте sudo bash install.sh или bash install.sh --check')
    for tool in ('ip', 'nft', 'systemctl', 'systemd-run', 'ss', 'dnsmasq', 'runuser', 'install'):
        if not shutil.which(tool):
            raise ValueError('Не найдена команда ' + tool)
    name = detect(args.iface)
    print('Интерфейс NoVPN:', name, flush=True)
    files = payload(name, CONF.read_text() if CONF.exists() else None)
    preflight(files)
    if args.check:
        print('Проверка пройдена. Система не изменена.')
        return
    user = pwd.getpwuid(int(os.environ.get('NOVPN_UID') or os.environ.get('SUDO_UID') or 0))
    if not user.pw_uid:
        parser.error('Запустите через sudo от обычного пользователя или задайте NOVPN_UID.')
    apply(files, user)
    print('Готово. Полностью закройте Steam и запустите novpn steam.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError, sp.CalledProcessError) as err:
        sys.exit('NoVPN: ' + str(err))
