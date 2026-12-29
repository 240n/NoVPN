"""Installation transaction for the optional, per-user Linux service."""
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess as sp

import integrity

ROOT = Path("/etc/novpn-apps")
UNITS = Path("/etc/systemd/system")
WATCH = ("novpn-games.path", "novpn-games.service")
SESSION = "novpn-split-session@{}.service"


def check_directory(path, private=False):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & (0o077 if private else 0o022):
        raise ValueError(f"Недоверенный системный каталог {path}")


def check_parents(paths):
    for directory in {parent for path in paths for parent in path.parents}:
        if os.path.lexists(directory):
            check_directory(directory)


def profile(uid):
    if not (0 < uid < 2**32-1 and uid != 65534):
        raise ValueError("Проверьте UID пользователя.")
    return ROOT / f"{uid}.rules"


def inspect(uid):
    f = profile(uid)
    if os.path.lexists(ROOT):
        check_directory(ROOT, private=True)
    for file in (f, f.with_suffix(".paths"), f.with_suffix(".steam")):
        if os.path.lexists(file):
            s = file.lstat()
            if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid or s.st_mode & 0o077
                    or s.st_size > 512*1024+64):
                raise ValueError(f"Проверьте права профиля {file.name}")
    return f


def userctl(uid, *args, check=True):
    user = pwd.getpwuid(uid)
    env = ["PATH=/usr/bin:/bin", "XDG_RUNTIME_DIR=/run/user/"+str(uid),
           "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"+str(uid)+"/bus"]
    return sp.run(["/usr/bin/setpriv", "--reuid="+str(uid), "--regid="+str(user.pw_gid),
                   "--clear-groups", "/usr/bin/env", "-i", *env, "/usr/bin/systemctl",
                   "--user", *args], check=check, timeout=24).returncode == 0


def ensure_idle(user):
    """Verify once more after any admin prompt, always as the invoking UID."""
    uid=user.pw_uid
    result=sp.run(["/usr/bin/setpriv","--reuid="+str(uid),"--regid="+str(user.pw_gid),
        "--clear-groups","/usr/bin/env","-i","PATH=/usr/bin:/bin","LANG=C.UTF-8",
        "/usr/local/bin/novpn","--apps","check-idle"], timeout=12)
    if result.returncode:
        raise ValueError("Активные приложения не проверены или список изменился. Обновление остановлено.")


def enrolled():
    users = set()
    for path in UNITS.glob("user@*.service.wants/novpn-split-session@*.service"):
        match = re.fullmatch(r"user@([1-9]\d*)\.service\.wants", path.parent.name)
        if not match or path.name != SESSION.format(match[1]) or not path.is_symlink():
            raise ValueError("Проверьте автозапуск службы приложений.")
        users.add(int(match[1]))
    return users


class Addon:
    """Snapshot unit enablement before the base installer touches any files."""
    def __init__(self, uid, system, revert):
        self.ctl = system
        self.uid = uid
        self.revert = revert
        self.before = enrolled()
        self.users = self.before | {uid}
        self.active = set()
        self.watch = {name for name in WATCH if self.ctl("--global","is-enabled","--quiet",name,check=False)}
        self.live_watch = {}
        self.new_profile = False
        self.new_dir = False
        for u in self.users:
            inspect(u)
            if self.up(SESSION.format(u)):
                self.active.add(u)
            if self.online(u) and u in self.before:
                self.live_watch[u] = [n for n in WATCH if userctl(u,"is-active","--quiet",n,check=False)]

    def up(self, unit):
        return self.ctl("is-active", "--quiet", unit, check=False)

    def online(self, uid):
        return self.up(f"user@{uid}.service") and Path(f"/run/user/{uid}/bus").is_socket()

    def stop(self, check=True):
        for uid in sorted(self.users):
            if self.online(uid) and Path("/etc/systemd/user/novpn-games.path").is_file():
                userctl(uid, "stop", *WATCH, check=check)
            session = SESSION.format(uid)
            for name in (f"novpn-apps@{uid}.socket", f"novpn-apps@{uid}.service",
                         session, f"novpn-split-resolver@{uid}.service"):
                if self.up(name):
                    self.ctl("stop", name, check=check)
            pins = Path(f"/sys/fs/bpf/novpn_apps_{uid}")
            if pins.exists() and check:
                raise ValueError("Остались действующие правила приложений. Замена файлов отменена.")

    def prepare(self):
        self.stop()
        if self.revert:
            for uid in sorted(self.before):
                self.ctl("disable",SESSION.format(uid))
            for w in self.watch:
                self.ctl("--global","disable",w)
            return
        selected = inspect(self.uid)
        if not ROOT.exists():
            ROOT.mkdir(mode=0o700)
            self.new_dir = True
        if not selected.exists():
            with selected.open("xb") as file:
                os.fchmod(file.fileno(),0o600)
                os.fsync(file.fileno())
            self.new_profile = True

    def start(self):
        if self.revert:
            for u in self.users:
                if self.online(u):
                    userctl(u, "daemon-reload")
            return
        self.ctl("enable", SESSION.format(self.uid))
        self.ctl("--global", "enable", *WATCH)
        for u in sorted(self.users):
            if not self.online(u):
                continue
            self.ctl("start", SESSION.format(u), f"novpn-apps@{u}.socket")
            self.ctl("is-active", "--quiet", SESSION.format(u), f"novpn-apps@{u}.socket")
            userctl(u, "daemon-reload")
            userctl(u, "start", "novpn-games.path")
            # This also restores a saved profile when a newer kernel first becomes available.
            userctl(u, "start", "novpn-games.service")

    def undo_before_files(self):
        self.stop(check=False)
        if (UNITS/"novpn-split-session@.service").exists():
            for uid in self.users-self.before:
                self.ctl("disable",SESSION.format(uid),check=False)
        for w in set(WATCH)-self.watch:
            if (Path("/etc/systemd/user")/w).exists():
                self.ctl("--global","disable",w,check=False)
        if self.new_profile:
            selected = inspect(self.uid)
            if selected.exists() and not selected.stat().st_size:
                selected.unlink()
        if self.new_dir and ROOT.exists() and not any(ROOT.iterdir()):
            ROOT.rmdir()

    def resume_previous(self):
        for uid in sorted(self.before):
            self.ctl("enable",SESSION.format(uid))
        if self.watch:
            self.ctl("--global","enable",*sorted(self.watch))
        for uid in sorted(self.users):
            if not self.online(uid):
                continue
            if uid in self.active:
                self.ctl("start",SESSION.format(uid),f"novpn-apps@{uid}.socket")
            userctl(uid, "daemon-reload")
            if self.live_watch.get(uid):
                userctl(uid,"start",*self.live_watch[uid])


def original(backups):
    """Only restore the exact files authorized by the prior signed NoVPN 2.3.1 inventory."""
    check_directory(backups,private=True)
    for d in sorted(backups.iterdir(),key=lambda x:x.lstat().st_mtime_ns,reverse=True):
        if not re.fullmatch(r"before-[a-z0-9_]{8}",d.name):
            continue
        check_directory(d,private=True)
        cache = d / integrity.CACHE.relative_to("/")
        if not cache.is_file():
            continue
        check_parents([cache])
        # A same-version repair can legitimately back up a broken tree
        # with no VERSION at all. Select by kit header, then authenticate
        # the complete archive and every file of the selected snapshot.
        if not re.search(rb"(?m)^version='v2\.3\.1'$",integrity.regular(cache,64*1024*1024,owner=0)[:4096]):
            continue
        payload, proof, index = integrity.verified_kit(cache,"v2.3.1")
        files = {integrity.CACHE:(payload,0o644), integrity.SIGNATURE:(proof,0o644),
                 integrity.INDEX:(index,0o644)}
        entries=json.loads(index)["files"]
        for name,(expected,mode,size) in entries.items():
            dest=Path(name)
            old=d/dest.relative_to("/")
            check_parents([old])
            if integrity.fixed_issue(old,(expected,mode,size)):
                raise ValueError("Копия 2.3.1 повреждена. Откат отменён.")
            files[dest]=(integrity.regular(old,size,owner=0),mode)
        for config in (integrity.CONFIG,integrity.DNS):
            files[config]=(integrity.regular(config,256*1024,owner=0),stat.S_IMODE(config.lstat().st_mode))
        return files
    raise ValueError("Для отката нужна резервная копия подписанной 2.3.1.")
