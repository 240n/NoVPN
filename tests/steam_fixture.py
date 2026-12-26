"""Disposable Linux pseudo-files for both observers. Never touches live rules."""

import os
import signal
import subprocess as sp
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
OLD = HERE / "fixtures" / "steam-watch-2.0.sh"


def wait_for(predicate, timeout=3):
    deadline = time.monotonic() + timeout
    while True:
        result = predicate()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise TimeoutError(f"observer did not converge within {timeout}s")
        time.sleep(0.002)


def read(path):
    try:
        return path.read_text()
    except FileNotFoundError:
        return ""


def replace(path, text):
    temp = path.with_suffix(".wip")
    temp.write_text(text)
    temp.replace(path)


class Fixture:
    def __init__(self, uid=4242):
        self.temp = tempfile.TemporaryDirectory(prefix="novpn-fixture-")
        self.root = Path(self.temp.name)
        self.uid = uid
        self.prefix = f"user.slice/user-{uid}.slice/user@{uid}.service"
        self.base = self.root / "sys/fs/cgroup" / self.prefix
        self.proc = self.root / "proc"
        self.run = self.root / "run/novpn"
        self.prefs = self.run / "rules"
        self.log = self.root / ".local/share/Steam/logs/gameprocess_log.txt"
        self.raw = self.run / f"steam-{uid}"
        self.detail = self.raw.with_suffix(".tsv")
        self.nft = self.run / "rules.nft"
        self.child = None
        self.members = {}
        self.starts = {}
        self.stamp = 100
        for p in (self.base, self.proc, self.prefs):
            p.mkdir(parents=True)
        (self.root / ".novpn-test").touch()
        self.group("app.slice")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        try:
            self.stop()
        finally:
            self.temp.cleanup()

    def group(self, rel):
        directory = self.base
        for name in rel.split("/"):
            directory /= name
            if not directory.is_dir():
                directory.mkdir()
                (directory / "cgroup.procs").touch()
        return directory

    def assign(self, rel, pids):
        self.members[rel] = list(pids)
        (self.group(rel) / "cgroup.procs").write_text("".join(f"{pid}\n" for pid in pids))

    def process(
        self, rel, pid, name="game", parent=1, env=None, *, uid=None, start=None, env_id=None, join=True
    ):
        self.stamp += 1
        self.starts[pid] = self.stamp if start is None else start
        uid = self.uid if uid is None else uid
        directory = self.proc / str(pid)
        directory.mkdir(exist_ok=True)
        fields = {4: parent, 22: self.starts[pid], 50: self.stamp if env_id is None else env_id}
        replace(directory / "comm", name + "\n")
        replace(directory / "status", f"Name:\t{name}\nPPid:\t{parent}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        replace(directory / "cgroup", f"0::/{self.prefix}/{rel}\n")
        replace(directory / "environ", "".join(f"{key}={value}\0" for key, value in (env or {}).items()))
        replace(
            directory / "stat",
            f"{pid} ({name}) S " + " ".join(str(fields.get(i, 0)) for i in range(4, 53)) + "\n",
        )
        if join:
            members = list(self.members.get(rel, ()))
            if pid not in members:
                members.append(pid)
            self.assign(rel, members)
        return directory

    def drop(self, rel):
        self.members.pop(rel, None)
        directory = self.base / rel
        (directory / "cgroup.procs").unlink()
        directory.rmdir()

    def desktop(self, groups=48, per_group=4):
        for i in range(groups):
            group = f"app.slice/desktop-{i}.scope"
            pids = []
            for j in range(per_group):
                pid = 10000 + i * per_group + j
                self.process(group, pid, f"app{i}", 1 if not j else pid - 1, join=False)
                pids.append(pid)
            self.assign(group, pids)

    def steam(self, direct=True, pid=40):
        self.log.parent.mkdir(parents=True, exist_ok=True)
        self.log.touch()
        group = "novpn.slice/novpn-1.scope" if direct else "app.slice/client.scope"
        self.process(group, pid, "steam", env={"NOVPN_ROUTE": "direct"} if direct else None)
        return group

    @staticmethod
    def legacy(appid, pid):
        return f"app.slice/app-steam-app{appid}-{pid}.scope"

    def game(self, appid=570, pid=41):
        rel = self.legacy(appid, pid)
        self.process(
            rel, pid, "game.exe", 40, {"SteamAppId": appid, "SteamGameId": appid, "NOVPN_ROUTE": "direct"}
        )
        return rel

    def old_command(self, env):
        conf = self.root / "old.conf"
        conf.write_text('NOVPN_BPF=0\nNOVPN_STEAM_VIA_VPN=""\n')
        nft = self.root / "mock-nft"
        nft.write_text("""#!/bin/sh
case "$1" in
    -f) cat > "$MOCK_RULES";;
    list)
        case "$5" in
            session) echo "jump steam$MOCK_UID";;
            steam*) [ ! -f "$MOCK_RULES" ] || cat "$MOCK_RULES";;
        esac;;
esac
exit 0
""")
        nft.chmod(0o700)
        env.update(
            NOVPN_CONF=str(conf),
            NOVPN_NFT=str(nft),
            NOVPN_STATE_DIR=str(self.run),
            NOVPN_PROC=str(self.proc),
            NOVPN_CGROUP_ROOT=str(self.root / "sys/fs/cgroup"),
            NOVPN_STEAM_INTERVAL="0.5",
            NOVPN_BPF_FS=str(self.root / "mock-bpf"),
            MOCK_RULES=str(self.nft),
            MOCK_UID=str(self.uid),
        )
        return ["bash", str(OLD), str(self.uid)]

    def start(self, binary, poll=False):
        assert self.child is None
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(self.root)}
        old = binary == OLD
        args = self.old_command(env) if old else [str(binary), "--simulate", str(self.root), str(self.uid)]
        if poll:
            args.append("--poll")
        self.started = time.monotonic()
        with (self.root / "log").open("w") as log:
            self.child = sp.Popen(args, env=env, stdin=sp.DEVNULL, stdout=log, stderr=log)
        wait_for(lambda: self.nft.exists() if old else self.detail.exists())
        return self.child

    def wake(self):
        os.kill(self.child.pid, signal.SIGHUP)

    def stop(self):
        if self.child is None:
            return None
        p = self.child
        self.child = None
        try:
            os.kill(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 4
        while True:
            pid, code, usage = os.wait4(p.pid, os.WNOHANG)
            if pid:
                p.returncode = os.waitstatus_to_exitcode(code)
                if p.returncode:
                    raise RuntimeError(f"observer exit {p.returncode}\n{read(self.root / 'log')}")
                return time.monotonic() - self.started, usage
            if time.monotonic() > deadline:
                p.kill()
                p.wait()
                raise RuntimeError("observer failed to terminate")
            time.sleep(0.001)

    def rows(self):
        rows = {}
        for line in read(self.detail).splitlines()[1:]:
            path, ino, app, wanted, mode, reason, evidence, status, count, chain, *extra = line.split("\t")
            rows[path] = dict(
                ino=int(ino),
                app=int(app),
                wanted=wanted,
                mode=mode,
                reason=reason,
                evidence=evidence,
                status=status,
                count=int(count),
                chain=chain,
                system_dns=extra == ["system-dns"],
            )
        return rows

    def expect(self, rel, **expected):
        def match():
            row = self.rows().get(rel)
            return row if row and all(row[k] == v for k, v in expected.items()) else None

        try:
            return wait_for(match)
        except TimeoutError as e:
            raise AssertionError(
                f"{rel}: expected {expected}\n{self.rows()}\n{read(self.root / 'log')}"
            ) from e
