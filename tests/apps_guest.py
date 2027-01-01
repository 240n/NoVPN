"""Guest-only tests of unwrapped exec, inheritance, socket creation and DNS."""
import json
import select
import shutil
import struct
import subprocess as sp
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Run tests/isolated_apps.py instead. Never run on a host.")

LIB = Path("/usr/local/lib/novpn")
CORE = LIB / "novpn-core"
RULES = Path("/etc/novpn-apps/1000.rules")
APP = "/usr/bin/test-direct"
STRICT = "/usr/bin/test-strict"
VIA = "/usr/local/bin/viavpn"
PY = "/usr/bin/python3"
PROBE = "/usr/bin/app-probe"
PROBE_S = "/usr/bin/strict-probe"
PINS = Path("/sys/fs/bpf/novpn_apps_1000")
SUITE = Path("/apps-suite").read_text()
MARK = 0x2024
KINDS = ((2, 1), (2, 2), (10, 1), (10, 2))


def apps(op, *args, ok=True):
    result = sp.run([CORE, "apps", op, "1000", *map(str, args)], timeout=12, check=ok)
    if not ok:
        assert result.returncode != 0, "failure was expected"
    return result


def sample(pid):
    row = sp.check_output([CORE, "apps", "sample", "1000", str(pid)], timeout=6)
    return tuple(map(int, row.split()))


def first(user_command, repeats, early=False):
    """Hold each process until its task-local record has been read via pidfd."""
    samples = []
    for _ in range(repeats):
        for family, kind in KINDS:
            arg = [str(family), str(kind)]
            label = f"early-{family}-{kind}"
            normal = ["/usr/bin/" + label] if early else [PROBE, "first", *arg]
            strict = ["/usr/bin/strict-" + label] if early else [PROBE_S, "first", *arg]
            for mode, cmd, expected, device in (
                (9 if SUITE=="desktop-timing" else 1, normal, MARK, "-"),
                (2, [VIA, *normal], 0, "-"),
                (3, strict, MARK, "labWan"),
            ):
                with sp.Popen(user_command(*cmd), stdin=sp.PIPE, stdout=sp.PIPE) as p:
                    try:
                        assert select.select([p.stdout], [], [], 12)[0], cmd
                        if early:
                            pid, mark = struct.unpack("=QQ", p.stdout.read(16))
                            rule, decision, created = sample(pid)
                            assert (rule, mark) == (mode, expected)
                            assert 0 < decision <= created
                            samples.append([mode, family, kind, created - decision])
                        else:
                            data = p.stdout.readline().decode().strip().split()
                            assert len(data) == 5, (cmd, data)
                            pid, before, after, mark = map(int, data[:4])
                            rule, decision, created = sample(pid)
                            assert (rule, mark, data[4]) == (mode, expected, device), (cmd, data)
                            assert 0 < decision <= before <= created <= after, (cmd, data, decision, created)
                            samples.append([mode, family, kind, before - decision, created - before, after - before])
                    finally:
                        if p.poll() is None:
                            p.communicate(b"x", timeout=8)
                    assert p.returncode == 0
    for start in range(0, len(samples), 12):
        row = json.dumps(samples[start:start + 12], separators=(",", ":"))
        print("APP_EARLY" if early else "APP_TIMES", row, flush=True)
    label = "no runtime, socket first syscall" if early else "policy <= before socket <= eBPF <= return"
    print("PASS first sockets", len(samples), label, flush=True)


def fixtures():
    for name in (APP, STRICT):
        shutil.copy(PY, name)
    shutil.copy(PROBE, PROBE_S)
    for file, value in (
        ("nv-bad", "bad format"),
        ("nv-nointerp", "#!/nonexistent\n"),
        ("test-script", '#!/usr/bin/bash\nexec /usr/bin/python3 "$@"\n'),
    ):
        path = Path("/usr/bin") / file
        path.write_text(value)
        path.chmod(0o755)
    with RULES.open("w") as out:
        out.write(f"direct\t{APP}\nstrict\t{STRICT}\ndirect\t{PROBE}\nstrict\t{PROBE_S}\n")
        out.write("direct\t/usr/bin/test-script\nstrict\t/usr/bin/nv-bad\nstrict\t/usr/bin/nv-nointerp\n")
        if Path("/usr/bin/qbittorrent").exists():
            out.write("strict\t/usr/bin/qbittorrent\n")
        if SUITE in ("timing","desktop-timing"):
            for family, kind in KINDS:
                out.write(f"direct\t/usr/bin/early-{family}-{kind}\n")
                out.write(f"strict\t/usr/bin/strict-early-{family}-{kind}\n")
    if SUITE in ("desktop-timing","desktop-bench"):
        RULES.write_text(RULES.read_text().replace("direct\t","routed\t"))


def unsupported(user_command,service):
    assert "bpf" not in Path("/sys/kernel/security/lsm").read_text().strip().split(",")
    apps("arm", ok=False)
    assert not PINS.exists()
    service("start","novpn-apps@1000.socket")
    status=json.loads(sp.check_output(user_command(str(LIB/"joy-boy"),"steam-state"),timeout=10))
    assert status["state"]=="unsupported" and not status["enabled"] and not status["available"],status
    print("PASS unavailable BPF LSM explicitly reported to manager",flush=True)
    for wrap, label in (("/usr/local/bin/novpn", "direct"), (VIA, "via")):
        cmd = user_command(wrap, APP, "-I", LIB / "apps_client.py", "labels", label)
        sp.run(cmd, check=True, timeout=10)
    sp.run(user_command("/usr/local/bin/novpn", "--torrent", "--check"), check=True, timeout=12)
    print("PASS inactive BPF LSM refused before attachment, legacy direct, ViaVPN and torrent preflight work")


def activate_guards(user_command, service):
    original = RULES.read_text()
    RULES.write_text(f"direct\t{APP}\n")
    apps("arm")
    try:
        assert {p.name for p in PINS.glob("nv_*")} == {"nv_launch", "nv_fork", "nv_create"}
        service("start", "novpn-apps@1000.socket")
        for action, mode in (("strict", "strict"), ("remove", "via")):
            sp.check_output(user_command("/usr/local/bin/novpn", "--apps", action, STRICT), timeout=10)
            assert all((PINS / n).exists() for n in ("nv_use", "nv_dial", "nv_egress", "nv_unix_stream", "local", "nv_bind4", "nv_bind6"))
            cmd = user_command(STRICT, "-I", LIB / "apps_client.py", "labels", mode)
            sp.run(cmd, check=True, timeout=8)
        print("PASS light profile has three hooks, first strict rule adds protection before activation", flush=True)
    finally:
        service("stop", "novpn-apps@1000.service", "novpn-apps@1000.socket")
        apps("disarm")
        assert not PINS.exists()
        RULES.write_text(original)


def native_launcher(user_command):
    """Use a real Steam launcher directly, without NoVPN's shortcut or bridge."""
    wrapper = "/usr/bin/steam-launch-wrapper"
    child = "/usr/bin/test-unselected"
    shutil.copy(PY, child)
    previous = RULES.read_text()
    RULES.write_text(previous + "direct\t" + wrapper + "\n")
    apps("reload")
    try:
        # The child has no file rule, so it must inherit across exec, fork
        # and a possible move to a new Steam scope. Keep the system launcher.
        for scope in ("--scope", "--no-scope"):
            for mode in ("direct", "via"):
                cmd = ["/usr/bin/env", "SteamAppId=777", "SteamGameId=777", "STEAM_LAUNCH_WRAPPER_SCOPE=1"]
                if mode == "via":
                    cmd.append(VIA)
                cmd += [wrapper, "--no-journal", scope, "--", child, "-I", LIB / "apps_client.py", "labels", mode]
                sp.run(user_command(*cmd), check=True, timeout=16)
                print("PASS file rule with Steam launcher, no bridge", scope, mode, flush=True)
    finally:
        RULES.write_text(previous)
        apps("reload")


def verify(user_command, ip, wait, service):
    if SUITE=="split-login":
        import apps_network
        service("is-active","--quiet","novpn-split-session@1000.service")
        wait(lambda:Path("/tmp/steam-pending").exists(),6)
        cmd=user_command("/usr/local/bin/novpn","--apps","steam-state")
        state=lambda:sp.check_output(cmd,text=True,timeout=5).strip()
        assert state()=="waiting"
        assert (PINS/"nv_egress").exists()
        with apps_network.servers(ip,wait,split=True):
            wait(lambda:state()=="on",10)
            Path("/tmp/steam-resume").touch()
            wait(lambda:Path("/tmp/steam-active").exists(),10)
            assert Path("/tmp/steam-pending").read_text()==Path("/tmp/steam-active").read_text()
            print("PASS first login armed before user manager, automatic startup blocked until VPN, same PID resumed with CDN DNS",flush=True)
            group=Path("/sys/fs/cgroup/user.slice/user-1000.slice")
            previous=group.stat().st_ino
            service("stop","user@1000.service","user-1000.slice")
            wait(lambda:not group.exists())
            assert sp.check_output(["systemctl","show","user@1000.service","-p","Result","--value"],text=True).strip()=="success"
            Path("/tmp/second-login").touch()
            service("start","user@1000.service")
            service("is-active","--quiet","novpn-split-session@1000.service")
            assert group.stat().st_ino!=previous
            wait(lambda:Path("/tmp/steam-next").exists(),8)
            assert Path("/tmp/steam-next").read_text()!=Path("/tmp/steam-active").read_text()
            assert state()=="on"
            print("PASS logout, fresh cgroup identity, automatic next login and reattached socket guards",flush=True)
        return
    fixtures()
    print("Loading NoVPN application rules", flush=True)
    if SUITE in ("split-dns","split-handover"):
        import apps_network
        apps("arm")
        try:
            if SUITE=="split-dns":
                apps_network.full(user_command,ip,wait,service,apps,True)
            else:
                apps_network.handover(user_command,ip,wait,(service,apps))
            print("PASS strict suite under simultaneous Steam split rules",flush=True)
            return
        finally:
            apps("disarm")
    if SUITE.startswith("split"):
        import apps_split
        return apps_split.run(SUITE,user_command,ip,wait,service,apps,sample)
    if SUITE == "unsupported":
        return unsupported(user_command,service)
    if SUITE == "compat":
        apps("arm")
        native_launcher(user_command)
        print("PASS application filters armed during unchanged 2.3.1 integration scenarios", flush=True)
        return
    if SUITE in ("bulk", "pinned"):
        import apps_bulk

        return apps_bulk.run(user_command, apps, SUITE == "pinned")
    if SUITE == "churn":
        import apps_bench

        return apps_bench.churn(user_command, apps, service)
    if SUITE == "desktop":
        import apps_migration
        return apps_migration.verify(user_command, apps, ip, wait, service)
    if SUITE in ("bench", "quick","desktop-bench"):
        import apps_bench

        return apps_bench.run(user_command, apps, SUITE == "quick")
    if SUITE == "full":
        activate_guards(user_command, service)
    apps("arm" if SUITE == "handover" else "measure")
    try:
        if SUITE == "handover":
            import apps_network

            return apps_network.handover(user_command, ip, wait)
        for command, mode in (([APP], "direct"), ([VIA, APP], "via"), ([STRICT], "strict"), ([PY], "via")):
            cmd = user_command(*command, "-I", LIB / "apps_client.py", "labels", mode)
            sp.run(cmd, check=True, timeout=15)
        first(user_command, 25 if SUITE.endswith("timing") else 1)
        if SUITE.endswith("timing"):
            first(user_command, 5, early=True)
        if SUITE == "full":
            import apps_network

            # Measure only the short probe above. Exercise all routing and
            # leak checks again without a timing hook or clock reads.
            apps("disarm")
            apps("arm")
            live = {p.name for p in PINS.glob("nv_*")}
            assert len(live) == 18 and "nv_witness" not in live
            print("PASS network tests without timing witness", flush=True)
            apps_network.full(user_command, ip, wait, service, apps)
        print("PASS unwrapped socket smoke", flush=True)
    finally:
        apps("disarm")
        assert not PINS.exists()
