"""Guest-only TCP/UDP SO_MARK latency probe. Never connects or sends a packet."""

import json
import os
import resource
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.marktest=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Use tests/benchmark_mark.py. Do not execute on a host.")

CFG = json.loads(Path("/lab.json").read_text())
VERSIONS = CFG["versions"]
LEGACY = "v2.0.0-rc.1"
NATIVE_NFT = ("v2.1.0-rc.6", "v2.1.0-rc.7", "v2.1.0-rc.8", "v2.2.0-rc.1", "v2.2.0", "v2.2.1", "v2.2.2", "v2.2.3", "v2.2.4", "v2.3.0-rc.1", "v2.3.0", "v2.3.1", "v2.3.2-rc.1", "v2.3.2-rc.2", "v2.3.2-rc.3", "v2.3.2-rc.4", "v2.3.2-rc.5", "v2.3.2-rc.7", "v2.3.2-rc.8", "v2.3.2-rc.9", "v2.3.2", "v2.4.0-rc.3", "v2.4.0-rc.4", "v2.4.0-rc.5", "v2.4.0", "v2.4.1-rc.1", "v2.4.1", "v2.5.0-rc.1", "v2.5.0", "v2.5.1", "v2.6.0", "v2.6.1", "v2.6.2", "v2.6.3")
LIB = Path("/usr/local/lib/novpn")
SESSION = Path("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service")
APP = SESSION / "app.slice"
DIRECT = SESSION / "novpn.slice"
BPF = Path("/sys/fs/bpf")
STATE = Path("/run/novpn/steam-1000")
NFT = Path("/usr/bin/nft")
RECEIVED = Path("/run/late-member")
MARK = 0x2024


def user():
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)


def socket_pair():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp_mark = tcp.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp_mark = udp.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
    assert tcp_mark in (0, MARK) and udp_mark in (0, MARK)
    return tcp_mark, udp_mark


def probe(case):
    assert os.getuid() == 1000
    if case.startswith(("chain_", "wide_")) and case != "chain_0":
        # Exec clears all evidence on this branch. Only its original parent
        # (the launcher) carries the two AppID fields and the route choice.
        rc = sp.call([sys.executable, "-IBu", "/guest.py", "branch", case], env={})
        raise SystemExit(rc)
    child = None
    limit = {"new_service": 2.0, "system": 0.8, "pre_marked": 0.25}.get(case, 16)
    if case in ("at_commit", "child_5ms"):
        # A real child without Steam or NoVPN environment variables.
        child = sp.Popen(["/usr/bin/sleep", "40"], env={})
    try:
        sample_sockets([child.pid] if child else [], limit)
    finally:
        if child:
            child.terminate()
            child.wait(timeout=2)


def branch(case):
    """The last, untagged descendant samples its own newly created sockets."""
    assert os.getuid() == 1000 and not {"SteamAppId", "SteamGameId", "NOVPN_ROUTE"}.intersection(os.environ)
    shape, number = case.split("_")
    count = int(number)
    assert (shape == "chain" and count in (1, 8, 16)) or (shape == "wide" and count == 48)
    ids = [os.getpid()]
    siblings = []
    try:
        for i in range(count - 1):
            pid = os.fork()
            if pid:
                if shape == "wide" and i < count - 2:
                    siblings.append(pid)
                    ids.append(pid)
                    continue
                _, status = os.waitpid(pid, 0)
                assert os.waitstatus_to_exitcode(status) == 0
                return
            if shape == "wide" and i < count - 2:
                time.sleep(40)
                os._exit(1)
            siblings.clear()
            ids.append(os.getpid())
        sample_sockets(ids, 16)
    finally:
        for pid in siblings:
            os.kill(pid, 15)
            os.waitpid(pid, 0)


def sample_sockets(members, limit):
    assert socket_pair() == (0, 0)
    print(json.dumps(members), flush=True)
    start = int(sys.stdin.readline())
    tcp_time = udp_time = None
    first = None
    cycles = 0
    # Keep a TCP socket created at the start. It must not be retroactively
    # marked after a cgroup socket-create hook has been attached.
    with socket.socket() as held:
        initial = held.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
        while True:
            tcp_mark, udp_mark = socket_pair()
            elapsed = (time.monotonic_ns() - start) / 1e6
            cycles += 1
            if first is None:
                first = [tcp_mark, udp_mark]
                first_ms = elapsed
            if tcp_mark == MARK and tcp_time is None:
                tcp_time = elapsed
            if udp_mark == MARK and udp_time is None:
                udp_time = elapsed
            if (tcp_time is not None and udp_time is not None) or elapsed >= limit * 1000:
                break
            time.sleep(0.001 if elapsed < 400 else 0.005)
        final = held.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
    result = dict(
        tcp_ms=round(tcp_time, 3) if tcp_time is not None else None,
        udp_ms=round(udp_time, 3) if udp_time is not None else None,
        both_ms=round(max(tcp_time, udp_time), 3)
        if tcp_time is not None and udp_time is not None
        else None,
        initial=first == [MARK, MARK],
        first_ms=round(first_ms, 3),
        first_held_mark=initial,
        changed=final != initial,
        cycles=cycles,
        limit_ms=round(limit * 1000),
        elapsed_ms=round(elapsed, 3),
    )
    print(json.dumps(result), flush=True)
    sys.stdin.readline()


def wait(condition, timeout=5):
    stop = time.monotonic() + timeout
    while time.monotonic() < stop:
        if condition():
            return
        time.sleep(0.002)
    raise RuntimeError("guest condition timed out")


def read(path):
    try:
        return path.read_text()
    except OSError:
        return ""


def slice_mark(version, action):
    extra = [hex(MARK)] if action == "attach" else []
    if version in ("v2.1.0-rc.4", "v2.1.0-rc.5", *NATIVE_NFT):
        command = [
            LIB / "novpn-steam-rs",
            "--mark-slice",
            "1000",
            str(DIRECT.stat().st_ino),
            action,
            *extra,
        ]
    else:
        command = [LIB / "novpn-bpf", action, DIRECT, *extra, BPF / "novpn-1000"]
    before = time.monotonic_ns()
    sp.run(command, check=True)
    elapsed = round((time.monotonic_ns() - before) / 1e6, 3)
    assert (BPF / "novpn-1000").exists() == (action == "attach")
    return elapsed


def configure(version):
    src = Path("/") / version
    for name in (
        "novpn-steam-watch",
        "novpn-bpf",
        "novpn-core",
        "novpn-steam-rs",
        "novpn-steam-shell",
        "steam-bridge",
        "novpn-first",
    ):
        dest = LIB / name
        dest.unlink(missing_ok=True)
        if (src / name).exists():
            dest.symlink_to(src / name)
    Path("/etc/novpn.conf").write_bytes((src / "novpn.conf").read_bytes())
    sp.run(
        [NFT, "-f", "-"],
        input="add table inet novpn\nadd chain inet novpn session\n",
        text=True,
        check=True,
    )
    attach_ms = slice_mark(version, "attach")
    for path in (STATE, STATE.with_suffix(".tsv")):
        path.unlink(missing_ok=True)
    log = Path("/run/watcher.log")
    env = os.environ.copy()
    if version in NATIVE_NFT and "at_commit" in CFG.get("first_cases", ()):
        env["LD_LIBRARY_PATH"] = "/lab-api"
    with log.open("w") as stream:
        watcher = sp.Popen([LIB / "novpn-steam-watch", "1000"], stdout=stream, stderr=stream, env=env)
    try:
        if version == LEGACY:
            wait(lambda: "cgroup event monitoring active" in read(log))
            assert "BPF socket mark unavailable" not in read(log)
        else:
            wait(lambda: "v21\tevents\tok" in read(STATE.with_suffix(".tsv")))
        time.sleep(0.10)
        assert watcher.poll() is None
        return watcher, attach_ms
    except BaseException:
        print(read(log))
        raise


def resources(watcher):
    base = Path("/proc") / str(watcher.pid)
    summary = {}
    for line in read(base / "smaps_rollup").splitlines():
        fields = line.split()
        if fields[0] in ("Rss:", "Pss:"):
            summary[fields[0][:-1].lower() + "_kib"] = int(fields[1])
    summary["open_fds"] = len(list((base / "fd").iterdir()))
    return summary


def cleanup(watcher, version, block, attach_ms, warm=None):
    # All probes have been reaped. Only the watcher is waited for in this
    # interval, including its own children (nft, preferences and helpers).
    final = resources(watcher) if warm else None
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    watcher.terminate()
    watcher.wait(timeout=5)
    assert watcher.returncode == 0
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    assert cpu > 0
    detach_ms = slice_mark(version, "detach")
    print(
        "WATCH "
        + json.dumps(
            dict(
                version=version,
                block=block,
                cpu_ms=round(cpu * 1000, 3),
                after_warmup=warm,
                before_exit=final,
                user_slice_attach_ms=attach_ms,
                user_slice_detach_ms=detach_ms,
            )
        ),
        flush=True,
    )
    sp.run([NFT, "delete", "table", "inet", "novpn"], check=True)


def move(group, pid):
    (group / "cgroup.procs").write_text(str(pid))


def rendezvous(group, child, *, native=False):
    # In this one scenario the new process joins exactly at the first nft
    # transaction. There is no artificial pause and no change to the observer.
    # In 2.0 the socket hook precedes this step. In 2.1 the order is reversed.
    assert group.parent == APP and child > 1 and group.name.startswith("app-steam-app570-")
    RECEIVED.unlink(missing_ok=True)
    if native:
        launcher = int(group.stem.rsplit("-", 1)[1])
        Path("/run/join-commit").write_text(f"{launcher} {child}\n")
        return
    real = NFT.with_name("nft-real")
    NFT.rename(real)
    NFT.write_text(
        "#!/usr/bin/bash\n"
        'if [[ "$*" == "-f -" && ! -f /run/late-member ]]; then\n'
        f"  echo {child} > {group}/cgroup.procs || exit 1\n"
        "  echo moved >/run/late-member\n"
        'fi\nexec /usr/bin/nft-real "$@"\n'
    )
    NFT.chmod(0o755)


def measure(version, block, case, i, watcher):
    env = dict(
        PATH="/usr/bin:/bin",
        HOME="/home/test",
        SteamAppId="570",
        SteamGameId="570",
        NOVPN_ROUTE="vpn" if case == "system" else "direct",
    )
    proc = sp.Popen(
        [sys.executable, "-IBu", "/guest.py", case],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        text=True,
        env=env,
        preexec_fn=user,
    )
    try:
        children = json.loads(proc.stdout.readline())
        child = children[0] if children else 0
        tree = case.startswith(("chain_", "wide_"))
        group = APP / f"app-steam-app570-{proc.pid}.scope"
        if case == "new_service" or tree:
            group = APP / f"vendor-launch-{proc.pid}.service"
        elif case == "pre_marked":
            group = DIRECT / f"novpn-{proc.pid}.scope"
        if case == "at_commit":
            rendezvous(group, child)
        group.mkdir()
        t0 = time.monotonic_ns()
        move(group, proc.pid)
        joined_ms = (time.monotonic_ns() - t0) / 1e6
        if tree:
            for pid in children:
                move(group, pid)
            ready_ms = (time.monotonic_ns() - t0) / 1e6
        proc.stdin.write(str(t0) + "\n")
        proc.stdin.flush()
        child_ms = None
        if case == "child_5ms":
            time.sleep(max(0, (t0 + 5_000_000 - time.monotonic_ns()) / 1e9))
            move(group, child)
            child_ms = round((time.monotonic_ns() - t0) / 1e6, 3)
        row = json.loads(proc.stdout.readline())
        row.update(version=version, block=block, case=case, index=i, joined_ms=round(joined_ms, 3))
        if tree:
            # Never include a partial group or a decision relying on the
            # old Steam scope name. The neutral name has no embedded AppID.
            chain = [proc.pid, *children]
            if case == "wide_48":
                chain = [proc.pid, children[0], children[-1]]

            def confirmed():
                for line in read(STATE.with_suffix(".tsv")).splitlines():
                    fields = line.split("\t")
                    if len(fields) >= 10 and fields[0] == "app.slice/" + group.name:
                        seen = [int(x.split(":")[0]) for x in fields[9].split(",") if x]
                        return (
                            fields[2:5] == ["570", "direct", "direct"]
                            and fields[6] == ("parent" if children else "appid")
                            and fields[7:9] == ["marked", str(len(children) + 1)]
                            and (
                                seen == chain
                                if case != "wide_48"
                                else len(seen) == 3 and seen[:2] == chain[:2] and seen[-1] in children[1:]
                            )
                        )
                return False

            wait(confirmed)
            row.update(last_join_ms=round(ready_ms, 3), members=1 + len(children), depth=len(chain))
        if child_ms is not None:
            row["child_ms"] = child_ms
        expected = case != "system" and not (case == "new_service" and version == LEGACY)
        if case != "pre_marked" and (case != "new_service" or version != LEGACY):
            wait(lambda: group.name in read(STATE))
        if case == "at_commit":
            assert RECEIVED.exists() and str(child) in (group / "cgroup.procs").read_text().split()
            NFT.with_name("nft-real").replace(NFT)
        assert watcher.poll() is None
        if case == "system" or not expected:
            assert row["tcp_ms"] is None and row["udp_ms"] is None, row
        else:
            assert row["both_ms"] is not None, row
        if case == "pre_marked":
            assert row["initial"] and row["first_held_mark"] == MARK, row
        assert not row["changed"], row
        proc.stdin.write("finish\n")
        proc.stdin.flush()
        assert proc.wait(timeout=4) == 0
        group.rmdir()
        wait(lambda: group.name not in read(STATE) and group.name not in read(STATE.with_suffix(".tsv")))
        assert watcher.poll() is None
        time.sleep(0.01)
        return row
    except BaseException:
        print("Failure", version, block, case, i, flush=True)
        print(
            read(Path("/run/watcher.log"))[-1600:], read(STATE), read(STATE.with_suffix(".tsv")), flush=True
        )
        raise
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def measure_first(version, block, case, i, watcher):
    """The guest, not the launcher, moves the UID 1000 process after the hook.
    Clock starts immediately before the move. No settling time or contact with
    the watcher precedes the game's first four sockets.
    """
    via = case == "via"
    prefix = "viavpn " if via else ""
    if case == "new_service":
        prefix = "'/usr/bin/bgmod' -- env gamemoderun "
    command = (
        prefix
        + """/usr/bin/steam-launch-wrapper -- /usr/bin/reaper SteamLaunch AppId=570 -- /usr/bin/game 'two words' '' '$literal;*' "$0" "$1" """
    )
    env = dict(
        PATH="/usr/bin:/bin",
        HOME="/home/test",
        SteamAppId="570",
        SteamGameId="570",
        NOVPN_STEAM_CLIENT="1",
        NOVPN_DNS="direct",
        NOVPN_ROUTE="direct",
    )
    stage = DIRECT / "novpn-40.scope"

    def before():
        move(stage, os.getpid())
        user()

    child = None
    if case == "at_commit":
        child = sp.Popen(["/usr/bin/sleep", "40"], preexec_fn=before, env=env)

    def cpu():
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        return usage.ru_stime + usage.ru_utime

    launched = time.monotonic_ns()
    cpu_start = cpu()
    proc = sp.Popen(
        [LIB / "steam-bridge", "-c", command, "argument 0", "argument 1"],
        preexec_fn=before,
        env=env,
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        text=True,
    )
    try:
        launcher = int(proc.stdout.readline())
        assert str(launcher) in (stage / "cgroup.procs").read_text().split()
        group = stage
        if case != "pre_marked":
            group = APP / (
                f"vendor-launch-{launcher}.service"
                if case == "new_service"
                else f"app-steam-app570-{launcher}.scope"
            )
            if child:
                rendezvous(group, child.pid, native=version in NATIVE_NFT)
            group.mkdir()
        t0 = time.monotonic_ns()
        if group != stage:
            move(group, launcher)
        moved = time.monotonic_ns() if group != stage else t0
        proc.stdin.write("game\n")
        proc.stdin.flush()
        ts, first = json.loads(proc.stdout.readline())
        assert t0 < ts
        if group != stage:
            # At the commit race the state may briefly say nft-only. Wait
            # for the final verdict only AFTER recording the first sockets.
            def complete():
                for line in read(STATE.with_suffix(".tsv")).splitlines():
                    fields = line.split("\t")
                    if len(fields) >= 8 and fields[0] == str(group.relative_to(SESSION)):
                        return fields[7] == ("system" if via else "marked")
                return False

            wait(complete)
        if child:
            assert RECEIVED.exists() and str(child.pid) in (group / "cgroup.procs").read_text().split()
            if version in NATIVE_NFT:
                assert read(RECEIVED).strip() == "native"
            else:
                NFT.with_name("nft-real").replace(NFT)
        proc.stdin.write("second\n")
        proc.stdin.flush()
        held, fresh = json.loads(proc.stdout.readline())
        assert proc.wait(timeout=4) == 0
        cpu_ms = round((cpu() - cpu_start) * 1000, 3)
        expected = [0 if via else MARK] * 4
        if version in ("v2.1.0-rc.5", *NATIVE_NFT) or via or case == "pre_marked":
            assert first == expected, (first, expected)
        assert fresh == expected and first == held, (first, held, fresh)
        if child:
            child.terminate()
            child.wait(timeout=4)
        if group != stage:
            group.rmdir()
            wait(lambda: group.name not in read(STATE.with_suffix(".tsv")))
        assert watcher.poll() is None
        time.sleep(0.01)
        return dict(
            version=version,
            block=block,
            case=case,
            index=i,
            initial=first == expected,
            changed=first != held,
            first=first,
            held=held,
            fresh=fresh,
            first_ms=round((ts - t0) / 1e6, 3),
            move_ms=round((moved - t0) / 1e6, 3),
            after_move_ms=round((ts - moved) / 1e6, 3),
            launch_ms=round((ts - launched) / 1e6, 3),
            launch_cpu_ms=cpu_ms,
        )
    except BaseException:
        print(
            "Failure",
            version,
            block,
            case,
            i,
            read(Path("/run/watcher.log"))[-1000:],
            read(STATE.with_suffix(".tsv")),
            flush=True,
        )
        raise
    finally:
        for p in (proc, child):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait()


def main():
    APP.mkdir(parents=True)
    DIRECT.mkdir()
    client = DIRECT / "novpn-40.scope"
    client.mkdir()
    # Leave one idle Steam-like client and eleven helpers in the same scope
    # for every version. These are sleeping stand-ins, with no network access.
    for name in ("steam", "steamwebhelper"):
        Path("/tmp", name).symlink_to("/usr/bin/sleep")
    background = []
    for i in range(12):
        exe = "steamwebhelper" if i else "steam"
        p = sp.Popen(
            ["/tmp/" + exe, "24000"],
            preexec_fn=user,
            env=dict(HOME="/home/test", NOVPN_STEAM_CLIENT="1", NOVPN_ROUTE="direct"),
        )
        move(client, p.pid)
        background.append(p)
    n = CFG["count"]
    cases = [
        ("pre_marked", n),
        ("standard", n),
        ("child_5ms", max(1, n // 2)),
        ("new_service", 1 if CFG["smoke"] else 2),
        ("system", 1),
        ("at_commit", 1),
    ]
    if CFG["chains"]:
        cases = [(key, n) for key in ("chain_0", "chain_1", "chain_8", "chain_16", "wide_48")]
    run_sample = measure
    if CFG.get("first_cases"):
        cases = [(case, n) for case in CFG["first_cases"]]
        run_sample = measure_first
    for block in range(CFG["blocks"]):
        offset = block % len(VERSIONS)
        order = VERSIONS[offset:] + VERSIONS[:offset]
        if (block // len(VERSIONS)) % 2:
            order.reverse()
        if CFG.get("reverse_order"):
            order.reverse()
        for version in order:
            watcher, attach_ms = configure(version)
            warm = None
            try:
                # The warm-up is excluded even when the version runs first.
                run_sample(version, block, "standard", -1, watcher)
                if CFG.get("first_cases"):
                    warm = resources(watcher)
                for case, count in cases:
                    for i in range(count):
                        r = run_sample(version, block, case, i, watcher)
                        print("SAMPLE " + json.dumps(r, separators=(",", ":")), flush=True)
            finally:
                cleanup(watcher, version, block, attach_ms, warm)
    for p in background:
        p.terminate()
        p.wait()
    print("PASS mark comparison", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "branch":
        branch(sys.argv[2])
    elif len(sys.argv) > 1:
        probe(sys.argv[1])
    else:
        main()
