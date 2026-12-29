"""CPU measurements for the guest only. Do not mix timed kernel stats with A/B."""
import ctypes
import json
import os
import struct
import subprocess as sp
import time
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
PROBE = "/usr/bin/app-probe"
STRICT = "/usr/bin/strict-probe"
LEGACY = "/usr/local/bin/novpn"
CONTROL = "/usr/bin/bench-control"
MARK = 0x2024
SYS = ctypes.CDLL(None, use_errno=True)
SYS.syscall.restype = ctypes.c_long
PINS = Path("/sys/fs/bpf/novpn_apps_1000")


def bpf(command, attr):
    ret = SYS.syscall(321, command, attr, len(attr))
    if ret < 0:
        num = ctypes.get_errno()
        raise OSError(num, os.strerror(num))
    return ret


def info(fd):
    buffer = ctypes.create_string_buffer(256)
    bpf(15, struct.pack("=IIQ", fd, len(buffer), ctypes.addressof(buffer)))
    return buffer.raw


def stats():
    result = {}
    for path in sorted(PINS.glob("nv_*")):
        name = ctypes.create_string_buffer(os.fsencode(path))
        link = bpf(7, struct.pack("=QII", ctypes.addressof(name), 0, 0))
        try:
            progid = struct.unpack_from("=I", info(link), 8)[0]
            prog = bpf(13, struct.pack("=III", progid, 0, 0))
            try:
                # Linux UAPI bpf_prog_info.run_time_ns, run_cnt.
                result[path.name] = struct.unpack_from("=QQ", info(prog), 192)
            finally:
                os.close(prog)
        finally:
            os.close(link)
    return result


def processes():
    seen = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            exe = os.readlink(path / "exe")
            if "/novpn/" not in exe and not exe.endswith("/dnsmasq"):
                continue
            for tid in (path / "task").iterdir():
                seen[(path.name, tid.name, exe)] = int((tid / "schedstat").read_text().split()[0])
        except (OSError, ValueError):
            pass
    return seen


def show(label, values):
    print(label, json.dumps(values, separators=(",", ":")), flush=True)


def idle(active, seconds):
    start = processes()
    hooks = stats() if active else {}
    t = time.monotonic_ns()
    time.sleep(seconds)
    elapsed = time.monotonic_ns()-t
    tail = stats() if active else {}
    end = processes()
    usage = {}
    for key in start.keys() & end.keys():
        exe = Path(key[-1]).name
        usage[exe] = usage.get(exe, 0) + end[key]-start[key]
    kernel = {k:[a - hooks[k][0], b - hooks[k][1]] for k, (a, b) in tail.items()}
    assert usage and len(usage) >= 2, usage
    show("APP_IDLE", dict(enabled=active, elapsed_ns=elapsed, services_ns=usage, hooks=kernel,
                        changed_threads=len(start.keys() ^ end.keys())))


def run(user_command, apps, quick=False):
    import shutil
    shutil.copy(PROBE, CONTROL)
    duration = 1 if quick else 15
    n = 10000 if quick else 80000
    exchanges = 120 if quick else 1500
    rounds = 2 if quick else 9
    flag = Path("/proc/sys/kernel/bpf_stats_enabled")

    def trial(active, label, kind, count, extra=None):
        cmd, expected = {
            "control":([CONTROL], 0),
            "legacy":([LEGACY, "--dns=system", CONTROL], MARK),
            "legacy-strict":([LEGACY, "--torrent", CONTROL], MARK),
            "auto":([PROBE], MARK),
            "strict":([STRICT], MARK),
        }[label]
        before = stats() if extra else {}
        started = time.monotonic_ns()
        raw = sp.check_output(user_command(*cmd, kind, str(count), str(expected)), timeout=35)
        elapsed = time.monotonic_ns()-started
        cpu, wall = map(int, raw.split())
        row = dict(enabled=active, mode=label, work=kind, n=count, cpu_ns=cpu, wall_ns=wall, elapsed_ns=elapsed)
        if extra:
            delta = {k:[a - before[k][0], b - before[k][1]] for k, (a, b) in stats().items()}
            if kind == "batch":
                assert delta["nv_create"][1] >= count, delta
            elif "nv_egress" in delta:
                assert min(delta[name][1] for name in ("nv_egress", "nv_ingress")) >= count, delta
            row["hooks"] = delta
        return row
    # Counter collection is only enabled during the idle and attribution
    # samples. It adds measurement overhead even to unrelated kernel programs.
    profiles = Path("/etc/novpn-apps/1000.rules")
    full = profiles.read_text()
    native = Path("/apps-suite").read_text()=="desktop-bench"
    light = ("routed" if native else "direct") + f"\t{PROBE}\n"
    paced = 30 if quick else 1200
    flag.write_text("1")
    try:
        idle(False, duration)
        profiles.write_text(light)
        apps("arm")
        try:
            idle(True, duration)
            assert len(stats()) == 3 + native
            row = trial(True, "auto", "paced", paced, True)
            row["profile"] = "light"
            show("APP_HOOKS", row)
        finally:
            apps("disarm")
            profiles.write_text(full)
        apps("arm")
        try:
            idle(True, duration)
            assert len(stats()) == 16 + native
            for key in ("auto", "strict"):
                row = trial(True, key, "paced", paced, True)
                row["profile"] = "full"
                show("APP_HOOKS", row)
            for mode in ("control", "auto", "strict"):
                show("APP_HOOKS", trial(True, mode, "batch", n, True))
            for mode in ("auto", "strict"):
                show("APP_HOOKS", trial(True, mode, "exchange", exchanges, True))
        finally:
            apps("disarm")
    finally:
        flag.write_text("0")
    # Warm up both cases. The process CPU clock excludes the launcher's
    # setup time and the servers. The order alternates each round.
    trial(False, "control", "batch", 2000)
    trial(False, "legacy", "exchange", 40)
    for i in range(rounds):
        for active in ([False, True] if i%2 == 0 else [True, False]):
            if active:
                apps("arm")
            try:
                jobs = [("control", "batch", n), ("legacy", "batch", n), ("legacy", "exchange", exchanges)]
                if not active:
                    jobs.extend([("legacy-strict", "batch", n), ("legacy-strict", "exchange", exchanges)])
                if active:
                    jobs.extend([("auto", "batch", n), ("strict", "batch", n), ("auto", "exchange", exchanges), ("strict", "exchange", exchanges)])
                if i%2:
                    jobs.reverse()
                for key, work, count in jobs:
                    row = trial(active, key, work, count)
                    row["round"] = i
                    show("APP_CPU", row)
            finally:
                if active:
                    apps("disarm")
    print("PASS interleaved CPU control, legacy mark, unwrapped direct and strict", flush=True)


def failed_state(record):
    pid = int(record.name.split("-")[-1])
    path = ctypes.create_string_buffer(os.fsencode(PINS / "tasks"))
    data = ctypes.create_string_buffer(32)
    fd = bpf(7, struct.pack("=QII", ctypes.addressof(path), 0, 0))
    task = os.pidfd_open(pid)
    try:
        index = ctypes.c_uint(task)
        args = struct.pack("=IIQQQ", fd, 0, ctypes.addressof(index), ctypes.addressof(data), 0)
        try:
            bpf(1, args)
            value = struct.unpack("=IIQQQ", data.raw)
        except OSError as err:
            value = str(err)
        print("MARK_MISMATCH", pid, record.read_text(), "task", value, flush=True)
    finally:
        os.close(task)
        os.close(fd)
        record.unlink()


def churn(user_command, apps, service):
    """Saturate the rule map and check correctness under concurrent exec()."""
    folder = "/usr/lib/nv-load/"
    Path(folder).mkdir()
    prefix = folder + "a" * (255 - len(folder) - 3)
    rules = Path("/etc/novpn-apps/1000.rules")
    entries = []
    for i in range(512):
        name = f"{prefix}{i:03}"
        os.link(PROBE, name)
        entries.append(("direct", "via", "strict")[i % 3] + "\t" + name + "\n")
    rules.write_text("".join(entries))
    flag = Path("/proc/sys/kernel/bpf_stats_enabled")

    def launch(profile, index):
        start = stats() if profile != "off" else {}
        with sp.Popen(user_command(PROBE, "churn", profile), stdout=sp.PIPE) as worker:
            until = time.monotonic() + 28
            while worker.poll() is None:
                for record in Path("/tmp").glob("nv-failed-*"):
                    failed_state(record)
                assert time.monotonic() < until
                time.sleep(0.03)
            raw = worker.stdout.read()
        end = stats() if profile != "off" else {}
        delta = {k: [a - start[k][0], b - start[k][1]] for k, (a, b) in end.items()}
        if worker.returncode != 0:
            print("COUNTS AT FAILURE", delta, flush=True)
            raise RuntimeError("Incorrect mark under load")
        if start:
            assert len(start) == 16 and "nv_witness" not in start
            for name in ("nv_fork", "nv_launch", "nv_create"):
                assert delta[name][1] >= 512, (name, delta[name])
        show("APP_CHURN", dict(mode=profile, n=512, round=index, wall_ns=int(raw), hooks=delta))

    def edit(*args, ok=True):
        response = sp.run(user_command(LEGACY, "--apps", *args), capture_output=True, timeout=16)
        assert (response.returncode == 0) == ok, response.stderr
        return response.stdout.decode()

    flag.write_text("1")
    try:
        for i in range(50):
            launch("off", i)
            apps("arm")
            try:
                if i == 0:
                    service("start", "novpn-apps@1000.socket")
                    try:
                        assert edit("list") == rules.read_text()
                        edit("strict", PROBE, ok=False)
                        assert edit("list") == rules.read_text()
                    finally:
                        service("stop", "novpn-apps@1000.service", "novpn-apps@1000.socket")
                    too_long = f"{prefix}0000"
                    os.link(PROBE, too_long)
                    rules.write_text("direct\t" + too_long + "\n")
                    apps("reload", ok=False)
                    rules.write_text("".join(entries))
                    print("PASS 512 rules at 255 bytes, overflow and 256-byte path refused, old rules intact",
                          flush=True)
                for profile in ("miss", "mixed"):
                    launch(profile, i)
            finally:
                apps("disarm")
    finally:
        flag.write_text("0")
    print("PASS 76800 child launches in groups of four, three modes, full table and unchanged parent", flush=True)
