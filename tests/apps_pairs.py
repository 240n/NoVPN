"""Same-boot paired timings. Both arm commands operate only inside the VM."""
import ctypes
import os
from pathlib import Path
import select
import shutil
import struct
import subprocess as sp
import time

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
from apps_bench import bpf, info, stats, show, PROBE, PINS
import apps_network as nw

LIB = Path("/usr/local/lib/novpn")
CONTROL = LIB / "control/novpn-core"
CURRENT = LIB / "novpn-core"
PLAN = {"paced": 360, "exchange": 12000}
AFFINITY = "import os,sys;os.sched_setaffinity(0,{1});assert os.sched_getaffinity(0)=={1};os.execv(sys.argv[1],sys.argv[1:])"


def actual_map():
    name = ctypes.create_string_buffer(os.fsencode(PINS / "device"))
    fd = bpf(7, struct.pack("=QII", ctypes.addressof(name), 0, 0))
    try:
        # bpf_map_info: type, id, key_size, value_size, max_entries, flags.
        kind, ident, key, value, count, flags = struct.unpack_from("=6I", info(fd))
        assert ident > 0 and (key, value, count) == (4, 8, 1)
        assert (kind, flags) in ((1, 0), (2, 1 << 10)), (kind, flags)
        return kind, ident
    finally:
        os.close(fd)


def sample(user_command, script, game, workload, count):
    args = user_command("/usr/bin/env", "NOVPN_LAB_FENCE=1", "/usr/bin/python3", "-I", "-c",
                        AFFINITY, str(script), str(game), workload, str(count), str(0x4a420005))
    with sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE) as task:
        assert select.select([task.stdout], [], [], 9)[0] and task.stdout.readline() == b"READY\n"
        time.sleep(.1)
        start = stats()
        task.stdin.write(b"1")
        task.stdin.flush()
        assert select.select([task.stdout], [], [], 15)[0]
        line = task.stdout.readline()
        end = stats()
        assert task.communicate(b"1",timeout=8) == (b"",None) and task.returncode == 0
    cpu, wall = map(int,line.split())
    data = {}
    for key in ("nv_egress", "nv_ingress", "nv_use"):
        delta = [a-b for a,b in zip(end[key],start[key],strict=True)]
        assert delta[0] > 0 and delta[1] >= count, (workload,key,delta)
        data[key] = delta
    return dict(n=count, cpu_ns=cpu, wall_ns=wall, hooks=data)


def run(user_command, apps, service, game, script):
    # The arm command creates the per-app maps and programs. Between
    # rounds all links are detached. Daemon, peers and guest stay the same.
    service("stop", "novpn-network.service", "novpn-apps@1000.service", "novpn-apps@1000.socket")
    apps("disarm")
    assert not PINS.exists() and CONTROL.exists()
    script.write_text('#!/bin/sh\nexec "$@"\n')
    shutil.copy(PROBE, game)
    policy = Path("/etc/novpn-apps/1000.steam")
    policy.write_text(f"on\tauto\nsteam\t{script}\ndir-auto\t{game.parent}\n")
    policy.chmod(0o600)
    flag = Path("/proc/sys/kernel/bpf_stats_enabled")
    flag.write_text("1")
    before = nw.counters()
    issued = set()
    try:
        for index in range(12):
            order = [(1, CONTROL), (2, CURRENT)]
            if index % 2:
                order.reverse()
            for kind, core in order:
                sp.run([core, "apps", "arm", "1000"], check=True, timeout=12)
                try:
                    actual, ident = actual_map()
                    assert actual == kind and ident not in issued
                    issued.add(ident)
                    assert (PINS/"guard").exists() and (PINS/"nv_egress").exists()
                    time.sleep(.2)
                    row = {job: sample(user_command,script,game,job,n) for job, n in PLAN.items()}
                    show("SPLIT_AB", dict(pair=index, kind=kind, map_id=ident, **row))
                finally:
                    sp.run([core, "apps", "disarm", "1000"], check=True, timeout=12)
                    assert not PINS.exists()
        delta = nw.diff(before,"same-boot")
        expected = 24 * sum(x+10 for x in PLAN.values())
        assert delta["wan_data"] == expected and delta["vpn_data"] == delta["tun_data"] == 0, delta
        print("PASS 12 alternating pairs on vCPU 1, distinct map IDs and verified real map types", flush=True)
    finally:
        flag.write_text("0")
