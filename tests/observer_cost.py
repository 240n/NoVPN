#!/usr/bin/env python3
"""Measure actual nft commands in a disposable network namespace, without BPF.

Uses the same cgroup as the unprivileged caller but replaces the network stack
before any table is created. No network connections or routing changes on host.
"""

import json
import os
import resource
import socket
import statistics
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.resolve()))
from steam_fixture import Fixture  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import reference_meter as traffic  # noqa: E402


def measure(action, rounds=32):
    def cpu():
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        return usage.ru_stime + usage.ru_utime

    times = []
    cost = []
    for _ in range(rounds):
        start = time.monotonic()
        before = cpu()
        action()
        cost.append((cpu() - before) * 1000)
        times.append((time.monotonic() - start) * 1000)
    return dict(
        rounds=rounds,
        median_wall_ms=round(statistics.median(times), 3),
        median_cpu_ms=round(statistics.median(cost), 3),
        mean_cpu_ms=round(statistics.mean(cost), 3),
    )


def session():
    return os.readlink("/proc/self/ns/net")


def current():
    return Path("/proc/self/cgroup").read_text().split("::")[-1].strip().lstrip("/")


def inside(original, user, script, probe):
    if os.getuid() != 0 or session() == original or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("refusing to run outside a fresh user + network namespace")
    if not user.isdecimal() or f'"{current()}"' not in script:
        raise SystemExit("unexpected cgroup")
    name = "steam" + user

    def nft(*args, data=None):
        return sp.run(
            ["/usr/bin/nft", *args], input=data, text=True, stdout=sp.PIPE, check=True, timeout=4
        ).stdout

    nft("-f", "-", data="add table inet novpn\nadd chain inet novpn session\n")
    nft("-f", "-", data=script)
    stable = script.split("add rule inet novpn session jump")[0]

    def apply():
        assert f"jump {name}" in nft("list", "chain", "inet", "novpn", "session")
        nft("-f", "-", data=stable)

    def audit():
        assert f"jump {name}" in nft("list", "chain", "inet", "novpn", "session")
        assert "novpn-cg-" in nft("list", "chain", "inet", "novpn", name)

    def clear():
        nft("list", "chain", "inet", "novpn", name)
        nft("-f", "-", data=f"flush chain inet novpn {name}\n")

    table = "novpn_meter_test"
    paths = {"demo.scope": (current(), 1)}
    devices = ["testTunnel", "testWifi"]
    nft("-f", "-", data=traffic.program(table, paths, "labWan", devices=devices))

    def whole_table():
        raw = nft("-j", "list", "table", "inet", table)
        assert "seen0" in raw
        traffic.counters(json.loads(raw), paths, devices=devices)

    def counters():
        raw = nft("-j", "list", "counters", "table", "inet", table)
        assert "seen0" not in raw
        traffic.counters(json.loads(raw), paths, devices=devices)

    def generation(n=1):
        return int(sp.check_output([probe, str(n)], text=True, timeout=10).strip())

    before = generation()
    apply()
    version = generation()
    assert version != before
    audit()
    assert version == generation()
    count = 2000
    gen = measure(lambda: generation(count), rounds=10)
    gen["queries_per_round"] = count
    gen["median_cpu_us_each"] = round(gen["median_cpu_ms"] * 1000 / count, 3)
    result = dict(
        generation=gen,
        apply=measure(apply),
        audit=measure(audit),
        meter_table=measure(whole_table),
        counters=measure(counters),
        clear=measure(clear),
    )
    nft("delete", "table", "inet", table)
    nft("delete", "table", "inet", "novpn")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--inside":
        inside(sys.argv[2], sys.argv[3], sys.stdin.read(65536), sys.argv[4])
    elif len(sys.argv) == 2 and os.getuid() != 0:
        with Fixture(os.getuid()) as f:
            if not current().startswith(f.prefix + "/"):
                raise SystemExit("a systemd user session is required")
            rel = current().removeprefix(f.prefix + "/")
            f.steam()
            f.process(rel, 107, "example", 40, dict(SteamAppId=570, SteamGameId=570, NOVPN_ROUTE="direct"))
            f.start(Path(sys.argv[1]).resolve())
            f.expect(rel, status="marked")
            program = f.nft.read_text()
        with tempfile.TemporaryDirectory() as work:
            probe = Path(work) / "generation"
            sp.run(
                [
                    "rustc",
                    "--edition=2021",
                    "-O",
                    str(Path(__file__).with_name("generation_cost.rs")),
                    "-o",
                    probe,
                ],
                check=True,
            )
            sp.run(
                [
                    "unshare",
                    "-Urn",
                    sys.executable,
                    "-I",
                    __file__,
                    "--inside",
                    session(),
                    str(os.getuid()),
                    probe,
                ],
                check=True,
                input=program,
                text=True,
            )
    else:
        raise SystemExit("run as a normal user and pass the observer binary")
