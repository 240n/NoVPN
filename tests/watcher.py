"""Regression check for the frozen 2.0 benchmark baseline only."""

import os
import subprocess as sp
import tempfile
import time
from pathlib import Path


def wait(cond):
    for _ in range(200):
        if cond():
            return
        time.sleep(0.01)
    raise RuntimeError("timeout")


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp).resolve()
    for n in ["proc", "bpf", "state", "cg"]:
        (root / n).mkdir()
    base = root / "cg/user.slice/user-4242.slice/user@4242.service/app.slice"
    base.mkdir(parents=True)
    (root / "conf").write_text('NOVPN_STEAM_VIA_VPN="101"\n')
    for n, cmd in [
        (
            "nft",
            """if [ "$1" = -f ]; then cat >> "$ROOT/nftlog"; fi
exit 0""",
        ),
        (
            "bpfmock",
            """echo "$@" >> "$ROOT/bpflog"
if [ "$1" = attach ]; then touch "$4"; else unlink "$3"; fi""",
        ),
    ]:
        p = root / n
        p.write_text("#!/bin/sh\n" + cmd + "\n")
        p.chmod(0o755)
    env = {**os.environ, "ROOT": str(root), "NOVPN_STEAM_INTERVAL": "2"}
    for k, val in dict(
        CGROUP_ROOT="cg",
        PROC="proc",
        BPF_FS="bpf",
        BPF_HELPER="bpfmock",
        NFT="nft",
        STATE_DIR="state",
        CONF="conf",
    ).items():
        env["NOVPN_" + k] = str(root / val)
    state = root / "state/steam-4242"
    proc = sp.Popen(
        [str(Path(__file__).resolve().parent / "fixtures" / "steam-watch-2.0.sh"), "4242"], env=env
    )
    try:
        wait(lambda: (root / "nftlog").exists())
        for app, route, desired in [(125, "direct", "direct"), (126, "vpn", "vpn"), (101, "", "vpn")]:
            pid = str(app + 4242)
            p = root / "proc" / pid
            p.mkdir()
            (p / "environ").write_bytes(("NOVPN_ROUTE=" + route + "\0").encode())
            name = f"app-steam-app{app}-{pid}.scope"
            cg = base / name
            start = time.monotonic()
            cg.mkdir()
            time.sleep(0.012)
            (cg / "cgroup.procs").write_text(pid + "\n")
            wait(
                lambda name=name, desired=desired: (
                    state.exists() and name + " " + desired in state.read_text()
                )
            )
            print(app, desired, "observed at", round(time.monotonic() - start, 3))
            assert time.monotonic() - start < 1.5
            (cg / "cgroup.procs").unlink()
            cg.rmdir()
            wait(lambda: not state.read_text())
        lines = (root / "bpflog").read_text().splitlines()
        assert (
            len(lines) == 2
            and lines[0].startswith("attach ")
            and lines[1].startswith("detach ")
            and lines[0].split()[-1] == lines[1].split()[-1]
            and lines[0].endswith("u4242-app-steam-app125-4367")
        ), lines
        assert (
            "app125-4367.scope" in (root / "nftlog").read_text()
            and "app126" not in (root / "nftlog").read_text()
        )
    finally:
        proc.terminate()
        proc.wait(timeout=2)
    assert not state.exists() and proc.returncode == 0
    print("watcher tests passed")
