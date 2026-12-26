#!/usr/bin/env python3
"""Read-only live cgroup test. Uses temporary, unmarked user units.

Does not start Steam, touch nftables, change settings, or open any connections.
Only the dummy launcher and dummy child run in each temporary user unit.
"""

import os
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path


def launcher():
    sp.run([sys.executable, "-I", "-c", "import time; time.sleep(1.7)"], check=True, env={})
    # Same PID, same executable basename, different initial environment.
    os.execve(
        sys.executable,
        [sys.executable, "-I", "-c", "import time; time.sleep(1.7)"],
        dict(os.environ, NOVPN_GAME_MODE="vpn", NOVPN_ROUTE="vpn"),
    )


def run(binary, unit):
    if not os.getuid():
        raise SystemExit("use a regular user")
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, HOME=home)
        name = f"nv21-lab-{os.getpid()}"
        launch_env = dict(
            HOME=home,
            SteamAppId="42420001",
            SteamGameId="42420001",
            NOVPN_ROUTE="direct",
            NOVPN_GAME_ID="42420001",
            NOVPN_GAME_MODE="direct",
            NOVPN_GAME_SOURCE="explicit",
        )
        flags = (
            ["--scope"]
            if unit == "scope"
            else ["--wait", "--pipe", *("--setenv=" + key for key in launch_env)]
        )
        observer = sp.Popen([binary, "--observe", "6"], env=env, stdout=sp.PIPE, stderr=sp.PIPE, text=True)
        try:
            time.sleep(0.35)
            sp.run(
                [
                    "systemd-run",
                    "--user",
                    *flags,
                    "--quiet",
                    "--collect",
                    "--unit=" + name,
                    sys.executable,
                    "-I",
                    str(Path(__file__).resolve()),
                    "--launcher",
                ],
                check=True,
                timeout=8,
                env={**env, **launch_env},
            )
            data, errors = observer.communicate(timeout=10)
        finally:
            if observer.poll() is None:
                observer.terminate()
                observer.wait(timeout=2)
        assert not observer.returncode, errors
        rows = [line.split("\t") for line in data.splitlines() if name + "." + unit in line]
        assert rows, f"no records for the temporary {unit}"
        direct = next(
            (
                x
                for x in rows
                if x[2:8] == ["42420001", "direct", "?", "explicit", "parent", "pending"] and x[8] == "2"
            ),
            None,
        )
        via = next(
            (
                x
                for x in rows
                if x[2:8] == ["42420001", "vpn", "vpn", "explicit", "hook", "system"] and x[8] == "1"
            ),
            None,
        )
        assert direct and via, rows
        assert len(direct[9].split(",")) == 2 and len(via[9].split(",")) == 1, rows
        assert direct[1] == via[1] and direct[9].split(",")[0] == via[9], rows
        assert data.strip().endswith("ok") or name + "." + unit not in data.rsplit("v21\t", 1)[-1]
        print(
            f"PASS real {unit} + /proc, launcher and marker-free child, same PID exec, mode change, cleanup"
        )


if __name__ == "__main__":
    if sys.argv[1:] == ["--launcher"]:
        launcher()
    else:
        for kind in ("scope", "service"):
            run(Path(sys.argv[1]).resolve(), kind)
