"""Read-only Qt group discovery. The socket service is implemented in Rust."""

import re
import sys
from pathlib import Path

if not getattr(sys.modules[__name__].__loader__, "archive", None):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import game_state

CGROUP = Path("/sys/fs/cgroup")
RUNTIME = Path("/run/novpn")
SCOPE = re.compile(r"(?:novpn-\d+|novpn-torrent-[0-9a-f]{16}|viavpn-\d+|app-steam-app\d+-\d+)\.scope")
STRICT = game_state.STRICT
IFACE = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}")
LIMIT = 128


def scopes(uid, base=None, runtime=None, state=None):
    base = base or CGROUP
    if not re.fullmatch("[1-9][0-9]{0,9}", str(uid)):
        raise ValueError("invalid UID")
    session = base / f"user.slice/user-{uid}.slice/user@{uid}.service"
    paths = {}
    for folder in ("novpn.slice", "novpn.slice/novpn-systemdns.slice", STRICT, "app.slice"):
        if (session / folder).is_symlink():
            continue
        for path in (session / folder).glob("*.scope"):
            if path.is_symlink() or not path.is_dir():
                continue
            if not game_state.browser_scope(folder, path.name):
                if folder == STRICT or not SCOPE.fullmatch(path.name):
                    continue
                if (folder == "app.slice") == path.name.startswith("novpn-"):
                    continue
            try:
                paths[path.name] = (str(path.relative_to(base)), path.stat().st_ino)
            except FileNotFoundError:
                continue
            if len(paths) == LIMIT:
                return paths
    data = state if state is not None else game_state.snapshot(uid, base, runtime or RUNTIME)
    for row in (data or {}).get("rows", ()):
        if len(paths) >= LIMIT:
            break
        name = row["key"]
        if not name or name in paths or row["status"] not in ("system", "nft-only", "marked", "inherited"):
            continue
        rel = row["path"]
        if not game_state.live_path(session, rel, row["ino"]) or rel.endswith(".slice"):
            continue
        paths[name] = (str((session / rel).relative_to(base)), row["ino"])
    return paths
