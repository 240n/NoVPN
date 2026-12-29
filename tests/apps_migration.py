"""Migration, desktop recovery and route probes. Disposable offline guest only."""
from pathlib import Path
import os
import shutil
import subprocess as sp
import sys

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Use tests/isolated_apps.py --kvm --suite desktop.")
LIB = Path("/usr/local/lib/novpn")
PY = "/usr/bin/python3"
N = "/usr/local/bin/novpn"
V = "/usr/local/bin/viavpn"
ROOT = Path("/usr/share/applications")
COMMANDS = {"steam": "/usr/bin/steam", "lmstudio": "lm-studio",
            "pinokio": "/opt/Pinokio/pinokio", "ktorrent": "/usr/bin/ktorrent",
            "t": "qbittorrent", "shared": "sh -c 'true'", "user-change": "/usr/bin/untouched"}


def prepare():
    Path("/etc/novpn-apps/1000.rules").write_text("")
    if Path("/downloads_window_guest.py").is_file():
        # A dialog recorder inside this disposable guest only. Use the real
        # unprivileged entry point and the service with its real kernel maps.
        ask = Path("/usr/bin/kdialog")
        assert not ask.exists()
        ask.write_text("""#!/usr/bin/python3 -I
import os, sys
from pathlib import Path
assert os.geteuid() == 1000
if '--yesno' in sys.argv:
    assert 'Восстановить' in sys.argv and 'Оставить как есть' in sys.argv
    with (Path.home() / 'offers').open('a') as f:
        print(sys.argv[-1].splitlines()[0], file=f)
    sys.exit(int(os.environ['DIALOG_ANSWER']))
assert '--msgbox' in sys.argv and 'Перенесено приложений — 5' in sys.argv[-1]
""")
        ask.chmod(0o755)
    for binary in ("/usr/bin/steam", "/opt/Pinokio/pinokio-bin", "/opt/LM-Studio/lm-studio",
                   "/usr/bin/ktorrent", "/usr/bin/untouched", "/usr/bin/probe-cas"):
        p = Path(binary)
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(PY, p)
    for wrapper, target in (("/opt/Pinokio/pinokio", "/opt/Pinokio/pinokio-bin"),
                            ("/usr/bin/lm-studio", "/opt/LM-Studio/lm-studio")):
        p = Path(wrapper)
        p.write_text('#!/usr/bin/bash\nexec "' + target + '" "$@"\n')
        p.chmod(0o755)
    for name, cmd in COMMANDS.items():
        data = f"[Desktop Entry]\nType=Application\nName={name}\nExec={cmd} %U\n"
        if name == "steam":
            data += "DBusActivatable=true\n[Desktop Action Store]\nExec=/usr/bin/steam steam://store\n"
        (ROOT / f"{name}.desktop").write_text(data)


def user():
    assert os.getuid() == 1000
    sys.path.insert(0, str(LIB))
    import rules
    c = rules.Rules(b"")
    assert c.native
    desktop = c.home/"Рабочий стол"
    for folder in (desktop,c.local,c.auto):
        folder.mkdir(parents=True, exist_ok=True)
    (c.auto.parent/"user-dirs.dirs").write_text('XDG_DESKTOP_DIR="$HOME/Рабочий стол"\n')
    orig = (ROOT/"steam.desktop").read_bytes()
    desktop_copy = desktop/"steam.desktop"
    desktop_copy.write_bytes(orig.replace(b"Exec=/usr/bin/steam %U", b"Exec=novpn", 1))
    desktop_copy.chmod(0o711)
    menu = c.local/"steam.desktop"
    menu.write_bytes(orig)
    auto = c.auto/"steam.desktop"
    auto.write_bytes(orig)
    tx = rules.Changes()
    for name in COMMANDS:
        c.shortcut(tx,name+".desktop",3 if name in ("t","ktorrent") else 1)
    tx.commit()
    edited = c.local/"user-change.desktop"
    edited.write_bytes(edited.read_bytes()+b"Comment=custom\n")
    state = {p:p.read_bytes() for d in (desktop,c.auto,c.local) for p in d.iterdir()}
    # Fail after the kernel accepted the batch, midway through the file commit.
    real_write = rules.write
    failed = []
    def fail(path,value):
        if path == auto and not failed:
            failed.append(True)
            raise OSError("test interrupted write")
        real_write(path,value)
    rules.write = fail
    try:
        try:
            c.migrate()
        except OSError as exc:
            assert "test interrupted" in str(exc)
        else:
            raise AssertionError("fault not detected")
    finally:
        rules.write = real_write
    assert failed and all(p.read_bytes()==v for p,v in state.items())
    assert not rules.route_call("list")
    print("PASS injected file failure after BPF commit restores original rules and all shortcuts",flush=True)
    if Path("/downloads_window_guest.py").is_file():
        tag = (LIB / "VERSION").read_text().strip()
        offers = c.home / "offers"

        def finish(edition, answer):
            sp.run([PY, "-IB", LIB / "rules.py", "--after-install", edition],
                   env={**os.environ, "DISPLAY": ":1", "DIALOG_ANSWER": str(answer)},
                   timeout=15, check=True)

        finish("v0.0.0", 0)
        assert not offers.exists() and not c.offered.exists()
        finish(tag, 1)
        finish(tag, 0)
        question = "Восстановить исходные ярлыки?\n"
        assert offers.read_text() == question and c.offered.read_text().strip() == tag
        assert not rules.route_call("list") and all(p.read_bytes()==v for p,v in state.items())
        c.offered.write_text("v2.4.1\n")
        finish(tag, 0)
        assert offers.read_text() == question * 2 and c.offered.read_text().strip() == tag
        c.offered.unlink()  # simulate a separate installation for the Qt test
        print("PASS installer prompt only after matching version, decline sticks, later acceptance with real kernel", flush=True)
    else:
        report = c.migrate()
        assert report["migrated"]==5, report
    assert orig==menu.read_bytes()==auto.read_bytes()==desktop_copy.read_bytes()
    assert desktop_copy.stat().st_mode & 0o777==0o711
    assert not menu.with_suffix(".desktop.novpn-bak").exists()
    assert edited.read_bytes()==state[edited] and b"novpn " in (c.local/"shared.desktop").read_bytes()
    assert not (c.local/"t.desktop").exists()
    first=rules.route_call("list")
    assert first.count("routed\t")==5 and first.count("strict\t")==2,first
    assert c.migrate()["migrated"]==0 and rules.route_call("list")==first
    print("PASS migration to real map, user menu & autostart, bare desktop command, permissions, changed/custom launcher preserved",flush=True)
    try:
        rules.route_call("batch",b"-\trouted\t/usr/bin/probe-cas\nvia\t-\t/usr/bin/steam\n")
    except ValueError:
        pass
    else:
        raise AssertionError("stale edit accepted")
    assert rules.route_call("list")==first
    c.scan()
    assert c.entries["steam.desktop"]["backend"]=="file"
    assert c.entries["t.desktop"]["mode"]==3
    assert "файлу — 2" in c.check_torrent_bindings()["message"]
    assert rules.route_call("verify")==first==rules.route_call("list")
    print("PASS read-only kernel verification for strict file rules, without legacy wrapper",flush=True)
    c.apply({"pinokio.desktop":0})
    assert "Pinokio" not in rules.route_call("list")
    c.scan()
    c.apply({"pinokio.desktop":1})
    assert rules.route_call("list")==first and not (c.local/"pinokio.desktop").exists()
    print("PASS stale batch refused, change and reset by application without writing Exec",flush=True)
    if Path("/downloads_window_guest.py").is_file():
        # A newly copied desktop file after setup must be rechecked by the
        # installed manager, without reassigning or duplicating the live rule.
        desktop_copy.write_bytes(orig.replace(b"Exec=/usr/bin/steam %U", b"Exec=novpn", 1))


def verify(user_command, apps, ip, wait, service):
    import apps_network as net
    prepare()
    apps("arm")
    try:
        service("start","novpn-apps@1000.socket")
        def run(*cmd,ok=True):
            c=sp.run(user_command(*cmd),timeout=46)
            assert (c.returncode==0)==ok,(cmd,c.returncode)
        with net.servers(ip,wait):
            run(PY,"-I",LIB/"apps_migration.py")
            if Path("/downloads_window_guest.py").is_file():
                run(PY,"-I","/downloads_window_guest.py","routes")
            service("stop","novpn-apps@1000.service")
            for cmd in ("/usr/bin/steam","/opt/Pinokio/pinokio","/opt/Pinokio/pinokio-bin",
                        "/usr/bin/lm-studio","/opt/LM-Studio/lm-studio"):
                run(cmd,"-I",net.CLIENT,"inherit","direct")
                run(V,cmd,"-I",net.CLIENT,"simple","via")
            run("/usr/bin/untouched","-I",net.CLIENT,"simple","via")
            run(V,"/usr/bin/ktorrent","-I",net.CLIENT,"simple","via",ok=False)
            run("/usr/bin/steam","-I",net.CLIENT,"fork-first","direct")
            print("PASS unwrapped executables, launcher and real binary, fork, ViaVPN, strict collision",flush=True)
            net.route_witness()
            # Normal direct applications use the NoVPN stub (.55), whereas
            # torrents must bypass both the system and local plain DNS stubs.
            net.nft('add rule inet proof check oifname "lo" ip daddr 127.0.0.55 meta l4proto { udp, tcp } th dport 53 counter comment "novpn_stub"\n')
            start=net.counters()
            with net.brokers(ordinary=True):
                run("/usr/bin/lm-studio","-I",net.CLIENT,"ordinary")
            delta=net.diff(start,"migrated-ordinary")
            net.witness("migrated-ordinary")
            assert not any(n for k,n in delta.items() if k.startswith(("tun","vpn"))),delta
            assert delta["stub"]==delta["novpn_stub"]>0 and delta["wan_udp"]>0 and delta["wan_data"]>0,delta
            start=net.counters()
            with net.brokers():
                run("/usr/bin/ktorrent","-I",net.CLIENT,"strict")
            net.assert_clean(start,"migrated-sockets")
            if Path("/has-libtorrent").is_file():
                start=net.counters()
                Path("/tmp/asked").unlink(missing_ok=True)
                run("/usr/bin/ktorrent","-I",net.CLIENT,"tracker")
                net.assert_clean(start,"migrated-libtorrent")
            if Path("/usr/bin/qbittorrent").is_file():
                start=net.counters()
                run(PY,"-I",net.CLIENT,"desktop")
                net.assert_clean(start,"migrated-qbittorrent")
            service("stop","novpn-apps@1000.service")
            apps("disarm")
            apps("arm")
            run("/usr/bin/steam","-I",net.CLIENT,"simple","direct")
            run("/usr/bin/ktorrent","-I",net.CLIENT,"simple","strict")
            print("PASS saved routes after controller restart and unprivileged user launches",flush=True)
    finally:
        apps("disarm")


if __name__=="__main__":
    user()
