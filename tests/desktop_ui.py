"""Exercise the actual Qt controls in isolated XDG directories. No live changes."""

import os
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
tmp = tempfile.TemporaryDirectory()
home = Path(tmp.name)
(home / "runtime").mkdir(mode=0o700)
os.environ.update(
    # Existing label fixtures exercise the Russian UI on every build machine.
    LC_ALL="C.UTF-8",
    QT_QPA_PLATFORM="offscreen",
    QT_QUICK_BACKEND="software",
    HOME=str(home),
    XDG_RUNTIME_DIR=str(home / "runtime"),
    XDG_CONFIG_HOME=str(home / "cfg"),
    XDG_CACHE_HOME=str(home / "cache"),
    XDG_STATE_HOME=str(home / "state"),
    XDG_DATA_DIRS=str(home / "shared"),
    XDG_DATA_HOME=str(home / "data"),
)
if len(sys.argv) > 1:
    path = Path(sys.argv[1]).resolve()
    sys.path.insert(0, str(path))
    sys.argv = [str(path)]
else:
    sys.path[:0] = [str(ROOT / "gui"), str(ROOT / "lib")]
import library
import manager
from PySide6.QtCore import QPointF, Qt, QTimer, qInstallMessageHandler
from PySide6.QtGui import QGuiApplication
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

messages = []


def qt_log(kind, context, message):
    if "qrc:" in message or "TypeError" in message or "ReferenceError" in message:
        messages.append(message)
    else:
        print(message, file=sys.stderr)


def wait(condition, timeout=4):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        QApplication.processEvents()
        if condition():
            return
        time.sleep(0.015)
    raise RuntimeError("timed out waiting for " + str(condition))


def find(item, name):
    if item.objectName() == name and item.isVisible():
        return item
    for child in item.childItems():
        match = find(child, name)
        if match:
            return match


def exercise(w):
    def control(name):
        wait(lambda: find(w.contentItem(), name))
        return find(w.contentItem(), name)

    def click(name):
        btn = control(name)
        assert btn.isEnabled(), name + " disabled"
        pos = btn.mapToScene(QPointF(btn.width() / 2, btn.height() / 2)).toPoint()
        assert 0 < pos.y() < w.height() and 0 < pos.x() < w.width(), name
        QTest.mouseClick(w, Qt.LeftButton, Qt.NoModifier, pos)
        QTest.qWait(120)

    def choose(key, index):
        click("mode-" + key)
        QTest.keyClick(w, Qt.Key_Home)
        for _ in range(index):
            QTest.keyClick(w, Qt.Key_Down)
        QTest.keyClick(w, Qt.Key_Return)
        QTest.qWait(80)

    def save():
        click("applyButton")
        click("reviewSave")
        wait(lambda: not w.property("busy") and not w.property("pending"))

    dest = home / "data/applications/demo.desktop"
    helper = home / ".local/bin/novpn-steam-shell"
    override = home / ".local/share/novpn/steam/42"
    assert not dest.exists()
    choose("demo.desktop", 1)
    assert w.property("count") == 1
    click("cancelButton")
    assert w.property("count") == 0 and not dest.exists()
    choose("demo.desktop", 2)
    click("nav-1")
    choose("42", 2)
    assert w.property("count") == 2
    save()
    assert "--dns=system " in dest.read_text() and helper.is_file() and override.read_text() == "vpn\n"
    print("Saved direct + system DNS and a Steam rule")
    click("nav-5")
    control("profileName").setProperty("text", "Test")
    click("saveProfile")
    assert (home / "state/novpn/profiles.json").is_file()
    click("profile-Рабочий")
    click("reviewSave")
    wait(lambda: not w.property("busy") and not w.property("pending"))
    assert not dest.exists() and not override.exists()
    click("profile-Test")
    click("reviewSave")
    wait(lambda: not w.property("busy") and not w.property("pending"))
    assert override.exists() and dest.exists()
    assert len(list((home / "state/novpn/backups").glob("*.json"))) == 3
    w.resize(1120, 1070)
    QTest.qWait(120)
    click("restoreCopy")
    click("reviewBack")
    assert dest.exists() and override.exists() and w.property("pending")
    click("cancelButton")
    assert dest.exists() and override.exists() and not w.property("pending")
    click("restoreCopy")
    click("reviewSave")
    wait(lambda: not w.property("pending") and not w.property("busy"))
    assert not dest.exists() and not override.exists()
    assert len(list((home / "state/novpn/backups").glob("*.json"))) == 4
    click("profile-Test")
    click("reviewSave")
    wait(lambda: not w.property("pending") and not w.property("busy"))
    assert dest.exists() and override.is_file()
    print("Profiles, automatic backups, cancellation and restoration passed")
    click("nav-3")
    click("inspectRoute")
    wait(lambda: "lan" in w.property("routeLabel"))
    click("extraChecks")
    click("nav-4")
    control("domains").setProperty("text", "video.example.test")
    wait(lambda: w.property("dirty"))
    click("nav-0")
    QTest.qWait(100)
    click("nav-4")
    assert control("domains").property("text") == "video.example.test"
    click("configure")
    click("dialogCancel")
    assert w.property("dirty")
    click("nav-5")
    assert not control("restoreCopy").isEnabled()
    click("nav-4")
    click("resetDraft")
    assert not w.property("dirty")
    click("nav-6")
    click("nav-7")
    if manager.PIN:
        assert w.property("localInstaller")
        click("localInstall")
        click("dialogCancel")
        assert not w.property("busy")
        print("Local installer found in the bundle, cancelled without launching")
    click("nav-2")
    QTest.qWait(200)
    click("row-novpn-42.scope")
    wait(lambda: w.property("scope") == "novpn-42.scope")
    chart = control("chart")
    img = w.grabWindow()
    pos = chart.mapToScene(QPointF(0, 0)).toPoint()
    colors = set()
    for x in range(pos.x() + 105, pos.x() + int(chart.width()), 4):
        for y in range(pos.y(), pos.y() + int(chart.height())):
            colors.add(img.pixelColor(x, y).name())
    assert len(colors) > 12, f"no chart curves ({len(colors)} colors)"
    click("row-novpn-42.scope")
    assert w.property("scope") == ""
    assert w.property("collectTraffic")
    w.showMinimized()
    wait(lambda: not w.property("collectTraffic"))
    w.showNormal()
    wait(lambda: w.property("collectTraffic"))
    print("Traffic graph, suspension on minimize and group selection passed")
    click("steamLaunches")
    wait(lambda: w.property("launchView"))
    assert control("gameCount-42").property("text").endswith("Процессов игры  4")
    assert control("device-42").property("text") == "lan"
    click("gameGraph-42")
    wait(lambda: w.property("scope") == "novpn-42.scope" and not w.property("launchView"))
    click("nav-1")
    click("steamLaunches")
    wait(lambda: w.property("page") == 2 and w.property("launchView"))
    assert control("launch-42").isVisible()
    click("steamLaunches")
    assert not w.property("launchView")
    print("Steam launch details, measured interface and linked chart passed")
    w.resize(930, 640)
    QTest.qWait(200)
    click("nav-0")
    QTest.qWait(120)
    click("categoryFilter")
    QTest.keyClick(w, Qt.Key_Home)
    QTest.keyClick(w, Qt.Key_Down)
    QTest.keyClick(w, Qt.Key_Return)
    wait(lambda: w.property("category") == "torrents")
    assert control("mode-qbit.desktop").isEnabled()
    click("torrentCheck")
    wait(lambda: "Проверена привязка" in w.property("note"))
    click("groupDirect")
    assert w.property("count") == 2
    choose("transmission.desktop", 0)
    assert w.property("count") == 1
    save()
    client = home / "data/applications/qbit.desktop"
    assert "Exec=/usr/local/bin/novpn --torrent qbittorrent %U" in client.read_text()
    assert not (home / "data/applications/transmission.desktop").exists()
    assert not (home / "data/applications/AmneziaVPN.desktop").exists()
    click("groupReset")
    assert w.property("disablingStrict")
    save()
    assert not client.exists()
    w.setProperty("category", "vpn")
    wait(lambda: find(w.contentItem(), "mode-AmneziaVPN.desktop"))
    assert not control("mode-AmneziaVPN.desktop").isEnabled()
    assert find(w.contentItem(), "groupDirect") is None
    w.setProperty("category", "ai")
    click("groupDirect")
    assert w.property("count") == 1
    click("cancelButton")
    assert not w.property("pending")
    print("Categories, torrent bulk mode, exception, rollback and VPN separation passed")
    if messages:
        raise AssertionError(messages)
    print("All pages, draft retention and local route control passed")


def meter_sample(meter):
    name = "novpn-42.scope"
    meter.rows = {
        name: dict(scope=name, title="Test", mode="direct", appid="", detail="test", systemDns=True)
    }
    meter.launches = [
        dict(
            appid="42",
            key=name,
            group="games.slice/future.scope",
            mode="direct",
            route="Напрямую",
            wanted="Напрямую",
            reason="Правило для игры",
            evidence="AppID в окружении игры",
            status="Правила применены",
            count=4,
            chain="Steam (40) → launcher (50) → Proton (52) → game.exe (63)",
            issue=False,
            shared=False,
            degraded=False,
        )
    ]
    meter.observer = "events"
    rx = tx = 0
    for i in range(60):
        rx += 800 + (i * 79) % 1100
        tx += 110 + (i * 32) % 400
        sample = meter.update(
            dict(
                time=i,
                iface="lan",
                devices=[],
                generation="sample",
                values={name: dict(rx=rx, tx=tx, wan=tx)},
            )
        )
    return sample


def game_alerts():
    entries = {"steam.desktop": dict(mode=1), "42": dict(title="Test", mode=2)}
    scope = "app-steam-app42-1234.scope"
    with (
        patch.object(manager.game_state, "snapshot", return_value=None),
        patch.object(manager, "config", return_value={}),
        patch.object(manager, "read", return_value=scope + " direct"),
    ):
        seen, messages = manager.game_alerts(entries, set())
        assert len(messages) == 1 and "Test" in messages[0] and seen == {scope}
        assert manager.game_alerts(entries, seen) == (seen, [])
        entries["42"]["mode"] = 1
        assert manager.game_alerts(entries, set()) == (set(), [])
    sample = dict(appid="42", ino=235, mode="direct", wanted="direct", reason="explicit", status="marked")
    entries["42"]["mode"] = 2
    with patch.object(manager.game_state, "snapshot", return_value=dict(rows=[sample], limited=False)):
        assert manager.game_alerts(entries, set()) == (set(), [])
        sample.update(status="unconfirmed", mode="?")
        seen, messages = manager.game_alerts(entries, set())
        assert len(messages) == 1 and "запуск" in messages[0]
        assert manager.game_alerts(entries, seen) == (seen, [])
        sample["ino"] += 1
        assert manager.game_alerts(entries, seen) == (seen, [])
        sample.update(
            appid="", path="novpn.slice/novpn-42.scope", chain=[("5", "11", "steam"), ("7", "12", "wine")]
        )
        starting = {}
        with patch.object(manager.time, "monotonic", return_value=100) as now:
            assert manager.game_alerts(entries, set(), starting) == (set(), [])
            now.return_value = 110
            assert manager.game_alerts(entries, set(), starting) == (set(), [])
            now.return_value = 121
            warnings, messages = manager.game_alerts(entries, set(), starting)
            assert len(messages) == 1
            assert manager.game_alerts(entries, warnings, starting)[1] == []
            sample.update(path="app.slice/future-launch.service")
            assert manager.game_alerts(entries, warnings, starting) == (warnings, [])
            sample.update(appid="42")
            assert manager.game_alerts(entries, set(), starting) == (set(), [])
            now.return_value = 141
            assert manager.game_alerts(entries, set(), starting)[1]
    print("Steam mismatch, explicit overrides, transient startup and notification deduplication passed")


def main(exercise_window=exercise, setup=None, start_joy=False):
    game_alerts()
    directory = home / "shared/applications"
    directory.mkdir(parents=True)
    for name in ("demo", "steam"):
        (directory / (name + ".desktop")).write_text(
            f"[Desktop Entry]\nType=Application\nName={name}\nExec=/usr/bin/{name}\n"
        )
    for key, cmd in (
        ("qbit", "qbittorrent %U"),
        ("transmission", "transmission-qt %U"),
        ("AmneziaVPN", "AmneziaVPN"),
        ("pinokio", "/opt/Pinokio/pinokio %U"),
    ):
        (directory / (key + ".desktop")).write_text(
            f"[Desktop Entry]\nType=Application\nName={key}\nExec={cmd}\nCategories=Network;\n"
        )
    steam = home / ".local/share/Steam/steamapps"
    steam.mkdir(parents=True)
    (steam / "appmanifest_42.acf").write_text('"appid" "42"\n"name" "Test game"\n')
    if setup:
        setup(steam)
    outcome = []

    def runner():
        window = None
        try:
            window = next(w for w in QGuiApplication.topLevelWindows() if w.title().startswith("NoVPN"))
            exercise_window(window)
            outcome.append(True)
        except Exception as exc:
            print("UI TEST ERROR", repr(exc), flush=True)
            import traceback

            traceback.print_exc()
            if window:
                print("Last notice:", window.property("note"))
        finally:
            QApplication.quit()

    orig = manager.QQmlApplicationEngine.loadData

    def load(*args):
        orig(*args)
        QTimer.singleShot(350, runner)

    with ExitStack() as stack:

        def mock(*args, **kwargs):
            if args[0] == "ip":
                return '[{"dev":"lan"}]'
            return None

        for key, value in [
            ("CORE", Path("/usr/bin/true")),
            ("NOVPN", "/usr/bin/true"),
            ("STEAM", Path("/usr/bin/true")),
            ("refresh_menus", lambda p: None),
            ("strict_support", lambda: ""),
            ("check_torrent", lambda: dict(message="Проверена привязка тестового адаптера")),
            (
                "network_settings",
                lambda: dict(interfaces=["lan"], records=[], iface="lan", auto=True, domains=""),
            ),
        ]:
            stack.enter_context(patch.object(manager, key, value))
        stack.enter_context(patch.object(manager.QQmlApplicationEngine, "loadData", load))
        stack.enter_context(patch.object(manager.game_state, "RUNTIME", home / "isolated-run"))
        stack.enter_context(patch.object(manager.diag, "output", mock))
        stack.enter_context(
            patch.object(library, "network_values", lambda: dict(auto=True, iface="lan", domains=""))
        )
        stack.enter_context(patch.object(manager.updates, "INSTALLED", home / "no-version"))
        stack.enter_context(
            patch.object(
                manager.updates, "install_local", side_effect=AssertionError("unexpected installation")
            )
        )
        stack.enter_context(
            patch.object(manager, "apply_network", side_effect=AssertionError("unexpected configuration"))
        )
        stack.enter_context(
            patch.object(
                manager.LiveMeter,
                "poll",
                meter_sample,
            )
        )
        qInstallMessageHandler(qt_log)
        manager.main(start_joy=start_joy)
    assert outcome and not messages, messages


if __name__ == "__main__":
    main()
