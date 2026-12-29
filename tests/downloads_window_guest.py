"""Click the packaged manager in a disposable QEMU guest with private test endpoints."""
import os
from pathlib import Path
import sys
import time
import traceback

if (not __debug__ or os.geteuid() != 1000 or not Path("/novpn-lab").is_file()
        or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split()):
    raise SystemExit("Guest only.")
os.environ.update(QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software", LANG="C.UTF-8",
                  XDG_CONFIG_HOME="/home/test/.config", XDG_CACHE_HOME="/home/test/.cache",
                  XDG_DATA_HOME="/home/test/.local/share")
expected = sys.argv[1]
assert expected in ("empty", "saved", "restored", "directory","routes")
sys.argv = ["/usr/local/bin/novpn-manager"]
sys.path.insert(0, sys.argv[0])

import manager
from PySide6.QtCore import QPointF, QTimer, Qt
from PySide6.QtTest import QTest
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication

assert manager.joy.INSTALLED
assert manager.VERSION == Path("/usr/local/lib/novpn/VERSION").read_text().strip()
manager.joy.verified()
if expected in ("saved", "directory"):
    # Only the success case uses an isolated trust store. The actual
    # production diagnostic is tested first and must reject this same CA.
    manager.diag.DIAGNOSE = Path("/test-diagnose")
passed = []


def find(item, name):
    if item.objectName() == name and item.isVisible():
        return item
    for child in item.childItems():
        match = find(child, name)
        if match:
            return match


def exercise():
    w = next(w for w in QGuiApplication.topLevelWindows() if w.title().startswith("NoVPN"))

    def info(prop):
        value = w.property(prop)
        return value.toVariant() if hasattr(value, "toVariant") else value

    def wait(fn, label, timeout=9):
        until = time.monotonic() + timeout
        while not fn():
            if time.monotonic() > until:
                raise AssertionError((label, info("page"), info("tasks"), info("joyError"), info("joyDownloads")))
            QApplication.processEvents()
            time.sleep(0.018)

    def get(name):
        return find(w.contentItem(), name)

    def click(name):
        wait(lambda: get(name) and get(name).isEnabled(), name)
        button = get(name)
        pos = button.mapToScene(QPointF(button.width()/2, button.height()/2)).toPoint()
        assert 0 < pos.y() < w.height() and 0 < pos.x() < w.width(), (name, pos, w.size())
        QTest.mouseClick(w, Qt.LeftButton, Qt.NoModifier, pos)
        QTest.qWait(80)

    try:
        w.resize(1020, 760)
        wait(lambda: info("integratedBuild") and not info("busy"), "integrated")
        assert not info("installerWindow")
        if expected == "routes":
            assert info("nativeRules") and not info("routeWarning"),info("routeWarning")
            user_copy = Path.home() / "Рабочий стол/steam.desktop"
            original = Path("/usr/share/applications/steam.desktop").read_bytes()
            old = original.replace(b"/usr/bin/steam %U",b"novpn",1)
            wait(lambda: get("keepShortcuts"),"first visible offer")
            assert user_copy.read_bytes()==old and user_copy.stat().st_mode & 0o777==0o711
            assert "steam" in get("shortcutNames").property("text").lower()
            click("keepShortcuts")
            wait(lambda: not info("busy") and not get("keepShortcuts"),"declined offer")
            QTest.keyClick(w,Qt.Key_F5)
            QTest.qWait(260)
            assert not get("keepShortcuts") and user_copy.read_bytes()==old
            rows={r["key"]: r for r in info("apps")}
            assert rows["steam.desktop"]["backend"]=="file"
            assert rows["t.desktop"]["mode"]==3
            assert rows["shared.desktop"]["backend"]=="shortcut"
            click("byFileButton")
            wait(lambda: get("fileList") and get("fileList").property("count")==7,"file aliases")
            click("fileRow-0")
            assert not get("fileMode").isEnabled() and not get("removeFileRule")
            click("restoreShortcuts")
            wait(lambda: get("confirmShortcuts"),"manual offer")
            assert user_copy.read_bytes()==old
            click("confirmShortcuts")
            wait(lambda: user_copy.read_bytes()==original and get("fileFeedback"),"repaired desktop")
            assert "Перенесено приложений — 1" in get("fileFeedback").property("text")
            click("fileDone")
            assert user_copy.stat().st_mode & 0o777==0o711
            print("PASS packaged UI first offer, decline, no duplicate, manual confirmation, file group and restoration",flush=True)
            passed.append(True)
            return
        click("nav-10")
        wait(lambda: info("joyReady"), "advanced")
        click("openJoy")
        wait(lambda: info("joyReady") and get("downloadCheck"), "ready")
        assert not info("joyEnabled") and not info("checkingDownloads") and not info("joyDownloads")
        if expected == "restored":
            assert info("choiceUntil") and get("downloadForget")
            click("downloadForget")
            wait(lambda: not info("choiceUntil") and not info("busy"), "reset")
            assert info("joyDownloads")["state"] == "reset"
        else:
            assert not info("choiceUntil")
            click("downloadCheck")
            wait(lambda: bool(info("joyDownloads")) and not info("checkingDownloads"), "result", 24)
            data = info("joyDownloads")
            assert data.get("state") == ("saved" if expected=="directory" else expected) and data["servers"] == 2, data
            assert data["source"]==("directory" if expected=="directory" else "history")
            assert ("Valve" in get("downloadSource").property("text")) == (expected=="directory")
            assert data["tested"] == 6 and not info("joyEnabled")
            if expected in ("saved", "directory"):
                assert data["passed"] == 1 and data["available"] == 1
                assert info("choiceUntil") and get("downloadForget")
                click("downloadExpand")
            else:
                assert data["passed"] == 0 and data["available"] == 0 and not info("choiceUntil")
            wait(lambda: get("downloadRow-5"), "last row")
        print("PASS packaged UI", expected, flush=True)
        passed.append(True)
    except Exception:
        traceback.print_exc()
    finally:
        QApplication.quit()


# Hook only the instant the window becomes available to the guest test.
original = manager.QQmlApplicationEngine.loadData


def boot(self, *args):
    result = original(self, *args)
    QTimer.singleShot(200, exercise)
    return result


manager.QQmlApplicationEngine.loadData = boot
assert manager.main() == 0 and passed
