"""Check the first-run question with a temporary XDG tree, no service or network."""
from pathlib import Path
import os
from unittest.mock import patch

os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/nonexistent"
import desktop_ui as ui
import rules
from PySide6.QtCore import QPointF, Qt
from PySide6.QtTest import QTest

VERSION = ui.manager.VERSION
STATE = ui.home / "no-version"
chosen = ("Steam", "LM Studio", "Pinokio", "qBittorrent")
events = []


def review(self, automatic=False):
    events.append(("review", automatic))
    return dict(names=list(chosen), migrated=4, skipped=0, files=5, edition=VERSION,
                token="fixture", automatic=automatic)


def decision(self, data, approved):
    assert data["token"] == "fixture"
    events.append(("choice", approved))
    return dict(migrated=4, skipped=0) if approved else dict(declined=True)


def setup(_):
    STATE.write_text(VERSION + "\n")
    root = ui.home / "shared/applications"
    for key, name, icon in (("steam","Steam", "steam"),("pinokio","Pinokio","pinokio"),
                            ("qbit","qBittorrent","qbittorrent"),("lmstudio","LM Studio","lm-studio")):
        file = root / (key + ".desktop")
        file.write_text(f"[Desktop Entry]\nType=Application\nName={name}\nIcon={icon}\nExec=/usr/bin/{icon} %U\n")


def exercise(w):
    def item(name):
        ui.wait(lambda: ui.find(w.contentItem(), name))
        return ui.find(w.contentItem(), name)

    def click(name):
        button = item(name)
        ui.wait(button.isEnabled)
        pos = button.mapToScene(QPointF(button.width()/2, button.height()/2)).toPoint()
        assert 0 < pos.y() < w.height() and 0 < pos.x() < w.width()
        QTest.mouseClick(w, Qt.LeftButton, Qt.NoModifier, pos)
        QTest.qWait(120)

    def save(name):
        if prefix := os.getenv("NOVPN_APP_SNAPSHOT"):
            QTest.qWait(150)
            assert w.grabWindow().save(prefix + name + ".png")

    w.resize(980,670)
    assert item("shortcutNames").property("text") == ", ".join(chosen)
    assert events == [("review",True)]
    save("question")
    click("keepShortcuts")
    ui.wait(lambda: events[-1] == ("choice",False))
    QTest.keyClick(w, Qt.Key_F5)
    w.hide()
    QTest.qWait(80)
    w.showNormal()
    QTest.qWait(250)
    assert len(events)==2
    click("byFileButton")
    save("manual")
    click("restoreShortcuts")
    assert events[-1]==("review", False)
    click("confirmShortcuts")
    ui.wait(lambda: events[-1]==("choice",True))
    assert "Перенесено приложений" in item("fileFeedback").property("text")
    click("fileDone")
    print("PASS first-run consent, decline, refresh, hide/show, manual review and acceptance")


if __name__=="__main__":
    with (
        patch.object(rules, "installed_editor", return_value=True),
        patch.object(rules, "route_call", return_value=""),
        patch.object(rules.Rules, "review_shortcuts", review),
        patch.object(rules.Rules, "answer_shortcuts", decision),
        patch.object(ui.manager, "executable_rules_available", return_value=True),
        patch.object(ui.manager, "executable_rules", return_value=dict(rows=[],action="list")),
    ):
        ui.main(exercise, setup)
