"""Offscreen Qt interaction test with an isolated home and a fake rule backend."""
import os
from pathlib import Path
from unittest.mock import patch

os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/nonexistent"
import desktop_ui as ui
from PySide6.QtCore import QPointF, Qt
from PySide6.QtTest import QTest

records = {"/usr/bin/qbittorrent":"strict", "/opt/LM Studio/lm-studio":"direct"}
chosen = "/home/test/Приложения/Тест"


def backend(action, path):
    if action == "remove":
        del records[path]
    elif action != "list":
        if path == "/invalid":
            raise ValueError("Файл не найден.")
        records[path] = action
    rows = [dict(path=k, name=Path(k).name, mode=v) for k, v in sorted(records.items())]
    return dict(rows=rows, action=action)


def run(w):

    def item(name):
        ui.wait(lambda:ui.find(w.contentItem(), name))
        return ui.find(w.contentItem(), name)

    def click(name):
        b = item(name)
        ui.wait(b.isEnabled)
        pos = b.mapToScene(QPointF(b.width() / 2, b.height() / 2)).toPoint()
        assert 0 < pos.y() < w.height() and 0 < pos.x() < w.width(), name
        QTest.mouseClick(w, Qt.LeftButton, Qt.NoModifier, pos)

    def snap(name):
        if prefix := os.getenv("NOVPN_APP_SNAPSHOT"):
            QTest.qWait(120)
            assert w.grabWindow().save(prefix + name + ".png")
    before = {f:f.read_bytes() for f in ui.home.rglob("*.desktop")}
    w.resize(980, 670)
    click("byFileButton")
    ui.wait(lambda:item("fileList").property("count") == 2)
    click("fileRow-1")
    assert item("appPath").property("text") == "/usr/bin/qbittorrent"
    assert item("fileMode").property("currentIndex") == 2
    snap("rules")
    click("pickFile")
    assert item("appPath").property("text") == chosen
    item("fileMode").setProperty("currentIndex", 1)
    click("saveFileRule")
    ui.wait(lambda:item("fileList").property("count") == 3)
    assert records[chosen] == "via"
    click("fileRow-0")
    assert item("appPath").property("text") == chosen
    item("fileMode").setProperty("currentIndex", 0)
    click("saveFileRule")
    ui.wait(lambda:records[chosen] == "direct" and not item("appPath").property("text"))
    click("fileRow-0")
    click("removeFileRule")
    ui.wait(lambda:item("fileList").property("count") == 2)
    assert chosen not in records
    item("appPath").setProperty("text", "/invalid")
    click("saveFileRule")
    ui.wait(lambda:"Файл не найден" in item("fileFeedback").property("text"))
    click("fileDone")
    assert {f:f.read_bytes() for f in ui.home.rglob("*.desktop")} == before
    print("PASS Qt application dialog, mode changes, add/remove, failure, original desktop files identical")


if __name__ == "__main__":
    with (
        patch.object(ui.manager, "executable_rules_available", return_value=True),
        patch.object(ui.manager, "executable_rules", side_effect=backend),
        patch.object(ui.manager.QFileDialog, "getOpenFileName", return_value=(chosen, "")),
    ):
        ui.main(run)
