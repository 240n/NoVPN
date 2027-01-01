"""Offscreen language switch across a real NoVPN window and an isolated tray."""

import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

os.environ["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=/nonexistent"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_ui as ui
from PySide6.QtCore import QObject, QPointF, Qt, QUrl, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QSystemTrayIcon

manager = ui.manager
state = ui.home / "state" / "novpn"


class Targets(QObject):
    def __init__(self):
        super().__init__()
        self.urls = []

    @Slot(QUrl)
    def open(self, url):
        self.urls.append(url.toString())


def setup(steam):
    state.mkdir(parents=True, exist_ok=True)
    (state / "preferences.json").write_text('{"language":"ru","notifications":false}')
    (state / "profiles.json").write_text('{"Сеть":{"demo.desktop":1},"Work":{"steam.desktop":1}}')
    path = ui.home / "shared/applications/demo.desktop"
    path.write_text(path.read_text().replace("Name=demo", "Name=Demo\nName[ru]=Пример\nName[en]=Example app"))


def exercise(window):
    def control(name):
        ui.wait(lambda: ui.find(window.contentItem(), name))
        return ui.find(window.contentItem(), name)

    def click(name):
        button = control(name)
        assert button.isEnabled(), name
        pos = button.mapToScene(QPointF(button.width()/2, button.height()/2)).toPoint()
        if pos.y() > window.height()-70:
            item = button.parentItem()
            while item and item.metaObject().indexOfProperty("contentY") < 0:
                item = item.parentItem()
            assert item is not None, name
            item.setProperty("contentY", min(item.property("contentHeight") - item.height(),
                                             item.property("contentY") + pos.y() - window.height()/2))
            QTest.qWait(80)
            pos = button.mapToScene(QPointF(button.width()/2, button.height()/2)).toPoint()
        assert 0 < pos.x() < window.width() and 0 < pos.y() < window.height(), (name, pos)
        QTest.mouseClick(window, Qt.LeftButton, Qt.NoModifier, pos)
        QTest.qWait(95)

    def select(index):
        click("languageChoice")
        QTest.keyClick(window, Qt.Key_Home)
        for _ in range(index):
            QTest.keyClick(window, Qt.Key_Down)
        QTest.keyClick(window, Qt.Key_Return)
        QTest.qWait(100)
        assert control("languageChoice").property("currentIndex") == index
        data = json.loads((state / "preferences.json").read_text())
        assert data == dict(language=("system", "ru", "en")[index], notifications=False), data

    def shot(name):
        if folder := os.getenv("NOVPN_UI_SHOTS"):
            QTest.qWait(90)
            assert window.grabWindow().save(str(Path(folder) / (name + ".png")))

    def labels(item):
        if item.isVisible():
            if item.metaObject().indexOfProperty("text") >= 0:
                yield item.property("text")
            for child in item.childItems():
                yield from labels(child)

    from PySide6.QtQml import QQmlEngine
    backend = QQmlEngine.contextForObject(window).contextProperty("backend")
    tray = QApplication.instance().findChild(QSystemTrayIcon)
    menu = tray.contextMenu()
    assert menu.actions()[-1].text() == "Выйти"
    assert not window.property("english")
    assert control("mode-demo.desktop").property("currentIndex") == 0
    assert "Пример" in labels(window.contentItem())
    assert control("nav-0").property("text") == "Приложения"
    click("nav-4")
    shot("settings-ru")
    window.setProperty("dirty", True)
    select(2)
    assert window.property("english") and window.property("dirty")
    assert control("nav-0").property("text") == "Applications"
    assert menu.actions()[-1].text() == "Quit"
    profiles = menu.actions()[2].menu()
    profiles.aboutToShow.emit()
    actions = [a.text() for a in profiles.actions()]
    assert actions[:2] == ["Gaming", "Work (built-in)"] and set(actions[2:]) == {"Сеть", "Work"}, actions
    assert backend.caption("Маршрут совпал") == "Route matches"
    shot("settings-en")
    window.setProperty("dirty", False)
    click("nav-0")
    assert control("mode-demo.desktop").property("currentIndex") == 0
    assert "Example app" in labels(window.contentItem())
    shot("applications-en")
    click("nav-5")
    assert control("profile-Рабочий").property("text") == "Select"
    assert control("profile-Сеть").property("text") == "Select"
    assert {"Work", "Work (built-in)", "Сеть"} <= set(labels(window.contentItem()))
    shot("profiles-en")
    for i, title in ((1, "Steam games"), (2, "Activity"), (10, "Advanced"), (6, "Log")):
        click(f"nav-{i}")
        assert window.property("page") == i
        assert title in labels(window.contentItem())
    click("nav-3")
    shot("diagnostics-en")
    click("nav-7")
    shot("updates-en")
    urls = Targets()
    QDesktopServices.setUrlHandler("https", urls, "open")
    try:
        click("telegramChannel")
        click("aurSearch")
    finally:
        QDesktopServices.unsetUrlHandler("https")
    assert urls.urls == ["https://t.me/novpnappli", "https://aur.archlinux.org/packages?K=novpn-desktop"], urls.urls
    window.resize(930, 640)
    click("nav-4")
    shot("settings-compact-en")
    select(1)
    assert not window.property("english") and menu.actions()[-1].text() == "Выйти"
    select(0)
    assert window.property("english") == (manager.QLocale.system().name().split("_")[0] not in ("C", "ru"))
    select(2)
    click("nav-7")
    shot("updates-compact-en")
    click("nav-8")
    click("eraseData")
    click("removeSystem")
    word = control("eraseWord")
    for value in ("", "delete", "УДАЛИТЬ", "DELETE "):
        word.setProperty("text", value)
        assert not control("confirmRemoval").isEnabled(), value
    word.setProperty("text", "DELETE")
    assert control("confirmRemoval").isEnabled()
    shot("purge-compact-en")
    click("confirmRemoval")
    ui.wait(lambda: manager.maintenance.remove.call_count == 1)
    assert manager.maintenance.remove.call_args.args[-1] == "УДАЛИТЬ"
    print("Language persisted, settings draft retained, tray relabeled, names preserved, URLs intercepted and purge checked")


if __name__ == "__main__":
    with (
        patch.object(QSystemTrayIcon, "isSystemTrayAvailable", return_value=True),
        patch.object(QSystemTrayIcon, "show"),
        patch.object(manager.diag, "extra_checks", return_value=[]),
        patch.object(manager.maintenance, "preview", return_value=dict(
            tag=manager.VERSION, shortcuts=1, startup=0, token="test", purge=True, count=1,
            state="/tmp/test", games="/tmp/test/games")),
        patch.object(manager.maintenance, "remove", return_value=dict(
            removed=True, purge=True, remaining=[], message="NoVPN удалён.")),
    ):
        ui.main(exercise, setup)
