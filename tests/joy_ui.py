"""Qt acceptance tests. Only local plan and preference commands can run a real helper. No remote requests."""
import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import patch

ART = Path.home() / ".local/share/Steam/appcache/librarycache"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import desktop_ui as ui
import joy

state = {"running": False, "active": False, "link": True, "vpn": "tun0", "fail": False}
actions = []
raw = joy.call
capture = os.environ.get("JOY_PREVIEW", "")
names = {"381210": "Dead by Daylight", "1422450": "Deadlock",
         "12210": "Grand Theft Auto IV", "2357570": "Overwatch", "42": "Test game"}
original = None


def setup(folder):
    for k, title in names.items():
        (folder / f"appmanifest_{k}.acf").write_text(f'"appid" "{k}"\n"name" "{title}"\n')
    launcher = (folder / "compatdata/12210/pfx/drive_c/Program Files/Rockstar Games/Launcher/Launcher.exe")
    launcher.parent.mkdir(parents=True)
    launcher.touch()
    if capture and ART.is_dir():
        appcache = folder.parent / "appcache"
        appcache.mkdir()
        (appcache / "librarycache").symlink_to(ART, target_is_directory=True)
    pref = ui.home / ".local/share/novpn/steam"
    pref.mkdir(parents=True)
    (pref / "42").write_text("vpn\n")
    (pref / "730").write_text("direct\n")  # no manifest, absent in the session chooser
    (folder / "appmanifest_0.acf").write_text('"appid" "0"\n"name" "invalid"\n')


def command(action, args=()):
    # The release helper synchronizes settings with the service by UID.
    # A fake HOME does not prevent it from modifying a real Steam session.
    if os.path.lexists("/run/novpn") or os.path.lexists("/usr/local/bin/novpn"):
        raise RuntimeError("Run this test through sh tests/offline_desktop.sh")
    if action == "preference":
        assert Path(os.environ["XDG_CONFIG_HOME"])==ui.home/"cfg"
        return raw(action, args)
    actions.append((action, tuple(args)))
    if action == "plan":
        # Exact release parser and per-game policy; deterministic link and client state.
        data = raw(action, args)
        ok = state["link"] and not state["active"]
        data.update(active=state["active"], running=state["running"], recorded=state["active"],
                    canStart=ok and not state["running"], canTest=ok,
                    wan="labWan" if state["link"] else "", vpn=state["vpn"] if state["link"] else "",
                    message="Нет туннеля VPN." if not state["link"] else
                    "Для смены правил полностью закройте Steam." if state["active"] else
                    "Откройте меню Steam и выберите «Выход». Затем обновите состояние." if state["running"] else "")
        if state.get("automatic"):
            data.update(automatic=state["automatic"],canStart=False,canTest=False,
                        protection=state.get("protection"),protectionReasons=state.get("protectionReasons"),
                        message="Готово. Откройте Steam из меню, автозапуска, терминала или по ссылке steam://." if state["automatic"]=="on" else
                        "DNS Steam недоступен. Запросы не перенаправляются другому серверу." if state["automatic"]=="dns-down" else
                        "Ждём сеть. До подтверждения VPN и прямого адаптера новые сетевые подключения Steam заблокированы.")
        return data
    if action == "preflight":
        if state["fail"]:
            return dict(online=False, paths={}, attempts=[dict(key="cm1", path="vpn", ms=380, code="timeout")])
        return dict(online=True, paths={"dns": {"rx": 84, "tx": 39}, "direct": {"rx": 2140, "tx": 365}, "vpn": {"rx": 5032, "tx": 411}},
                    attempts=[dict(key="cm1", path="vpn", ms=288, code="101"),
                              dict(key="store", path="vpn", ms=250, code="200"),
                              dict(key="cdn1", path="direct", ms=113, code="200")])
    assert action == "start-saved" and args == [joy.preference()["revision"]], (action, args)
    assert joy.preference()["enabled"] and joy.preference()["games"] == {"381210":"vpn"}
    state.update(active=True, running=True)
    return dict(accepted=True)


def meter(_):
    row = dict(unit=joy.UNIT + ".service", role="vpn", appid="", title="Игры через VPN", routeReady=True,
               measured=True, liveGames=["381210"], decisions={"381210":"via"}, splitLabel="Напрямую ↓0 Б/с ↑0 Б/с   ·   VPN ↓9 КиБ/с ↑5 КиБ/с")
    rows = [row, dict(row, role="client", title="Steam и загрузки", liveGames=[], decisions={},
                      protection=joy.protection([[3,588],[4,784],[1,62]]))]
    decision = state.get("second_game")
    if decision == "vpn-preflight":
        row["liveGames"].append("1422450")
        row["decisions"]["1422450"] = decision
    elif decision == "unconfirmed":
        rows.append(dict(row, role="auto", title="Авто", liveGames=["1422450"],
                         decisions={"1422450":decision}))
    return dict(items=rows, launches=[], history=[], source="nft", rx="9 КиБ/с", tx="5 КиБ/с")


def exercise(w):
    def get(name):
        return ui.find(w.contentItem(), name)

    def control(name):
        ui.wait(lambda: get(name))
        return get(name)

    def click(name):
        btn = control(name)
        assert btn.isEnabled(), (name, w.property("joyError"))
        p = btn.mapToScene(ui.QPointF(btn.width() / 2, btn.height() / 2)).toPoint()
        assert 0 < p.y() < w.height() and 0 < p.x() < w.width(), (name, p)
        ui.QTest.mouseClick(w, ui.Qt.LeftButton, ui.Qt.NoModifier, p)
        ui.QTest.qWait(120)

    def choose(key, idx):
        click("joyMode-" + key)
        ui.QTest.keyClick(w, ui.Qt.Key_Home)
        for _ in range(idx):
            ui.QTest.keyClick(w, ui.Qt.Key_Down)
        ui.QTest.keyClick(w, ui.Qt.Key_Return)
        ui.QTest.qWait(100)
        ready()

    def ready():
        try:
            ui.wait(lambda: w.property("joyReady") or w.property("joyError"), 7)
        except RuntimeError:
            print("STATE", [w.property(k) for k in ("page","joyOnPage","joyReady","joyQueued","joyEnabled","joyWorking","busy","pending","dirty")], actions, ui.messages)
            raise
        if not w.property("joyReady"):
            raise AssertionError(w.property("joyError"))

    def shoot(name):
        if capture:
            ui.QTest.qWait(170)
            assert w.grabWindow().save(str(Path(capture) / (name + ".png")))

    def refresh():
        ui.wait(lambda: control("refreshPage").isEnabled(),7)
        click("refreshPage")
        ready()

    w.setProperty("dark", True)
    ready()
    assert w.property("page") == 9 and get("hideToTray") is None
    assert actions and all(kind == "plan" for kind, _ in actions)
    def desktop_files():
        return {f.relative_to(ui.home):f.read_bytes() for f in ui.home.rglob("*.desktop")}
    files=desktop_files()
    assert not w.property("joyEnabled") and not get("joyStart") and not get("joyCheck")
    assert not (ui.home/"cfg/novpn-joy").exists()
    shoot("off")
    click("nav-10")
    ready()
    click("joySettingsSwitch")
    ready()
    assert w.property("joyEnabled") and joy.preference()["enabled"] and desktop_files()==files
    assert get("joySettingsSwitch").property("checked")
    shoot("settings")
    click("openJoy")
    ready()
    assert w.property("page")==9 and get("joySwitch").property("checked")
    print("PASS off by default, both switches in sync, no desktop edits",flush=True)
    assert len(actions[-1][1]) == len(names)
    assert get("joyMode-730") is None and get("joyMode-0") is None
    assert not control("joyMode-42").isEnabled()
    assert control("joyMode-42").property("currentIndex") == 3
    for key, desc in (("2357570", "Blizzard"), ("12210", "Rockstar"), ("381210", "UDP"), ("1422450", "UDP")):
        assert desc in control("joyRule-" + key).property("text")
    shoot("desktop")
    state["automatic"]="on"
    refresh()
    assert w.property("joyAutomatic") and w.property("joyBackend")
    assert "eBPF" in control("joyStatus").property("text")
    assert not get("joyStart") and not get("joyCheck")
    assert "steam://" in control("joyMessage").property("text")
    shoot("automatic")
    assert get("joyNoStats") and not get("joyDiscovery")
    state["protection"] = [[18,3528],[24,4704],[0,0]]
    refresh()
    assert "Обновлено в" in control("joyStatsTime").property("text")
    assert "18 пакетов" in control("joyDiscoveryBlocked").property("text")
    assert "24 пакета" in control("joyDiscoveryVPN").property("text")
    assert "0 пакетов" in control("joyOtherBlocked").property("text")
    assert not get("joyNoStats") and not w.property("collectTraffic")
    shoot("discovery")
    w.resize(930,640)
    w.setProperty("dark", False)
    ui.QTest.qWait(120)
    for key in ["joyDiscovery","joyDiscoveryBlocked","joyDiscoveryVPN","joyOtherBlocked"]:
        assert not control(key).property("truncated"), key
    shoot("discovery-small")
    w.resize(1120,768)
    w.setProperty("dark", True)
    state["protection"] = [[0,0],[0,0],[4,784]]
    refresh()
    assert "0 пакетов" in control("joyDiscoveryBlocked").property("text")
    assert "4 пакета" in control("joyOtherBlocked").property("text")
    assert not get("joyDropReason-0") and get("joyReasonsMissing")
    state["protectionReasons"] = {"mdns":[1,196],"lan_steam":[3,588]}
    refresh()
    assert "mDNS" in control("joyDropReason-0").property("text")
    assert "3 пакета" in control("joyDropCount-1").property("text")
    assert "27036" in control("joyDropReason-1").property("text")
    w.resize(930,640)
    ui.QTest.qWait(120)
    def right_edge(key):
        item=control(key)
        return item.mapToScene(ui.QPointF(item.width(),0)).x()
    for k in ("joyDropReason-0","joyDropReason-1","joyDropCount-0","joyDropCount-1"):
        assert not control(k).property("truncated"), k
    assert abs(right_edge("joyDropCount-0")-right_edge("joyOtherBlocked"))<2
    assert not get("joyIpv6Note") and not get("joyReasonsMissing")
    w.resize(1120,900)
    state["protection"] = [[3,588],[4,784],[36,2136]]
    state["protectionReasons"] = {"ipv6_vpn_syn":[6,480],"ipv6_vpn":[24,1248],"mdns":[6,408]}
    refresh()
    assert "IPv4" in control("joyIpv6Note").property("text")
    assert "VPN" in control("joyDropReason-0").property("text")
    assert "mDNS" in control("joyDropReason-2").property("text")
    assert "36 пакетов" in control("joyOtherBlocked").property("text")
    assert not get("joyReasonsMissing")
    ui.QTest.qWait(120)
    assert abs(right_edge("joyDropCount-2")-right_edge("joyOtherBlocked"))<2
    shoot("denials")
    state["protectionReasons"]["mdns"] = [6,407]
    refresh()
    assert not get("joyIpv6Note") and not get("joyDropReason-0") and get("joyReasonsMissing")
    w.resize(1120,768)
    state.pop("protectionReasons")
    state.pop("protection")
    refresh()
    assert get("joyNoStats") and not get("joyOtherBlocked") and not get("joyDropReason-0")
    print("PASS SSDP and other drops separated, no polling, stale counters cleared",flush=True)
    state["automatic"]="waiting"
    refresh()
    assert not get("joyProtectionBox")
    assert not w.property("joyAutomatic") and w.property("joyBackend")
    assert "Ожидание сети" in control("joyStatus").property("text")
    assert not get("joyStart") and not get("joyCheck")
    state["automatic"]="degraded"
    refresh()
    assert w.property("joyAutomatic") and w.property("joyBackend")
    assert "недоступна" in control("joyStatus").property("text")
    state["automatic"]="dns-down"
    refresh()
    assert w.property("joyAutomatic") and w.property("joyBackend")
    assert "DNS Steam недоступен" in control("joyStatus").property("text")
    assert "DNS Steam недоступен" in control("joyMessage").property("text")
    assert not get("joyStart") and not get("joyCheck")
    print("PASS unavailable DNS explicitly visible without a second launch",flush=True)
    state["automatic"]="unsupported"
    refresh()
    assert not w.property("joyBackend")
    assert "BPF LSM" in control("joyStatus").property("text")
    state.pop("automatic")
    refresh()
    assert not w.property("joyBackend")
    assert desktop_files()==files
    print("PASS automatic eBPF switch, pending network and isolated fallback controls",flush=True)
    print("PASS private startup, only local plan, locked VPN rule, launcher preview", flush=True)
    search = control("joySearch")
    search.setProperty("text", "1422")
    ui.QTest.qWait(80)
    assert get("joyMode-381210") is None and get("joyMode-1422450")
    search.setProperty("text", "неизвестно")
    ui.QTest.qWait(50)
    assert get("joyEmpty")
    search.setProperty("text", "")
    ui.QTest.qWait(50)
    choose("381210", 2)
    assert w.property("joyCount") == 1
    assert "Напрямую" in control("joyRule-381210").property("text")
    click("joyReset")
    click("dialogCancel")
    assert joy.preference()["games"]=={"381210":"direct"}
    click("joyReset")
    click("dialogAction")
    ready()
    assert joy.preference()["games"]=={}
    assert not w.property("joyCount") and not w.property("pending")
    print("PASS search, isolated overrides and reset", flush=True)
    click("joyCheck")
    click("dialogCancel")
    click("joyStart")
    click("dialogCancel")
    assert all(kind == "plan" for kind, _ in actions)
    click("joyCheck")
    click("dialogAction")
    ready()
    assert w.property("joyAll")
    click("joyMore")
    assert "2" in control("joyProof").property("text") and "84" in control("joyDNS").property("text")
    shoot("test-details-fixture")
    click("joyMore")
    state["fail"] = True
    click("joyCheck")
    click("dialogAction")
    ready()
    assert not w.property("joyAll")
    assert "не подтверждён" in control("joyTestSummary").property("text")
    print("PASS cancelled actions, manual probes and stale success cleared", flush=True)
    state["link"] = False
    refresh()
    assert not get("joyStart").isEnabled() and not get("joyCheck").isEnabled()
    assert not get("joyTestSummary")
    state.update(link=True, running=True)
    refresh()
    assert not get("joyStart").isEnabled() and get("joyCheck").isEnabled()
    w.resize(930, 640)
    w.setProperty("dark", False)
    ui.QTest.qWait(160)
    shoot("small")
    assert not control("joyStatus").property("truncated")
    for x in [10, 8, 0]:
        nav = control("nav-"+str(x))
        pt = nav.mapToScene(ui.QPointF(nav.width()/2, nav.height()/2)).toPoint()
        assert pt.y() + nav.height()/2 < w.height()
    w.resize(1120, 768)
    w.setProperty("dark", True)
    state.update(running=False)
    refresh()
    choose("381210", 3)
    click("joyStart")
    shoot("confirm")
    state["vpn"] = "tun2"
    click("dialogAction")
    ui.wait(lambda: bool(w.property("joyError")))
    assert all(key != "start-saved" for key, _ in actions)
    assert "изменилось" in w.property("joyError"), w.property("joyError")
    print("PASS no tunnel, client already running, small window, stale approval blocked", flush=True)
    refresh()
    click("joyStart")
    click("dialogAction")
    ui.wait(lambda: w.property("inSession") or bool(w.property("joyError")))
    assert w.property("inSession"), w.property("joyError")
    assert w.property("collectTraffic")
    ui.wait(lambda: get("joyDiscoveryBlocked") and
            "3 пакета" in get("joyDiscoveryBlocked").property("text"))
    assert get("joyStatsTime").property("text") == "Текущий сеанс"
    assert "1 пакет" in get("joyOtherBlocked").property("text")
    assert not get("joyStart") and not get("joyCheck") and not get("joyMode-381210").isEnabled()
    ui.wait(lambda: "Сейчас" in control("joyRule-381210").property("text"))
    assert "ViaVPN" in control("joyRule-381210").property("text")
    assert sum(a[0]=="start-saved" for a in actions)==1
    shoot("session-fixture")
    state["second_game"] = "vpn-preflight"
    ui.wait(lambda: "после сбоя" in control("joyRule-1422450").property("text"), 5)
    assert not get("joyUnconfirmed")
    state["second_game"] = "unconfirmed"
    ui.wait(lambda: get("joyUnconfirmed") and
            "Проверка не прошла" in control("joyRule-1422450").property("text"), 5)
    assert "UDP" in get("joyRule-1422450").property("text")
    assert "ViaVPN" in get("joyRule-381210").property("text")
    state.pop("second_game")
    ui.wait(lambda: not get("joyUnconfirmed"), 5)
    print("PASS per-game fallback, inconclusive preflight and simultaneous ViaVPN rule")
    w.showMinimized()
    ui.wait(lambda: not w.property("collectTraffic"))
    w.showNormal()
    ui.wait(lambda: w.property("collectTraffic"))
    click("joySwitch")
    ready()
    assert not w.property("joyEnabled") and w.property("inSession")
    assert joy.preference()["games"]=={"381210":"vpn"}
    assert "до выхода" in w.property("joyHint")
    assert "ViaVPN" in control("joyRule-381210").property("text")
    shoot("off-during-session")
    state.update(active=False, running=False)
    refresh()
    ui.wait(lambda: not w.property("inSession") and not w.property("joyEnabled"))
    assert not get("joyStart")
    assert not get("joyProtectionBox")
    click("joySwitch")
    ready()
    assert w.property("joyEnabled") and w.property("joyCount")==1
    assert get("joyMode-381210").property("currentIndex")==3
    assert desktop_files()==files and sum(a[0]=="start-saved" for a in actions)==1
    print("PASS switch off during session, no restart, restored defaults after re-enabling",flush=True)
    assert not w.property("collectTraffic")
    assert not (ui.home / ".local/share/novpn/steam/381210").exists()
    assert (ui.home / ".local/share/novpn/steam/42").read_text() == "vpn\n"
    print("PASS single accepted session, pinned route, pause on minimize, cleanup, no game writes")
    print("Actions:", [a[0] for a in actions])
    assert not ui.messages, ui.messages


if __name__ == "__main__":
    ui.meter_sample = meter
    with (patch.object(joy, "call", command), patch.object(ui.manager.updates, "check", side_effect=AssertionError),
          patch.object(ui.manager.LiveMeter, "poll_session", lambda m, unit: meter(m))):
        ui.main(exercise, setup, True)
