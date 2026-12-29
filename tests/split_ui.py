"""Exercise split DNS in the real diagnostic view with offline responses only."""
import os
from pathlib import Path
from threading import Event
from unittest.mock import patch
import desktop_ui as ui
from desktop_ui import QTest, Qt, QPointF, manager, wait
from PySide6.QtQml import QQmlEngine


def exercise(w):
    def btn(name):
        wait(lambda: ui.find(w.contentItem(), name))
        return ui.find(w.contentItem(), name)
    def click(name):
        el = btn(name)
        assert el.isEnabled(), name
        pos = el.mapToScene(QPointF(el.width()/2, el.height()/2)).toPoint()
        assert 0 < pos.y() < w.height() and 0 < pos.x() < w.width(), (name, pos)
        QTest.mouseClick(w, Qt.LeftButton, Qt.NoModifier, pos)
        QTest.qWait(120)
    def prop(name):
        v=w.property(name)
        return v.toVariant() if hasattr(v, "toVariant") else v
    def screenshot(label):
        if folder := os.getenv("NOVPN_PREVIEW"):
            QTest.qWait(140)
            assert w.grabWindow().save(str(Path(folder)/(label+".png")))
    def finished():
        wait(lambda: not w.property("splitPending") and not prop("tasks").get("connection"))
    calls=[]
    hold=Event()
    result=dict(schema=1, mode="Автоматически",profile="dns-split",kind="controlled",
                comparison="different", title="Тестовые запросы вышли с разных адресов", severity="ok",
                reason="Оба запроса прошли по TLS. Cloudflare увидел разные адреса отправителя.",
                action="Проверены запросы NoVPN. DNS браузера и правила Happ могут отличаться.",
                systemPolicy="tunnel",systemHint="Система передаёт оба имени в VPN. По этим правилам нельзя определить дальнейший путь DNS.",
                adapterPolicy="plain",adapterHint="В NoVPN настроен обычный DNS. Прямые приложения могут отправлять запросы открытым текстом на порт 53.",
                rows=[dict(title="vk.ru",status="ok",path="Напрямую",device="lan0",ms=88,result="TLS 1.3 · 88 мс"),
                      dict(title="example.com",status="ok",path="ViaVPN",device="tun0",ms=231,result="TLS 1.3 · 231 мс")],
                outputs=["lan0", "tun0"],attempts=[],time="12:08:45")
    assert manager.diag.valid_split(result)
    def with_direct(**changes):
        return dict(rows=[dict(result["rows"][0], **changes), result["rows"][1]])
    for proto in ("1.2", "1.3"):
        for note in ("резерв", "резерв с фильтром"):
            assert manager.diag.valid_split(dict(result, **with_direct(result=f"TLS {proto} · 88 мс · {note}")))
    for bad in [with_direct(result="TLS 1.3 · 88 мс · резерв с фильтром · произвольный текст"),
                with_direct(result="TLS 1.1 · 88 мс · резерв"),
                with_direct(result="TLS 1.2 · 89 мс · резерв с фильтром"), dict(severity="warning"), dict(kind="other"), dict(rows=[]),
                dict(outputs=["tun0","lan0"]), dict(attempts=[{}]), dict(profile="host"),
                with_direct(result="DNS без шифрования"), with_direct(ms=True),
                with_direct(ms=91), with_direct(device="lo"), with_direct(device="<b>lan0</b>"),
                dict(rows=[result["rows"][0],dict(result["rows"][1],device="lan0")]),
                dict(rows=result["rows"][::-1])]:
        assert not manager.diag.valid_split({**result,**bad})
    failed = dict(result, **with_direct(device="", status="error", result="Ошибка подключения"))
    failed.update(severity="error", comparison="incomplete", outputs=["tun0"])
    assert manager.diag.valid_split(failed)
    assert manager.diag.valid_split(dict(result, comparison="no-tunnel", severity="warning", rows=[], outputs=[]))
    for key in ("host","expectedDnsTls","mode","key","compareGet","unknown"):
        try: manager.diag.connection_args({},{"profile":"dns-split",key:"x"})
        except ValueError: pass
        else: raise AssertionError(key)
    result["rows"] = [dict(row, result=row["result"]+" · резерв с фильтром") for row in result["rows"]]
    assert manager.diag.valid_split(result)
    print("PASS both fallback labels, time and TLS version checks")
    def connection(req,cancel,embedded):
        assert req==["auto","dns-split"],req
        calls.append(req)
        if hold.is_set():
            assert cancel.wait(6)
            return {"cancelled":True}
        return result.copy()
    net=dict(dnsTls=False, dnsOk=True, direct="lan0", regular="tun0", iface="lan0",state="Маршрут совпал",good=True,rows=[])
    with (patch.object(manager.diag,"connection",connection),
          patch.object(manager,"connection_binary",lambda:None),
          patch.object(manager.diag,"diagnostics",lambda:net.copy()),
          patch.object(manager.diag,"extra_checks",lambda:[])):
        backend=QQmlEngine.contextForObject(w).contextProperty("backend")
        w.resize(1110,882)
        click("nav-3")
        click("splitLink")
        assert not calls
        click("splitCheck")
        click("dialogCancel")
        assert not calls
        click("splitCheck")
        w.setProperty("net",dict(net,regular="tun2"))
        click("dialogAction")
        assert "изменилась" in prop("splitResult")["error"] and not calls
        w.setProperty("net",net)
        click("splitCheck")
        click("dialogAction")
        finished()
        assert prop("splitResult")["comparison"]=="different"
        assert all(row["result"].endswith("резерв с фильтром") for row in prop("splitResult")["rows"])
        assert btn("splitSystem").property("text")==result["systemHint"]
        assert "порт 53" in btn("splitAdapter").property("text")
        assert not prop("privacyResult") and not prop("connection")
        screenshot("split-ok")
        w.resize(935,656)
        QTest.qWait(130)
        screenshot("split-small")
        result.update(comparison="same",severity="warning",title="DNS-сервер видит один адрес",
                      reason="Разные выходы не подтверждены.")
        click("splitCheck")
        click("dialogAction")
        finished()
        assert prop("splitResult")["comparison"]=="same"
        hold.set()
        click("splitCheck")
        click("dialogAction")
        wait(lambda:len(calls)==3)
        click("splitCheck")
        finished()
        assert prop("splitResult")["cancelled"]
        click("splitCheck")
        click("dialogAction")
        wait(lambda:len(calls)==4)
        backend.emit("network",**dict(net,regular="changed"))
        wait(lambda:w.property("splitChanged"))
        click("splitCheck")
        finished()
        assert "изменился" in prop("splitResult")["error"]
        assert len(calls)==4 and not ui.messages
        print("PASS split rows, confirmation, strict parameters, cancellation, stale route, separate system hint")


if __name__=="__main__":
    ui.main(exercise)
