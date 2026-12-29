"""Exercise the actual diagnostics controls offline. All responses are local."""
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import desktop_ui as ui
from PySide6.QtCore import QPointF, Qt
from PySide6.QtTest import QTest

def exercise(w):
    calls=[]
    def find(name):
        return ui.find(w.contentItem(),name)
    def control(name):
        ui.wait(lambda:find(name))
        return find(name)
    def click(name):
        obj=control(name)
        assert obj.isEnabled(),name
        def center():
            return obj.mapToScene(QPointF(obj.width()/2,obj.height()/2)).toPoint()
        point=center()
        if not 35<point.y()<w.height()-62:
            parent=obj.parentItem()
            while parent and parent.metaObject().indexOfProperty("contentY")<0:
                parent=parent.parentItem()
            assert parent is not None,(name,point)
            limit=parent.property("contentHeight")-parent.height()
            parent.setProperty("contentY", min(limit,max(0,parent.property("contentY")+point.y()-w.height()/2)))
            QTest.qWait(120)
            point=center()
        assert 0<point.x()<w.width() and 0<point.y()<w.height(),(name,point)
        QTest.mouseClick(w,Qt.LeftButton,Qt.NoModifier,point)
        QTest.qWait(130)
    def capture(name):
        if folder:=os.getenv("NOVPN_PREVIEW"):
            QTest.qWait(90)
            assert w.grabWindow().save(str(Path(folder)/(name+".png")))
    def fake(request,cancel,embedded):
        assert request[:3]==["system","host","vk.ru"],request
        compare=request[3:]==["--compare-get"]
        assert compare or len(request)==3
        calls.append(request)
        if folder:=os.getenv("NOVPN_SITE_FIXTURES"):
            name="site-get.json" if compare else "site-head.json"
            result=json.loads((Path(folder)/name).read_text())
            assert result["canCompareGet"]== (not compare)
            return result
        return dict(profile="host",title="GET вернул перенаправление" if compare else "HTTPS работает, сервер отклонил HEAD",
                    reason="HEAD — HTTP 418, GET — HTTP 302." if compare else "HEAD — HTTP 418.",
                    action="Откройте страницу в браузере.",severity="ok" if compare else "warning",
                    mode="Как в системе",time="12:30:00",outputs=["tun0"],elapsedMs=420,
                    rows=[dict(title="Запрос HEAD",path="Как в системе",result="HTTP 418",status="warning",ms=22)],
                    attempts=[dict(target="vk.ru:443",method="HEAD",result="HTTP 418",ms=110,
                                   dnsMs=12,tcpMs=12,tlsMs=62,httpMs=22,device="tun0",queries=1)],
                    canCompareGet=not compare,routeHint="Первый интерфейс — туннель.",
                    siteHint="Для ВК проверьте скрипты в браузере.",vkMobile=True,dnsHint="Системный DNS")
    with patch.object(ui.manager.diag,"connection",side_effect=fake):
        w.resize(930,640)
        click("nav-0")
        click("probe-demo.desktop")
        host=control("testHost")
        assert w.property("testKey")=="demo.desktop"
        assert control("testMode").property("currentIndex")==0
        assert not find("compareGet")
        host.setProperty("text","vk.ru")
        click("startConnection")
        click("dialogAction")
        ui.wait(lambda:find("compareGet"))
        assert calls==[["system","host","vk.ru"]]
        assert "HEAD" in control("diagnosisTitle").property("text")
        assert "туннель" in control("routeHint").property("text")
        assert "ВК" in control("siteHint").property("text")
        assert "DNS" in control("dnsHint").property("text")
        assert control("vkMobileAddress").property("text")=="https://m.vk.ru/"
        assert ui.QApplication.platformName()=="offscreen"
        click("copyVkMobile")
        assert ui.QApplication.clipboard().text()=="https://m.vk.ru/" and len(calls)==1
        print("PASS VK address copied only on click, no extra connection")
        w.resize(1110,1220)
        w.setProperty("note","")
        capture("site-head")
        w.resize(930,640)
        QTest.qWait(110)
        click("compareGet")
        capture("site-prompt")
        click("dialogCancel")
        assert len(calls)==1 and find("compareGet")
        click("compareGet")
        host.setProperty("text","other.example.org")
        click("dialogAction")
        assert len(calls)==1 and not find("compareGet")
        print("PASS no GET on cancel or changed domain")
        host.setProperty("text","vk.ru")
        click("startConnection")
        click("dialogAction")
        ui.wait(lambda:find("compareGet"))
        click("compareGet")
        click("dialogAction")
        ui.wait(lambda:find("diagnosisTitle") and "GET" in find("diagnosisTitle").property("text"))
        assert calls==[["system","host","vk.ru"]]*2+[["system","host","vk.ru","--compare-get"]],calls
        assert not find("compareGet")
        w.resize(1110,1230)
        w.setProperty("dark",True)
        QTest.qWait(100)
        capture("site-get")
        click("connectionDetails")
        assert control("connectionDetails").property("checked")
        capture("site-get-details")
        click("startConnection")
        click("dialogAction")
        ui.wait(lambda:find("compareGet"))
        assert calls[-1]==["system","host","vk.ru"]
        host.forceActiveFocus()
        QTest.keyClick(w,Qt.Key_Backspace)
        QTest.qWait(100)
        assert not find("compareGet") and not find("diagnosisTitle") and not find("vkMobileAddress")
        assert not ui.messages,ui.messages
        print("PASS approved GET uses original mode and site once, ordinary retest uses HEAD, edit invalidates results")

if __name__=="__main__":
    ui.main(exercise)
