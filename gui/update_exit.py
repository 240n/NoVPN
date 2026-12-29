"""A short-lived review bound to one candidate. QML only returns a random nonce.
The complete snapshot and all process identities stay inside the manager.
"""
import json
import os
import re
import secrets
import subprocess as sp
import time

CLIENT="/usr/local/bin/novpn"
STALE="Подтверждение устарело. Откройте список приложений заново."
LABELS=("","Напрямую","ViaVPN","Только напрямую","Клиент Steam","Игра Steam",
        "Игра напрямую","Игра через VPN","Игра Steam")
LIMIT=512*1024

def command(action, data=None):
    if os.getuid()==0 or os.getuid()!=os.geteuid():
        raise ValueError("Откройте менеджер от обычного пользователя.")
    try:
        result=sp.run([CLIENT,"--apps",action],input=data,stdout=sp.PIPE,stderr=sp.PIPE,
                      timeout=40 if data is not None else 9,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"})
    except (OSError,sp.SubprocessError) as err:
        raise ValueError("Не удалось дождаться ответа от службы приложений. Обновление остановлено.") from err
    if result.returncode or len(result.stdout)>LIMIT:
        detail=result.stderr.decode("utf-8","replace")
        for reason in ("Список запущенных приложений изменился. Проверьте его заново.",
                       "Остались приложения с активными правилами. Закройте их и повторите обновление."):
            if reason in detail:
                raise ValueError(reason)
        raise ValueError("Не удалось проверить активные приложения. Обновление остановлено. Проверьте службы NoVPN.")
    return result.stdout


class Review:
    def __init__(self, target):
        self.target=target
        self.raw=command("review-update")
        rows=json.loads(self.raw)
        if not isinstance(rows,list) or len(rows)>512 or not self.raw.endswith(b"\n"):
            raise ValueError(STALE)
        self.rows=[]
        seen=set()
        for row in rows:
            if (not isinstance(row,dict) or set(row)!={"pid","id","name","role","manual","child"}
                or type(row["pid"]) is not int or not 1<row["pid"]<2**31 or row["pid"] in seen
                or type(row["role"]) is not int or not 0<row["role"]<len(LABELS)
                or type(row["manual"]) is not bool or type(row["child"]) is not bool
                or not isinstance(row["name"],str) or not 0<len(row["name"])<=255
                or "/" in row["name"] or not row["name"].isprintable()
                or not isinstance(row["id"],str) or not re.fullmatch(r"[0-9]+(:[0-9]+){3}",row["id"])):
                raise ValueError(STALE)
            seen.add(row["pid"])
            self.rows.append(dict(pid=row["pid"],name=row["name"],role=LABELS[row["role"]],
                                  manual=row["manual"] and not row["child"],child=row["child"]))
        self.manual=any(r["manual"] for r in self.rows)
        self.token=secrets.token_urlsafe(24)
        self.deadline=time.monotonic()+300
        self.consumed=False

    def display(self):
        return dict(token=self.token,rows=self.rows,tag=self.target[0],manual=self.manual)

    def approved(self, target, token):
        if (self.consumed or self.manual or time.monotonic()>=self.deadline or target!=self.target
                or not isinstance(token,str) or not token.isascii() or not secrets.compare_digest(self.token,token)):
            raise ValueError(STALE)
        self.consumed=True
        return self

    def close(self):
        if not self.consumed or self.raw is None or time.monotonic()>=self.deadline:
            raise ValueError(STALE)
        raw,self.raw=self.raw,None
        command("confirm-update",raw)
