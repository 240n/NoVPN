"""Same peers and traffic across control and split runs. KVM only."""
import json
from pathlib import Path
import shutil
import subprocess as sp
import time
import select
from apps_bench import stats, processes, show, PROBE

def run(user_command,user,apps,sync,quick,game,script,cli):
    import apps_network as nw
    count_before=nw.counters()
    n=2 if quick else 9
    seconds=1 if quick else 12
    size=(1 if quick else 16)*1024*1024
    sockets=10000 if quick else 80000
    pace=120 if quick else 1200
    flag=Path("/proc/sys/kernel/bpf_stats_enabled")
    script.write_text('#!/bin/sh\nexec "$@"\n')
    shutil.copy(PROBE,game)
    profile=f"on\tauto\nsteam\t{script}\ndir-auto\t{game.parent}\n"
    def bench(mode,work,count,timed=False):
        command,mark=([PROBE],0x2024)
        endpoint="151.8.8.8"
        if mode=="match":
            command,mark=[str(script),str(game)],0x4a420005
        elif mode=="steam":
            command,mark=[str(script),PROBE],0x4a420004
            endpoint=alias
        args=[*command,work,str(count),str(mark)]
        if work=="transfer":args.append(endpoint)
        if timed:
            with sp.Popen(user_command("/usr/bin/env","NOVPN_LAB_FENCE=1",*args),stdin=sp.PIPE,stdout=sp.PIPE) as task:
                assert select.select([task.stdout],[],[],8)[0] and task.stdout.readline()==b"READY\n"
                time.sleep(.15)
                procs=processes()
                start=stats()
                task.stdin.write(b"1")
                task.stdin.flush()
                assert select.select([task.stdout],[],[],24)[0],args
                raw=task.stdout.readline()
                stop=stats()
                end=processes()
                task.communicate(b"1",timeout=8)
                assert task.returncode==0
        else:
            raw=sp.check_output(user_command(*args),timeout=25)
        cpu,wall=map(int,raw.split())
        data=dict(mode=mode,work=work,n=count,cpu_ns=cpu,wall_ns=wall)
        if timed:
            data["hooks"]={key:[a-start[key][0],b-start[key][1]] for key,(a,b) in stop.items()}
            data["services"]={}
            data["changed"]=len(procs.keys() ^ end.keys())
            for key in end.keys() & procs.keys():
                name=Path(key[-1]).name
                data["services"][name]=data["services"].get(name,0)+end[key]-procs[key]
            if work=="batch":
                assert data["hooks"]["nv_create"][1]>=count
            if work=="paced" and mode=="match":
                assert data["hooks"].get("nv_split",data["hooks"]["nv_egress"])[1]>=count
        show("SPLIT_COST",data)
    def idle(label):
        time.sleep(1 if quick else 3)
        p0=processes()
        h0=stats()
        a=time.monotonic_ns()
        time.sleep(seconds)
        wall=time.monotonic_ns()-a
        h=stats()
        p=processes()
        rows={}
        for key in p.keys() & p0.keys():
            name=Path(key[-1]).name
            rows[name]=rows.get(name,0)+p[key]-p0[key]
        hooks={key:[x-h0[key][0],y-h0[key][1]] for key,(x,y) in h.items()}
        show("SPLIT_IDLE",dict(mode=label,wall_ns=wall,hooks=hooks,services=rows,changed=len(p.keys() ^ p0.keys())))
    flag.write_text("1")
    idle("base")
    bench("direct","paced",pace,True)
    bench("direct","transfer",size,True)
    apps("prepare","labVpn")
    assert sync(profile)=="on"
    alias=user(str(script),"/usr/bin/python3","-I",cli,"dns")
    assert alias.startswith("198.18."),alias
    idle("split")
    for mode in ("direct","match"):
        for work,count in (("paced",pace),("batch",sockets),("exchange",2000 if quick else 30000)):
            bench(mode,work,count,True)
    bench("steam","transfer",size,True)
    flag.write_text("0")
    for i in range(n):
        for mode in (("match","direct") if i%2 else ("direct","match")):
            bench(mode,"batch",sockets)
            bench(mode,"exchange",500 if quick else 2500)
        for mode in (("direct","steam") if i%2 else ("steam","direct")):
            bench(mode,"transfer",size)
    # Every exchange (including 10 warmups) must have used the direct
    # adapter. The peer also checks the origin of each 80/443 transfer.
    sent=3*(pace+10)+2*((2000 if quick else 30000)+10)+2*n*((500 if quick else 2500)+10)
    path=nw.diff(count_before,"bench-routes")
    assert path["wan_data"]==sent and path["vpn_data"]==path["tun_data"]==0, (sent,path)
    print("PASS all benchmark UDP exchanges and downloads used the direct path",flush=True)
    print("PASS split CPU and download",n,"alternating pairs",flush=True)
