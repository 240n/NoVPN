"""Detailed in-kernel decisions and fault checks for the disposable guest."""
import json
import os
import select
import shutil
import struct
import subprocess as sp
import time
from pathlib import Path
import apps_network as nw

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
TAG=0x4a420000
APP="/usr/local/bin/novpn"
VIA="/usr/local/bin/viavpn"
PY="/usr/bin/python3"
STEAM="/usr/bin/steam"
PROBE="/usr/bin/app-probe"
UNIT="novpn-split-resolver@1000.service"
PINS=Path("/sys/fs/bpf/novpn_apps_1000")
PROFILE=Path("/etc/novpn-apps/1000.steam")
def trace(user_command,cmd,sample,mode,early,hook=False):
    if hook:
        # ViaVPN validates four sockets before exec. Put the measurement
        # boundary after that prologue for every role. No shell substitution
        # of arguments: only the fixed prompt and exec are interpreted.
        from apps_bench import stats
        fence=["/bin/sh","-c",'echo READY; read -r gate || exit 1; exec "$@"',"--"]
        cmd=[VIA,*fence,*cmd[1:]] if cmd[0]==VIA else [*fence,*cmd]
        assert not early
    with sp.Popen(user_command(*cmd),stdin=sp.PIPE,stdout=sp.PIPE) as p:
        try:
            assert select.select([p.stdout],[],[],9)[0],cmd
            if hook:
                assert p.stdout.readline()==b"READY\n"
                t0,n0=stats()["nv_create"]
                p.stdin.write(b"go\n")
                p.stdin.flush()
                assert select.select([p.stdout],[],[],9)[0],cmd
            if early:
                pid,mark=struct.unpack("=QQ",p.stdout.read(16))
            else:
                pid,before,after,mark=map(int,p.stdout.readline().split()[:4])
            if hook:
                t1,n1=stats()["nv_create"]
                assert t1>=t0 and n1>n0
            policy,decided,ready=sample(pid)
            assert policy==mode and mark==(TAG+mode if mode>=4 else (0x2024 if mode==1 else 0)),(cmd,policy,mode,mark)
            assert 0<decided<=ready,(cmd,decided,ready)
            if not early:
                assert decided<=before<=ready<=after,(cmd,decided,before,ready,after)
                row=[before-decided,ready-before,after-before]
                return row+[t1-t0,n1-n0] if hook else row
            return [ready-decided]
        finally:
            if p.poll() is None:p.communicate(b"x",timeout=8)
            assert p.returncode==0

def hook_latency(user_command,sample,probes,script):
    """Measure the first socket and the hook separately in a different guest.
    Never attribute a shared sample window to one call unless the run count
    increased by exactly one. Keep all raw rows, including long pauses.
    """
    import itertools
    kinds=list(itertools.product((1,2,4,5,6,7),(2,10),(1,2)))
    total=0
    flag=Path("/proc/sys/kernel/bpf_stats_enabled")
    flag.write_text("1")
    try:
        for index in range(50):
            group=[]
            # Vary both launch order and address family. Put all samples in
            # one guest and measure no service startup in the time window.
            shift=(index*7)%len(kinds)
            order=kinds[shift:]+kinds[:shift]
            if index%2:
                order.reverse()
            for mode,family,kind in order:
                cmd={1:[PROBE],4:[STEAM],2:[VIA,STEAM]}.get(mode,[str(script),str(probes.get(mode))])
                cmd+=["first",str(family),str(kind)]
                event=trace(user_command,cmd,sample,mode,False,hook=True)
                group.append([mode,family,kind,*event])
            total+=len(group)
            print("SPLIT_HOOK",json.dumps(group,separators=(",",":")),flush=True)
    finally:
        flag.write_text("0")
    assert total==1200
    print("PASS 1200 first sockets with separate nv_create runtime and call count",flush=True)

def timing(user_command,sync,sample,game,script,tail=False):
    script.write_text('#!/bin/sh\nexec "$@"\n')
    root=game.parent.parent
    profile=f"on\tauto\nsteam\t{STEAM}\nsteam\t{script}\n"
    probes={4:Path(STEAM)}
    for mode,name in [(5,"auto"),(6,"direct"),(7,"vpn")]:
        directory=root/f"Test {mode}"
        directory.mkdir()
        probes[mode]=directory/"probe"
        profile+=f"dir-{name}\t{directory}\n"
    assert sync(profile)=="on"
    if tail:
        for target in probes.values():
            shutil.copy(PROBE,target)
        return hook_latency(user_command,sample,probes,script)
    for early,repeat in [(False,15),(True,5)]:
        count=0
        for family in (2,10):
            for kind in (1,2):
                src=f"/usr/bin/early-{family}-{kind}" if early else PROBE
                for target in probes.values():shutil.copy(src,target)
                for mode in [4,5,6,7,2]:
                    cmd={4:[STEAM],2:[VIA,STEAM]}.get(mode,[str(script),str(probes.get(mode))])
                    if not early:cmd+=["first",str(family),str(kind)]
                    times=[trace(user_command,cmd,sample,mode,early) for _ in range(repeat)]
                    print("SPLIT_EARLY" if early else "SPLIT_TIMES",json.dumps([mode,family,kind,times],separators=(",",":")),flush=True)
                    count+=len(times)
        print("PASS split first sockets",count,"first syscall" if early else "policy <= before <= eBPF <= return",flush=True)

def faults(user_command,user,client,ip,wait,service,apps,sync,game,script,cli):
    def live():
        client(STEAM,"network","client")
        client(STEAM,"scope","777","game")
        client(STEAM,"scope","778","vpn")
    def pid():
        return int(sp.check_output(["systemctl","show",UNIT,"-p","MainPID","--value"]))
    for ns in ("lab","vpn"):
        sp.run(["ip","netns","exec",ns,"nft-real","-f","-"],input="""table inet witness {
 chain incoming {
  type filter hook prerouting priority raw - 1; policy accept;
  ip daddr 198.51.100.40 tcp dport 6000 tcp flags & (syn | ack) == syn counter
  ip daddr 198.51.100.40 udp dport 6000 counter
 }
}
""",text=True,check=True)
    def peer_counts():
        peers={}
        for ns in ("lab","vpn"):
            listing=json.loads(sp.check_output(["ip","netns","exec",ns,"nft-real","-j","list","table","inet","witness"]))
            peers[ns]=sum(expr["counter"]["packets"] for row in listing["nftables"] if "rule" in row for expr in row["rule"]["expr"] if "counter" in expr)
        return peers
    before=peer_counts()
    live()
    after=peer_counts()
    assert all(after[k]>before[k] for k in before),(before,after)
    print("PASS both remote capture points see real SYN and UDP",flush=True)
    def fail_loss(what,role):
        start=nw.counters()
        first=peer_counts()
        if role=="client":
            client(STEAM,"blocked","client")
        else:
            client(STEAM,"scope-denied","777","game")
        diff=nw.diff(start,what)
        # Local postrouting is before cgroup/skb egress. Count packets that
        # actually arrive at the two independent peers after the last guard.
        end=peer_counts()
        print("SPLIT_LOSS",json.dumps([what,{k:v-first[k] for k,v in end.items()},diff["wan_data"],diff["vpn_data"]]),flush=True)
        assert end==first,(what,first,end)
    saved=PROFILE.read_text()
    live()
    for bad in ["on\tauto\nsteam\t/usr/bin/bash\n",saved+"dir-direct\t/\n",saved+"id-vpn\t777\n","off\nid-vpn\t27\n"]:
        sync(bad,ok=False)
        assert PROFILE.read_text()==saved
    user(APP,"--apps","strict",STEAM,ok=False)
    service("stop","novpn-apps@1000.service","novpn-apps@1000.socket")
    live()
    service("start","novpn-apps@1000.socket")
    assert user(APP,"--apps","steam-state")=="on"
    print("PASS malformed policies and strict conflict rejected, manager exit and IPC restart preserve traffic",flush=True)
    # Force a fresh destination on the same socket and create new sockets
    # after changing the profile while a match is alive.
    with sp.Popen(user_command(STEAM,"-I",cli,"hold",str(game)),stdin=sp.PIPE,stdout=sp.PIPE,text=True) as hold:
        assert select.select([hold.stdout],[],[],8)[0] and hold.stdout.readline().strip()=="READY"
        assert sync("off\n")=="off"
        client(STEAM,"network","direct")
        assert sync(saved.replace("dir-auto","dir-vpn"))=="on"
        hold.communicate("resume\n",timeout=9)
        assert hold.returncode==0
        client(STEAM,"child",str(game),"vpn")
    assert sync(saved)=="on"
    print("PASS live match and its new sockets keep original profile across toggle and replacement",flush=True)
    first=user(STEAM,"-I",cli,"dns")
    old=pid()
    service("kill","--signal=SIGKILL","--kill-whom=main",UNIT)
    wait(lambda:pid() not in (0,old),10)
    service("start",UNIT)
    second=user(STEAM,"-I",cli,"dns")
    assert first==second,(first,second)
    client(STEAM,"alias",first)
    client(STEAM,"alias",second)
    service("stop",UNIT)
    client(STEAM,"dns-blocked")
    live()
    state=json.loads(user("/usr/local/lib/novpn/joy-boy","steam-state"))
    assert state["state"]=="dns-down" and state["enabled"],state
    assert sync(saved)=="on"
    assert user(APP,"--apps","steam-state")=="on"
    assert user(STEAM,"-I",cli,"dns")==first
    print("PASS stopped DNS detected despite a stale lock, same profile retried without a toggle",flush=True)
    print("PASS killed DNS supervisor recovered, cold resolver down fails closed, old CDN addresses remain correct",flush=True)
    # Recreate all pins to simulate re-entry rather than restarting a single
    # short-lived user control process. Do not write any files on the host.
    apps("disarm")
    assert not PINS.exists()
    apps("resume")
    assert "direct\t/usr/bin/steam" in user(APP,"--apps","list")
    apps("resume")
    assert user(APP,"--apps","steam-state")=="on"
    live()
    print("PASS restored saved overlay and full policy after detach/arm",flush=True)
    # Login before the VPN. The ordinary rules and torrent DNS protections
    # must stay loaded. Hold a real process across the first route event.
    apps("disarm")
    ip("route","del","128.0.0.0/1","via","203.0.113.1","dev","labVpn")
    service("start","novpn-split-session@1000.service")
    assert user(APP,"--apps","steam-state")=="waiting"
    state=json.loads(user("/usr/local/lib/novpn/joy-boy","steam-state"))
    assert state["available"] and state["waiting"] and not state["enabled"]
    assert (PINS/"nv_egress").exists()
    user("/usr/bin/test-strict","-I","/usr/local/lib/novpn/apps_client.py","labels","strict")
    with sp.Popen(user_command(STEAM,"-I",cli,"cold"),stdin=sp.PIPE,stdout=sp.PIPE,text=True) as pending:
        assert select.select([pending.stdout],[],[],8)[0] and pending.stdout.readline().strip()=="WAITING"
        ip("route","add","128.0.0.0/1","via","203.0.113.1","dev","labVpn")
        wait(lambda:user(APP,"--apps","steam-state")=="on",10)
        pending.communicate("resume\n",timeout=8)
        assert pending.returncode==0
    service("stop","novpn-split-session@1000.service")
    print("PASS systemd login before VPN, strict still loaded, same Steam process unblocked by link event",flush=True)
    client(STEAM,"alias",first)
    nw.nft("delete table inet nv_split_1000\n")
    wait(lambda:"nv_split_1000" in sp.check_output(["nft-real","list","tables"],text=True),8)
    client(STEAM,"alias",first)
    live()
    print("PASS automatic event-driven nft repair restores cached CDN addresses",flush=True)
    time.sleep(1.0)
    work=Path("/run/novpn/maintain.ok")
    before=work.read_bytes()
    time.sleep(1.5)
    assert work.read_bytes()==before, "network maintenance loop"
    print("PASS no repeated maintenance after quiet network",flush=True)
    state=lambda:json.loads(user("/usr/local/lib/novpn/joy-boy","steam-state"))["state"]
    ip("route","del","128.0.0.0/1","via","203.0.113.1","dev","labVpn")
    wait(lambda:state()=="degraded",10)
    client(STEAM,"scope","777","game")
    ip("route","add","128.0.0.0/1","via","203.0.113.1","dev","labVpn")
    wait(lambda:state()=="on",10)
    print("PASS VPN loss and recovery visible, active direct game path unchanged",flush=True)
    service("stop","novpn-network.service")
    service("start","novpn-maintain.service")
    nw.nft("flush chain inet nv_split_1000 choose\n")
    fail_loss("chooser-loss-direct","game")
    client(STEAM,"auto-denied",str(game))
    apps("restore")
    client(STEAM,"child",str(game),"auto")
    nw.nft("flush chain inet nv_split_1000 dns_zone\n")
    peers = peer_counts()
    client(STEAM,"auto-denied",str(game))
    assert peer_counts() == peers, "unclassified UDP escaped after losing its zone"
    capture=nw.counters()
    client(STEAM,"dns-blocked")
    assert nw.diff(capture,"steam-no-zone")["stub"]==0
    client(STEAM,"reuse","via","18600","2",prefix=(VIA,))
    apps("restore")
    client(STEAM,"child",str(game),"auto")
    client(STEAM,"reuse","steam","18600","2")
    print("PASS lost DNS zone blocks new redirects without affecting ViaVPN and can be restored",flush=True)
    nw.nft("flush chain inet nv_split_1000 translate\n")
    capture=nw.counters()
    client(STEAM,"dns-blocked")
    assert nw.diff(capture,"steam-no-translation")["stub"]==0
    apps("restore")
    client(STEAM,"content")
    print("PASS loss of individual route and translation chains cannot silently change paths",flush=True)
    nw.nft("delete table inet nv_split_1000\n")
    fail_loss("nft-loss-client","client")
    fail_loss("nft-loss-direct","game")
    client(STEAM,"network","via",prefix=(VIA,))
    apps("restore")
    client(STEAM,"alias",first)
    live()
    print("PASS missing nft table blocks traffic until repaired and leaves explicit ViaVPN intact",flush=True)
    service("stop","novpn-network.service")
    ip("route","del","128.0.0.0/1","via","203.0.113.1","dev","labVpn")
    # Try a real competing physical route, not just an unreachable peer.
    ip("route","add","198.51.100.40/32","via","192.0.2.1","dev","labWan")
    fail_loss("vpn-loss","client")
    client(STEAM,"scope","777","game")
    ip("route","del","198.51.100.40/32","via","192.0.2.1","dev","labWan")
    ip("route","add","128.0.0.0/1","via","203.0.113.1","dev","labVpn")
    live()
    print("PASS missing VPN cannot move store to direct, game stays direct, VPN recovers",flush=True)
    ip("link","set","labWan","down")
    ip("route","flush","table","100")
    fail_loss("direct-loss","game")
    client(STEAM,"network","client")
    client(STEAM,"network","via",prefix=(VIA,))
    print("PASS loss of direct adapter does not move game traffic into VPN",flush=True)
def stress(user_command,user,apps,sync):
    import apps_bench as meter
    probe="/usr/bin/stress-test"
    shutil.copy(PROBE,probe)
    Path(STEAM).unlink()
    os.link(probe,STEAM)
    profile=f"on\tauto\nsteam\t{STEAM}\n"
    for role,mode in [(5,"auto"),(6,"direct"),(7,"vpn")]:
        directory=Path(f"/opt/steamapps/common/Test {role}")
        directory.mkdir(parents=True)
        os.link(probe,directory/"probe")
        profile+=f"dir-{mode}\t{directory}\n"
    # Near the policy size limit, update a different AppID during exec.
    large=profile+"".join(f"id-vpn\t{i}\n" for i in range(10,4050))
    assert sync(large)=="on"
    extra=large+"".join(f"id-vpn\t{i}\n" for i in range(6000,6100))
    sync(extra,ok=False)
    assert PROFILE.read_text()==large
    flag=Path("/proc/sys/kernel/bpf_stats_enabled")
    flag.write_text("1")
    before=meter.stats()
    n=12288
    with sp.Popen(user_command(probe,"split-stress",str(n)),stdout=sp.PIPE,text=True) as batch:
        swaps=0
        for i in range(16):
            if batch.poll() is not None:break
            assert sync(large+f"id-direct\t{4300+i}\n")=="on"
            swaps+=1
        raw,_=batch.communicate(timeout=110)
        assert batch.returncode==0 and swaps>0
    delta={k:[a-before[k][0],b-before[k][1]] for k,(a,b) in meter.stats().items()}
    assert delta["nv_create"][1]>=n*3//2
    flag.write_text("0")
    meter.show("SPLIT_STRESS",dict(chains=n,sockets=n*3//2,threads=4,swaps=swaps,settings=4046,elapsed_ns=int(raw),hooks=delta))
    print("PASS concurrent Steam chains, atomic swaps and full map rejection",flush=True)


def mixed(user_command,cli,wait):
    """Simultaneous queries to the same IP, captured on different DNS peers."""
    from contextlib import ExitStack
    import re
    lab=Path("/tmp/wan-fixture.log")
    vpn=Path("/tmp/vpn-fixture.log")
    lab.touch()
    cfg={"strict":["/usr/bin/test-strict"],"steam":[STEAM],"via":[VIA,STEAM]}
    with ExitStack() as stack:
        jobs={}
        for name,cmd in cfg.items():
            task=sp.Popen(user_command(*cmd,"-I",cli,"mixed",name),stdin=sp.PIPE,stdout=sp.PIPE,text=True)
            stack.enter_context(task)
            jobs[name]=task
            assert select.select([task.stdout],[],[],10)[0]
            assert task.stdout.readline().strip()=="READY"
        before=nw.counters()
        for task in jobs.values():
            task.stdin.write("start\n")
            task.stdin.flush()
        assert Path("/usr/bin/qbittorrent").is_file()
        sp.run(user_command(PY,"-I",str(Path(cli).with_name("apps_client.py")),"desktop"),timeout=35,check=True)
        for name,task in jobs.items():
            result,_=task.communicate(timeout=18)
            assert task.returncode==0 and f"MIXED {name} 160" in result,result
    data=nw.diff(before,"split-concurrent")
    assert min(data[k] for k in ("wan_udp","wan_tcp","vpn_udp","vpn_tcp","wan_data","vpn_data"))>0
    assert data["stub"]==0 and data["tun_udp"]==data["tun_tcp"]==0
    wait(lambda:"via-159." in vpn.read_text() and "steam-159." in vpn.read_text())
    wan=lab.read_text()
    remote=vpn.read_text()
    rows={}
    for name in cfg:
        find=lambda value:set(map(int,re.findall(r"\b"+name+r"-(\d+)\b",value)))
        on_wan,on_vpn=find(wan),find(remote)
        rows[name]={"wan":len(on_wan),"vpn":len(on_vpn)}
        right,wrong=(on_wan,on_vpn) if name=="strict" else (on_vpn,on_wan)
        assert not wrong and right==set(range(160)),(name,len(right),wrong)
    assert "desktop" in wan and "desktop.example.test" not in remote
    rows["qbittorrent"]={"wan":True,"vpn":False}
    print("SPLIT_MIXED",json.dumps(rows,separators=(",",":")),flush=True)
    print("PASS concurrent Steam, ViaVPN, strict, qBittorrent and separate UDP/TCP resolver witnesses",flush=True)


def proton_regression(user,client,wait,games,title,choice,expect):
    """Prove first-socket marks using a tiny interpreter script in the guest.
    No Proton distribution, Windows binary or personal data in this fixture.
    """
    runner=games/"common/Proton - Experimental"
    (runner/"files/bin").mkdir(parents=True)
    (runner/"files/bin/wineserver").touch()
    script=runner/"proton"
    probe="""#!/usr/bin/python3
import os,socket
for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
    with socket.socket(type=kind) as s:
        mark=s.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)
        assert mark==int(os.environ["TEST_MARK"]),(hex(mark),hex(int(os.environ["TEST_MARK"])))
print("PROTON MARK",hex(mark),flush=True)
"""
    script.write_text(probe)
    script.chmod(0o755)
    direct=str(title/"Game.ExE")
    auto=str(games/"common/A Game/bin/game.exe")
    for path in (direct,auto):
        Path(path).parent.mkdir(exist_ok=True)
        Path(path).touch()
    entry="proton\t"+str(script)+"\n"
    pin=PINS/"nv_proton"
    assert not pin.exists()
    manifest=games/"appmanifest_1493710.acf"
    manifest.write_text('"appid" "1493710"\n"installdir" "Proton - Experimental"\n')
    expect(entry)
    assert pin.exists() and not any(l.startswith("dir-") and str(runner) in l for l in PROFILE.read_text().splitlines())
    def check(role,*tail,app="12210",scope="--no-scope",path=script,parent=STEAM,prefix=()):
        client(parent,"proton",app,scope,str(path),role,*tail,prefix=prefix)
    for action in ("run","runinprefix","waitforexitandrun"):
        check("game",action,direct)
        check("auto",action,auto)
    check("vpn","run",direct,app="778",scope="--scope")
    check("via","run",direct,prefix=(VIA,))
    check("via","run",direct,parent=PY)
    fake=runner/"proton-copy"
    shutil.copy(script,fake)
    check("client","run",direct,path=fake)
    for tail in ((),("run",),("wrong",direct),("run","--option",direct),
                 ("run","game.exe"),("run","/unknown/game.exe",direct),
                 ("run",direct+".bak"),("run",str(title)+"/../A Game/game.exe"),
                 ("run",str(title)+"/./game.exe"),("run",str(title)+"//game.exe"),
                 ("run",str(title)+"/bin\\game.exe"),("run",str(title)+"/game\t.exe"),
                 ("run",str(title)+"/game\x7f.exe"),("run",str(title)+"/"+"a"*280+".exe")):
        check("vpn",*tail)
    choice("vpn")
    expect("dir-vpn\t"+str(title)+"\n")
    check("vpn","run",direct)
    check("vpn","run",direct,scope="--scope")
    check("auto","run",auto)
    choice("auto")
    expect("dir-direct\t"+str(title)+"\n")
    check("game","run",direct)
    # More than the default systemd start burst. The final change must
    # win even while Steam is still replacing unrelated manifests.
    pulse=games/"temporary.acf"
    for _ in range(45):
        pulse.write_text("pending")
        pulse.unlink()
        time.sleep(.018)
    choice("vpn")
    expect("dir-vpn\t"+str(title)+"\n")
    check("vpn","run",direct)
    choice("auto")
    expect("dir-direct\t"+str(title)+"\n")
    check("game","run",direct)
    print("PASS 45 manifest replacements, final game preference applied",flush=True)
    manifest.unlink()
    wait(lambda:entry not in PROFILE.read_text() and not pin.exists(),8)
    check("client","run",direct)
    print("PASS Proton shared runtime, first TCP and UDP, saved VPN, malformed paths, ViaVPN and hook removal",flush=True)


def library(user,client,wait,root):
    """The owner changes an upstream ViaVPN rule without opening our panel."""
    assert Path("/has-launcher").exists(),"--launcher is required"
    def control(*args):
        return user("/usr/bin/systemctl","--user",*args)
    def role(expected):
        client(STEAM,"wrapper","12210","--scope",expected,PY)
    def expect(needle):
        try:
            wait(lambda:needle in PROFILE.read_text(),8)
        except RuntimeError:
            print("STALLED",repr(needle),repr(PROFILE.read_text()),flush=True)
            for kind in ("service","path"):
                print(control("show","novpn-games."+kind,"-p","ActiveState","-p","Result","-p","StartLimitBurst"),flush=True)
            raise
    def choice(mode):
        user(PY,"-I","-c","from pathlib import Path;p=Path.home()/'.local/share/novpn/steam/12210';"+("p.write_text('vpn\\n')" if mode=="vpn" else "p.unlink()"))
    user(PY,"-I","-c","from pathlib import Path;(Path.home()/'.local/share/novpn/steam').mkdir(parents=True,exist_ok=True)")
    control("start","novpn-games.path")
    try:
        games=root/"steamapps"
        title=games/"common/Test Rockstar"
        title.mkdir()
        program=title/"game"
        shutil.copy(PY,program)
        marker=games/"compatdata/12210/pfx/drive_c/Program Files/Rockstar Games/Launcher/Launcher.exe"
        marker.parent.mkdir(parents=True)
        marker.touch()
        manifest=games/"appmanifest_12210.acf"
        manifest.write_text('"appid" "12210"\n"installdir" "Test Rockstar"\n')
        expect("id-direct\t12210\n")
        role("game")
        client(STEAM,"wrapper","12210","--no-scope","game",str(program))
        choice("vpn")
        expect("id-vpn\t12210\n")
        role("vpn")
        client(STEAM,"wrapper","12210","--no-scope","vpn",str(program))
        choice("auto")
        expect("id-direct\t12210\n")
        role("game")
        client(STEAM,"wrapper","2357570","--scope","game",PY)
        proton_regression(user,client,wait,games,title,choice,expect)
        manifest.unlink()
        wait(lambda:"id-direct\t12210\n" not in PROFILE.read_text(),8)
        role("auto")
        client(STEAM,"wrapper","12210","--no-scope","client",str(program))
        time.sleep(.6)
        assert control("show","novpn-games.service","-p","ActiveState","--value")=="inactive"
        print("PASS event-driven install, Rockstar and Blizzard, saved ViaVPN priority in both wrapper modes and manifest removal",flush=True)
    finally:
        control("stop","novpn-games.path","novpn-games.service")


def ports(user_command,client,ip,wait,game,cli):
    import contextlib
    with contextlib.ExitStack() as stack:
        for ns,tag in (("vpn","vpn"),("lab","wan")):
            ip("-n",ns,"addr","add","10.77.0.3/32","dev","lo")
            job=sp.Popen(["ip","netns","exec",ns,PY,"-I",cli,"ports-server",tag])
            stack.callback(job.wait,timeout=4)
            stack.callback(job.terminate)
            wait(lambda:Path("/tmp/ports-"+tag).exists())
        ip("route","add","10.77.0.3/32","via","203.0.113.1","dev","labVpn")
        competing=sp.check_output(["ip","-4","route","get","10.77.0.3","mark","0x2024"],text=True)
        assert "dev labVpn" in competing,competing
        client(STEAM,"classify","client")
        client(STEAM,"classify","via",prefix=(VIA,))
        client(STEAM,"ports-game",str(game))
        client(STEAM,"ports-scope","777","game")
        client(STEAM,"ports-scope","778","vpn")
        print("PASS per-destination decisions on one UDP socket, private subnet, local discovery and port boundaries",flush=True)
