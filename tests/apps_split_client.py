"""Traffic probes only for the isolated guest."""
import json
import os
import select
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
IP="198.51.100.40"
ORIGIN="151.8.8.8"
STORE="store.steampowered.com"
CDN="cache1-fra1.steamcontent.com"
ENDPOINT=("127.0.0.53",53)
PY="/usr/bin/python3"
THIS=str(Path(__file__))
roles={"direct":0x2024,"via":0,"client":0x4a420004,"auto":0x4a420005,"game":0x4a420006,"vpn":0x4a420007}

def serve(label):
    assert os.getuid()==0
    with socket.socket() as a,socket.socket() as b:
        for fd,port in [(a,80),(b,443)]:
            fd.bind((ORIGIN,port))
            fd.listen()
        Path("/tmp/fixture-"+label).touch()
        while True:
            for ls in select.select([a,b],[],[])[0]:
                c,peer=ls.accept()
                with c:
                    c.settimeout(4)
                    try:
                        data=c.recv(65536)
                        if data==b"hello":
                            c.sendall((label+" "+peer[0]).encode())
                        elif data.startswith(b"bulk "):
                            # A performance sample is invalid if any bulk
                            # download ran through the lab VPN.
                            assert label == "wan" and peer[0] == "192.0.2.2"
                            size=int(data.split()[1])
                            assert 0<size<=67108864
                            chunk=bytes(65536)
                            start=time.monotonic_ns()
                            remaining=size
                            while size>0:
                                target=start+(remaining-size)*80
                                delay=target-time.monotonic_ns()
                                if delay>0:time.sleep(delay*1e-9)
                                sent=c.send(chunk[:size])
                                if not sent:break
                                size-=sent
                    except OSError:
                        pass

def query(host,tcp=False,upstream=ENDPOINT,port=0):
    packet=bytes.fromhex("6a8101000001000000000000")+b"".join(bytes([len(c)])+c.encode() for c in host.split("."))+b"\0\0\1\0\1"
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as fd:
        fd.settimeout(3)
        if port:
            fd.bind(("0.0.0.0",port))
        if tcp:
            fd.connect(upstream)
            fd.sendall(len(packet).to_bytes(2,"big")+packet)
            size=int.from_bytes(fd.recv(2,socket.MSG_WAITALL),"big")
            reply=fd.recv(size,socket.MSG_WAITALL)
        else:
            fd.sendto(packet,upstream)
            reply,peer=fd.recvfrom(4096)
            assert peer==upstream,peer
        assert reply[:2]==packet[:2] and reply[3]&15==0 and reply[6:8]==b"\0\1",reply
        return socket.inet_ntoa(reply[-4:])

def http(ip,port,expected):
    with socket.create_connection((ip,port),2) as fd:
        assert fd.getpeername()==(ip,port)
        fd.sendall(b"hello")
        data=fd.recv(128).decode()
        assert data==expected,(ip,port,data,expected)

def network(role,raw=False):
    for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        direct=role in ("game","direct") or (role=="auto" and kind==socket.SOCK_DGRAM)
        with socket.socket(type=kind) as s:
            mark=s.getsockopt(1,36)
            assert mark==roles[role],(role,hex(mark),Path("/proc/self/cgroup").read_text())
            s.settimeout(2)
            if raw and kind==socket.SOCK_DGRAM:
                s.sendto(b"hello",(IP,6000))
            else:
                s.connect((IP,6000))
                s.sendall(b"hello")
            data=s.recv(25)
            assert data==(b"hello" if direct else b"vpn-hello"),(kind,role,data)

def content():
    vpn="vpn 203.0.113.2"
    direct="wan 192.0.2.2"
    for tcp in (False,True):
        store=query(STORE,tcp)
        alias=query(CDN,tcp)
        print("DNS",tcp,store,alias,flush=True)
        assert store==ORIGIN and alias.startswith("198.18."),(store,alias)
        for port in (80,443):
            http(store,port,vpn)
            http(alias,port,direct)
        http(ORIGIN,443,vpn)
    assert socket.gethostbyname(CDN)==alias

def menu(mode='client'):
    # Real desktop dispatch via GLib. An adjacent recorder is only written
    # after socket-level and route checks in the launched process succeed.
    folder=Path.home()/".local/share/applications"
    folder.mkdir(parents=True,exist_ok=True)
    (Path.home()/"expect-menu").write_text(mode)
    config=Path.home()/".config"
    config.mkdir(exist_ok=True)
    path=folder/"steam.desktop"
    done=Path.home()/"done"
    entry="[Desktop Entry]\nType=Application\nName=Steam\nExec=/usr/bin/steam -I "+THIS+" record %U\nMimeType=x-scheme-handler/steam;\nTerminal=false\n"
    path.write_text(entry)
    before=path.stat().st_mtime_ns
    (config/"mimeapps.list").write_text("[Default Applications]\nx-scheme-handler/steam=steam.desktop;\n")
    startup=config/"autostart/steam.desktop"
    startup.parent.mkdir(exist_ok=True)
    startup.write_text(entry.replace("%U","-silent"))
    sp.run(["update-desktop-database",str(folder)],check=True)
    for cmd,arg in [(["launch",str(path)],""),(["launch",str(startup)],"-silent"),(["open","steam://run/777"],"steam://run/777")]:
        done.unlink(missing_ok=True)
        sp.run(["gio",*cmd],check=True)
        for _ in range(100):
            if done.exists():break
            time.sleep(.025)
        assert done.exists() and done.read_text()==arg,(cmd,done.exists())
    assert path.stat().st_mtime_ns==before and path.read_text()==entry
    print("PASS GIO launch menu, autostart entry (-silent), gio open steam://run/777, original .desktop unchanged",flush=True)

PORTS=(80,443,1023,1024,1119,1900,3478,5353,5355,7777,27015,27031,65535)
LOCAL="10.77.0.3"
def serve_ports(label):
    import contextlib
    with contextlib.ExitStack() as stack:
        peers={}
        for port in PORTS:
            fd=stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            fd.bind(("0.0.0.0",port))
            peers[fd]=port
        Path("/tmp/ports-"+label).touch()
        while True:
            for fd in select.select(list(peers),[],[])[0]:
                data,peer=fd.recvfrom(128)
                assert data==b"port"
                fd.sendto((label+" "+str(peers[fd])).encode(),peer)
def port_test(role):
    direct=vpn=blocked=0
    # Deliberately use the same unconnected socket for all destinations.
    with socket.socket(type=socket.SOCK_DGRAM) as fd:
        assert fd.getsockopt(1,36)==roles[role]
        fd.settimeout(1)
        for ip in (ORIGIN,LOCAL):
            for port in PORTS:
                # This private destination has a specific VPN-only route
                # even for the direct mark. A forced direct class must
                # refuse every send, not reuse that VPN route.
                if role=="game" and ip==LOCAL:
                    try:
                        fd.sendto(b"port",(ip,port))
                    except PermissionError:
                        blocked+=1
                        continue
                    raise AssertionError(("forced flow accepted",ip,port))
                fd.sendto(b"port",(ip,port))
                reply,address=fd.recvfrom(128)
                route=role=="game" or (role=="auto" and ip==ORIGIN and port>=1024 and port not in (1900,5353,5355))
                expected=("wan" if route else "vpn")+" "+str(port)
                assert reply.decode()==expected,(role,ip,port,address,reply)
                direct+=int(route)
                vpn+=int(not route)
    # A UDP packet cannot use a Steam download alias. Only client TCP
    # on 80/443 is eligible, even if a game guesses an alias.
    if role!="via":
        with socket.socket(type=socket.SOCK_DGRAM) as fd:
            fd.settimeout(.18)
            try:
                fd.sendto(b"port",("198.18.96.1",443))
                assert not fd.recv(128)
            except OSError:pass
    print("SPLIT_PORTS",json.dumps([role,direct,vpn,blocked]),flush=True)
def discovery(kind):
    # One shared, unconnected socket. Pin each multicast to an isolated
    # interface exactly as a discovery client would do. No real network.
    group = "239.255.255.250"
    wan, vpn = "192.0.2.2", "203.0.113.2"
    role = kind if kind in ("auto", "via") else "client"
    with socket.socket(type=socket.SOCK_DGRAM) as fd:
        assert fd.getsockopt(socket.SOL_SOCKET, socket.SO_MARK) == roles[role]
        def send(src, target=group, port=1900, size=168, drop=False):
            fd.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(src))
            try:
                n = fd.sendto(bytes(size), (target,port))
            except PermissionError:
                assert drop, (src, target, port, role, "unexpected refusal")
            else:
                assert not drop and n == size, (src, target, port, role, "unexpected pass")
        if kind == "cycles":
            for _ in range(6):
                for _ in range(3): send(wan, drop=True)
                for _ in range(4): send(vpn)
        elif kind == "controls":
            send(wan, port=1901, drop=True)
            send(wan, target="239.255.255.251", drop=True)
            send(wan, target="192.0.2.1", drop=True)
            send(vpn, port=5353)
            send(vpn, target="239.255.255.251")
        elif kind == "causes":
            send(wan, target="224.0.0.251", port=5353, drop=True)
            send(wan, target="224.0.0.252", port=5355, drop=True)
            send(wan, target="239.255.255.250", port=27036, drop=True)
        elif kind == "ipv6":
            import errno
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dgram:
                assert dgram.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)==roles["client"]
                wan_index = socket.if_nametoindex("labWan")
                for target in [("ff02::fb",5353,0,wan_index),("ff02::1",27036,0,wan_index),
                               ("2001:db8:40::1",443),("2001:db8:40::1",53)]:
                    try:
                        dgram.sendto(bytes(17),target)
                    except PermissionError:
                        continue
                    raise AssertionError(("IPv6 unexpectedly allowed",target))
            for network in ("40","41"):
                with socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as tcp:
                    tcp.setblocking(False)
                    err=tcp.connect_ex((f"2001:db8:{network}::1",443))
                    assert err in (errno.EINPROGRESS,errno.EPERM,errno.EACCES),err
        elif kind == "size":
            send(wan, size=7, drop=True)
            send(vpn, size=311)
        elif kind == "via":
            send(vpn)
        else:
            assert role == "auto"
            send(wan, drop=True)
            send(vpn)

def main():
    job,*args=sys.argv[1:]
    if job=="ports-server":
        serve_ports(args[0])
        return
    if job=="server":
        serve(*args)
        return
    if job=="truncated":
        with socket.socket(type=socket.SOCK_DGRAM) as fd:
            fd.bind(("1.1.1.1",5350))
            Path("/tmp/fixture-truncated").touch()
            fd.settimeout(8)
            data,peer=fd.recvfrom(1024)
            assert b"cache7" in data
            fd.sendto(data[:2]+b"\x83\x80"+data[4:],peer)
        return
    assert os.getuid()==1000
    if job=="dns":print(query(CDN))
    elif job=="discovery":
        if args[0]=="child":
            os.execv(args[1],[args[1],"-I",THIS,"discovery","auto"])
        discovery(args[0])
    elif job=="reuse":
        kind, first, count = args
        for port in range(int(first),int(first)+int(count)):
            addr = query(CDN, False, ("1.1.1.1",53), port)
            if kind == "steam":
                assert addr.startswith("198.18."),(kind,port,addr)
            else:
                assert addr == (IP if kind == "strict" else ORIGIN),(kind,port,addr)
        print("PASS reuse",kind,first,count,flush=True)
    elif job=="mixed":
        kind=args[0]
        expected={"steam":ORIGIN,"strict":IP,"via":"203.0.113.53"}[kind]
        print("READY",flush=True)
        assert sys.stdin.readline().strip()=="start"
        for i in range(160):
            name=f"{kind}-{i}."+("steamcontent.com" if kind=="steam" else "example.test")
            tcp=bool(i%2)
            try:
                result=query(name,tcp,("1.1.1.1",53))
            except OSError as e:
                raise RuntimeError(f"mixed role={kind} index={i} tcp={tcp}") from e
            assert result==expected,(kind,i,result)
            if i%10==0:network({"steam":"client","strict":"direct","via":"via"}[kind])
            time.sleep(.007)
        print("MIXED",kind,160,flush=True)
    elif job=="retry-tcp":
        alias=query("cache7-fra1.steamcontent.com")
        http(alias,443,"wan 192.0.2.2")
    elif job=="external-dns":
        for transport in (False,True):
            for dst in ("1.1.1.1","1.0.0.1"):
                assert query(STORE,transport,(dst,53))==ORIGIN
                assert query(CDN,transport,(dst,53)).startswith("198.18.")
    elif job=="private-dns":
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            with socket.socket(type=kind) as s:
                s.settimeout(.22)
                try:
                    s.connect(("127.81.3.232",53))
                    if kind==socket.SOCK_STREAM:raise AssertionError("private TCP DNS reachable")
                    s.send(bytes.fromhex("6a8101000001000000000000016103636f6d0000010001"))
                    assert not s.recv(64),"private UDP DNS reachable"
                except OSError:pass
    elif job=="menu":menu()
    elif job=="menu-off":menu("via")
    elif job=="record":
        network((Path.home()/"expect-menu").read_text())
        temp=Path.home()/"record.tmp"
        temp.write_text(" ".join(args))
        temp.replace(Path.home()/"done")
    elif job=="legacy":
        assert "novpn.slice" not in Path("/proc/self/cgroup").read_text()
        assert "STEAM_GAME_LAUNCH_SHELL" not in os.environ
        assert "NOVPN_ROUTE" not in os.environ
        network("client")
    elif job=="bridge":
        env={**os.environ,"SteamAppId":"778","SteamGameId":"778","NOVPN_ROUTE":"direct"}
        first="/usr/local/lib/novpn/novpn-first"
        line="/usr/bin/steam-launch-wrapper --no-journal --scope -- "+PY+" -I "+THIS+" network vpn"
        os.execve(first,[first,"--steam","-c",line],env)
    elif job=="wrapper":
        key,flag,role,target=args
        env={**os.environ,"SteamAppId":key,"SteamGameId":key,"STEAM_LAUNCH_WRAPPER_SCOPE":"1"}
        wrapper="/usr/bin/steam-launch-wrapper"
        os.execve(wrapper,[wrapper,"--no-journal",flag,"--",target,"-I",THIS,"network",role],env)
    elif job=="proton":
        key,flag,script,expected,*tail=args
        env={**os.environ,"SteamAppId":key,"SteamGameId":key,"STEAM_LAUNCH_WRAPPER_SCOPE":"1","TEST_MARK":str(roles[expected])}
        wrapper="/usr/bin/steam-launch-wrapper"
        os.execve(wrapper,[wrapper,"--no-journal",flag,"--",script,*tail],env)
    elif job=="network":
        network(args[0],True)
    elif job=="content":
        content()
    elif job=="classify":
        port_test(args[0])
    elif job=="ports-game":
        os.execv(args[0],[args[0],"-I",THIS,"classify","auto"])
    elif job=="ports-scope":
        os.execv("/usr/bin/systemd-run",["systemd-run","--user","--scope","--quiet","--collect","--unit=app-steam-app"+args[0]+"-"+str(os.getpid())+".scope","--",PY,"-I",THIS,"classify",args[1]])
    elif job=="child":
        os.execv(args[0],[args[0],"-I",THIS,"network",args[1]])
    elif job=="login":
        if Path("/tmp/second-login").exists():
            network("client")
            assert query(CDN,True).startswith("198.18.")
            Path("/tmp/steam-next").write_text(str(os.getpid()))
            return
        # No controller or command prefix initiated this process.
        try:
            with socket.socket(type=socket.SOCK_DGRAM):
                raise AssertionError("an early Steam socket escaped before VPN readiness")
        except PermissionError:
            Path("/tmp/steam-pending").write_text(str(os.getpid()))
        for _ in range(600):
            if Path("/tmp/steam-resume").exists():break
            time.sleep(.04)
        network("client")
        assert query(CDN).startswith("198.18.")
        Path("/tmp/steam-active").write_text(str(os.getpid()))
    elif job=="cold":
        for family in (2,10):
            for kind in (1,2):
                try:
                    with socket.socket(family,kind):
                        raise AssertionError("socket admitted before readiness")
                except PermissionError:pass
        print("WAITING",flush=True)
        assert sys.stdin.readline().strip()=="resume"
        network("client")
    elif job=="hold":
        os.execv(args[0],[args[0],"-I",THIS,"match"])
    elif job=="match":
        with socket.socket(type=socket.SOCK_DGRAM) as fd:
            fd.settimeout(2)
            fd.connect((IP,6000))
            fd.send(b"hello")
            assert fd.recv(32)==b"hello"
            print("READY",flush=True)
            assert sys.stdin.readline().strip()=="resume"
            fd.send(b"hello")
            assert fd.recv(32)==b"hello"
            network("auto")
    elif job=="auto-denied":
        os.execv(args[0],[args[0],"-I",THIS,"blocked","auto"])
    elif job=="blocked":
        for kind in ((socket.SOCK_DGRAM,) if args[0]=="auto" else (socket.SOCK_STREAM,socket.SOCK_DGRAM)):
            with socket.socket(type=kind) as s:
                s.settimeout(.35)
                assert s.getsockopt(1,36)==roles[args[0]]
                try:
                    s.connect((IP,6000))
                    s.sendall(b"hello")
                    assert not s.recv(64),"unintended fallback"
                except OSError:pass
    elif job=="alias":
        http(args[0],443,"wan 192.0.2.2")
    elif job=="dns-blocked":
        try:query(CDN)
        except OSError:pass
        else:raise AssertionError("query escaped to another resolver")
    elif job in ("scope","scope-denied"):
        os.execv("/usr/bin/systemd-run",["systemd-run","--user","--scope","--quiet","--collect","--unit=app-steam-app"+args[0]+"-"+str(os.getpid())+".scope","--",PY,"-I",THIS,"network" if job=="scope" else "blocked",args[1]])
    else: raise ValueError(job)

if __name__=="__main__":main()
