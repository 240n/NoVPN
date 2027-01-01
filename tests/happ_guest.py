"""Guest-only integration. A host network or the user's real DNS must never participate."""
import os,sys,errno,struct,socket,select,threading,ssl,subprocess as sp,time,fcntl,json,shutil
from contextlib import ExitStack
from pathlib import Path
if not (__debug__ and Path("/novpn-lab").is_file() and Path("/happ-case").is_file() and "novpn.lab=1" in Path("/proc/cmdline").read_text().split()):
    raise SystemExit("Use isolated_dot.py --happ inside an offline test VM only")
CASE=Path("/happ-case").read_text()
D=Path("/usr/local/lib/novpn/novpn-diagnose")
CORE=str(D.with_name("novpn-core"))
N,V="/usr/local/bin/novpn","/usr/local/bin/viavpn"
DNS="novpn-dns.service"
PY="/usr/bin/python3"
ME=[PY,"-IBu","/happ_guest.py"]
PROVIDER=CASE.removesuffix("-cpu")
if PROVIDER in ("redirect-custom","redirect-late"):PROVIDER="redirect"
REAL=PROVIDER in ("sing","redirect","awg","awg-kernel","handoff")
DEV="blue89" if REAL else "happ-xray"
WAN="192.0.2.2"
VPN="172.31.5.1" if PROVIDER in ("sing","redirect") else "10.59.0.2"
DIRECT="93.184.216.34"
TUNNEL="93.184.216.35"
H1="1.1.1.1"
H2="1.0.0.1"
H3="1.1.1.2"
H4="1.0.0.2"
DOT_SERVERS=(H1,H2,H3,H4)
ONLY={"only-first":H1,"only-second":H2,"only-third":H3,"only-fourth":H4}
MARK=0x2024
CONF=Path("/etc/novpn.conf")
MODE=Path("/run/happ-mode")
def cmd(*args,stdin=None,timeout=30):
    p=sp.run(args,text=True,capture_output=True,timeout=timeout,input=stdin)
    if p.returncode:
        print("FAILED",args,p.returncode,p.stdout[-420:],p.stderr[-1200:],flush=True)
        p.check_returncode()
    return p.stdout.strip()
def set_mode(mode):
    tmp=MODE.with_suffix(".next")
    tmp.write_text(mode)
    tmp.replace(MODE)
def server(ns):
    addr=DIRECT if ns=="lab" else TUNNEL
    expected=WAN if ns=="lab" else VPN
    contexts=[]
    for stem in ("dns","https","security"):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/"+stem+".pem","/"+stem+".key")
        ctx.set_servername_callback(lambda s,n,_:setattr(s,"verified_name",n))
        contexts.append(ctx)
    def accept(s,ip):
        with s:
            try:
                mode=MODE.read_text().strip()
                if mode=="drop-"+ns or mode=="primary" and ip==H1:return
                if ip in (H3,H4) and mode in ("retire","silent","failover","delay-lab","delay-vpn","primary"):
                    return
                if mode in ONLY or mode in ("wrong-security","silent-standard","silent-three","different-security","filtered-answer","recovery"):
                    with open("/run/attempts-"+ns,"a") as f:f.write(mode+" "+ip+"\n")
                    if mode in ONLY and ip!=ONLY[mode]:
                        if CASE=="auto" and ns=="lab":
                            with open("/run/auto-unavailable","ab") as f:f.write(b"x")
                        return
                    if mode in ("wrong-security","filtered-answer") and ip in (H1,H2):return
                    if mode=="recovery" and ip!=H4 and not Path("/run/ordinary-up").is_file():return
                    if mode=="different-security" and ip != (H3 if ns=="lab" else H4):return
                    if (mode=="silent-standard" and ip in (H1,H2)) or (mode=="silent-three" and ip!=H4):
                        time.sleep(4)
                        return
                if mode in ("retire","silent") and ns=="vpn" and ip==H2:
                    with open("/run/backup-down","ab") as f:f.write(b"x")
                    return
                if mode=="failover" and ns=="vpn" and Path("/run/lost-first").exists():
                    if ip==H1:
                        time.sleep(4)
                        return
                    Path("/run/using-backup").touch()
                if mode=="delay-"+ns and ip==H1:
                    Path("/run/delayed-"+ns).touch()
                    time.sleep(4)
                    return
                if mode=="stall-"+ns:
                    time.sleep(4)
                    return
                # For wrong-security, use an otherwise trusted ordinary DNS
                # certificate. Only identity checking can reject the mix-up.
                index=2 if ip in (H3,H4) else 0
                if mode=="wrong-"+ns:index=1
                if mode=="wrong-security":index=0
                s.settimeout(90)
                with contexts[index].wrap_socket(s,server_side=True) as tls:
                    answered=False
                    while True:
                        q=receive(tls)
                        if CASE.endswith("-cpu") and Path("/run/idle-window").exists():
                            Path("/run/idle-query").touch()
                        assert tls.verified_name==("security.cloudflare-dns.com" if ip in (H3,H4) else "one.one.one.one")
                        if mode!=MODE.read_text().strip():return
                        tail=q[12:]
                        labels=[]
                        while tail[0]:
                            labels.append(tail[1:1+tail[0]].lower())
                            tail=tail[1+tail[0]:]
                        name=b".".join(labels)
                        ty,cl=struct.unpack("!HH",tail[1:5])
                        question=q[12:len(q)-len(tail)+5]
                        if (ty,cl,name)==(16,3,b"whoami.cloudflare"):
                            if CASE=="retry":
                                with open("/run/check-"+ns,"ab") as f:f.write(b"x")
                            same=mode=="same"
                            if CASE=="reconnect":
                                with open("/run/proof-"+ns,"ab") as f:f.write(b"x")
                                same=Path("/run/same-exit").is_file()
                                gate=Path("/run/wait-for-"+ns)
                                if gate.is_file():
                                    Path("/run/check-started-"+ns).touch()
                                    end=time.monotonic()+6
                                    while gate.exists() and time.monotonic()<end:time.sleep(.01)
                            ident=b"9.9.9.9" if ns=="lab" or same else b"8.8.8.8"
                            body=bytes([len(ident)])+ident
                        else:
                            if CASE!="cpu" and not Path("/run/benchmark").exists():
                                # Only synthetic test names, never host data.
                                with open("/run/seen-"+ns,"ab") as f:f.write(name+b"\n")
                            body=socket.inet_pton(socket.AF_INET6,"2001:4860::1" if ns=="lab" else "2001:4860::2") if ty==28 else socket.inet_aton(addr)
                        a=q[:2]+bytes.fromhex("81800001000100000000")+question+b"\xc0\x0c"+struct.pack("!HHIH",ty,cl,1,len(body))+body
                        if CASE in ("clients","auto") and name in (b"desktop.example.test",b"tracker.example.test"):
                            # The guest's private tracker only listens on IPv4.
                            # Only the authenticated direct fixture may signal success.
                            if ns=="lab" and ty==1:
                                Path("/tmp/desktop-asked" if name.startswith(b"desktop.") else "/tmp/asked").touch()
                                a=a[:-4]+socket.inet_aton("198.51.100.40")
                            else:
                                a=q[:2]+bytes.fromhex("81800001000000000000")+question
                        if CASE in ("reconnect","retry") and name.startswith(b"held-"):
                            # Keep this response in the previous generation
                            # until the client has already changed paths.
                            gate=Path("/run/hold-"+ns)
                            end=time.monotonic()+6
                            while gate.exists() and time.monotonic()<end:time.sleep(.01)
                        if mode=="recovery" and ty==1 and name.startswith(b"recovery-"):
                            with open("/run/answered-by","a") as out:out.write(ip+"\n")
                        if mode=="filtered-answer" and ty==1 and name==b"blocked.auto.test":
                            a=a[:-4]+bytes(4)
                        if CASE=="auto" and ns=="lab" and mode in ("only-second","only-fourth"):
                            if name.startswith(b"burst-"):
                                # Hold each TLS channel long enough to make
                                # different workers open their own connection.
                                time.sleep(.15)
                            if name==b"absent.auto.test":
                                a=q[:2]+bytes.fromhex("81830001000000000000")+question
                        if name==b"bad-answer.example": a=bytes([a[0]^0xff])+a[1:]
                        if mode=="failover" and ns=="vpn" and ip==H1 and answered:
                            Path("/run/lost-first").touch()
                            time.sleep(4)
                            return
                        if mode=="silent" and ns=="vpn" and answered:
                            with open("/run/old-socket","ab") as f:f.write(b"x")
                            time.sleep(4)
                            return
                        tls.sendall(frame(a))
                        if CASE=="auto" and ns=="lab" and mode in ONLY:
                            # Retire a valid upstream between requests. The other
                            # endpoint is unavailable for this entire phase.
                            with open("/run/closed-"+mode,"ab") as f:f.write(b"x")
                            return
                        if ty==1 and ns=="vpn" and mode in ("retire","silent","failover"):
                            if mode=="retire":return
                            answered=True
            except (OSError, EOFError):return
    sockets=[socket.create_server((i,853),backlog=64) for i in DOT_SERVERS]
    Path("/run/tls-"+ns).touch()
    while True:
        for s in select.select(sockets,[],[])[0]:
            c,p=s.accept()
            if PROVIDER=="handoff" and ns=="vpn":
                assert p[0] in ("172.31.5.1","10.59.0.2"),p
            else:
                assert p[0]==expected,p
            threading.Thread(target=accept,args=(c,s.getsockname()[0]),daemon=True).start()

def pair():
    # Two real Linux TUN endpoints in distinct *guest* namespaces.
    # No external NIC, shared host device or real VPN credentials.
    def tun(name):
        fd=os.open("/dev/net/tun",os.O_RDWR)
        fcntl.ioctl(fd,0x400454ca,struct.pack("16sH22x",name.encode(),0x1001))
        return fd
    left=tun(DEV)
    with open("/run/netns/vpn","rb") as ns:os.setns(ns.fileno(),0)
    right=tun("remote")
    Path("/run/link-up").touch()
    while True:
        for side in select.select((left,right),[],[])[0]:
            try:
                data=os.read(side,65536)
                os.write(left if side==right else right,data)
            except OSError as e:
                if e.errno not in (errno.EIO,errno.ENETDOWN,errno.EINVAL,errno.EAGAIN):raise
                time.sleep(.005)

def exact(s,n):
    out=b""
    while len(out)<n:
        p=s.recv(n-len(out))
        if not p:raise EOFError
        out+=p
    return out
def frame(b):return len(b).to_bytes(2,"big")+b
def receive(s):return exact(s,int.from_bytes(exact(s,2),"big"))
def query(name,kind=1,token=None):
    labels=b"".join(bytes([len(c)])+c.encode() for c in name.split("."))+b"\0"
    return (token or os.urandom(2))+bytes.fromhex("01000001000000000000")+labels+struct.pack("!HH",kind,1)
def decode(q,a,kind=1):
    assert q[:2]==a[:2] and len(a)>=12 and a[2]&0x80,(q[:2],a[:12])
    if a[3]&15:return "rcode"+str(a[3]&15)
    return socket.inet_ntop(socket.AF_INET6,a[-16:]) if kind==28 else socket.inet_ntoa(a[-4:])
def send(s,name,kind=1):
    q=query(name,kind)
    tcp=s.type==socket.SOCK_STREAM
    s.sendall(frame(q) if tcp else q)
    return decode(q,receive(s) if tcp else s.recv(4096),kind)
def opened(tcp=False,target=H1,port=53,mark=0,limit=5):
    s=socket.socket(socket.AF_INET6 if ":" in target else socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    if mark:s.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,mark)
    s.settimeout(limit)
    try:s.connect((target,port))
    except BaseException:s.close();raise
    return s
def ask(name="example.com",**kw):
    with opened(**kw) as s:return send(s,name)
def closed(name="example.com",**kw):
    try:v=ask(name,**kw)
    except (OSError,EOFError):return
    assert v=="rcode2",("expected no reply",name,kw,v)
def app(role):
    direct=role in ("strict","direct")
    srv="127.0.0.56" if role=="strict" else "127.0.0.57" if direct else "127.0.0.53"
    if direct:
        assert srv in Path("/etc/resolv.conf").read_text()
    for tcp in (False,True):
        assert ask("example.com",tcp=tcp,target=srv)==(DIRECT if direct else TUNNEL)
        if direct:
            if role=="strict":
                # A hard-coded external DNS server may be forbidden outright.
                try:answer=ask("marked.example",tcp=tcp,target=H1,limit=.4)
                except OSError:pass
                else:assert answer==DIRECT,answer
            else:assert ask("marked.example",tcp=tcp,target=H1)==DIRECT
    if direct:assert socket.gethostbyname("ordinary.example")==DIRECT
    print("APP",role,"OK")

def counts():
    doc=json.loads(cmd("nft-real","-j","list","table","inet","observer"))
    return {r['comment']:e['counter']['packets'] for item in doc['nftables'] if (r:=item.get('rule')) and 'comment' in r for e in r['expr'] if 'counter' in e}
def no_plain():
    t=counts()
    assert t["wrong"]==t["clear"]==0,t
    return t

def verify(user,ip,ctl,wait):
    assert os.geteuid()==0
    with ExitStack() as stack:
        def spawn(*args):
            p=sp.Popen(args)
            stack.callback(p.wait,timeout=5)
            stack.callback(p.terminate)
            return p
        def up():
            Path("/run/link-up").unlink(missing_ok=True)
            p=spawn(*ME,"link")
            wait(lambda:Path("/run/link-up").exists(),4)
            for args in (("-n","vpn","addr","add","10.59.0.1/24","dev","remote"),
                         ("-n","vpn","link","set","remote","up"),("addr","add",VPN+"/24","dev",DEV),("link","set",DEV,"up"),
                         ("route","add","default","dev",DEV,"metric","2"),
                         ("-6","addr","add","2001:db8:61::2/64","dev",DEV,"nodad"),
                         ("-6","route","add","default","dev",DEV)):ip(*args)
            wait(lambda:"dev "+DEV in cmd("ip","route","get",H1))
            assert "dev labWan" in cmd("ip","route","get",H1,"mark","0x2024")
            return p
        def swap(path):
            shutil.copyfile(path,D.with_suffix(".x"))
            D.with_suffix(".x").chmod(0o755)
            D.with_suffix(".x").replace(D)
        def restart(mode):
            # Leave systemd's rate limiter intact. Space out independent
            # fault injections, each of which needs fresh TLS connections.
            if CASE in ("faults","outage","retry"):time.sleep(2.4)
            set_mode(mode)
            ctl("restart",DNS)
        try:
            ip("link","delete","tunTest")
            ip("netns","add","vpn")
            ip("-n","vpn","link","set","lo","up")
            for server_ip in DOT_SERVERS:ip("-n","vpn","addr","add",server_ip+"/32","dev","lo")
            for server_ip in (H3,H4):ip("-n","lab","addr","add",server_ip+"/32","dev","lo")
            set_mode("ok")
            if CASE in ("auto","auto-cpu"):
                import runpy
                from types import SimpleNamespace
                runpy.run_path("/auto_dns_guest.py")["verify"](
                    SimpleNamespace(**globals()),ip,ctl,wait,spawn,up,swap,restart,user)
                return
            assert "novpn-happ-dot-v1" in Path("/run/novpn/dns.conf").read_text()
            assert "happ_fence" in cmd("nft-real","list","table","inet","novpn_dot")
            # A userspace TCP stack can send keepalives while the DNS
            # process sleeps. Distinguish only payload-free TCP ACKs by
            # checking *both* header lengths and the exact IP packet size.
            pure_acks=""
            if CASE.endswith("-cpu"):
                pure_acks="".join(
                    f' oifname "{DEV}" tcp dport 853 meta mark 0 tcp flags == ack ip hdrlength 5 tcp doff {words} ip length {20+4*words} counter return comment "empty-ack-{words}"\n'
                    for words in (5,8))
            cmd("nft-real","-f","-",stdin="""table inet observer {
 chain tally {
 type filter hook postrouting priority srcnat + 45; policy accept;
 oifname != "lo" meta l4proto {udp,tcp} th dport 53 counter drop comment "clear"
 oifname "labWan" tcp dport 853 meta mark 0x2024 counter return comment "direct"
__PURE_ACKS__ oifname "happ-xray" tcp dport 853 meta mark 0 counter return comment "vpn"
 tcp dport 853 counter drop comment "wrong"
 }
}""".replace("__PURE_ACKS__",pure_acks).replace("happ-xray",DEV))
            for ns in ("lab","vpn"):
                spawn("ip","netns","exec",ns,*ME,"server",ns)
                wait(lambda:Path("/run/tls-"+ns).is_file())
            if REAL:
                import runpy
                from types import SimpleNamespace
                runpy.run_path("/tunnel_guest.py")["verify"](SimpleNamespace(**globals()),ip,wait,swap,restart)
                print("PASS no packets on port 53 on both links",no_plain(),flush=True)
                print("PASS Happ",CASE,flush=True)
                return
            t=up()
            print("PASS booted saved split, actual TUN, production",flush=True)
            # Unmodified binaries must reject the throwaway offline CA.
            closed("vk.ru")
            closed("example.com")
            assert all(not Path("/run/seen-"+ns).exists() for ns in ("lab","vpn"))
            assert t.poll() is None,t.returncode
            t0=no_plain()
            assert t0["direct"]>0 and t0["vpn"]>0,t0
            print("PASS release rejected untrusted CA on both routes",t0,flush=True)
            if CASE=="cpu":
                time.sleep(2.5)
                sample("production-idle",seconds=15)
            shutil.copyfile(D,"/original-diagnose")
            swap("/test-diagnose")
            restart("ok")
            simple()
            print("PASS mixed names, IPv4/IPv6, shared TCP and UDP sockets",no_plain(),flush=True)
            if CASE=="retry":retry(restart)
            if CASE=="clients":clients(user)
            if CASE=="transition":transition(ip,ctl,wait,t,up)
            if CASE=="reconnect":reconnect(ip,wait)
            if CASE in ("faults","outage"):faults(user,ip,ctl,wait,spawn,up,t,restart)
            if CASE=="cpu":benchmark(ip,ctl,wait,t,restart)
            print("PASS no packets on port 53 on both links",no_plain(),flush=True)
            print("PASS Happ",CASE,flush=True)
        except BaseException:
            for log in ["dns","network","maintain"]:
                p=Path("/run/"+log+".log")
                if p.exists():print(log,p.read_text()[-640:],flush=True)
            for c in (["ip","route"],["ip","-d","link","show",DEV],["nft-real","list","chain","inet","novpn_dns","happ_dns"],["nft-real","list","chain","inet","novpn_dot","happ_fence"],["nft-real","list","chain","ip","novpn_dns","dot_guard"],["ip","rule"],["ss","-lnut"],["nft-real","list","table","inet","observer"]):
                print(sp.run(c,capture_output=True,text=True).stdout[-1000:],flush=True)
            raise
def simple():
    for tcp in [False,True]:
        for target in [H1,"2001:db8:61::1"]:
            with opened(tcp,target) as s:
                for name,want in (("vk.ru",DIRECT),("vk.ru.example.com",TUNNEL),("WwW.Vk.cOm",DIRECT),
                            ("notvk.com",TUNNEL),("foo.userapi.com",DIRECT),("foo.exact.test",TUNNEL),
                            ("exact.test",DIRECT),("example.com",TUNNEL)):
                    result=send(s,name)
                    assert result==want,(target,tcp,name,result,want)
        with opened(tcp) as s:
            assert send(s,"vk.ru",28)=="2001:4860::1"
            assert send(s,"example.com",28)=="2001:4860::2"
        assert ask("example.com",tcp=tcp,mark=MARK)==DIRECT
        assert ask("host.local",tcp=tcp)=="rcode5"


BASE=[CORE,"network","configure","--auto","1","--iface","","--domains",""]
ARGS=BASE+["--dns-tls","0","--adapter-dns-tls","1","--happ-dns"]
def set_rules(text,on=True):
    cmd(*ARGS,"1" if on else "0","--happ-rules-stdin",stdin=text)
    assert ("NOVPN_HAPP_DNS="+str(int(on))+"\n") in CONF.read_text()
    assert ("# novpn-happ-dot-v1" in Path("/run/novpn/dns.conf").read_text())==on
def remove_tunnel(t,wait):
    t.terminate()
    t.wait(timeout=3)
    wait(lambda:not Path("/sys/class/net/"+DEV).exists())
    assert "dev labWan" in cmd("ip","route","get",H1)
def seen(ns):
    f=Path("/run/seen-"+ns)
    return f.read_text().splitlines() if f.exists() else []
def healthy():
    try:return ask("example.com",limit=.5)==TUNNEL and ask("vk.ru",limit=.5)==DIRECT
    except (OSError,EOFError):return False

def retry(restart):
    # The first endpoint retires a valid TLS stream after every user reply.
    # A closed session is not an attempt to connect to that endpoint again.
    def size(name):
        p=Path("/run/"+name)
        return p.stat().st_size if p.exists() else 0
    restart("retire")
    counts0=[size("check-"+ns) for ns in ("vpn","lab")]
    names=["retire-%d.example"%i for i in range(16)]
    answers=[ask(n,tcp=bool(i%2)) for i,n in enumerate(names)]
    assert set(answers)<={TUNNEL,"rcode2"}
    checked=[size("check-"+ns)-n for ns,n in zip(("vpn","lab"),counts0)]
    good=answers.count(TUNNEL)
    print("RETRY retired",good,"of",len(names),"unavailable backup",size("backup-down"),"proofs",checked,flush=True)
    assert not set(names).intersection(seen("lab"))
    assert checked==[good,good] and good==len(names)
    assert set(names).issubset(seen("vpn"))
    # Recreate the two observed handshakes that ran out of time, first
    # inside the tunnel, then on the direct control leg. Only the backup
    # may answer. The cached connection must not use a fresh attempt.
    for leg in ("vpn","lab"):
        if leg=="lab":
            restart("retire")
            for i in range(8):assert ask("prime-%d.example"%i)==TUNNEL
        set_mode("delay-"+leg)
        name="delayed-"+leg+".example"
        start=time.monotonic()
        result=ask(name)
        elapsed=time.monotonic()-start
        assert result==TUNNEL and 1.9<elapsed<3.9,(leg,result,elapsed)
        assert Path("/run/delayed-"+leg).exists()
        assert name not in seen("lab") and seen("vpn").count(name)==1
        print("PASS retired plus delayed",leg,"TLS, backup answered ms",round(elapsed*1000),flush=True)
    # A timeout differs from an immediate EOF. If the endpoint itself
    # stops responding, the backup must come first in the remaining time.
    restart("failover")
    for i in range(5):
        name="failover-%d.example"%i
        start=time.monotonic()
        result=ask(name)
        elapsed=time.monotonic()-start
        assert result==TUNNEL and elapsed<3.9,(i,result,elapsed)
        assert name not in seen("lab")
        if Path("/run/lost-first").exists():break
    assert Path("/run/using-backup").exists()
    print("PASS silent endpoint switched to healthy backup ms",round(elapsed*1000),flush=True)
    # Now the old connection accepts a write but silently loses the answer.
    # A new one must be reverified before any question can be sent there.
    restart("silent")
    before=size("check-vpn")
    durations=[]
    for i in range(8):
        start=time.monotonic()
        assert ask("silent-%d.example"%i)==TUNNEL
        durations.append(time.monotonic()-start)
    assert size("old-socket")>=4 and size("check-vpn")-before==8
    assert max(durations)<3.9,durations
    assert not any(n.startswith("silent-") for n in seen("lab"))
    print("PASS silent cached socket recovered",size("old-socket"),"max ms",round(max(durations)*1000),flush=True)
    # No success by bypassing validation or sending over the other leg.
    set_mode("same")
    assert ask("unverified.example")=="rcode2"
    assert all("unverified.example" not in seen(ns) for ns in ("lab","vpn"))
    assert ask("still-direct.ru")==DIRECT
    errors=[line for line in Path("/run/dns.log").read_text().splitlines() if "split DNS tunnel failure" in line]
    assert any("Compare, InvalidData" in line for line in errors),errors
    assert not any(key in line for line in errors for key in ("example","still-direct",H1,H2,VPN,WAN,TUNNEL,DIRECT,"9.9.9.9","8.8.8.8"))
    print("PASS stage and category only in diagnostic",errors[-1],flush=True)
    set_mode("primary")
    assert ask("backup.example")==TUNNEL
    assert "backup.example" not in seen("lab")
    print("PASS renewed TLS proofs, shared exit rejected, live backup, isolated direct route",no_plain(),flush=True)
    # Force four different leases to be in flight before retiring all
    # connections. A sequential client then needs only one new proof pair.
    restart("ok")
    gate=Path("/run/hold-vpn")
    gate.touch()
    names=["held-idle-%d.example"%i for i in range(4)]
    with ExitStack() as stack:
        batch=[(stack.enter_context(opened()),query(n)) for n in names]
        try:
            for s,raw in batch:s.sendall(raw)
            limit=time.monotonic()+2
            while not set(names)<=set(seen("vpn")) and time.monotonic()<limit:
                time.sleep(.005)
            assert set(names)<=set(seen("vpn"))
        finally:
            gate.unlink(missing_ok=True)
        for s,raw in batch:assert decode(raw,s.recv(4096))==TUNNEL
    start=[size("check-"+ns) for ns in ("vpn","lab")]
    set_mode("after-idle")
    names=["after-idle-%d.example"%i for i in range(16)]
    for i,n in enumerate(names):assert ask(n,tcp=bool(i%2))==TUNNEL
    proofs=[size("check-"+ns)-k for ns,k in zip(("vpn","lab"),start)]
    assert proofs==[1,1],proofs
    assert all(seen("vpn").count(n)==1 and n not in seen("lab") for n in names)
    assert ask("vk.ru")==DIRECT
    print("PASS four parallel TLS sessions retired, one renewed proof pair for 16 requests",no_plain(),flush=True)

def faults(user,ip,ctl,wait,spawn,up,t,restart):
    # With a persistent source tuple, verify a new decision on every question.
    # A socket whose assigned source address disappears needs reopening
    # by the client. Check new connections with and without that address.
    with opened() as old_socket:
        assert send(old_socket,"live-tunnel.example")==TUNNEL
        remove_tunnel(t,wait)
        try:assert send(old_socket,"lost.example")==DIRECT
        except OSError as e:assert e.errno in (errno.ENETUNREACH,errno.EADDRNOTAVAIL,errno.EHOSTUNREACH),e
        assert ask("lost-retry.example")==DIRECT
        t=up()
        assert ask("new.example")==TUNNEL
    for tcp in (False,True):
        # The local source address is stable on the physical link.
        with opened(tcp,target="192.0.2.1") as s:
            old=Path("/sys/class/net/"+DEV+"/ifindex").read_text()
            assert send(s,"before.example")==TUNNEL
            remove_tunnel(t,wait)
            assert send(s,"disconnected.example")==DIRECT
            assert send(s,"vk.ru")==DIRECT
            t=up()
            assert old!=Path("/sys/class/net/"+DEV+"/ifindex").read_text()
            assert send(s,"reconnected.example")==TUNNEL
        assert ask("example.com")==TUNNEL
    assert "disconnected.example" not in seen("vpn") and "reconnected.example" not in seen("lab")
    print("PASS tunnel removal, automatic direct encrypted path, reconnect with a new interface index on UDP and TCP",no_plain(),flush=True)
    # When the interface is still up, never send a failed VPN question directly.
    for mode in ("drop-vpn","wrong-vpn","same","wrong-lab","drop-lab"):
        restart(mode)
        name=mode+".example"
        assert ask(name)=="rcode2",mode
        assert name not in seen("lab")+seen("vpn")
        if mode.endswith("lab"):
            assert ask(mode+".ru")=="rcode2"
            assert mode+".ru" not in seen("vpn")
        else:assert ask("vk.ru")==DIRECT
        no_plain()
    restart("primary")
    assert healthy()
    for tcp in (False,True):
        for mark,expected in ((0,TUNNEL),(MARK,DIRECT)):
            before={ns:seen(ns).count("bad-answer.example") for ns in ("lab","vpn")}
            # A local refusal does not reserve a TCP slot and closes the
            # stream after REFUSED. An admitted request keeps its slot.
            for kind in (256,64000,65280):
                with opened(tcp=tcp,mark=mark) as s:
                    assert send(s,"unknown-type.example",kind)=="rcode5"
                    if tcp:assert s.recv(1)==b""
            with opened(tcp=tcp,mark=mark) as s:
                assert send(s,"bad-answer.example")=="rcode2"
                assert send(s,"example.com")==expected
            for ns in ("lab","vpn"):
                names=seen(ns)
                assert "unknown-type.example" not in names
                assert names.count("bad-answer.example")==before[ns]+int(ns==("lab" if mark else "vpn"))
    print("PASS split UDP/TCP refused unknown QTYPE, no invalid-answer replay or route change",flush=True)
    print("PASS broken VPN, TLS hostname, identical exits, missing direct witness, alternate address, bad transaction ID",no_plain(),flush=True)
    restart("stall-vpn")
    busy=[]
    waiting=[]
    try:
        for i in range(8):
            s=opened(tcp=True)
            waiting.append(s)
            s.sendall(frame(query("stall-tcp%d.example"%i)))
        time.sleep(.15)
        assert ask("vk.ru",tcp=True,limit=1.5)==DIRECT
        assert ask("example.com",tcp=True,mark=MARK,limit=1.5)==DIRECT
        # Saturate the VPN queue. Expired requests may be refused or dropped.
        for i in range(72):
            s=opened(limit=5)
            busy.append(s)
            s.send(query("stall%d.example"%i))
        time.sleep(.15)
        started=time.monotonic()
        for i in range(12):
            assert ask("vk.ru",limit=1)==DIRECT
        d=time.monotonic()-started
        assert d<2,d
        assert busy[0].recv(4096)[3]&15==2
        assert not any(n.startswith("stall") for n in seen("lab"))
        print("PASS stalled VPN (8 TCP and 72 UDP), two direct TCP replies and 12 direct UDP replies in",round(d,4),"s",flush=True)
    finally:
        for s in waiting+busy:s.close()
    restart("ok")
    assert healthy()
    # Corrupted input must not overwrite the old configuration or drop protection.
    original=CONF.read_text()
    for data in ("..","","vk.ru\nNOVPN_BPF=0","a"*65537):
        args=ARGS+["1","--happ-rules-stdin"] if data else BASE+["--adapter-dns-tls","0"]
        p=sp.run(args,text=True,input=data,capture_output=True,timeout=12)
        assert p.returncode!=0 and CONF.read_text()==original,(data[:16],p.returncode)
    cmd(*BASE)
    assert healthy() and "NOVPN_HAPP_DNS=1\n" in CONF.read_text()
    set_rules("full:changed.example vk.ru")
    assert ask("changed.example")==DIRECT and ask("vk.com")==TUNNEL
    assert ask("sub.changed.example")==TUNNEL
    print("PASS invalid/oversized rules rejected, old editor, atomic replacement of DNS rules",flush=True)
    # Isolate each layer of fallback from its automatic repair.
    watcher="novpn-network.service"
    time.sleep(5)
    ctl("stop",watcher)
    cmd("nft-real","delete","table","inet","novpn_dns")
    for tcp in (False,True):
        closed("broken.example",tcp=tcp,limit=.35)
        closed("broken.ru",tcp=tcp,mark=MARK,limit=.35)
        closed("offline.example",tcp=tcp,target="192.0.2.1",limit=.35)
    assert "broken.example" not in seen("lab")+seen("vpn")
    no_plain()
    cmd(CORE,"network","force")
    assert healthy()
    ctl("stop",DNS)
    closed("off.example",limit=.35)
    closed("off.ru",limit=.35)
    no_plain()
    ctl("start",DNS)
    ctl("start",watcher)
    assert healthy()
    cmd("nft-real","flush","chain","inet","novpn_dns","happ_dns")
    wait(lambda:"dnat ip" in cmd("nft-real","list","chain","inet","novpn_dns","happ_dns"))
    wait(healthy)
    cmd("nft-real","flush","chain","inet","novpn_dot","happ_fence")
    wait(lambda:"reject" in cmd("nft-real","list","chain","inet","novpn_dot","happ_fence"))
    wait(lambda:"update @dot_paths" in cmd("nft-real","list","chain","inet","novpn_dot","dot_record"))
    wait(healthy)
    print("PASS missing redirects, stop/start and automatic repair of each table",no_plain(),flush=True)
    pid=lambda:cmd("systemctl","show",DNS,"--value","-p","MainPID")
    time.sleep(3)
    prior=pid()
    ctl("kill","-s","KILL","--kill-whom=main",DNS)
    wait(lambda:pid()!=prior)
    wait(healthy)
    assert pid()!=prior
    print("PASS SIGKILL and automatic DNS restart",no_plain(),flush=True)
    setup_resolved(spawn,wait)
    cmd("resolvectl","dns",DEV,H1)
    cmd("resolvectl","domain",DEV,"~.")
    for name,want in [("vk.ru",DIRECT),("example.com",TUNNEL)]:
        result=cmd("resolvectl","query","--cache=no","--type=A",name)
        assert want in result,result
    print("PASS real systemd-resolved across both routes",no_plain(),flush=True)
    if CASE=="outage":return  # Stop before the independent launcher suite.
    for role,front in [("via",[V]),("direct",[N]),("strict",[N,"--torrent"])]:
        result=cmd(*user(*front,*ME,"app",role))
        assert "APP "+role+" OK" in result,result
        no_plain()
    print("PASS genuine unprivileged ViaVPN, direct and strict torrent scopes incl. libc",flush=True)
    stats=json.loads(cmd(*user(N,"--diagnose","auto","dns-split")))
    assert stats.get("adapterPolicy")=="happ" and stats.get("comparison")=="different",stats
    assert "vk.ru" in stats["adapterHint"] and "example.com" in stats["adapterHint"]
    assert "9.9.9.9" not in repr(stats) and "8.8.8.8" not in repr(stats)
    print("PASS integrated comparison, real scope metadata and no exit IP in output",flush=True)
    set_mode("primary")
    stats=json.loads(cmd(*user(N,"--diagnose","auto","dns-split")))
    assert stats.get("comparison")=="different" and len(stats["rows"])==2,stats
    assert all("резерв" in row["result"] for row in stats["rows"]),stats
    assert "9.9.9.9" not in repr(stats) and "8.8.8.8" not in repr(stats)
    no_plain()
    print("PASS diagnostic on backup only, same exits protected, no plaintext",flush=True)
    for mode in ("only-third","only-fourth","different-security"):
        set_mode(mode)
        stats=json.loads(cmd(*user(N,"--diagnose","auto","dns-split")))
        expected="unknown" if mode=="different-security" else "different"
        assert stats.get("comparison")==expected,stats
        assert all("резерв с фильтром" in row["result"] for row in stats["rows"]),stats
        assert not any(ip in repr(stats) for ip in (*DOT_SERVERS,"9.9.9.9","8.8.8.8"))
        if mode!="different-security":
            for tcp in (False,True):
                assert ask(mode+"-direct.vk.ru",tcp=tcp)==DIRECT
                assert ask(mode+"-vpn.example",tcp=tcp)==TUNNEL
            assert mode+"-direct.vk.ru" not in seen("vpn") and mode+"-vpn.example" not in seen("lab")
    set_mode("wrong-security")
    assert ask("no-cert.vk.ru")=="rcode2" and ask("no-cert.example")=="rcode2"
    assert all(not {"no-cert.vk.ru","no-cert.example"}.intersection(seen(ns)) for ns in ("lab","vpn"))
    no_plain()
    print("PASS both filtered endpoints over direct and tunnel, reject wrong SNI cert and mismatched resolver comparison",flush=True)
    set_mode("ok")
    assert "vk.ru" not in seen("vpn")
    remove_tunnel(t,wait)
    assert ask("last.example")==DIRECT
    for _ in range(4):
        set_rules("vk.ru",False)
        assert ask("last.example")==DIRECT
        set_rules("vk.ru")
        assert ask("last.example")==DIRECT
    print("PASS 8 consecutive changes after automatic restarts",flush=True)
    assert ask("last.example")==DIRECT
    t=up()
    assert healthy()
    print("PASS disable/re-enable, apply offline, recover after return",no_plain(),flush=True)

def setup_resolved(spawn,wait):
    bus=Path("/run/dbus/system_bus_socket")
    assert not bus.is_socket()
    bus.unlink(missing_ok=True)
    Path("/run/system-test.conf").write_text("""<busconfig>
<type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth>
<policy context="default"><allow user="root"/><allow user="systemd-resolve"/><allow user="test"/>
<allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy>
</busconfig>""")
    spawn("dbus-daemon","--nofork","--nopidfile","--config-file=/run/system-test.conf")
    wait(lambda:bus.is_socket())
    root=Path("/run/systemd/resolve")
    os.chown(root,983,983)
    # Match the ownership of a normal systemd-resolved runtime directory.
    for f in root.iterdir():
        if f.is_file() and not f.is_symlink():os.chown(f,983,983)
    Path("/run/systemd/netif/links").mkdir(parents=True,exist_ok=True)
    spawn("/usr/lib/systemd/systemd-resolved")
    wait(lambda:sp.run(["resolvectl","status"],capture_output=True,timeout=4).returncode==0)

def clients(user):
    # Reuse the private, artificial one-byte job and empty peer list. Neither
    # guest network has a gateway to the outside world or a shared disk.
    cmd("nft-real","-f","-",stdin="""add rule inet observer tally oifname "labWan" tcp dport 6969 meta mark 0x2024 counter return comment "tracker-ok"
add rule inet observer tally tcp dport 6969 counter drop comment "tracker-other"
""")
    def check_dns():
        if CASE=="auto":
            return ask("vk.ru")==TUNNEL and ask("marked.example",mark=MARK)==DIRECT
        return healthy()
    assert check_dns()
    result=cmd(*user(N,"--torrent",PY,"-IB","/dot_guest.py","client","trackers"),timeout=45)
    for line in result.splitlines():
        if line.startswith("PASS "):print(line,flush=True)
    assert "PASS qBittorrent" in result and "PASS libtorrent" in result
    after=no_plain()
    assert after["tracker-ok"]>=2 and not after["tracker-other"],after
    for name in ("desktop.example.test","tracker.example.test"):
        assert name in seen("lab") and name not in seen("vpn")+seen("auto-vpn")
    assert check_dns()
    print("PASS both tracker names over direct TLS only with active", "automatic DNS" if CASE=="auto" else "split",
          "and both announces on physical link",after,flush=True)

def reconnect(ip,wait):
    # The tunnel and its TCP sessions can survive a down/up between two
    # queries. Do not restart the fake DNS server or the resolver here.
    target="192.0.2.1"
    same=Path("/run/same-exit")
    idx=socket.if_nametoindex(DEV)
    def pid():return cmd("systemctl","show",DNS,"--value","-p","MainPID")
    def proofs():return Path("/run/proof-vpn").stat().st_size
    def resume():
        ip("link","set",DEV,"up")
        ip("route","replace","default","dev",DEV,"metric","2")
        assert socket.if_nametoindex(DEV)==idx
    def flap():
        ip("link","set",DEV,"down")
        resume()
    def warm():
        for _ in range(24):assert ask("warm.example",target=target)==TUNNEL
    main=pid()
    warm()
    count=proofs()
    same.touch()
    flap()
    name="do-not-forward.example"
    result=ask(name,target=target)
    forwarded=name in seen("vpn")+seen("lab")
    print("RECONNECT retained-index",idx,"pid-stable",main==pid(),"new-checks",proofs()-count,
          "answer",result,"name-forwarded",forwarded,flush=True)
    assert not forwarded and result=="rcode2" and proofs()>count and main==pid()
    assert ask("vk.ru",target=target)==DIRECT
    same.unlink()
    flap()
    assert ask("back.example",target=target)==TUNNEL
    assert main==pid()
    print("PASS same-index reconnect rejected shared exit, direct DNS available, restored VPN",no_plain(),flush=True)

    # A completely unrelated device must not interrupt a warm session.
    warm()
    count=proofs()
    ip("link","add","not-happ","type","dummy")
    ip("link","set","not-happ","up")
    ip("link","delete","not-happ")
    warm()
    assert count==proofs(),(count,proofs())
    print("PASS unrelated link ignored, no repeated exit checks",flush=True)

    # Replacing an address on either side makes the old comparison stale.
    for dev,addr in [(DEV,"10.59.0.77/32"),("labWan","192.0.2.77/32")]:
        same.touch()
        before=proofs()
        ip("addr","add",addr,"dev",dev)
        name="not-sent-"+dev.lower()+".example"
        assert ask(name,tcp=True,target=target)=="rcode2"
        assert name not in seen("vpn")+seen("lab")
        assert proofs()>before
        same.unlink()
        ip("addr","del",addr,"dev",dev)
        assert ask("again.example",tcp=True,target=target)==TUNNEL
    print("PASS IPv4 changes on tunnel and uplink renew exit comparison",no_plain(),flush=True)

    def start(stack,name,tcp):
        s=stack.enter_context(opened(tcp=tcp,target=target,limit=1.5))
        q=query(name)
        s.sendall(frame(q) if tcp else q)
        return lambda:decode(q,receive(s) if tcp else s.recv(4096))
    # The comparison itself can be in flight on either leg. Do not send
    # a real question based on observations taken on different networks.
    for ns in ("vpn","lab"):
        with ExitStack() as stack:
            gate=Path("/run/wait-for-"+ns)
            gate.touch()
            flap()
            name="during-check-"+ns+".example"
            result=start(stack,name,ns=="lab")
            wait(lambda:Path("/run/check-started-"+ns).exists(),2)
            flap()
            assert result()=="rcode2"
            gate.unlink()
            assert ask("renew.example",target=target)==TUNNEL
            assert name not in seen("vpn")+seen("lab")
    print("PASS reconnect during tunnel or direct witness suppressed the pending name",no_plain(),flush=True)
    with ExitStack() as stack:
        gate=Path("/run/hold-vpn")
        gate.touch()
        names=["held-%d.example"%i for i in range(4)]
        old=[start(stack,name,i%2==0) for i,name in enumerate(names)]
        wait(lambda:set(names)<=set(seen("vpn")),2)
        queued=["queued-%d.example"%i for i in range(8)]
        old.extend(start(stack,name,False) for name in queued)
        assert ask("vk.ru",target=target)==DIRECT
        tick=time.monotonic()
        flap()
        assert all(answer()=="rcode2" for answer in old)
        assert ask("fresh.example",target=target)==TUNNEL
        elapsed=time.monotonic()-tick
        assert elapsed<1.5,elapsed
        assert set(queued).isdisjoint(seen("vpn")+seen("lab"))
        assert set(names).isdisjoint(seen("lab"))
        gate.unlink()
        print("PASS held VPN replies and queued requests cancelled, new query succeeded in ms",round(elapsed*1000,2),flush=True)

    with ExitStack() as stack:
        ip("link","set",DEV,"down")
        assert ask("offline.example",target=target)==DIRECT
        gate=Path("/run/hold-lab")
        gate.touch()
        offline=start(stack,"held-offline.example",False)
        fixed=start(stack,"held-direct.ru",True)
        wait(lambda:{"held-direct.ru","held-offline.example"}<=set(seen("lab")),2)
        resume()
        assert offline()=="rcode2"
        gate.unlink()
        assert fixed()==DIRECT
        assert ask("online.example",target=target)==TUNNEL
        assert {"held-offline.example","held-direct.ru","offline.example"}.isdisjoint(seen("vpn"))
        print("PASS offline reply revoked, explicit direct survived, automatic restoration",no_plain(),flush=True)
    # Warm all workers on both routes before comparing descriptor counts.
    def warm_both():
        warm()
        for _ in range(24):assert ask("fixed.ru",target=target)==DIRECT
    warm_both()
    def fd_count():return len(list(Path("/proc",main,"fd").iterdir()))
    baseline=fd_count()
    for i in range(16):
        ip("link","set",DEV,"down")
        assert ask("down-%d.example"%i,target=target,tcp=bool(i%2))==DIRECT
        resume()
        assert ask("up-%d.example"%i,target=target,tcp=bool(i%2))==TUNNEL
    warm_both()
    assert pid()==main and fd_count()<=baseline,(pid(),main,baseline,fd_count())
    assert not any(n.startswith("up-") for n in seen("lab"))
    assert not any(n.startswith("down-") for n in seen("vpn"))
    print("PASS 16 reconnect cycles, same service, stable descriptors",baseline,fd_count(),no_plain(),flush=True)

def transition(ip,ctl,wait,t,up):
    # The kernel can keep the *previous* DNAT for a connected UDP client
    # even after a successful service reload and replacement of both tables.
    # An old source tuple must never become a way around current policy.
    target="192.0.2.1"
    set_rules("vk.ru",False)
    with opened(target=target,limit=1) as old:
        assert send(old,"before.example")==DIRECT
        set_rules("vk.ru")
        try:
            got=send(old,"after.example")
            assert got==TUNNEL,("stale adapter DNAT",got)
        except (OSError, EOFError):pass
        assert "after.example" not in seen("lab")
        assert ask("after.example",target=target)==TUNNEL
        assert ask("vk.ru",target=target)==DIRECT
    print("PASS no cross-route delivery over a pre-existing UDP mapping",no_plain(),flush=True)
    ctl("stop","novpn-network.service")
    cmd("nft-real","flush","chain","inet","novpn_dns","happ_dns")
    closed("damaged.example",target=target,limit=.4)
    closed("damaged.example",limit=.4)
    assert "damaged.example" not in seen("lab")
    cmd(CORE,"network","force")
    assert healthy()
    ctl("start","novpn-network.service")
    print("PASS independent fence with damaged split rule on physical path",no_plain(),flush=True)
    ip("link","set",DEV,"down")
    assert ask("while-down.example",target=target)==DIRECT
    ip("link","set",DEV,"up")
    for args in (("route","replace","default","dev",DEV,"metric","2"),):ip(*args)
    assert ask("after-up.example")==TUNNEL
    remove_tunnel(t,wait)
    ip("link","add",DEV,"type","dummy")
    ip("link","set",DEV,"up")
    assert ask("not-tun.example",target=target)=="rcode2"
    assert "not-tun.example" not in seen("lab")+seen("vpn")
    assert ask("vk.ru")==DIRECT
    ip("link","delete",DEV)
    assert ask("after-dummy.example")==DIRECT
    up()
    assert healthy()
    print("PASS administratively down/up and impostor device with same name",no_plain(),flush=True)

def usage(unit):
    lines=Path("/sys/fs/cgroup/system.slice/"+unit+"/cpu.stat").read_text().splitlines()
    return int(dict(line.split() for line in lines)["usage_usec"])
def sample(label,count=0,rate=0,seconds=0,round_id=0):
    def pid():return cmd("systemctl","show",DNS,"--value","-p","MainPID")
    prior=pid()
    assert int(prior)>0
    latency=[]
    idle_probe=CASE.endswith("-cpu") and not count
    if idle_probe:
        Path("/run/idle-window").touch()
    start_counts=no_plain()
    watch="novpn-network.service"
    with opened() as s:
        w=usage(watch)
        u=usage(DNS)
        start=time.monotonic()
        if count:
            for i in range(count):
                if rate:time.sleep(max(0,start+i/rate-time.monotonic()))
                name=f"q{i}.vk.ru" if i%2==0 else f"q{i}.example.com"
                expected=TUNNEL if i%2 and label=="split-online" else DIRECT
                then=time.monotonic()
                got=send(s,name)
                latency.append((time.monotonic()-then)*1000)
                assert got==expected,(label,i,name,got,expected)
            if rate:time.sleep(max(0,start+count/rate-time.monotonic()))
        else:time.sleep(seconds)
        wall=time.monotonic()-start
        cpu=usage(DNS)-u
        other=usage(watch)-w
    after=no_plain()
    if idle_probe:
        Path("/run/idle-window").unlink()
        assert not Path("/run/idle-query").exists()
        print("PASS idle TLS servers received no DNS questions",label,flush=True)
    assert prior==pid() and cpu>=0 and other>=0
    packets={k:after[k]-v for k,v in start_counts.items()}
    if not count:assert packets["direct"]==packets["vpn"]==0,packets
    elif label=="split-online":assert packets["direct"]>0 and packets["vpn"]>0
    else:assert packets["direct"]>0 and not packets["vpn"]
    latency.sort()
    result=dict(mode=label,n=count,hz=rate,run=round_id,seconds=round(wall,6),cpu_us=cpu,watch_us=other,
                one_core=round(cpu/(wall*10000),6),watch_core=round(other/(wall*10000),6),packets=packets)
    if count:
        result.update(us_query=round(cpu/count,3),p50_ms=round(latency[count//2],4),
                      p95_ms=round(latency[int(count*.95)],4),qps=round(count/wall,2))
    print("BENCH",json.dumps(result,sort_keys=True),flush=True)
def benchmark(ip,ctl,wait,t,restart):
    for mode in ("split-online","split-offline","adapter"):
        if mode=="split-offline":remove_tunnel(t,wait)
        if mode=="adapter":
            # Keep all 1162 entries on disk, change only the routing switch.
            names=next(x for x in CONF.read_text().splitlines() if x.startswith("NOVPN_HAPP_DIRECT_DNS=")).split("=",1)[1].strip('"')
            assert len(names.split())==1162
            set_rules(names,False)
        time.sleep(2.5)
        for _ in range(10):
            assert ask("vk.ru")==DIRECT
            assert ask("example.com")== (TUNNEL if mode=="split-online" else DIRECT)
        time.sleep(.8)
        sample(mode,seconds=15)
        for i in range(1,4):sample(mode,count=120,rate=20,round_id=i)
        for i in range(1,4):sample(mode,count=1200,round_id=i)
    print("PASS CPU measurements with fixed request count, verified answers, isolated cgroups",flush=True)

if __name__=="__main__":
    if sys.argv[1]=="server":server(sys.argv[2])
    if sys.argv[1]=="link":pair()
    if sys.argv[1]=="app":app(sys.argv[2])
