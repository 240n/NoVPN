"""Offline KVM test ONLY. The two sides of each cable count their own traffic."""
import json, os, shutil, socket, ssl, threading, time, sys, struct, select
import subprocess as sp
from pathlib import Path
from contextlib import ExitStack
if not (__debug__ and Path("/novpn-lab").is_file() and "novpn.lab=1" in Path("/proc/cmdline").read_text().split()):
    raise SystemExit("Guest only")
PY="/usr/bin/python3"
N="/usr/local/bin/novpn"
V="/usr/local/bin/viavpn"
D=Path("/usr/local/lib/novpn/novpn-diagnose")
CORE=str(D.with_name("novpn-core"))
SITE="93.184.216.34"
FILTERED=("1.1.1.2","1.0.0.2")
TLS="127.0.0.56"
STUB="127.0.0.53"
PRIVATE="127.0.0.57"
CONF=Path("/etc/novpn.conf")
MODE=Path("/run/fixture-mode")
WEB_CASE=Path("/run/http-case")
def record(text):
    with open("/run/answers","a") as o:print(text,file=o)
def take(s,n):
    out=b""
    while len(out)<n:
        v=s.recv(n-len(out))
        if not v:raise EOFError
        out+=v
    return out
def frame(b):return len(b).to_bytes(2,"big")+b
def recv(s):return take(s,int.from_bytes(take(s,2),"big"))
def server():
    contexts={}
    for name in ("https","dns","security"):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/"+name+".pem","/"+name+".key")
        ctx.set_servername_callback(lambda s,n,_:setattr(s,"verified_name",n))
        contexts[name]=ctx
    def accept(s,ip):
        with s:
            try:
                # A warm 12-second idle check must not coincide with a
                # synthetic server FIN and the resulting TCP acknowledgments.
                s.settimeout(12 if ip==SITE else 45)
                mode=MODE.read_text().strip() if MODE.exists() else ""
                if mode=="defer-fin" and ip==FILTERED[1]:
                    # The client disappears while the cable is disconnected.
                    # Delay the server FIN until the physical route returns.
                    Path("/run/dot-accepted").touch()
                    for _ in range(500):
                        if MODE.read_text().strip()!=mode:return
                        time.sleep(.02)
                    raise AssertionError("deferred FIN never released")
                if mode=="drop" or (mode=="fourth" and ip!=FILTERED[1]):return
                wrong=mode=="wrong" or (mode=="secondary" and ip=="1.1.1.1")
                label="https" if (ip==SITE or wrong) else ("security" if ip in FILTERED else "dns")
                if ip==SITE and WEB_CASE.is_file() and WEB_CASE.read_text()=="reject-tls":
                    label="dns" # different SAN, the comparison must stop before GET
                    record("reject-tls")
                with contexts[label].wrap_socket(s,server_side=True) as tls:
                    if ip==SITE:
                        request=b""
                        while b"\r\n\r\n" not in request and len(request)<2048:
                            part=tls.recv(2048)
                            if not part:break
                            request+=part
                        assert tls.verified_name=="example.com"
                        if WEB_CASE.is_file():
                            head,second=WEB_CASE.read_text().split()
                            verb=request.partition(b" ")[0]
                            assert verb in (b"HEAD",b"GET")
                            assert request==verb+b" / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                            code=head if verb==b"HEAD" else second
                            record(verb.decode()+"-"+code)
                            if verb==b"HEAD" and second=="reject-tls":
                                WEB_CASE.write_text("reject-tls")
                            if code=="broken":
                                tls.sendall(b"invalid headers\r\n\r\n")
                            else:
                                wire=b"HTTP/1.1 103 Early Hints\r\nLink: <ignored>\r\n\r\n"
                                wire+=b"HTTP/1.1 "+code.encode()+b" Simulated\r\nConnection: close\r\n"
                                wire+=b"Set-Cookie: fixture=ignore\r\n"
                                if code=="302":wire+=b"Location: https://example.com/stop\r\n"
                                tls.sendall(wire+b"Content-Length: 0\r\n\r\n")
                            return
                        assert request==b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                        tls.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                        record("https")
                        return
                    while True:
                        q=recv(tls)
                        assert tls.verified_name==("security.cloudflare-dns.com" if ip in FILTERED else "one.one.one.one")
                        # Force rollover of an established session on a
                        # simulated outage without restarting the resolver.
                        if MODE.read_text().strip()!=mode:return
                        end=q.index(b"\x00",12)+5
                        assert q[4:6]==b"\x00\x01"
                        if b"private" in q:record("private-leak")
                        if q[12:end-4].lower() not in {
                            b"\x07example\x03com\x00", b"\x08badreply\x07example\x03com\x00",
                            b"\x07tracker\x07example\x04test\x00", b"\x07desktop\x07example\x04test\x00"
                        }:
                            # Do not alias unrelated application checks to the HTTPS fixture.
                            tls.sendall(frame(q[:2]+bytes.fromhex("81830001000000000000")+q[12:end]))
                            continue
                        atyp=q[end-4:end-2]==b"\x00\x01"
                        a=q[:2]+bytes.fromhex("81800001000100000000" if atyp else "81800001000000000000")+q[12:end]
                        destination=SITE
                        for label,flag in ((b"\x07tracker","asked"),(b"\x07desktop","desktop-asked")):
                            if label+b"\x07example\x04test" in q:
                                Path("/tmp/"+flag).touch()
                                destination="198.51.100.40"
                                record("tracker-tls")
                        if atyp:a+=bytes.fromhex("c00c000100010000000a0004")+socket.inet_aton(destination)
                        if b"badreply" in q:
                            record("invalid-answer")
                            a=bytes([a[0]^0xff])+a[1:]
                        record(ip)
                        tls.sendall(frame(a))
            except (OSError,EOFError):
                return
    sources=[]
    for ip in ("1.1.1.1","1.0.0.1",*FILTERED,SITE):
        s=socket.socket()
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind((ip,443 if ip==SITE else 853))
        s.listen(24)
        sources.append(s)
    Path("/run/tls-ready").touch()
    while True:
        for s in select.select(sources,[],[])[0]:
            c,peer=s.accept()
            assert peer[0]=="192.0.2.2",peer
            threading.Thread(target=accept,args=(c,s.getsockname()[0]),daemon=True).start()

def witness():
    # Guest vpnPeer only. Retain lengths and TCP flags, never payloads.
    with socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.htons(0x800)) as sk:
        sk.bind(("vpnPeer",0x800))
        head=bytearray(40)
        Path("/run/witness").touch()
        while True:
            size,peer=sk.recvfrom_into(head,40,socket.MSG_TRUNC)
            if size < 40 or head[0]!=0x45 or head[9]!=6 or peer[2]==socket.PACKET_OUTGOING:
                continue
            dport=int.from_bytes(head[22:24],"big")
            if dport!=853:continue
            data=int.from_bytes(head[2:4],"big")-20-(head[32]>>4)*4
            with open("/run/witness","a") as out:
                print(socket.inet_ntoa(head[12:16]),socket.inet_ntoa(head[16:20]),hex(head[33]),"payload",data,file=out)

def query(host="example.com",target=None,tcp=False,raw=False,dev=False,qtype=1):
    if target is None:
        target=PRIVATE if "nameserver "+PRIVATE+"\n" in Path("/etc/resolv.conf").read_text() else STUB
    data=os.urandom(2)+bytes.fromhex("01000001000000000000")
    for item in host.split("."):data+=bytes([len(item)])+item.encode()
    data+=b"\x00"+struct.pack("!HH",qtype,1)
    with socket.socket(socket.AF_INET6 if ":" in target else socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as so:
        so.settimeout(.45 if dev else 4)
        if dev:so.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"labWan\0")
        if raw:
            so.sendto(data,(target,53))
            r,peer=so.recvfrom(4096)
            assert peer[:2]==(target,53),peer
        else:
            so.connect((target,53))
            so.sendall(frame(data) if tcp else data)
            r=recv(so) if tcp else so.recv(4096)
        assert r[:2]==data[:2] and len(r)>=12 and r[2]&0x80,r[:12]
        if r[3]&15:return "rcode"+str(r[3]&15)
        return socket.inet_ntoa(r[-4:])

def client(kind):
    if kind in ("file-direct", "file-strict", "file-failed"):
        assert not os.getenv("NOVPN_ROUTE") and "novpn.slice" not in Path("/proc/self/cgroup").read_text()
        with socket.socket(type=socket.SOCK_DGRAM) as so:
            assert so.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)==0x2024
            # With protected DNS a strict socket chooses lo vs labWan at
            # connect (or the first sendto), never by inspecting application data.
            if kind!="file-direct":
                so.connect(("198.51.100.40",6000))
                assert so.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,32).rstrip(b"\0")==b"labWan"
                with socket.socket(type=socket.SOCK_DGRAM) as dns_socket:
                    dns_socket.connect((STUB,53))
                    assert dns_socket.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,32).rstrip(b"\0")==b"lo"
        if kind=="file-failed":
            for tcp in (False,True):
                try:
                    answer=query(target=STUB,tcp=tcp,raw=not tcp)
                except OSError:
                    continue
                assert answer=="rcode2",answer
            return
        assert query(target=STUB,raw=True)==SITE
        assert query(target=STUB,tcp=True)==SITE
        assert socket.gethostbyname("example.com")==SITE
    elif kind=="tunnel-dns":
        for tcp in (False, True):
            assert query(target="203.0.113.1",tcp=tcp,raw=not tcp)=="203.0.113.53"
    elif kind.startswith("adapter"):
        assert not os.getenv("NOVPN_ROUTE") and "novpn.slice" not in Path("/proc/self/cgroup").read_text()
        for addr in ["192.0.2.1","9.9.9.9","2001:db8:1::1"]:
            for tcp in [False,True]:
                if kind=="adapter":
                    assert query(target=addr,tcp=tcp,raw=not tcp)==SITE
                    assert query("private.lan",target=addr,tcp=tcp)=="rcode5"
                elif kind=="adapter-bad-tls":
                    assert query(target=addr,tcp=tcp)=="rcode2"
                elif kind=="adapter-closed":
                    try:got=query(target=addr,tcp=tcp)
                    except OSError:continue
                    raise AssertionError(("unexpected adapter response",addr,tcp,got))
                else:raise AssertionError(kind)
        if kind=="adapter":
            # A socket restricted to its own device cannot necessarily
            # receive a loopback reply. No query may reach the physical wire.
            try:assert query(target="192.0.2.1",dev=True)==SITE
            except (TimeoutError,ConnectionRefusedError):pass
    elif kind=="plain":
        assert query()=="198.51.100.40"
    elif kind=="via":
        assert query()=="203.0.113.53"
    elif kind=="positive":
        # All of these packets intentionally target the other end of the
        # simulated tunnel. Do this only after recording the negative run.
        with socket.socket(type=socket.SOCK_DGRAM) as so:
            so.sendto(b"offline counter control",("203.0.113.1",53))
        for port in (853,443,6969):
            with socket.socket() as so:
                so.settimeout(.3)
                so.connect_ex(("203.0.113.1",port))
    elif kind=="closed":
        try: answer=query()
        except OSError:return
        assert answer=="rcode2",answer
    elif kind=="tls-rejected":
        assert query()=="rcode2"
    elif kind=="identity":
        scope=Path("/proc/self/cgroup").read_text().strip()
        assert scope.endswith(f"/novpn.slice/app-org.chromium.Chromium-{os.getpid()}.scope"),(scope,os.getpid())
        assert os.getenv("FLATPAK_SANDBOX_DIR")==""
        assert query()==SITE
        assert socket.gethostbyname("example.com")==SITE
        with socket.socket(type=socket.SOCK_DGRAM) as so:
            assert so.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)==0x2024
        assert os.getenv("NOVPN_CHROMIUM_APP_ID") is None
    elif kind=="strict-backup":
        assert "nameserver "+TLS+"\n" in Path("/etc/resolv.conf").read_text()
        for address in (TLS, STUB):
            assert query(target=address)==SITE and query(target=address,tcp=True)==SITE
    elif kind=="strict-v6":
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as so:
            so.connect(("2001:db8:1::1",6000))
            assert so.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)==0x2024
            assert so.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,32).rstrip(b"\0")==b"labWan"
            for name in ("::ffff:127.0.0.53", "2001:db8:1::7f00:35"):
                try: so.sendto(b"blocked",(name,53))
                except PermissionError:pass
                else:raise AssertionError(name)
        # A native IPv6 address sharing the last 32 bits of the stub must
        # never be translated or gain access to the private TLS listener.
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as so:
            try: so.connect(("2001:db8:1::7f00:35",53))
            except PermissionError:pass
            else:raise AssertionError("native IPv6 accepted as IPv4 stub")
    elif kind=="strict-failure":
        for address,tcp in ((TLS,False),(STUB,False),(STUB,True)):
            try: answer=query(target=address,tcp=tcp)
            except OSError:continue
            assert answer=="rcode2",answer
    elif kind=="child":
        assert query()==SITE
        assert Path("/run/novpn/resolv-system").stat().st_uid==Path(CORE).stat().st_uid!=os.getuid()
        sp.run([V,PY,"-IB","/dot_guest.py","client","via"],check=True,timeout=12)
        sp.run([N,"--dns=system",PY,"-IB","/dot_guest.py","client","via"],check=True,timeout=12)
        sp.run([N,PY,"-IB","/dot_guest.py","client","udp"],check=True,timeout=12)
        assert query()==SITE
    elif kind=="survivor":
        assert query()==SITE
        Path("/tmp/retained").touch()
        limit=time.monotonic()+15
        while not Path("/run/mark-removed").exists():
            assert time.monotonic()<limit
            time.sleep(.025)
        try: answer=query()
        except OSError:return
        raise AssertionError(("Answer without socket marks",answer))
    elif kind in ("direct","strict"):
        strict=kind=="strict"
        ns=TLS if strict else PRIVATE
        assert "nameserver "+ns+"\n" in Path("/etc/resolv.conf").read_text()
        assert "hosts: files dns" in Path("/etc/nsswitch.conf").read_text()
        assert query(target=ns)==SITE
        assert query(target=ns,tcp=True)==SITE
        assert query(target=ns,raw=True)==SITE
        assert socket.gethostbyname("example.com")==SITE
        assert query("private.local",target=ns)=="rcode5"
        for tcp in (False,True):
            for qtype in (256,64000,65280):
                assert query("private.example.com",target=ns,tcp=tcp,qtype=qtype)=="rcode5"
            assert query("badreply.example.com",target=ns,tcp=tcp)=="rcode2"
            assert query(target=ns,tcp=tcp)==SITE
        for ip in ("1.1.1.1","1.0.0.1",*FILTERED) + ((STUB,) if strict else ()):
            for typ in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
                with socket.socket(type=typ) as so:
                    so.settimeout(.22)
                    try:
                        so.connect((ip,53))
                        so.sendall(b"\x00"*16)
                        # A redirected datagram may get a local REFUSED.
                        # Check exact bytes, plus independent counters on
                        # both guest uplinks before and after the probes.
                        response=so.recv(32)
                        if response:
                            print("DNS invalid request reply", ip, typ, response.hex(),flush=True)
                            assert typ==socket.SOCK_DGRAM and response==b"\x00\x00\x80\x85"+bytes(8),(ip,typ,response)
                    except OSError:pass
        if strict:
            import runpy
            runpy.run_path("/guest.py")["legacy_stub"](TLS,SITE,b"lo")
            with socket.socket(type=socket.SOCK_DGRAM) as so:
                # The local exception is a single destination, not general
                # loopback access or permission to switch socket devices.
                so.connect((TLS,53))
                assert so.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,32).rstrip(b"\0")==b"lo"
                for address in ((STUB,53),("127.0.0.55",53),(TLS,5353),("198.51.100.40",6000)):
                    try: so.sendto(b"blocked",address)
                    except OSError:pass
                    else:raise AssertionError(address)
            for typ in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
                with socket.socket(type=typ) as s:
                    assert s.getsockopt(socket.SOL_SOCKET,socket.SO_MARK)==0x2024
                    s.settimeout(2)
                    s.connect(("198.51.100.40",6000))
                    assert s.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,32).rstrip(b"\0")==b"labWan"
                    s.sendall(b"ping")
                    assert s.recv(64)==b"ping"
    elif kind=="udp":
        answer=query()
        assert answer==SITE,answer
    elif kind=="trackers":
        import runpy
        stubs=runpy.run_path("/guest.py")
        stubs["desktop_client"]()
        stubs["tracker"]()
    else:raise AssertionError(kind)
    print("CLIENT",kind,flush=True)

def verify(user,ip,ctl,wait):
    assert os.getuid()==0
    import route_guest
    def run(*cmd):
        out=sp.run(cmd,text=True,capture_output=True,timeout=52)
        if out.returncode:
            print("GUEST FAILED",out.returncode,out.stdout[-1200:],out.stderr[-2600:],flush=True)
            out.check_returncode()
        return out.stdout.strip()
    def start(*command):
        task=sp.Popen(command)
        stack.callback(task.wait,timeout=4)
        stack.callback(task.terminate)
        return task
    def probe(kind,*prefix):
        print("CHECK",kind,flush=True)
        return run(*user(*prefix,PY,"-IB","/dot_guest.py","client",kind))
    file_rules = Path("/with-app-rules").is_file()
    def unwrapped(kind):
        executable = "/usr/bin/pinokio" if kind=="file-direct" else "/usr/bin/ktorrent"
        return run(*user(executable,"-IB","/dot_guest.py","client",kind))
    def migrate():
        run(CORE,"apps","arm","1000")
        ctl("start","novpn-apps@1000.socket")
        run(*user(PY,"-IB","-c","""
import sys
sys.path.insert(0,"/usr/local/lib/novpn")
import rules
c=rules.Rules(b"")
assert c.native
t=rules.Changes()
for key,n in (("t.desktop",3),("ktorrent.desktop",3),("box.desktop",1)):
    c.shortcut(t,key,n)
t.commit()
result=c.migrate()
assert result["migrated"]==3,result
assert not list(c.local.glob("*.desktop"))
assert {r for r in rules.route_call("list").splitlines()} == {
    "strict\\t/usr/bin/qbittorrent","strict\\t/usr/bin/ktorrent","routed\\t/usr/bin/pinokio"}
"""))
        ctl("stop","novpn-apps@1000.service")
    def settings(value):
        run(CORE,"network","configure","--auto","1","--iface","","--domains","","--dns-tls",value)
        assert "NOVPN_DNS_TLS="+value+"\n" in CONF.read_text()
    def counts(net):
        rows=json.loads(run("ip","netns","exec",net,"nft-real","-j","list","table","inet","tally"))["nftables"]
        return {r["comment"]:term["counter"]["packets"] for row in rows if (r:=row.get("rule")) for term in r["expr"] if "counter" in term}
    def quiet(name):
        wan=counts("lab");vpn=counts("vpn")
        print("RECEIPTS",name,wan,vpn,flush=True)
        assert not wan["plain"] and wan["tls"]>0 and not any(vpn.values())
        assert not Path("/run/answers").exists() or "private-leak" not in Path("/run/answers").read_text()
    def stopmode(mode):
        MODE.write_text(mode)
    def blocked_resets():
        rows=json.loads(run("nft-real","-j","list","chain","inet","novpn","orphan_reset"))["nftables"]
        return sum(term["counter"]["packets"] for row in rows if "direct_dot" in json.dumps(row)
                   for term in row["rule"]["expr"] if "counter" in term)
    def adapter_test():
        # No client-side NoVPN scope or launch options. Only DNS routed to
        # labWan must enter the TLS relay. The other end counts port 53.
        ip("-6","addr","add","2001:db8:1::2/64","dev","labWan","nodad")
        link=next(o["ifname"] for o in json.loads(run("ip","-n","lab","-j","link","show")) if o["ifname"]!="lo")
        ip("-n","lab","-6","addr","add","2001:db8:1::1/64","dev",link,"nodad")
        command=[CORE,"network","configure","--auto","1","--iface","","--domains",""]
        # A non-local resolver would normally be sent to labVpn. Route this
        # address through the direct cable in this offline network only.
        ip("route","add","9.9.9.9/32","via","192.0.2.1","dev","labWan")
        assert "dev labWan" in run("ip","route","get","9.9.9.9")
        assert "dev labVpn" in run("ip","route","get","203.0.113.1")
        print("CHECK adapter-wide protection",flush=True)
        run(*command,"--dns-tls","0","--adapter-dns-tls","1")
        assert "NOVPN_DNS_TLS=0\n" in CONF.read_text() and "NOVPN_ADAPTER_DNS_TLS=1\n" in CONF.read_text()
        assert "novpn-adapter-dot-v1" in Path("/run/novpn/dns.conf").read_text()
        for table in ("novpn_dot","novpn_dns"):
            assert "labWan" in run("nft-real","list","table","inet",table)
        probe("adapter")
        probe("via",V)
        probe("udp",N)
        probe("strict",N,"--torrent")
        probe("strict-v6",N,"--torrent")
        print("PASS native IPv6 data uses the uplink, no private DNS exception by suffix",flush=True)
        print("PASS adapter-wide unmarked IPv4 and IPv6, UDP and TCP, direct, strict and ViaVPN",flush=True)
        quiet("adapter active")
        # No mark or NoVPN rule is needed when the OS itself sends the
        # DNS query to this physical interface.
        if cold:
            idle("adapter-ready")
        # A previous client editing network preferences must leave this
        # independent switch alone, also when toggling the app setting.
        run(*command)
        assert "NOVPN_ADAPTER_DNS_TLS=1\n" in CONF.read_text()
        probe("adapter")
        ctl("stop","novpn-network.service")
        run("nft-real","delete","table","inet","novpn_dns")
        probe("adapter-closed")
        quiet("adapter redirect removed")
        run(CORE,"network","force")
        probe("adapter")
        ctl("stop","novpn-dns.service")
        probe("adapter-closed")
        quiet("adapter service stopped")
        ctl("start","novpn-dns.service")
        probe("adapter")
        ctl("start","novpn-network.service")
        run("nft-real","flush","chain","inet","novpn_dns","adapter_dns")
        wait(lambda:"dnat ip" in run("nft-real","list","chain","inet","novpn_dns","adapter_dns"))
        probe("adapter")
        quiet("adapter rules restored")
        print("PASS adapter fail-closed and recovery",flush=True)
        stopmode("wrong")
        ctl("restart","novpn-dns.service")
        probe("adapter-bad-tls")
        quiet("adapter TLS rejection")
        stopmode("ok")
        run(*command,"--dns-tls","1")
        assert "NOVPN_ADAPTER_DNS_TLS=1\n" in CONF.read_text()
        run(*command,"--adapter-dns-tls","0")
        assert "NOVPN_DNS_TLS=1\n" in CONF.read_text() and "NOVPN_ADAPTER_DNS_TLS=0\n" in CONF.read_text()
        assert "table inet novpn_dns" not in run("nft-real","list","tables")
        assert "adapter_fence" not in run("nft-real","list","table","inet","novpn_dot")
        probe("udp",N)
        quiet("adapter disabled but apps protected")
        ip("route","del","9.9.9.9/32","via","192.0.2.1","dev","labWan")
        print("PASS adapter opt-in, legacy preservation, independent opt-out",flush=True)
    def system_resolver():
        # Called only by the isolated kernel lab after all normal controls.
        # Use the actual stub and a per-link resolver. The DNS service must
        # reach the physical /32 without taking over VPN-specific names.
        stub_service.terminate()
        stub_service.wait(timeout=5)
        swap("/test-diagnose")
        stopmode("ok")
        ctl("restart","novpn-dns.service")
        ip("route","add","9.9.9.9/32","via","192.0.2.1","dev","labWan")
        bus=Path("/run/dbus/system_bus_socket")
        assert not bus.is_socket()
        bus.unlink(missing_ok=True)
        Path("/run/system-test.conf").write_text("""<busconfig>
<type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth>
<policy context="default"><allow user="root"/><allow user="systemd-resolve"/><allow user="test"/>
<allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy>
</busconfig>""")
        start("dbus-daemon","--nofork","--nopidfile","--config-file=/run/system-test.conf")
        wait(lambda:bus.is_socket())
        root=Path("/run/systemd/resolve")
        os.chown(root,983,983)
        # Match the ownership of a normal systemd-resolved runtime directory.
        for f in root.iterdir():
            if f.is_file() and not f.is_symlink():os.chown(f,983,983)
        Path("/run/systemd/netif/links").mkdir(parents=True,exist_ok=True)
        start("/usr/lib/systemd/systemd-resolved")
        wait(lambda:sp.run(["resolvectl","status"],capture_output=True,timeout=4).returncode==0)
        run("resolvectl","dns","labWan","9.9.9.9")
        run("resolvectl","domain","labWan","~.")
        run("resolvectl","dns","labVpn","203.0.113.1")
        run("resolvectl","domain","labVpn","~office.example.com")
        print("RESOLVED DNS",run("resolvectl","dns"),run("resolvectl","domain"),flush=True)
        wan0,vpn0=counts("lab"),counts("vpn")
        for host,expected in [("example.com",SITE),("office.example.com","203.0.113.53")]:
            result=run("resolvectl","query","--type=A",host)
            assert expected in result,result
            assert query(host,target=STUB)==expected
            if expected==SITE:
                assert counts("lab")["tls"]>wan0["tls"] and counts("vpn")==vpn0
            else:
                assert counts("vpn")["plain"]>vpn0["plain"]
            assert counts("lab")["plain"]==wan0["plain"]
        print("PASS real systemd-resolved direct DoT and per-link VPN DNS",flush=True)
        swap("/original-diagnose")
    def compare_site():
        # This fixture is wholly inside an offline VM, on the far end of
        # labWan. Count actual requests, not only what the client reports.
        answers=Path("/run/answers")
        for rule,head,second,approved,expect in (
            ("direct","418","302",False,[]),
            ("direct","418","302",True,["GET-302"]),
            ("strict","405","200",True,["GET-200"]),
            ("strict","501","403",True,["GET-403"]),
            ("direct","418","reject-tls",True,["reject-tls"]),
            ("direct","418","broken",True,["GET-broken"]),
            ("direct","200","200",True,[]),
            ("strict","401","200",True,[]),
            ("direct","403","200",True,[]),
            ("direct","429","200",True,[]),
        ):
            WEB_CASE.write_text(head+" "+second)
            start=len(answers.read_text().splitlines())
            flags=("--compare-get",) if approved else ()
            result=json.loads(run(*user(N,"--diagnose",rule,"host","example.com",*flags)))
            got=[s for s in answers.read_text().splitlines()[start:]
                 if s.startswith(("GET-","HEAD-","reject-tls"))]
            assert got==["HEAD-"+head,*expect],(got,result)
            assert result["rows"][0]["result"]=="1 из 1",result
            assert result["privacy"]=={"dns":"dot-replied","https":True,"sni":"visible"},result
            attempts=[a for a in result["attempts"] if a.get("method")]
            assert attempts[0]["method"]=="HEAD" and attempts[0]["httpStatus"]==int(head),attempts
            assert result["rows"][0]["path"]=="DNS over TLS" and result["dnsScope"]=="direct-dot"
            assert sum(a["queries"] for a in result["attempts"])==1
            assert sum(s in ("1.1.1.1","1.0.0.1") for s in answers.read_text().splitlines()[start:])==1
            assert result.get("canCompareGet",False)==(not approved),result
            assert len(attempts)==1+bool(expect),result
            if expect:
                get=attempts[1]
                assert get["method"]=="GET" and get["dnsMs"] is None and not get["queries"]
                if second in ("reject-tls","broken"):
                    assert get["httpStatus"] is None and result["severity"]=="error",result
                    assert get["httpSent"]==(second=="broken"),result
                    assert get["result"]==("Ошибка TLS" if second=="reject-tls" else "Неожиданный ответ"),result
                else:
                    assert get["httpStatus"]==int(second) and get["device"]==attempts[0]["device"]=="labWan"
                    assert get["ok"]==(second in ("200","302")),result
            print("WEB",rule,approved,got,result["title"],flush=True)
            WEB_CASE.unlink()
        quiet("explicit HTTPS comparison")
        print("PASS selective GET, redirect, TLS rejection, no cookie, no DNS or VPN fallback",flush=True)
    def stale_consent(flag):
        baseline=(counts("lab"),counts("vpn"))
        cancelled=json.loads(run(*user(N,"--diagnose","direct","host","example.com",flag)))
        assert cancelled["severity"]=="error" and "не отправлялись" in cancelled["reason"],cancelled
        assert not cancelled["attempts"] and "privacy" not in cancelled
        assert baseline==(counts("lab"),counts("vpn"))
        print("PASS stale privacy consent produced no packets",flag,flush=True)
    def snapshot():
        pid=run("systemctl","show","-p","MainPID","--value","novpn-dns.service")
        root=Path("/proc")/pid
        assert (root/"exe").resolve()==D
        times={thread.name:int((thread/"schedstat").read_text().split()[0])
               for thread in (root/"task").iterdir()}
        return time.monotonic_ns(),times
    def idle(label):
        time.sleep(.5)
        before=counts("lab"),counts("vpn")
        start,initial=snapshot()
        time.sleep(12)
        end,final=snapshot()
        # Eight bounded workers plus one receiver per protocol and address.
        adapter="# novpn-adapter-dot-v1" in Path("/run/novpn/dns.conf").read_text().splitlines()
        listeners=3 if adapter else 1
        assert set(initial)==set(final) and len(final)==8+2*listeners,(initial,final)
        names=[(Path("/proc")/tid/"comm").read_text().strip() for tid in final]
        assert names.count("dns-tls")==8 and names.count("dns-tcp")==listeners,names
        assert names.count("dns-udp")==listeners-1,names  # Last UDP endpoint uses the main thread.
        after=counts("lab"),counts("vpn")
        assert after==before,(label,before,after)
        total=sum(final.values())-sum(initial.values())
        print("IDLE",label,json.dumps({"threads":len(final),"elapsed_ms":round((end-start)/1e6,3),
              "threads_ns":total,"one_cpu_pct":total*100/(end-start),"extra_packets":0}),flush=True)
        return final
    def swap(source):
        shutil.copyfile(source,D.with_suffix(".next"))
        D.with_suffix(".next").chmod(0o755)
        D.with_suffix(".next").replace(D)
    try:
        with ExitStack() as stack:
            t=route_guest.add_vpn(ip)
            stack.callback(t.wait,timeout=4)
            stack.callback(t.terminate)
            wait(lambda:Path("/tmp/vpn-echo-up").exists())
            start("ip","netns","exec","vpn",PY,"-IB","/dot_guest.py","witness")
            wait(lambda:Path("/run/witness").is_file())
            for addr in ["1.1.1.1","1.0.0.1",*FILTERED,SITE]:
                ip("-n","vpn","addr","add",addr+"/32","dev","lo")
                ip("route","add",addr+"/32","via","203.0.113.1","dev","labVpn")
            for addr in (*FILTERED,SITE):ip("-n","lab","addr","add",addr+"/32","dev","lo")
            stub_service=start("dnsmasq","--keep-in-foreground","--no-hosts","--no-resolv","--conf-file=/dev/null","--bind-interfaces",
                  "--user=root","--group=root","--listen-address="+STUB,"--pid-file=/run/mock.pid","--address=/#/203.0.113.53")
            start("ip","netns","exec","lab",PY,"-IB","/dot_guest.py","server")
            wait(lambda:Path("/run/tls-ready").exists() and Path("/run/mock.pid").exists())
            cold=Path("/cold-boot").exists()
            if not cold:probe("plain",N)
            probe("via",V)
            probe("via",N,"--dns=system")
            for ns in ("lab","vpn"):
                sp.run(["ip","netns","exec",ns,"nft-real","-f","-"],input="""table inet tally {
 chain watch {
 type filter hook prerouting priority raw; policy accept;
 meta l4proto { udp, tcp } th dport 53 counter comment "plain"
 tcp dport 853 counter comment "tls"
 tcp dport 443 counter comment "web"
 tcp dport 6969 counter comment "tracker"
 }
}
""",text=True,check=True)
            if cold:
                if Path("/cold-adapter").is_file():
                    assert "NOVPN_DNS_TLS=0" in CONF.read_text()
                    assert "NOVPN_ADAPTER_DNS_TLS=1" in CONF.read_text()
                    assert "labWan" in run("nft-real","list","table","inet","novpn_dns")
                    assert "adapter_fence" in run("nft-real","list","table","inet","novpn_dot")
                    print("PASS saved adapter-wide switch active from boot",flush=True)
                else:
                    assert "NOVPN_DNS_TLS=1" in CONF.read_text()
                assert "nameserver 127.0.0.57" in Path("/run/novpn/resolv-direct").read_text()
                assert Path("/run/novpn/dns.conf").read_text().startswith("# novpn-dot-v1 labWan ")
                assert "table inet novpn_dot" in run("nft-real","list","tables")
                assert run("systemctl","is-active","novpn-dns.service")=="active"
                print("PASS pre-enabled cold boot without any configuration actions",flush=True)
                standby=idle("before")
            else:
                print("CHECK opt-in",flush=True)
                stale_consent("--expect-dot")
                settings("1")
            stale_consent("--expect-plain")
            # Production roots have never seen this throwaway CA. A positive
            # result would mean the shipped resolver did not validate trust.
            probe("tls-rejected",N)
            probe("strict-failure",N,"--torrent")
            quiet("production rejected synthetic CA")
            assert not Path("/run/answers").exists()
            print("PASS no DNS fallback with untrusted certificate in production",flush=True)
            if cold:
                _,active=snapshot()
                assert set(active)==set(standby) and sum(active.values())>sum(standby.values())
                print("PASS CPU counter positive control",sum(active.values())-sum(standby.values()),flush=True)
                idle("after")
                print("PASS cold startup and release idle",flush=True)
            shutil.copyfile(D,"/original-diagnose")
            swap("/test-diagnose")
            stopmode("ok")
            ctl("restart","novpn-dns.service")
            probe("direct",N)
            probe("strict",N,"--torrent")
            replies=Path("/run/answers").read_text().splitlines()
            assert replies.count("invalid-answer")==4 and "private-leak" not in replies
            assert not set(FILTERED).intersection(replies)
            print("PASS direct and strict UDP/TCP refused unknown QTYPE, no invalid-answer replay or filtered fallback",flush=True)
            if file_rules:
                migrate()
                import runpy
                runpy.run_path("/bind_guest.py")["verify"](user, ip, run)
                route_guest.cache_path_mtu(ip, wait)
                assert "strict\t/usr/bin/qbittorrent" in run(*user(N, "--apps", "verify")).splitlines()
                before = counts("lab")
                unwrapped("file-direct")
                unwrapped("file-strict")
                print(unwrapped("trackers"),flush=True)
                after = counts("lab")
                assert after["tls"]>before["tls"] and after["tracker"]>=before["tracker"]+2
                quiet("unwrapped qBittorrent / libtorrent")
                print("PASS unwrapped DNS over TLS and both trackers with no NoVPN launcher",flush=True)
            else:
                print(probe("trackers",N,"--torrent"),flush=True)
            assert Path("/run/answers").read_text().count("tracker-tls")>=2
            assert counts("lab")["tracker"]>=2
            print("PASS encrypted qBittorrent and libtorrent lookups, both trackers acknowledged",flush=True)
            quiet("real TLS service and standard resolver")
            # A more specific VPN /32 overrides the marked floor. Reject
            # the HTTPS probe before sending a single web packet there.
            blocked=json.loads(run(*user(N,"--diagnose","direct","host","example.com","--expect-dot")))
            assert blocked.get("privacy")=={"dns":"dot-replied","https":False,"sni":"unknown"},blocked
            assert not counts("lab")["web"] and not any(counts("vpn").values())
            print("PASS HTTPS probe declined on a VPN host route",flush=True)
            ip("route","del",SITE+"/32","via","203.0.113.1","dev","labVpn")
            ip("route","add","0.0.0.0/1","via","203.0.113.1","dev","labVpn")
            for mark,device in (("0x2024","labWan"),("0","labVpn")):
                assert json.loads(run("ip","-j","-4","route","get",SITE,"mark",mark))[0]["dev"]==device
            for mode in ("direct","strict"):
                flags=("--expect-dot",) if mode=="direct" else ()
                report=json.loads(run(*user(N,"--diagnose",mode,"host","example.com",*flags)))
                print("PRIVACY",mode,report.get("privacy"),flush=True)
                assert report.get("privacy")=={"dns":"dot-replied","https":True,"sni":"visible"},report
            assert counts("lab")["web"]>0
            assert Path("/run/answers").read_text().splitlines().count("https")==2
            print("PASS verified TLS answers and HTTPS, TCP and UDP and local name rejection",flush=True)
            compare_site()
            # A burst of short diagnostics used to leave the meter socket
            # failed, even though the next connection test could still run.
            ctl("is-active","--quiet","novpn-traffic@1000.socket")
            wait(lambda:"inet novpn_meter_1000" not in run("nft-real","list","tables"))
            wait(lambda:run("systemctl","show","-p","ActiveState","--value","novpn-traffic@1000.service")=="inactive")
            assert run("systemctl","show","-p","Result","--value","novpn-traffic@1000.service")=="success"
            print("PASS rapid diagnostic checks keep the traffic socket ready and release counters",flush=True)
            adapter_test()
            probe("via",V)
            probe("via",N,"--dns=system")
            probe("child",N)
            probe("identity","/usr/bin/env","NOVPN_CHROMIUM_APP_ID=org.chromium.Chromium",N)
            print("PASS Chromium child PID agrees with the launch scope after isolation",flush=True)
            stub=Path("/etc/resolv.conf")
            real=stub.readlink()
            payload=stub.read_bytes()
            stub.unlink()
            try:
                stub.write_bytes(payload)
                probe("child",N)
                assert stub.read_bytes()==payload
                print("PASS private resolver with both a regular file and a systemd symlink",flush=True)
            finally:
                stub.unlink(missing_ok=True)
                stub.symlink_to(real)
            print("PASS strict DNS and explicit ViaVPN, system DNS independently reachable",flush=True)
            stopmode("secondary")
            ctl("restart","novpn-dns.service")
            probe("udp",N)
            assert "1.0.0.1" in Path("/run/answers").read_text()
            stopmode("fourth")
            old = Path("/run/answers").read_text().splitlines()
            probe("strict-backup",N,"--torrent")
            probe("via",V)
            assert Path("/run/answers").read_text().splitlines()[len(old):] == [FILTERED[1]]*4
            if file_rules:
                old = Path("/run/answers").read_text().splitlines()
                unwrapped("file-strict")
                records=Path("/run/answers").read_text().splitlines()[len(old):]
                assert len(records)>=3 and set(records)=={FILTERED[1]},records
                print("PASS unwrapped fourth resolver only",flush=True)
            quiet("fourth-only strict TLS")
            print("PASS strict UDP and TCP on fourth TLS resolver, independent ViaVPN", flush=True)
            stopmode("wrong")
            probe("tls-rejected",N)
            stopmode("drop")
            probe("tls-rejected",N)
            probe("strict-failure",N,"--torrent")
            if file_rules:
                unwrapped("file-failed")
            quiet("wrong identity and disconnected upstream")
            stopmode("ok")
            run("nft-real","delete","table","inet","novpn_dot")
            wait(lambda:"table inet novpn_dot" in run("nft-real","list","tables"))
            probe("udp",N)
            print("PASS network event repaired missing protection without an apply request",flush=True)
            ctl("stop","novpn-network.service")
            ctl("stop","novpn-dns.service")
            probe("closed",N)
            probe("strict-failure",N,"--torrent")
            if file_rules:
                unwrapped("file-failed")
                quiet("unwrapped with DNS service stopped")
                print("PASS unwrapped fail-closed on TLS and daemon failures",flush=True)
                run(CORE,"apps","disarm","1000")
            ctl("start","novpn-dns.service")
            probe("udp",N)
            # Stop the already queued repair too, before simulating a
            # sustained missing redirect. Check both ends of this interval.
            ctl("stop","novpn-maintain.service")
            run("nft-real","delete","table","ip","novpn_dns")
            assert "table ip novpn_dns" not in run("nft-real","list","tables")
            probe("closed",N)
            lost=json.loads(run(*user(N,"--diagnose","direct","host","example.com")))
            assert "table ip novpn_dns" not in run("nft-real","list","tables")
            assert lost.get("privacy")=={"dns":"dot-failed","https":False,"sni":"unknown"},lost
            print("PASS no positive diagnosis when the DNS redirect is missing",flush=True)
            run(CORE,"network","configure","--auto","1","--iface","","--domains","")
            assert "NOVPN_DNS_TLS=1\n" in CONF.read_text()
            probe("udp",N)
            quiet("reload")
            print("PASS protected reload after DNS loss, missing redirect and old settings client",flush=True)
            marker=Path("/run/novpn/mark-1000")
            stale_marker=marker.read_bytes()
            retaining=start(*user(N,PY,"-IB","/dot_guest.py","client","survivor"))
            wait(lambda:Path("/tmp/retained").is_file())
            ctl("stop","novpn-mark@1000.service")
            Path("/run/mark-removed").touch()
            assert retaining.wait(timeout=10)==0
            print("PASS active process cannot fall through to the system stub after mark shutdown",flush=True)
            marker.write_bytes(stale_marker)
            denied=sp.run(user(N,PY,"-IB","-c","open('/tmp/incorrect-start','w').close()"),timeout=15,text=True,capture_output=True)
            assert denied.returncode and not Path("/tmp/incorrect-start").exists(),denied
            assert "mark unavailable" in denied.stderr or "метк" in denied.stderr,denied
            print("PASS no start with stale readiness and missing socket marks",flush=True)
            marker.unlink(missing_ok=True)
            ctl("start","novpn-mark@1000.service")
            probe("udp",N)
            # A late FIN makes Linux reply without a live socket or a mark.
            # Keep the ordinary path to the same resolver open via labVpn.
            stopmode("defer-fin")
            with socket.socket() as test:
                test.settimeout(3)
                test.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,0x2024)
                test.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"labWan\x00")
                test.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
                test.connect((FILTERED[1],853))
                wait(lambda:Path("/run/dot-accepted").is_file())
                ip("link","set","labWan","down")
            probe("closed",N)
            quiet("physical device disconnected")
            ip("link","set","labWan","up")
            wait(lambda:Path("/sys/class/net/labWan/operstate").read_text().strip()=="up")
            ip("route","replace","default","via","192.0.2.1","dev","labWan","metric","900")
            run(CORE,"network","force")
            print("RECOVERY",run("ip","-4","route","show","table","100"),run("ip","route","get","1.1.1.1","oif","labWan","mark","0x2024"),flush=True)
            assert "dev labVpn" in run("ip","route","get",FILTERED[1])
            before=blocked_resets()
            stopmode("ok")
            wait(lambda:blocked_resets()>before,5)
            quiet("late DNS TCP reset")
            print("PASS late reset for direct DNS did not follow the VPN default",flush=True)
            probe("udp",N)
            quiet("physical device restored")
            for _ in range(int(Path("/restart-tests").read_text()) if Path("/restart-tests").exists() else 0):
                time.sleep(2.2)
                probe("direct",N)
                ctl("restart","novpn-dns.service")
                probe("udp",N)
                quiet("worker restart")
            swap("/original-diagnose")
            settings("0")
            if cold:stale_consent("--expect-dot")
            print("COUNTERS off",counts("lab"),counts("vpn"),flush=True)
            assert "table inet novpn_dot" not in run("nft-real","list","tables")
            probe("plain",N)
            print("PASS DNS toggle, legacy DNS restored only after explicit disable",flush=True)
            print("COUNTERS after plain",counts("lab"),counts("vpn"),flush=True)
            restricted=json.loads(run(*user(N,"--diagnose","direct","host","example.com","--expect-plain")))
            assert restricted["privacy"]=={"dns":"plain-failed","https":False,"sni":"unknown"},restricted
            print("PASS unavailable DNS path and nonpublic answer never reported as a successful connection",flush=True)
            print("COUNTERS negative",counts("lab"),counts("vpn"),flush=True)
            for dest in ("1.1.1.1","1.0.0.1"):
                ip("route","del",dest+"/32","via","203.0.113.1","dev","labVpn")
            Path("/run/positive-dns").touch()
            result=json.loads(run(*user(N,"--diagnose","direct","host","example.com","--expect-plain")))
            assert result["privacy"]["dns"]=="plain-replied",result
            print("COUNTERS positive",counts("lab"),counts("vpn"),flush=True)
            assert counts("lab")["plain"]>0 and not any(counts("vpn").values())
            assert not Path("/run/witness").read_text()
            print("PASS no delayed DoT packets through VPN after disabling",flush=True)
            print("PASS plain DNS diagnostic and positive cleartext control",flush=True)
            probe("positive",V)
            assert all(counts("vpn").values())
            wait(lambda:"203.0.113.2 203.0.113.1 0x2 payload 0" in Path("/run/witness").read_text())
            print("PASS positive VPN witness on all four ports",counts("vpn"),flush=True)
            # End with a positive control on a different interface and
            # the real packaged service. A distinct reply must survive.
            start("ip","netns","exec","vpn","dnsmasq","--keep-in-foreground","--no-hosts",
                  "--no-resolv","--conf-file=/dev/null","--bind-interfaces","--user=root","--group=root",
                  "--listen-address=203.0.113.1","--pid-file=/run/mock-vpn.pid","--address=/#/203.0.113.53")
            wait(lambda:Path("/run/mock-vpn.pid").exists())
            plain=counts("lab")["plain"]
            run(CORE,"network","configure","--auto","1","--iface","","--domains","",
                "--dns-tls","0","--adapter-dns-tls","1")
            assert "NOVPN_ADAPTER_DNS_TLS=1\n" in CONF.read_text()
            for prefix in [(), (V,)]:
                prev=counts("vpn")
                probe("tunnel-dns",*prefix)
                now=counts("vpn")
                assert now["plain"]>=prev["plain"]+2 and now["tls"]==prev["tls"],(prev,now)
                assert counts("lab")["plain"]==plain
            print("PASS unmarked and ViaVPN UDP/TCP DNS through the separate VPN interface unchanged",flush=True)
            if cold or Path("/with-resolved").exists():
                idle("release-adapter")
            if Path("/with-resolved").exists():
                system_resolver()
            run(CORE,"network","configure","--auto","1","--iface","","--domains","",
                "--dns-tls","0","--adapter-dns-tls","0")
            assert "table inet novpn_dns" not in run("nft-real","list","tables")
            assert "table inet novpn_dot" not in run("nft-real","list","tables")
            print("PASS single setting restored cleanly",flush=True)
    finally:
        if Path("/run/witness").is_file():print("VPN 853",Path("/run/witness").read_text()[:750],flush=True)
        if Path("/run/dns.log").is_file():print("SERVICE",Path("/run/dns.log").read_text()[-950:],flush=True)
        ctl("stop","novpn-network.service","novpn-maintain.service")

if __name__=="__main__":
    if sys.argv[1:]==["server"]:server()
    elif sys.argv[1:]==["witness"]:witness()
    else:client(sys.argv[2])
