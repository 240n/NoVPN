"""Only run inside isolated_dot.py's offline systemd guest.
The clients use a virtual cable to a private second namespace. A second
TLS responder there distinguishes actual tunnel egress from the uplink.
"""
from pathlib import Path
from contextlib import ExitStack
import os,subprocess as sp,socket,time,json,fcntl,struct
if not (__debug__ and Path("/novpn-lab").is_file() and Path("/happ-case").is_file()
        and "novpn.lab=1" in Path("/proc/cmdline").read_text().split()):
    raise SystemExit("Guest only")
mode=Path("/happ-case").read_text().removesuffix("-cpu")
custom=mode in ("redirect-custom","redirect-late")
if custom:mode="redirect"
if mode=="handoff":mode="sing"
assert mode in ("sing","redirect","awg","awg-kernel")
DEV="blue89"  # No hints in the link name.
REMOTE="172.31.5.1"
REG=Path("/run/novpn/dns-tunnels")
def run(*a,timeout=12):
    return sp.check_output(a,timeout=timeout,text=True).strip()
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=4)
        except sp.TimeoutExpired:p.kill();p.wait(timeout=2)
def launch(stack,*args):
    p=sp.Popen(args,stdin=sp.DEVNULL)
    stack.callback(stop,p)
    return p
def sing(stack,ip,wait):
    # Separate peer in the encrypted exit namespace. Using a real hop
    # distinguishes client-routed data even when local NAT rewrites a source.
    peer=dict(log=dict(level="warn",timestamp=False),
              inbounds=[dict(type="socks",tag="to-lab",listen=REMOTE,listen_port=12080)],
              outbounds=[dict(type="direct",tag="to-echo",inet4_bind_address=REMOTE)])
    Path('/run/peer.json').write_text(json.dumps(peer))
    remote=launch(stack,'ip','netns','exec','vpn','/sing-box','run','-c','/run/peer.json')
    wait(lambda:remote.poll()!=None or '172.31.5.1:12080' in run('ip','netns','exec','vpn','ss','-lnt'),4)
    assert remote.poll() is None
    cfg=dict(log=dict(level="warn",timestamp=False),
             inbounds=[dict(type="tun",tag="in",interface_name=DEV,address=["172.30.0.1/30"],
                            mtu=1400,stack="system",auto_route=True,auto_redirect=mode=='redirect')],
             outbounds=[dict(type="socks",tag="guest-test",server=REMOTE,server_port=12080,version="5",bind_interface="labWan")],
             route=dict(final="guest-test",auto_detect_interface=True))
    if custom:
        # Keep the client's own bypass mark different from NoVPN's.
        cfg["inbounds"][0]["auto_redirect_output_mark"]=0x3444
    Path('/run/scenario.json').write_text(json.dumps(cfg))
    p=launch(stack,'/sing-box','run','-c','/run/scenario.json')
    wait(lambda:p.poll()!=None or Path('/sys/class/net/'+DEV).exists(),6)
    time.sleep(.6)
    assert p.poll() is None,p.returncode
    print('TEST sing-box',mode,run('/sing-box','version').splitlines()[0],flush=True)
    if mode=='redirect':
        assert 'sing-box' in run('nft-real','list','tables')
        if custom:
            assert '0x00003444' in run('nft-real','list','table','inet','sing-box')
            print("PASS independent client mark",flush=True)
    return p

def awg(stack,ip,wait):
    # Local, throwaway lab peers only. Keys stay inside the RAM-only VM.
    # No settings exported from any VPN client, no external addresses.
    import base64
    def new():
        private=sp.check_output(['wg','genkey'])
        public=sp.check_output(['wg','pubkey'],input=private)
        return tuple(base64.b64decode(b).hex() for b in (private,public))
    def path(dev):
        return next((d/(dev+'.sock') for d in [Path('/run/amneziawg'),Path('/run/wireguard')] if (d/(dev+'.sock')).is_socket()),None)
    def setup(dev,priv,peer,port,host,dst):
        request=f"set=1\nprivate_key={priv}\nlisten_port={port}\npublic_key={peer}\nendpoint={host}\nallowed_ip={dst}\n\n".encode('ascii')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as ctl:
            ctl.settimeout(3)
            ctl.connect(str(path(dev)))
            ctl.sendall(request)
            assert ctl.recv(512).startswith(b'errno=0\n'), 'guest peer setup failed'
    p=launch(stack,'/amneziawg-go','-f',DEV)
    q=launch(stack,'ip','netns','exec','vpn','/amneziawg-go','-f','awgServer')
    wait(lambda:p.poll()!=None or q.poll()!=None or (path(DEV) and path("awgServer")),5)
    assert p.poll() is None and q.poll() is None
    local,local_pub=new()
    remote,remote_pub=new()
    setup("awgServer",remote,local_pub,48552,"192.0.2.2:48551","10.59.0.2/32")
    setup(DEV,local,remote_pub,48551,"172.31.5.1:48552","0.0.0.0/0")
    ip("-n","vpn","addr","add","10.59.0.1/24","dev","awgServer")
    ip("-n","vpn","link","set","awgServer","mtu","1380","up")
    ip("addr","add","10.59.0.2/24","dev",DEV)
    ip("link","set",DEV,"mtu","1380","up")
    for route in ["0.0.0.0/1","128.0.0.0/1"]:
        ip("route","add",route,"dev",DEV)
    time.sleep(.35)
    return p

def kernel(stack,ip,wait):
    # The host never loads this driver. The isolated guest booted with it.
    assert Path("/sys/module/amneziawg").is_dir()
    def pair():
        secret=sp.check_output(["/awg","genkey"])
        pub=sp.check_output(["/awg","pubkey"],input=secret)
        return secret.decode().strip(),pub.decode().strip()
    local,local_pub=pair()
    remote,remote_pub=pair()
    def configure(prefix,dev,key,port,peer,addr,allowed):
        run(*prefix,"ip","link","add","dev",dev,"type","amneziawg")
        # Only the public endpoint addresses are fixed. Keys exist in RAM only.
        cfg=(f"[Interface]\nPrivateKey = {key}\nListenPort = {port}\n"
             f"[Peer]\nPublicKey = {peer}\nEndpoint = {addr}\nAllowedIPs = {allowed}\n")
        p=sp.run([*prefix,"/awg","setconf",dev,"/dev/stdin"],text=True,input=cfg,
                 stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=4)
        assert p.returncode==0,"kernel peer configuration failed"
        stack.callback(run,*prefix,"ip","link","delete",dev)
    configure(("ip","netns","exec","vpn"),"awgServer",remote,48552,local_pub,"192.0.2.2:48551","10.59.0.2/32")
    configure((),DEV,local,48551,remote_pub,"172.31.5.1:48552","0.0.0.0/0")
    ip("-n","vpn","addr","add","10.59.0.1/24","dev","awgServer")
    ip("-n","vpn","link","set","awgServer","mtu","1380","up")
    ip("addr","add","10.59.0.2/24","dev",DEV)
    ip("link","set",DEV,"mtu","1380","up")
    for route in ["0.0.0.0/1","128.0.0.0/1"]:
        ip("route","add",route,"dev",DEV)
    assert "amneziawg" in run("ip","-d","link","show",DEV)
    return None

def reconcile_cost(g):
    # Directly sample a complete network sync, including forked helpers,
    # separate from the idle service and the actual DNS request benchmark.
    # No new systemd timer. Sleeping guest processes increase /proc size.
    def measure():
        start=time.monotonic_ns()
        process=sp.Popen([g.CORE,"network","sync"],stdout=sp.DEVNULL)
        _,status,usage=os.wait4(process.pid,0)
        process.returncode=os.waitstatus_to_exitcode(status)
        assert not process.returncode
        return [round((usage.ru_utime+usage.ru_stime)*1000000),round((time.monotonic_ns()-start)/1000)]
    with ExitStack() as stack:
        for extra in (0,128):
            for _ in range(extra):
                launch(stack,"sleep","30")
            measure()
            count=sum(p.name.isdigit() for p in Path("/proc").iterdir())
            durations=[measure() for _ in range(7)]
            print("RECONCILE",json.dumps(dict(extra=extra,pids=count,samples=durations)),flush=True)

def verify(g,ip,wait,swap,restart):
    global mode
    assert g.DEV==DEV and os.geteuid()==0
    ip("link","add","transit0","type","veth","peer","name","transit1")
    ip("link","set","transit1","netns","vpn")
    # Reach the encrypted peer through the actual simulated WAN. This
    # also exercises the shared 0x2024 outbound mark used by auto_redirect.
    ip("link","set","transit0","netns","lab")
    ip("-n","lab","addr","add","172.31.5.2/30","dev","transit0")
    ip("-n","lab","link","set","transit0","up")
    run("ip","netns","exec","lab","/usr/bin/python3","-IBc",
        "from pathlib import Path; Path('/proc/sys/net/ipv4/ip_forward').write_text('1')")
    ip("-n","vpn","addr","add",REMOTE+"/30","dev","transit1")
    ip("-n","vpn","link","set","transit1","up")
    ip("-n","vpn","route","add","default","via","172.31.5.2")
    ip("route","add","172.31.5.0/30","via","192.0.2.1","dev","labWan")
    def start(stack):
        p={"awg":awg,"awg-kernel":kernel}.get(mode,sing)(stack,ip,wait)
        ix=Path("/sys/class/net/"+DEV+"/ifindex").read_text().strip()
        tag={"awg":"awg-go","awg-kernel":"amneziawg"}.get(mode,"sing-box")
        kind="amneziawg" if mode=="awg-kernel" else "tun"
        wait(lambda:REG.exists() and f"{ix} {DEV} {kind} 1 {tag}" in REG.read_text(),6)
        for family,name in [("ip","dns_encrypted"),("inet","dns_watched")]:
            wait(lambda:DEV in run("nft-real","list","set",family,"novpn_dns",name),4)
        assert run(str(g.D),"--dns-tunnel-status")==tag
        print("PASS automatic detection",mode,ix,tag,flush=True)
        return p
    def normal():
        wait(g.healthy,6)
        for tcp in (False,True):
            with g.opened(tcp) as s:
                for name,expected in [("vk.ru",g.DIRECT),("www.vk.com",g.DIRECT),("notvk.com",g.TUNNEL),("vk.ru.example.net",g.TUNNEL)]:
                    answer=g.send(s,name)
                    assert answer==expected,(tcp,name,answer)
                assert g.send(s,"www.vk.ru",28)=="2001:4860::1"
                assert g.send(s,"example.com",28)=="2001:4860::2"
            forced=g.ask("forced.example",tcp=tcp,mark=g.MARK)
            assert forced==g.DIRECT,(tcp,forced,"forced.example" in g.seen("lab"),"forced.example" in g.seen("vpn"))
            assert g.ask("normal.example",tcp=tcp,target="192.0.2.1")==g.TUNNEL
        assert "forced.example" in g.seen("lab") and "forced.example" not in g.seen("vpn")
        assert "vk.ru" in g.seen("lab") and "vk.ru" not in g.seen("vpn")
        assert "normal.example" in g.seen("vpn") and "normal.example" not in g.seen("lab")
        print("PASS mixed names, UDP, TCP, A, AAAA and explicit direct",g.no_plain(),flush=True)
    def reused_ports():
        # Alternate two policies on the identical UDP tuple in both orders.
        # With auto_redirect the VPN's output mark may equal NoVPN's mark.
        port=25400
        for target in (g.H1,"192.0.2.1"):
            for src in ("0.0.0.0","192.0.2.2"):
                for first in (False,True):
                    for _ in range(3):
                        for seq in range(4):
                            direct=first ^ bool(seq%2)
                            name=f"flip-{port}-{seq}.example"
                            with socket.socket(type=socket.SOCK_DGRAM) as sock:
                                if direct:
                                    sock.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,g.MARK)
                                sock.settimeout(3)
                                sock.bind((src,port))
                                sock.connect((target,53))
                                answer=g.send(sock,name)
                            assert answer==(g.DIRECT if direct else g.TUNNEL),(name,src,target,answer)
                            assert name in g.seen("lab" if direct else "vpn"),name
                            assert name not in g.seen("vpn" if direct else "lab"),name
                        port+=1
        assert port==25424
        print("PASS 96 DNS queries reusing 24 UDP ports, both directions",g.no_plain(),flush=True)
    def denied(name,limit=6):
        for tcp in (False,True):
            g.closed(name,tcp=tcp,limit=limit)
            assert g.ask("vk.ru",tcp=tcp)==g.DIRECT
            assert g.ask("marked.example",tcp=tcp,mark=g.MARK)==g.DIRECT
        assert all(name not in g.seen(ns) for ns in ("lab","vpn")),name
        print("PASS withheld",name,g.no_plain(),flush=True)
    def offline():
        wait(lambda:not Path("/sys/class/net/"+DEV).exists())
        wait(lambda:DEV not in REG.read_text())
        for tcp in (False,True):
            assert g.ask("offline.example",tcp=tcp)==g.DIRECT
        assert "offline.example" not in g.seen("vpn")
        assert run(str(g.D),"--dns-tunnel-status")=="offline"
        print("PASS offline direct encrypted",g.no_plain(),flush=True)
    if g.CASE=="handoff":
        for mode in ("sing","awg-kernel","awg","redirect"):
            with ExitStack() as stack:
                start(stack)
                if mode=="sing":
                    g.closed("vk.ru")
                    g.closed("example.com")
                    assert not g.seen("lab") and not g.seen("vpn")
                    counts=g.no_plain()
                    assert min(counts["direct"],counts["vpn"])>0
                    print("PASS release rejected untrusted CA on both routes",counts,flush=True)
                    swap("/test-diagnose")
                    restart("ok")
                    pid=run("systemctl","show",g.DNS,"-p","MainPID","--value")
                normal()
                if mode in ("sing","redirect"):
                    # Real second driver. The first request arrives before
                    # the debounced root service has had a chance to run.
                    ip("link","add","dev","red44","type","amneziawg")
                    ip("link","set","red44","up")
                    denied("immediate-"+mode+".example")
                    wait(lambda:"red44 amneziawg 1" in REG.read_text(),5)
                    assert run(str(g.D),"--dns-tunnel-status")=="unknown"
                    denied("competing-"+mode+".example")
                    ip("link","delete","red44")
                    wait(g.healthy,6)
                if mode=="awg-kernel":
                    ip("link","set",DEV,"down")
                    wait(lambda:run(str(g.D),"--dns-tunnel-status")=="offline",4)
                    assert g.ask("down.example")==g.DIRECT
                    ip("link","set",DEV,"up")
                    for route in ["0.0.0.0/1","128.0.0.0/1"]:
                        ip("route","replace",route,"dev",DEV)
                    wait(g.healthy,6)
                    print("PASS kernel AWG administrative down/up",flush=True)
                assert pid==run("systemctl","show",g.DNS,"-p","MainPID","--value")
            offline()
        print("PASS sequential sing-box, kernel AWG, Go AWG and auto_redirect with the same name and DNS PID",flush=True)
        return
    try:
        with ExitStack() as stack:
            p=start(stack)
            g.closed("vk.ru")
            g.closed("example.com")
            assert all(not Path("/run/seen-"+ns).exists() for ns in ("lab","vpn"))
            t0=g.no_plain()
            assert t0["direct"]>0 and t0["vpn"]>0,t0
            print("PASS release rejected untrusted CA on both routes",t0,flush=True)
            if g.CASE.endswith("-cpu"):
                time.sleep(2.5)
                reconcile_cost(g)
                time.sleep(1)
                g.sample("production-idle",seconds=15)
            swap("/test-diagnose")
            restart("ok")
            normal()
            if g.CASE.endswith("-cpu"):
                Path("/run/benchmark").touch()
                time.sleep(2.5)
                g.sample("split-online",seconds=15)
                for i in range(1,4):g.sample("split-online",count=120,rate=20,round_id=i)
                for i in range(1,4):g.sample("split-online",count=1200,round_id=i)
                return
            if mode in ("redirect","sing"):
                reused_ports()
            pid=run("systemctl","show",g.DNS,"-p","MainPID","--value")
            # Unknown or competing live TUN. Never select by name, or by order.
            for link in ("awg999","happ-xray"):
                with open("/dev/net/tun","r+b",buffering=0) as tun:
                    fcntl.ioctl(tun.fileno(),0x400454ca,struct.pack("16sH22x",link.encode(),0x1001))
                    ip("link","set",link,"up")
                    if link!="happ-xray":
                        wait(lambda:link+" tun 1 unknown" in REG.read_text(),5)
                    assert run(str(g.D),"--dns-tunnel-status")=="unknown"
                    denied("blocked-"+link+".example")
                wait(g.healthy,6)
            # Removing trust must revoke open sessions. A forged name may
            # never be routed while metadata is missing or malformed.
            time.sleep(.8)
            saved=REG.read_text()
            # A dropped UDP probe can outlast the automatic repair. Hold the
            # guest's network sync lock so TCP sees the same invalid state.
            # The watcher and resolver stay live. Release before testing repair.
            for case in ("bad-registry", "no-registry", "unsafe-registry", "replaced-registry"):
                with REG.with_name("network.lock").open("a") as lock:
                    fcntl.flock(lock,fcntl.LOCK_EX)
                    if case=="replaced-registry":
                        bad=REG.with_suffix(".corrupt")
                        bad.write_text("invalid\n")
                        bad.replace(REG)
                    if case=="bad-registry":REG.write_text("bad record\n")
                    if case=="no-registry":REG.unlink()
                    if case=="unsafe-registry":REG.chmod(0o666)
                    assert run(str(g.D),"--dns-tunnel-status")=="unknown"
                    denied(case+".example",limit=1)
                    assert run(str(g.D),"--dns-tunnel-status")=="unknown"
                wait(lambda: REG.is_file() and REG.read_text()==saved
                     and REG.stat().st_mode & 0o777==0o644,5)
                wait(g.healthy,6)
                assert g.ask("after-"+case+".example",tcp=True)==g.TUNNEL
                assert case+".example" not in g.seen("lab")+g.seen("vpn")
            print("PASS automatic registry repair after damage, deletion and mode change",flush=True)
            # Change addresses to force fresh TLS witnesses without a DNS restart.
            for fault in ("wrong-vpn","drop-vpn","same"):
                g.set_mode(fault)
                ip("addr","add","198.18.11.1/32","dev",DEV)
                denied("blocked-"+fault+".example")
                g.set_mode("ok")
                ip("addr","delete","198.18.11.1/32","dev",DEV)
                wait(g.healthy,6)
            assert pid==run("systemctl","show",g.DNS,"-p","MainPID","--value")
            assert p is None or p.poll() is None
            if custom:
                # The persistent fence must remember the same tunnel sockets
                # even if the resolver has to replace its own redirect table.
                def tracked():
                    view=json.loads(run("nft-real","-j","list","set","inet","novpn_dot","dot_paths"))
                    elems=next(r["set"] for r in view["nftables"] if "set" in r)["elem"]
                    def key(e):
                        value=e.get("elem",e)
                        return json.dumps(value.get("val",value),sort_keys=True)
                    return {key(e) for e in elems}
                prior_paths=tracked()
                assert prior_paths
                # The packet-mark rule can be lost separately. A DNS
                # question from a marked socket must never reach the VPN.
                run("nft-real","flush","chain","inet","novpn_dns","direct_intent")
                try:answer=g.ask("damaged-intent.example",mark=g.MARK,limit=1)
                except (OSError, EOFError):answer=None
                assert answer in (None,"rcode2",g.DIRECT),answer
                assert "damaged-intent.example" not in g.seen("vpn")
                def repaired():
                    proc=sp.run(["nft-real","list","chain","inet","novpn_dns","direct_intent"],
                                text=True,capture_output=True)
                    return proc.returncode==0 and "update @dns_intent" in proc.stdout
                wait(repaired,10)
                wait(g.healthy,6)
                normal()
                assert prior_paths.issubset(tracked())
                print("PASS independent marked socket fence and repair",flush=True)
                for chain,needle in (("split_udp","ct zone set"),("split_reply","ct mark set")):
                    name=f"damaged-{chain.replace('_','-')}.example"
                    run("nft-real","flush","chain","inet","novpn_dns",chain)
                    try:answer=g.ask(name,mark=g.MARK,limit=1)
                    except (OSError, EOFError):answer=None
                    assert answer in (None,"rcode2",g.DIRECT),answer
                    assert name not in g.seen("vpn"),name
                    def restored():
                        proc=sp.run(["nft-real","list","chain","inet","novpn_dns",chain],
                                    text=True,capture_output=True)
                        return proc.returncode==0 and needle in proc.stdout
                    wait(restored,10)
                    wait(g.healthy,6)
                    normal()
                    print("PASS independent repair",chain,flush=True)
        offline()
        with ExitStack() as stack:
            p=start(stack)
            normal()
            if p is not None:
                p.kill()
                p.wait(timeout=4)
        offline()
        if not custom:
            assert pid==run("systemctl","show",g.DNS,"-p","MainPID","--value")
            print("PASS recover and reconnect without DNS restart",flush=True)
        else:
            print("PASS recovery including deliberate rule repair",flush=True)
    except BaseException:
        print("REGISTRY",REG.read_text() if REG.exists() else "missing",flush=True)
        for args in (["ip","route","get",g.H1,"oif",DEV],["nft-real","list","table","inet","sing-box"],["nft-real","list","chain","inet","novpn_dot","split_check"]):
            print(sp.run(args,capture_output=True,text=True).stdout[-2400:],flush=True)
        raise
