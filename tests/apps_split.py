"""Internal KVM checks. No external traffic or host changes."""
import json
import shutil
import subprocess as sp
from pathlib import Path
import apps_network as nw

if not Path("/novpn-lab").is_file() or "novpn.lab=1" not in Path("/proc/cmdline").read_text().split():
    raise SystemExit("Guest only.")
LIB=Path("/usr/local/lib/novpn")
JOY=str(LIB/"joy-boy")
PINS=Path("/sys/fs/bpf/novpn_apps_1000")
STEAM="/usr/bin/steam"
ROOT=Path("/home/test/.local/share/Steam")
PROFILE="on\tauto\nsteam\t/usr/bin/steam\nid-direct\t777\nid-vpn\t778\n"
APP="/usr/local/bin/novpn"
VIA="/usr/local/bin/viavpn"
PY="/usr/bin/python3"

def run(suite,user_command,ip,wait,service,apps,sample):
    if suite == "split-session":
        import apps_session_stats
        return apps_session_stats.run()
    def user(*cmd,ok=True,text=None):
        data=sp.run(user_command(*cmd),input=text,stdout=sp.PIPE,text=True,timeout=15)
        assert (data.returncode==0)==ok,(cmd,data.returncode,data.stdout)
        return data.stdout.strip()
    def sync(profile,ok=True):
        return user(APP,"--apps","steam-sync",text=profile,ok=ok)
    cli=str(LIB/"apps_split_client.py")
    def client(path,*args,prefix=(),ok=True):
        print("PROBE",path,*args,*prefix,flush=True)
        result=user(*prefix,path,"-I",cli,*args,ok=ok)
        if result:print(result,flush=True)
    user(PY,"-I","-c","from pathlib import Path; (Path.home()/'.local/share/Steam').mkdir(parents=True,exist_ok=True)")
    if suite != "split-native":
        shutil.copy(PY,STEAM)
    game=ROOT/"steamapps/common/A Game/game"
    game.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy(PY,game)
    (ROOT/"steamapps/appmanifest_779.acf").write_text('"appid" "779"\n"installdir" "A Game"\n')
    native=ROOT/"ubuntu12_32/steam"
    native.parent.mkdir(parents=True)
    shutil.copy(PY,native)
    script=ROOT/"steam.sh"
    script.write_text('#!/bin/sh\nexec /usr/bin/python3 "$@"\n')
    script.chmod(0o755)
    Path("/tmp/Steam Link").symlink_to(STEAM)
    other=Path("/tmp/other/steam")
    other.parent.mkdir(exist_ok=True)
    shutil.copy(PY,other)
    if suite == "split-native":
        shutil.copy("/usr/bin/steam-fixture32",native)
        user(PY,"-I","-c","from pathlib import Path; h=Path.home(); p=h/'.steam'; p.mkdir(exist_ok=True); (p/'steam').symlink_to(h/'.local/share/Steam')")
        (ROOT/"bootstrap.tar.xz").touch()
        script.write_text("""#!/bin/sh
set -eu
# Some versions of the real system script pass this marker even
# when the runtime logger has been disabled for this process.
if test "$1" = -srt-logger-opened; then shift; fi
case "$1" in
    -I)
        if test "$3" = record; then
            "$HOME/.local/share/Steam/ubuntu12_32/steam" "$(cat "$HOME/expect-menu")"
        fi
        exec /usr/bin/python3 "$@"
        ;;
    *) exec "$HOME/.local/share/Steam/ubuntu12_32/steam" "$@" ;;
esac
""")
        env=("/usr/bin/env","STEAM_RUNTIME_LOGGER=0")
        with nw.servers(ip,wait,split=True):
            apps("arm")
            try:
                service("start","novpn-apps@1000.socket")
                assert not Path("/run/novpn/tunnel-1000").exists()
                assert json.loads(user(JOY,"preference","0","on"))["preferences"]["enabled"]
                assert json.loads(user(JOY,"steam-state"))["state"]=="on"
                for cmd in [(STEAM,),("steam",),("/tmp/Steam Link",),("/usr/lib/steam/steam",),
                            ("/usr/lib/steam/bin_steam.sh",),(str(script),),(str(native),),(APP,STEAM)]:
                    assert "i386 client ok" in user(*env,*cmd,"client")
                assert "i386 via ok" in user(*env,VIA,STEAM,"via")
                client(PY,"menu",prefix=env)
                print("PASS system shell to i386 TCP and UDP from CLI, link, GIO and old prefix, explicit ViaVPN",flush=True)
                user(JOY,"preference","1","off")
                client(PY,"menu-off",prefix=env)
                user(APP,"--apps","direct",STEAM)
                assert "i386 direct ok" in user(*env,STEAM,"direct")
                print("PASS i386 default route and explicit ordinary rule after switch off",flush=True)
            finally:
                service("stop","novpn-apps@1000.service","novpn-apps@1000.socket")
                apps("disarm")
        return
    if suite == "split-downloads":
        import apps_downloads
        return apps_downloads.verify(user, user_command, ip, wait, service, apps, cli)
    if suite == "split-tun":
        import apps_tun
        return apps_tun.verify(user, client, ip, wait, service, apps, game, cli)
    from contextlib import contextmanager, nullcontext
    @contextmanager
    def content_servers():
        children=[]
        try:
            for ns,label in [("lab","wan"),("vpn","vpn")]:
                ip("-n",ns,"addr","add","151.8.8.8/32","dev","lo")
                children.append(sp.Popen(["ip","netns","exec",ns,PY,"-I",cli,"server",label]))
                wait(lambda:Path("/tmp/fixture-"+label).exists())
            yield children
        finally:
            for proc in children:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=4)

    if suite in ("split-first","split-empty"):
        blank=suite=="split-empty"
        if blank:
            Path("/etc/novpn-apps/1000.rules").write_text("")
        apps("arm")
        try:
            service("start","novpn-apps@1000.socket")
            assert not Path("/run/novpn/tunnel-1000").exists()
            if blank:
                assert not user(APP,"--apps","list")
                assert not (PINS/"nv_egress").exists()
            # First ever toggle, before any tunnel has been seen.
            assert json.loads(user(JOY,"preference","0","on"))["preferences"]["enabled"]
            state=lambda:json.loads(user(JOY,"steam-state"))["state"]
            assert state()=="waiting"
            with nw.servers(ip,wait,split=True), (content_servers() if blank else nullcontext()):
                wait(lambda:state()=="on",10)
                if blank:
                    assert (PINS/"nv_split").exists() and not (PINS/"nv_egress").exists()
                    assert not user(APP,"--apps","list")
                    client(STEAM,"content")
                    print("PASS first switch with an empty application policy and no strict hooks",flush=True)
                client(STEAM,"network","client")
                client(STEAM,"network","via",prefix=(VIA,))
                client(PY,"menu")
                user(JOY,"preference","1","off")
                assert state()=="off"
                client(PY,"menu-off")
                print("PASS first offline toggle, VPN discovery, ordinary menu, autostart and URL with split on and off",flush=True)
        finally:
            service("stop","novpn-apps@1000.service","novpn-apps@1000.socket")
            apps("disarm")
        return
    with nw.servers(ip,wait,split=True), content_servers() as children:
        if suite=="split-light":
            Path("/etc/novpn-apps/1000.rules").write_text("direct\t/usr/bin/test-direct\n")
        apps("measure" if suite in ("split-timing","split-tail") else "arm")
        try:
            service("start","novpn-apps@1000.socket")
            if suite=="split-pairs":
                import apps_pairs
                return apps_pairs.run(user_command,apps,service,game,script)
            if suite in ("split-bench","split-quick"):
                import apps_split_bench
                return apps_split_bench.run(user_command,user,apps,sync,suite.endswith("quick"),game,script,cli)

            if suite=="split":
                assert not Path("/run/novpn/tunnel-1000").exists()
            else:
                apps("prepare","labVpn")
                print("PASS prepared route and guards",flush=True)
            import apps_split_checks as checks
            if suite=="split-stress":
                return checks.stress(user_command,user,apps,sync)
            if suite in ("split-timing","split-tail"):
                return checks.timing(user_command,sync,sample,game,script,tail=suite=="split-tail")
            assert sync(PROFILE+"dir-auto\t"+str(game.parent)+"\n")=="on"
            assert Path("/run/novpn/tunnel-1000").read_text().strip()=="labVpn"
            print("PASS profile installed and trusted VPN selected",flush=True)
            assert sync("off\n")=="off"
            assert json.loads(user(JOY,"steam-state"))["available"]
            assert "direct\t/usr/bin/steam" in user(APP,"--apps","direct",STEAM)
            client(STEAM,"network","direct")
            def change(rev,*args,ok=True):
                value=user(JOY,"preference",str(rev),*args,ok=ok)
                if ok:
                    result=json.loads(value)["preferences"]
                    assert result["revision"]==str(rev+1),result
            change(0,"on")
            change(1,"777","direct")
            change(2,"778","vpn")
            assert json.loads(user(JOY,"steam-state"))["enabled"]
            assert "direct\t/usr/bin/steam" in user(APP,"--apps","list")
            print("PASS real Joy configuration and activation",flush=True)
            if suite == "split-discovery":
                def counts():
                    return json.loads(user(APP, "--apps", "steam-stats"))
                def display():
                    return json.loads(user(JOY, "plan"))["protection"]
                zero = [[0,0],[0,0],[0,0]]
                assert counts() == display() == zero
                def details(want):
                    data = json.loads(user(APP, "--apps", "steam-denials"))
                    assert data == {"counts":counts(), "reasons":want}, data
                    panel = json.loads(user(JOY, "plan"))
                    assert panel["protectionReasons"] == want,panel
                details({})
                user(APP, "--apps", "steam-stats", "1001", ok=False)
                user(APP, "--apps", "steam-denials", "1001", ok=False)
                client(STEAM,"discovery","cycles")
                expected = [[18,3528],[24,4704],[0,0]]
                seen = display()
                assert seen == expected, seen
                assert counts() == [[18,3528],*expected[:2]]
                print("PASS SSDP six cycles, 18 local drops, 24 VPN passes, zero other drops",flush=True)
                client(STEAM,"discovery","controls")
                client(STEAM,"discovery","child",str(game))
                client(STEAM,"discovery","via",prefix=(VIA,))
                mixed = display()
                assert mixed == [*expected[:2],[4,784]], mixed
                assert counts() == [[22,4312],*expected[:2]]
                print("PASS same port, different group, game, ViaVPN and non-SSDP guard",flush=True)
                client(STEAM,"discovery","size")
                sized = display()
                assert sized == [[19,3563],[25,5043],[4,784]], sized
                assert counts() == [[23,4347],*sized[:2]]
                client(STEAM,"content")
                assert display() == sized
                other = {"multicast":[3,588], "udp":[1,196]}
                details(other)
                client(STEAM,"discovery","causes")
                other.update(mdns=[1,196], llmnr=[1,196], lan_steam=[1,196])
                details(other)
                assert display() == [*sized[:2],[7,1372]]
                ip("-6","addr","add","2001:db8:40::2/64","dev","labVpn","nodad")
                ip("-6","addr","add","2001:db8:41::2/64","dev","labWan","nodad")
                service("start","novpn-maintain.service")
                details(other)
                client(STEAM,"discovery","ipv6")
                snap = json.loads(user(APP, "--apps", "steam-denials"))["reasons"]
                for key in ("ipv6_mdns","ipv6_lan_steam","ipv6_dns","ipv6_vpn"):
                    other[key] = [1,65]
                for key in ("ipv6_vpn_syn","ipv6_syn"):
                    assert snap.get(key,[0])[0] == 1 and snap[key][1] >= 60,snap
                    other[key] = snap[key]
                details(other)
                assert display()[2] == [13,sum(v[1] for v in other.values())]
                print("PASS IPv6 DNS, local, VPN and WAN drops stay distinct after route refresh",flush=True)
                print("PASS exact drop reasons via authenticated CLI and desktop, unchanged totals",flush=True)
                service("stop","novpn-network.service")
                # Drain a pending one-shot requested just before the observer
                # stopped. Do not repair the table between injection and read.
                service("start","novpn-maintain.service")
                nw.nft("delete table inet nv_split_1000\n")
                user(APP,"--apps","steam-stats",ok=False)
                user(APP,"--apps","steam-denials",ok=False)
                assert display() is None
                apps("restore")
                assert display() == zero
                details({})
                print("PASS counters independent of size, no stale data after table loss and restore",flush=True)
                print("SPLIT_DISCOVERY",json.dumps([seen,mixed,sized,zero]),flush=True)
                return
            if suite in ("split-load", "split-load-fast"):
                import apps_load
                return apps_load.run(user_command, game, script, suite.endswith("-fast"))
            if suite == "split-live":
                import apps_live
                return apps_live.check(user_command,apps,wait,service,script,game)
            if suite == "split-reuse":
                # UDP sockets can immediately reuse a closed port, while
                # NAT decisions for a previous owner may still exist.
                for i, sequence in enumerate((("via","steam","strict","via"),("steam","via","strict","steam"))):
                    base = str(18100 + i * 100)
                    for role in sequence:
                        cmd = {"steam": [STEAM], "via": [VIA,STEAM], "strict": ["/usr/bin/test-strict"]}[role]
                        print("reuse",role,base,flush=True)
                        outcome = user(*cmd,"-I",cli,"reuse",role,base,"64")
                        assert f"PASS reuse {role} {base} 64" in outcome
                        print("SPLIT_REUSE",json.dumps([role,int(base),64]),flush=True)
                client(STEAM,"content")
                print("PASS 512 UDP DNS replies with forced same-port reuse in both orders",flush=True)
                return
            if suite=="split-ports":
                return checks.ports(user_command,client,ip,wait,game,cli)
            if suite=="split-repair":
                alias=user(STEAM,"-I",cli,"dns")
                client(STEAM,"alias",alias)
                service("stop","novpn-network.service")
                # Drain a pending one-shot requested just before the observer
                # stopped. Do not repair the table between injection and read.
                service("start","novpn-maintain.service")
                def view():
                    table=json.loads(sp.check_output(["nft-real","-j","list","table","inet","nv_split_1000"]))["nftables"]
                    return next(row["map"]["elem"] for row in table if row.get("map",{}).get("name")=="aliases")
                known=view()
                nw.nft(f"delete element inet nv_split_1000 aliases {{ {alias} }}\nadd element inet nv_split_1000 aliases {{ {alias} : 151.8.8.9 }}\n")
                assert view()!=known
                apps("restore")
                assert view()==known
                client(STEAM,"alias",alias)
                print("PASS wrong CDN mapping repaired even with unchanged entry count",flush=True)
                def rules():
                    table=json.loads(sp.check_output(["nft-real","-j","list","table","inet","nv_split_1000"]))["nftables"]
                    return [e["rule"] for e in table if e.get("rule",{}).get("chain")=="choose"]
                def replace_one():
                    before=rules()
                    # Keep the number of rules unchanged. Only the action of
                    # the last rule (high UDP) is replaced by a safe drop.
                    handle=before[-1]["handle"]
                    nw.nft(f"replace rule inet nv_split_1000 choose handle {handle} counter name refused drop\n")
                    after=rules()
                    assert len(before)==len(after) and before[-1]["expr"]!=after[-1]["expr"]
                    return before[-1]["expr"]
                expected=replace_one()
                apps("restore")
                assert rules()[-1]["expr"]==expected, "same size, wrong action after Steam profile repair"
                client(STEAM,"child",str(game),"auto")
                client(STEAM,"alias",alias)
                print("PASS equal-length wrong rule restored along with CDN aliases",flush=True)
                service("start","novpn-network.service")
                import time
                time.sleep(1.0)
                replace_one()
                wait(lambda:rules()[-1]["expr"]==expected,9)
                client(STEAM,"child",str(game),"auto")
                client(STEAM,"alias",alias)
                time.sleep(1.0)
                mark=Path("/run/novpn/maintain.ok")
                last=mark.stat().st_mtime_ns
                time.sleep(1.25)
                assert mark.stat().st_mtime_ns==last
                print("PASS event repair of one replaced rule and no maintenance loop",flush=True)
                return
            if suite=="split-library":
                return checks.library(user,client,wait,ROOT)
            if suite=="split-mixed":
                return checks.mixed(user_command,cli,wait)
            if suite=="split-light":
                assert (PINS/"nv_split").exists() and (PINS/"nv_split_ipc").exists()
                assert not (PINS/"nv_egress").exists()
                client(STEAM,"network","client")
                client(STEAM,"content")
                client(STEAM,"network","via",prefix=(VIA,))
                client(STEAM,"child",str(game),"auto")
                client(STEAM,"scope","777","game")
                assert "strict\t/usr/bin/test-strict" in user(APP,"--apps","strict","/usr/bin/test-strict")
                assert not (PINS/"nv_split").exists() and (PINS/"nv_egress").exists()
                assert not (PINS/"nv_split_ipc").exists() and (PINS/"nv_unix_stream").exists()
                user("/usr/bin/test-strict","-I",str(LIB/"apps_client.py"),"labels","strict")
                client(STEAM,"network","client")
                client(STEAM,"content")
                client(STEAM,"child",str(game),"auto")
                print("PASS standalone split guards and first strict rule with no protection gap",flush=True)
                before=nw.counters()
                client(STEAM,"external-dns")
                observed=nw.diff(before,"steam-external-dns")
                assert not observed["wan_udp"] and not observed["wan_tcp"] and not observed["stub"]
                assert min(observed["vpn_udp"],observed["vpn_tcp"])>0
                client(PY,"private-dns")
                # Only the first server sends a truncated UDP reply. Confirm a
                # real TCP retry through the VPN and direct content connection.
                ns=["ip","netns","exec","vpn"]
                child=sp.Popen([*ns,PY,"-I",cli,"truncated"])
                children.append(child)
                wait(lambda:Path("/tmp/fixture-truncated").exists())
                sp.run([*ns,"nft-real","-f","-"],input="""table inet tc {
 chain receive {
  type nat hook prerouting priority -90; policy accept;
  ip daddr 1.1.1.1 udp dport 53 dnat ip to 1.1.1.1:5350
 }
}
""",text=True,check=True)
                before=nw.counters()
                client(STEAM,"retry-tcp")
                assert child.wait(timeout=3)==0
                observed=nw.diff(before,"steam-truncated-dns")
                assert min(observed["vpn_udp"],observed["vpn_tcp"])>0 and observed["wan_udp"]==observed["wan_tcp"]==0
                print("PASS truncated DNS response retried via tunnel TCP",flush=True)
                print("PASS external and stub DNS both protocols and private resolver isolation",flush=True)
                return
            if suite=="split-fault":
                return checks.faults(user_command,user,client,ip,wait,service,apps,sync,game,script,cli)
            for path in (str(script),str(native),"/tmp/Steam Link"):
                client(path,"network","client")
            client(str(other),"network","via")
            client(PY,"menu")
            bridge=Path("/home/test/.local/bin/novpn-steam-shell")
            bridge.parent.mkdir(exist_ok=True)
            bridge.write_text("#!/bin/sh\nexit 99\n")
            bridge.chmod(0o755)
            client(STEAM,"legacy",prefix=(APP,))
            client("steam","legacy",prefix=(APP,))
            print("PASS old NoVPN desktop prefix and inherited bridge bypassed only for selected Steam",flush=True)
            if Path("/has-launcher").exists():
                for key,role in [("777","game"),("778","vpn"),("779","auto"),("2357570","game")]:
                    client(STEAM,"wrapper",key,"--scope",role,PY)
                client(STEAM,"wrapper","779","--no-scope","auto",str(game))
                client(STEAM,"wrapper","777","--scope","via",PY,prefix=(VIA,))
                client(STEAM,"bridge")
                print("PASS real steam-launch-wrapper in guest",flush=True)
            client(STEAM,"network","client")
            client(STEAM,"network","via",prefix=(VIA,))
            client(STEAM,"network","client",prefix=(APP,))
            client(STEAM,"child",str(game),"auto")
            client(str(game),"network","via")
            for key,role in [("777","game"),("778","vpn"),("779","auto")]:
                client(STEAM,"scope",key,role)
            for invalid in ("777-bad","0789","777x","0","4294967296"):
                client(STEAM,"scope",invalid,"client")
            print("PASS untrusted scope lookalikes and overflowing IDs stay on Steam VPN",flush=True)
            client(STEAM,"content")
            print("PASS data routes and content",flush=True)
            change(3,"off")
            client(STEAM,"network","direct")
            client(str(native),"network","via")
            assert not json.loads(user(JOY,"steam-state"))["enabled"]
            print("PASS disable restores original NoVPN rule",flush=True)
        finally:
            if Path("/run/novpn/split-test.log").exists(): print(Path("/run/novpn/split-test.log").read_text()[-800:],flush=True)
            if (PINS/"guard").exists() and "nv_split_1000" in sp.check_output(["nft-real","list","tables"],text=True):
                result=json.loads(sp.check_output(["nft-real","-j","list","table","inet","nv_split_1000"]))["nftables"]
                print("SPLIT_COUNTERS",json.dumps({v["name"]:[v["packets"],v["bytes"]] for row in result if (v:=row.get("counter"))},separators=(",",":")),flush=True)
            service("stop","novpn-apps@1000.service","novpn-apps@1000.socket")
            apps("disarm")
            assert not PINS.exists()
        print("PASS split",flush=True)
