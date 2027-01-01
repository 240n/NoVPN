"""Offline DNS-TLS and HTTPS checks. No host configuration or trust changes.
The only synthetic trust anchor belongs to a separately built guest executable.
The ordinary release binary MUST reject it. No keys are shipped in a kit.
"""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess as sp
import sys
import sysconfig
import tempfile
import re
import isolated_kernel as lab

ROOT=lab.ROOT
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def prepare(d):
    assert not d.exists(), "Use a fresh private fixture directory"
    d.mkdir(mode=0o700,parents=True)
    def openssl(*args):
        sp.run(["openssl",*args],cwd=d,check=True,stdout=sp.DEVNULL,stderr=sp.PIPE)
    openssl("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
            "-noenc","-x509","-days","2","-keyout","ca.key","-out","ca.pem",
            "-subj","/CN=Local offline NoVPN tests","-addext","basicConstraints=critical,CA:TRUE")
    openssl("x509","-in","ca.pem","-outform","DER","-out","ca.der")
    for label,host in [("dns","one.one.one.one"),("security","security.cloudflare-dns.com"),
                       ("https","example.com"),
                       ("edge","cache1-fra1.steamcontent.com"), ("directory","api.steampowered.com")]:
        openssl("req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
            "-noenc","-keyout",label+".key","-out",label+".csr","-subj","/CN="+host)
        (d/"ext").write_text("subjectAltName=DNS:"+host+"\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509","-req","-in",label+".csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial",
                "-days","2","-out",label+".pem","-extfile","ext")
    (d/"ca.key").unlink()
    build_private(d)

def build_private(d):
    src=d/"native"/"diagnose"
    src.mkdir(exist_ok=True,parents=True)
    for name in ("Cargo.toml","Cargo.lock"):
        shutil.copyfile(ROOT/"native/diagnose"/name,src/name)
    shutil.copytree(ROOT/"native/diagnose/src",src/"src",dirs_exist_ok=True)
    (d/"native/split/src").mkdir(exist_ok=True, parents=True)
    shutil.copyfile(ROOT/"native/split/src/wire.rs",d/"native/split/src/wire.rs")
    (d/"native/src").mkdir(exist_ok=True)
    (d/"native/src/sys").mkdir(exist_ok=True)
    for n in ("assignments.rs","cloudflare.rs","dns_policy.rs","happ_rules.rs","dns_tunnels.rs","sys/rtnl.rs"):
        shutil.copyfile(ROOT/"native/src"/n,d/"native/src"/n)
    p=src/"src/transport.rs"
    s=p.read_text()
    expected="let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());"
    assert s.count(expected)==1
    # The entire test-only binary is replaced before the negative test.
    p.write_text(s.replace(expected, 'let mut roots=RootCertStore::empty();\n'
                         'roots.add(rustls::pki_types::CertificateDer::from(include_bytes!("../../../ca.der").to_vec())).unwrap();'))
    sp.run(["cargo","build","--locked","--release","--offline","-j","3"],cwd=src,check=True,
           env={**os.environ,"CARGO_TARGET_DIR":str(d/"target")})
    print("TEST ONLY",digest(d/"target/release/novpn-diagnose"))

def tls_modules(root):
    dy=Path(sysconfig.get_path("stdlib"))/"lib-dynload"
    mods=[p for key in ("_ssl","_socket","_hashlib","_struct","_bisect","_random","_queue","fcntl","_statistics","resource")
          for p in dy.glob(key+".*.so")]
    deps=sp.check_output(["ldd",*map(str,mods)],text=True)
    for f in mods+[Path(k) for k in re.findall(r"(/[^\s]+) \(0x[0-9a-f]+\)",deps)]:
        assert f.resolve().is_relative_to("/usr/lib") and f.parts[1] in ("usr","lib","lib64"),f
        dest=root/f.relative_to("/")
        if not dest.exists():
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(f,dest)

def test(d,bins,restarts=0,start_secure=False,resolved=False,start_adapter=False,happ=None,app_rules=False):
    kernel=Path("/usr/lib/modules")/platform.release()/"vmlinuz"
    assert os.access("/dev/kvm",os.R_OK|os.W_OK) and kernel.is_file()
    with tempfile.TemporaryDirectory(prefix="vm-",dir=d) as folder:
        folder=Path(folder)
        root=folder/"root"
        os.umask(0o022)
        root.mkdir()
        tools=("/usr/lib/systemd/systemd-resolved","resolvectl") if resolved else ()
        if happ:
            assert start_adapter and resolved and not restarts and not start_secure
            lab.MODULES.append("tun")
        provider = (happ or "").removesuffix("-cpu")
        if provider in ("redirect-custom","redirect-late"):
            provider = "redirect"
        combine = provider == "handoff"
        if combine:
            provider = "sing"
        clients = {"sing": ("NOVPN_LAB_SING_BOX", "sing-box"),
                   "redirect": ("NOVPN_LAB_SING_BOX", "sing-box"),
                   "awg": ("NOVPN_LAB_AWG_GO", "amneziawg-go")}
        def trusted(variable, target, executable=True):
            source = Path(os.environ[variable]).resolve(strict=True)
            assert source.is_file() and not source.stat().st_mode & 0o022
            # Copy only the pinned file. Never load a driver on the host.
            shutil.copyfile(source, target)
            target.chmod(0o755 if executable else 0o600)
            assert digest(target) == os.environ[variable + "_SHA256"]
            print("CLIENT",target.name,digest(target),flush=True)
        if provider in clients or provider == "awg-kernel":
            shutil.copyfile(ROOT/"tests/tunnel_guest.py",root/"tunnel_guest.py")
        if provider == "awg-kernel" or combine:
            lab.MODULES.extend(("udp_tunnel","ip6_udp_tunnel","libcurve25519"))
            trusted("NOVPN_LAB_AWG_TOOL", root/"awg")
        if combine:
            tools += ("wg",)
            trusted("NOVPN_LAB_AWG_GO", root/"amneziawg-go")
        if provider in clients:
            if provider == "awg":
                tools += ("wg",)
            else:
                lab.MODULES.extend("nft_redir nft_fib_inet nft_fib_ipv4 nft_fib_ipv6 nft_ct nft_hash nft_tproxy nft_counter".split())
            variable, name = clients[provider]
            trusted(variable,root/name)
        lab.image(root,bins/"novpn-steam-rs",True,extra_tools=tools)
        if app_rules:
            assert resolved and not happ and not start_adapter and not restarts
            shutil.copyfile(ROOT/"tests/bind_guest.py",root/"bind_guest.py")
            (root/"with-app-rules").touch()
            (root/"etc/novpn-apps").mkdir(mode=0o700)
            (root/"etc/novpn-apps/1000.rules").write_text("")
            for unit in (ROOT/"lab/systemd").glob("novpn-apps@.*"):
                shutil.copyfile(unit,root/"etc/systemd/system"/unit.name)
            for name in ("ktorrent", "pinokio"):
                shutil.copy(root/"usr/bin/python3",root/"usr/bin"/name)
            (root/"usr/share/applications/ktorrent.desktop").write_text(
                "[Desktop Entry]\nType=Application\nName=KTorrent\nExec=/usr/bin/ktorrent %U\n")
        if provider == "awg-kernel" or combine:
            trusted("NOVPN_LAB_AWG_MODULE", root/"modules/zz-amneziawg.ko", False)
        if resolved:
            # Add the OS resolver, never the host's network configuration.
            (root/"with-resolved").touch()
            with (root/"etc/passwd").open("a") as out:
                print("systemd-resolve:x:983:983:System resolver:/:/usr/bin/nologin",file=out)
            with (root/"etc/group").open("a") as out:
                print("systemd-resolve:x:983:",file=out)
            (root/"etc/systemd/resolved.conf").write_text(
                "[Resolve]\nDNS=\nFallbackDNS=\nDNSOverTLS=no\nDNSSEC=no\nLLMNR=no\n"
                "MulticastDNS=no\nCache=no\nDNSStubListener=yes\n")
        if start_secure or start_adapter:
            config=root/"etc/novpn.conf"
            previous=config.read_text()
            key="NOVPN_ADAPTER_DNS_TLS" if start_adapter else "NOVPN_DNS_TLS"
            assert previous.count(key+"=0")==1
            config.write_text(previous.replace(key+"=0",key+"=1"))
            (root/"cold-boot").touch()
            if start_adapter:
                (root/"cold-adapter").touch()
        if happ:
            # Synthetic data only. No settings from the user's account.
            dummies=["full:node%d.test"%i for i in range(236)]+["group%d.test"%i for i in range(922)]
            keys="ru vk.com userapi.com full:exact.test "+" ".join(dummies)
            assert len(keys.split())==1162
            c=config.read_text().replace('NOVPN_HAPP_DIRECT_DNS=""',f'NOVPN_HAPP_DIRECT_DNS="{keys}"')
            if happ in ("auto","auto-cpu"):
                # The saved domain list is intentionally present but dormant.
                shutil.copyfile(ROOT/"tests/auto_dns_guest.py",root/"auto_dns_guest.py")
            else:
                c=c.replace("NOVPN_HAPP_DNS=0","NOVPN_HAPP_DNS=1")
            config.write_text(c)
            (root/"happ-case").write_text(happ)
            shutil.copyfile(ROOT/"tests/happ_guest.py",root/"happ_guest.py")
        if restarts:
            (root/"restart-tests").write_text(str(restarts))
        lib=root/"usr/local/lib/novpn"
        for name in ("novpn-core","novpn-first","novpn-net-watch","novpn-diagnose","novpn-steam-rs"):
            shutil.copyfile(bins/name,lib/name)
            (lib/name).chmod(0o755)
            print("RELEASE",name,digest(lib/name))
        trial=d/"target/release/novpn-diagnose"
        assert digest(trial)!=digest(lib/"novpn-diagnose")
        shutil.copyfile(trial,root/"test-diagnose")
        (root/"test-diagnose").chmod(0o755)
        print("TEST ONLY",digest(trial))
        for name in ("dns.key","dns.pem","security.key","security.pem","https.key","https.pem"):
            shutil.copyfile(d/name,root/name)
            (root/name).chmod(0o600)
        # Python TLS code is only the fake server, on the far side of the
        # virtual cables. It cannot change the client's trust configuration.
        tls_modules(root)
        shutil.copyfile(ROOT/"tests/dot_guest.py",root/"dot_guest.py")
        guest=root/"guest.py"
        text=guest.read_text()
        # A TEST-NET answer must fail the public-site check. For the final
        # positive control only, point the fake resolver's answer at the
        # isolated HTTPS server. Leave the kernel regression fixture intact.
        original='                    + socket.inet_aton("198.51.100.40")'
        assert text.count(original)==1
        text=text.replace(original,'                    + socket.inet_aton("93.184.216.34" if Path("/run/positive-dns").is_file() else "198.51.100.40")')
        assert text.count("    network_guest.verify(ip, wait)")==1
        if happ=="redirect-late":
            # Simulate another local service owning the first NAT hook.
            marker='    service("start", "user@1000.service")'
            assert text.count(marker)==1
            text=text.replace(marker, '    sp.run(["nft-real","-f","-"],input=b"table inet prior { chain base { type nat hook output priority dstnat; policy accept; }; }\\n",check=True)\n'+marker)
        guest_file="happ_guest.py" if happ else "dot_guest.py"
        guest.write_text(text.replace("    network_guest.verify(ip, wait)",
            f'    runpy.run_path("/{guest_file}")["verify"](user_command,ip,service,wait)\n    return'))
        out=lab.boot(root,folder,kernel,True,timeout=260 if happ else 195)
        assert not any(x in out for x in ("Exception in thread", "AssertionError", "Traceback (most recent call last)"))
        if app_rules:
            for text in ("strict TCP/UDP binds", "bind snapshot refreshed", "unwrapped DNS over TLS", "unwrapped fourth resolver", "unwrapped fail-closed"):
                assert "PASS "+text in out, text
        if happ in ("auto","auto-cpu"):
            assert "PASS automatic DNS "+happ in out and "PASS no plain DNS on physical link" in out
            print("PASS isolated automatic DNS integration",happ,flush=True)
            return
        if happ:
            assert "PASS Happ "+happ in out and "PASS no packets on port 53 on both links" in out
            print("PASS isolated Happ integration",happ,flush=True)
            return
        if start_adapter:
            assert "PASS saved adapter-wide switch active from boot" in out
        if start_secure or start_adapter:
            assert "PASS pre-enabled cold boot" in out and "PASS cold startup and release idle" in out
        assert out.count("RECEIPTS worker restart")==restarts
        if resolved:
            assert "PASS real systemd-resolved" in out
        for line in ("PASS no DNS fallback","PASS verified TLS","PASS strict DNS","PASS DNS toggle",
                     "PASS protected reload","PASS no positive diagnosis","PASS no start with stale",
                     "PASS network event repaired","PASS active process cannot","RECEIPTS physical device restored",
                     "PASS private resolver with both","PASS Chromium child PID",
                     "PASS stale privacy consent produced no packets --expect-dot",
                     "PASS stale privacy consent produced no packets --expect-plain",
                     "PASS adapter-wide unmarked","PASS adapter fail-closed","PASS adapter opt-in",
                     "PASS unmarked and ViaVPN","PASS single setting restored","PASS rapid diagnostic checks",
                     "PASS selective GET","PASS plain DNS diagnostic","PASS positive VPN witness","PASS no delayed DoT",
                     "PASS encrypted qBittorrent","PASS offline kernel"):
            assert line in out,line
    print("PASS isolated DNS test image removed")

if __name__=="__main__":
    assert __debug__ and os.getuid()==os.geteuid()!=0
    arg=argparse.ArgumentParser(description=__doc__)
    arg.add_argument("action",choices=("prepare","rebuild","test"))
    arg.add_argument("--private",type=Path,required=True)
    arg.add_argument("--bin",type=Path)
    arg.add_argument("--restarts",type=int,choices=range(16),default=0)
    cold=arg.add_mutually_exclusive_group()
    cold.add_argument("--start-adapter",action="store_true",help="Boot with the new single adapter DNS switch enabled")
    cold.add_argument("--start-secure",action="store_true",help="Boot with saved DNS over TLS and observe idle workers")
    arg.add_argument("--resolved",action="store_true",help="Include the native per-link Linux resolver in this disposable guest")
    arg.add_argument("--app-rules",action="store_true",help="Test encrypted resolvers after migration without wrappers")
    arg.add_argument("--happ",choices=("auto","auto-cpu","faults","cpu","smoke","retry","transition","clients","reconnect","outage","sing","redirect","awg","sing-cpu","redirect-cpu","awg-cpu","awg-kernel","awg-kernel-cpu","handoff","redirect-custom","redirect-late"),help="Use a real isolated TUN pair, with --start-adapter --resolved")
    opt=arg.parse_args()
    os.umask(0o077)
    folder=opt.private.resolve()
    if opt.action=="prepare":prepare(folder)
    else:
        assert folder.stat().st_uid==os.getuid() and folder.stat().st_mode&0o077==0
        if opt.action=="rebuild":build_private(folder)
        else:test(folder,opt.bin.resolve(),opt.restarts,opt.start_secure,opt.resolved,opt.start_adapter,opt.happ,opt.app_rules)
