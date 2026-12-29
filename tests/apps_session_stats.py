"""Verify the standalone session's shipping nft rules on two dummy links in the offline guest."""
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys

if (not __debug__ or not Path("/novpn-lab").is_file() or
        "novpn.lab=1" not in Path("/proc/cmdline").read_text().split() or
        Path("/apps-suite").read_text() != "split-session"):
    raise SystemExit("Guest only.")

def run():
    ns = "joy-stat"
    sp.run(["ip", "netns", "add", ns], check=True)
    try:
        # ip netns exec also replaces the guest sysfs mount, hiding cgroup v2.
        # Only enter the private network namespace in this short-lived child.
        sp.run([sys.executable, "-IB", __file__, "check"],
               check=True, timeout=16)
    finally:
        sp.run(["ip", "netns", "delete", ns], check=True)

def check():
    with open("/run/netns/joy-stat", "rb", buffering=0) as net:
        os.setns(net.fileno(), os.CLONE_NEWNET)
    assert os.getuid() == 0 and socket.if_nameindex() == [(1, 'lo')]
    assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
    base = Path("/sys/fs/cgroup/joy-stat")
    base.mkdir()
    for role in ["client", "auto", "direct", "vpn"]:
        (base/role).mkdir()
    for interface, subnet in (("jbwan",82), ("jbvpn",81)):
        sp.run(["ip","link","add",interface,"type","dummy"],check=True)
        sp.run(["ip","addr","add",f"10.224.{subnet}.2/24","dev",interface],check=True)
        sp.run(["ip","link","set",interface,"up"],check=True)
    sp.run(["ip","route","add","default","via","10.224.81.1","dev","jbvpn"],check=True)
    config = Path(__file__).with_name("route.nft").read_text()
    config = config.replace("@B@", base.name).replace("@L@", "2")
    sp.run(["nft-real","-f","-"],input=config,text=True,check=True)
    def counters():
        raw = sp.check_output(["nft-real","-j","list","counters","table","ip","joy_steam"])
        counts = {c['name']:[c['packets'],c['bytes']] for r in json.loads(raw)["nftables"]
                  if (c:=r.get("counter"))}
        return [counts[k] for k in ("blocked","ssdp_blocked","ssdp_vpn","client_vpn_tx","auto_vpn_tx")]
    def send(role, subnet, count, allow, group="239.255.255.250", port=1900):
        (base/role/"cgroup.procs").write_text(str(os.getpid()))
        with socket.socket(type=socket.SOCK_DGRAM) as fd:
            fd.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(f"10.224.{subnet}.2"))
            for _ in range(count):
                try:
                    n = fd.sendto(bytes(168), (group, port))
                except PermissionError:
                    assert not allow, (role, subnet, "blocked", counters())
                else:
                    assert allow and n == 168, (role, subnet, "allowed", counters())
    assert counters() == [[0,0]] * 5
    send("client",82,18,False)
    send("client",81,24,True)
    clean = counters()
    assert clean == [[18,3528],[18,3528],[24,4704],[24,4704],[0,0]], clean
    send("client",82,1,False,port=1901)
    send("client",82,1,False,group="239.255.255.251")
    send("auto",82,1,False)
    send("auto",81,1,True)
    mixed = counters()
    assert mixed == [[21,4116],[18,3528],[24,4704],[24,4704],[1,196]], mixed
    print("SPLIT_SESSION_DISCOVERY",json.dumps([clean,mixed]),flush=True)
    print("PASS standalone session preserves drops and isolates SSDP from auto game traffic",flush=True)

if __name__ == "__main__":
    assert sys.argv[1:] == ["check"]
    check()
