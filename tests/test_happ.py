"""Offline checks for opt-in split DNS, import boundary, status and backups."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "gui"), str(ROOT)]
import diagnostics as diag
import library as lib
import install
import network as net


class SplitDnsTests(unittest.TestCase):
    def test_live_status_uses_only_validated_rust_results(self):
        with patch.object(diag,"output") as output:
            for tag in ("offline","happ","sing-box","awg-go","amneziawg"):
                output.return_value=tag
                self.assertEqual(diag.happ_link(),tag)
                output.assert_called_with(str(diag.DIAGNOSE),"--dns-tunnel-status",timeout=2)
            for tag in (None,"","unknown","online","wg0","sing-box\\nawg-go","happ-xray"):
                output.return_value=tag
                self.assertEqual(diag.happ_link(),"unknown")

    def test_domain_normalization_and_bounds(self):
        self.assertEqual(net.happ_domains("DoMain:.Ru Vk.Ru., full:VK.COM vk.ru РФ"),
                         "full:vk.com ru vk.ru xn--p1ai")
        self.assertEqual(net.happ_domains(""), "")
        for value in ("full:ru", "https://vk.ru", "vk..ru", "*.ru", "full:.one.ru",
                      "a", "1.1.1.1", "..ru", "vk.ru\nNOVPN_BPF=0", "$USER", "_bad.com",
                      "geosite:category-ru", "vk.ru\t;echo", "a" * 64 + ".com", "ru " * 22000,
                      " ".join(f"h{i}.ru" for i in range(4097)), None, 1, []):
            with self.subTest(value=str(value)[:24]), self.assertRaises(ValueError):
                net.happ_domains(value)

    def test_migration_does_not_opt_in(self):
        defaults = (ROOT / "novpn.conf").read_text()
        old = "\n".join(line for line in defaults.splitlines() if not line.startswith("NOVPN_HAPP_"))
        old = old.replace("NOVPN_ADAPTER_DNS_TLS=0", "NOVPN_ADAPTER_DNS_TLS=1")
        self.assertNotIn("HAPP_DNS", net.settings(old))
        updated = install.config(old, "lan")
        self.assertEqual(net.settings(updated)["HAPP_DNS"], "0")
        self.assertEqual(net.settings(updated)["HAPP_DIRECT_DNS"], "")
        active = updated.replace("NOVPN_HAPP_DNS=0", "NOVPN_HAPP_DNS=1").replace(
            'NOVPN_HAPP_DIRECT_DNS=""', 'NOVPN_HAPP_DIRECT_DNS="ru vk.com"')
        self.assertEqual(net.settings(install.config(active, "lan"))["HAPP_DIRECT_DNS"], "ru vk.com")
        for a,b in (("ADAPTER_DNS_TLS=1","ADAPTER_DNS_TLS=0"), ("HAPP_DNS=1","HAPP_DNS=on"),
                    ("ru vk.com", "ru https://bad.test"), ("ru vk.com", "рф")):
            with self.assertRaises(ValueError):
                net.settings(active.replace(a,b))

    def test_roundtrip_requires_explicit_atomic_backup(self):
        cfg = {"IFACE":"lan", "HAPP_DNS":"1", "HAPP_DIRECT_DNS":"vk.ru full:sub.one",
               "ADAPTER_DNS_TLS":"1"}
        with tempfile.TemporaryDirectory() as d, patch.object(lib, "config", return_value=cfg):
            path = Path(d)/"backup"
            data = dict(format=lib.FORMAT, rules={}, profiles={}, network=lib.network_values())
            path.write_bytes(lib.pack(data)[0])
            result = lib.load_backup(path)["network"]
            self.assertIs(result["happDns"], True)
            self.assertEqual(result["happDirect"], "full:sub.one vk.ru")
            automatic = dict(result, happDns=False)
            path.write_bytes(lib.pack(dict(data, network=automatic))[0])
            self.assertEqual(lib.load_backup(path)["network"], automatic)
            for diff in (dict(happDns=1),dict(happDirect=3),dict(happDirect="127.0.0.1"),
                         dict(adapterDnsTls=False)):
                path.write_bytes(lib.pack(dict(data, network={**result, **diff}))[0])
                with self.assertRaises(ValueError):
                    lib.load_backup(path)
            for key in ("happDns","happDirect","adapterDnsTls"):
                path.write_bytes(lib.pack(dict(data, network={k:v for k,v in result.items() if k!=key}))[0])
                with self.assertRaises(ValueError):
                    lib.load_backup(path)
            path.write_text(json.dumps(dict(data,network=dict(auto=True,iface="",domains=""))))
            self.assertNotIn("happDns",lib.load_backup(path)["network"])

    def test_status_needs_service_both_stacks_and_tunnel_type(self):
        cfg = {"IFACE":"wan","BPF":"1","ADAPTER_DNS_TLS":"1","HAPP_DNS":"1"}
        files = {"dns.conf":"# novpn-dot-v1 wan 0x2024\n# novpn-adapter-dot-v1\n# novpn-happ-dot-v1\n",
                 "resolv-direct":"# novpn-direct-dns-v1\nnameserver 127.0.0.57\n"}
        endpoints = ["127.0.0.56:53","127.0.0.58:535","[::1]:535","127.0.0.59:536","[::1]:536"]
        def pairs(names):
            return "".join(f"udp UNCONN 0 0 {addr} *:*\ntcp LISTEN 0 4096 {addr} *:*\n" for addr in names)
        with (patch.object(diag,"config",return_value=cfg), patch.object(diag,"route",return_value="wan"),
              patch.object(diag,"read",lambda p: files.get(p.name,"")), patch.object(Path,"is_file",return_value=True),
              patch.object(diag,"service",return_value="Работает"),patch.object(diag,"output") as output,
              patch.object(diag,"happ_link",return_value="online") as link):
            for name in endpoints:
                output.return_value = pairs(a for a in endpoints if a!=name)
                self.assertFalse(diag.diagnostics()["dnsOk"])
            output.return_value = pairs(endpoints)
            self.assertTrue(diag.diagnostics()["dnsOk"])
            link.return_value="offline"
            self.assertTrue(diag.diagnostics()["dnsOk"])
            link.return_value="unknown"
            self.assertFalse(diag.diagnostics()["dnsOk"])
            link.return_value="online"
            files["dns.conf"]=files["dns.conf"].replace("# novpn-happ-dot-v1","")
            self.assertFalse(diag.diagnostics()["dnsOk"])
            cfg["HAPP_DNS"]="0"
            cfg["HAPP_DIRECT_DNS"]="ru vk.com"
            link.reset_mock()
            output.return_value = pairs(endpoints[:3])
            auto = diag.diagnostics()
            self.assertTrue(auto["dnsOk"])
            self.assertFalse(auto["happDns"])
            self.assertEqual(auto["happState"], "disabled")
            self.assertEqual(auto["rows"][-1]["value"], "Авто")
            self.assertNotIn(":536", output.call_args.args[-1])
            output.return_value = pairs(endpoints[:2])
            self.assertFalse(diag.diagnostics()["dnsOk"])
            link.assert_not_called()

if __name__=="__main__":
    unittest.main()
