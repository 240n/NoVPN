"""Network selection, policy ownership, domain refresh and recovery tests."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import network as net


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "novpn.conf").read_text().replace("NOVPN_IFACE=auto", "NOVPN_IFACE=lan")
        self.cfg = net.settings(self.text)
        self.rules = [
            dict(priority=999, src="all", fwmark="0x2024", table="254", dst="2.21.0.0", dstlen=16),
            dict(priority=1000, src="all", fwmark="0x2024", table="254", suppress_prefixlen=1),
            dict(priority=1001, src="all", fwmark="0x2024", table="100"),
        ]
        self.route = dict(table="100", dev="lan", dst="default", gateway="192.0.2.1")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for key, path in [("CONF", "settings"), ("RUN", "run"), ("DNS", "dns.conf")]:
            patcher = patch.object(net, key, self.root / path)
            patcher.start()
            self.addCleanup(patcher.stop)
        net.RUN.mkdir()
        net.CONF.write_text(self.text)
        net.DNS.write_text((ROOT / "novpn-dns.conf.in").read_text().replace("{{IFACE}}", "lan"))

    def test_domain_normalization_and_limits(self):
        self.assertEqual(
            net.domains("GitHub.COM., github.com пример.рф"), ["github.com", "xn--e1afmkfd.xn--p1ai"]
        )
        for bad in [
            "https://example.com",
            "127.0.0.1",
            "host:8000",
            "*.example.com",
            "-a.example",
            "a..b",
            "local",
            "d.example;foo",
            " ".join(f"n{i}.example" for i in range(33)),
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                net.domains(bad)

    # Runtime resolver, offline fallback, expiry and strict ownership cases
    # run against the actual code in native/src/sys and tests/network_guest.py.
    def test_tied_metrics_keep_current(self):
        names = ["lan", "wifi"]
        routes = [dict(dev=n, dst="default", gateway="192.0.2.1", metric=30) for n in names]
        links = [dict(ifname=n, flags=["UP"], operstate="UP", link_type="ether") for n in names]
        self.assertEqual(net.select_interface(routes, links, set(names), current="wifi"), "wifi")

    def test_reject_unsafe_configuration(self):
        for key, value in [
            ("WAIT", "08"),
            ("PRIO", "0"),
            ("PRIO", "32764"),
            ("TABLE", "254"),
            ("IFACE", "tun0"),
            ("IFACE", "a b"),
            ("BPF", "no"),
            ("STEAM_FIRST_SOCKET", "maybe"),
            ("MARK", "0x100000000"),
            ("VIA_VPN", "0.0.0.0/0"),
            ("VIA_VPN_DOMAINS", "*.example.org"),
            ("AUTO_IFACE", "3"),
            ("STEAM_VIA_VPN", "foo"),
            ("STEAM_VIA_VPN", "0"),
            ("STEAM_VIA_VPN", "570 4294967296"),
            ("IFACE", "$(id)"),
            ("MARK", "0x10;pwd"),
            ("SLICE", "strange.slice"),
        ]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                net.settings("NOVPN_IFACE=lan\n" * (key != "IFACE") + "NOVPN_" + key + "=" + value + "\n")

    def test_dns_change_does_not_remove_local_zones(self):
        extra = "server=/private/127.0.0.53\nserver=9.9.9.9@special\n"
        net.DNS.write_text(net.DNS.read_text() + extra)
        cfg = net.dns_config("wifi")
        self.assertEqual(cfg.count("@wifi"), 2)
        self.assertTrue(cfg.endswith(extra))
        with self.assertRaises(ValueError):
            net.dns_config("tun0")

    def test_legacy_migration_and_collision(self):
        net.check_policy(self.cfg, self.rules, [self.route], 4, True, True)
        net.check_policy(
            self.cfg, self.rules[1:], [dict(table=100, type="7", dev="lo", dst="default")], 6, True, True
        )
        with self.assertRaisesRegex(ValueError, "правило"):
            net.check_policy(self.cfg, self.rules, [self.route], 4, False, True)
        for foreign in [
            dict(self.rules[0], dst="9.9.0.0"),
            dict(self.rules[1], fwmark="0x222"),
            dict(self.rules[2], table="254"),
            dict(self.rules[1], iif="wifi"),
        ]:
            with self.subTest(foreign=foreign), self.assertRaisesRegex(ValueError, "правило"):
                net.check_policy(self.cfg, self.rules + [foreign], [self.route], 4, True, True)
        for extra in [dict(self.route, dst="192.0.2.5/32"), dict(self.route, dev="other")]:
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "маршрут"):
                net.check_policy(self.cfg, self.rules, [self.route, extra], 4, True, True)

    def test_tagged_policy_ownership_is_exact(self):
        rows = [dict(r, protocol=net.PROTO) for r in self.rules]
        rows.append(dict(priority=1002, src="all", fwmark="0x2024", protocol=net.PROTO, action="7"))
        net.check_policy(self.cfg, rows, [dict(self.route, protocol=net.PROTO)], 4, True)
        self.assertTrue(all(net.owned(r, self.cfg) for r in rows))
        for more in [
            dict(protocol="42"),
            dict(src="192.0.2.0"),
            dict(fwmask="0x80"),
            dict(iif="lan"),
            dict(table="main"),
            dict(dst="1.1.1.1"),
            dict(fwmark="0x33"),
        ]:
            self.assertFalse(net.owned(dict(rows[1], **more), self.cfg))

    def test_terminal_guard_order_ownership_and_migration(self):
        guard = dict(priority=1002, fwmark="0x2024", action="7", protocol=net.PROTO)
        net.check_policy(self.cfg, [guard], [], 6, active=True)
        for field in [
            dict(action="6"),
            dict(fwmask="0xff"),
            dict(protocol="4"),
            dict(dst="8.8.8.8"),
            dict(table=100),
            dict(src="10.0.0.1"),
        ]:
            foreign = dict(guard, **field)
            self.assertFalse(net.owned(foreign, self.cfg))
            with self.assertRaises(ValueError):
                net.check_policy(self.cfg, [foreign], [], 4, active=True)
        legacy = {key: value for key, value in guard.items() if key != "protocol"}
        with self.assertRaises(ValueError):
            net.check_policy(self.cfg, [legacy], [], 4, active=True, legacy=True)

    def test_dns_tls_requires_explicit_opt_in_and_socket_marks(self):
        self.assertEqual(self.cfg["DNS_TLS"], "0")
        self.assertNotIn("DNS_TLS", net.settings(self.text.replace("NOVPN_DNS_TLS=0", "")))
        secure = self.text.replace("NOVPN_DNS_TLS=0", "NOVPN_DNS_TLS=1")
        self.assertEqual(net.settings(secure)["DNS_TLS"], "1")
        for value in ("", "off", "01", "2", "-1"):
            with self.assertRaises(ValueError):
                net.settings(self.text.replace("NOVPN_DNS_TLS=0", "NOVPN_DNS_TLS=" + value))
        with self.assertRaises(ValueError):
            net.settings(secure.replace("NOVPN_BPF=1", "NOVPN_BPF=0"))

    def test_adapter_dns_is_optional_and_strictly_boolean(self):
        self.assertEqual(self.cfg["ADAPTER_DNS_TLS"], "0")
        self.assertNotIn("ADAPTER_DNS_TLS", net.settings(self.text.replace("NOVPN_ADAPTER_DNS_TLS=0","")))
        toggle = lambda x: self.text.replace("NOVPN_ADAPTER_DNS_TLS=0","NOVPN_ADAPTER_DNS_TLS="+x)
        self.assertEqual(net.settings(toggle("1"))["DNS_TLS"], "0")
        for value in ("", "off", "01", "2", "-1"):
            with self.assertRaises(ValueError):
                net.settings(toggle(value))
        with self.assertRaises(ValueError):
            net.settings(toggle("1").replace("NOVPN_BPF=1","NOVPN_BPF=0"))

    def test_locked_install_does_not_race_network_config(self):
        path = self.root / "lock"
        with net.install_lock(path):
            with self.assertRaisesRegex(ValueError, "Уже выполняется"), net.install_lock(path):
                self.fail("competing operation acquired the lock")
        with net.install_lock(path):
            self.assertTrue(path.exists())
