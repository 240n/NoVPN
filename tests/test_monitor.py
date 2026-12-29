"""Traffic measurement, isolation and user-facing diagnostic checks."""

import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "gui")]
import diagnostics as diag
import monitor as ui
import traffic
import reference_meter


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.meter = ui.LiveMeter()
        self.addCleanup(self.meter.close)
        self.scope = "novpn-42.scope"
        self.meter.rows = {self.scope: dict(scope=self.scope, title="app", mode="direct")}
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_scopes_are_limited_to_invoking_user(self):
        names = [
            "novpn.slice/novpn-1.scope",
            "novpn.slice/app-org.chromium.Chromium-325.scope",
            "novpn.slice/novpn-systemdns.slice/app-com.google.Chrome-339.scope",
            "novpn.slice/novpn-torrent.slice/app-org.example.Test-31.scope",
            "novpn.slice/novpn-torrent-70123456789a9bcd.scope",
            "novpn.slice/novpn-systemdns.slice/novpn-2.scope",
            "app.slice/viavpn-3.scope",
            "app.slice/app-steam-app123-5.scope",
        ]
        for user in [7, 42]:
            base = self.tmp / f"user.slice/user-{user}.slice/user@{user}.service"
            for path in names + [
                "app.slice/novpn-4.scope",
                "novpn.slice/viavpn-2.scope",
                "app.slice/other.scope",
                "app.slice/app-com.google.Chrome-312.scope",
                "novpn.slice/app-com.example-0002.scope",
                "novpn.slice/app-com.example-4294967296.scope",
                "novpn.slice/app-com..example-12.scope",
                "novpn.slice/novpn-torrent.slice/novpn-123.scope",
            ]:
                (base / path).mkdir(parents=True)
        (base / "app.slice/viavpn-10.scope").symlink_to(base / "app.slice/viavpn-3.scope")
        paths = traffic.scopes(42, self.tmp)
        self.assertEqual(set(paths), {Path(s).name for s in names})
        self.assertTrue(all("user-42.slice/" in name for name, ino in paths.values()))
        with self.assertRaises(ValueError):
            traffic.scopes("../1", self.tmp)

    def test_chromium_route_uses_parent_slice(self):
        base = "user.slice/user-42.slice/user@42.service/"
        session = base + "novpn.slice/"
        normal = "app-com.google.Chrome-111.scope"
        strict = "app-org.example.Browser-222.scope"
        groups = {
            normal: (session + "novpn-systemdns.slice/" + normal, 9),
            strict: (session + "novpn-torrent.slice/" + strict, 10),
        }
        for i, (path, _) in enumerate(groups.values(), 1):
            (self.tmp / path).mkdir(parents=True)
            (self.tmp / path / "cgroup.procs").write_text(str(i))
            (self.tmp / str(i)).mkdir()
            (self.tmp / str(i) / "comm").write_text("browser")
        with (
            patch.object(traffic, "CGROUP", self.tmp),
            patch.object(ui.game_state, "PROC", self.tmp),
            patch.object(traffic, "scopes", return_value=groups),
        ):
            rows, _ = ui.session_rows(42, {"rows": []})
        self.assertEqual(rows[normal]["mode"], "direct")
        self.assertTrue(rows[normal]["systemDns"])
        self.assertEqual(rows[strict]["mode"], "direct")
        self.assertFalse(rows[strict]["systemDns"])
        self.assertTrue(rows[strict]["torrent"])
        self.assertFalse(rows[normal]["torrent"])
        for name, (path, _) in groups.items():
            self.assertEqual(ui.game_state.scope_key(path.removeprefix(base)), name)
        self.assertTrue(rows[strict]["title"].startswith("Торренты"))

    def browser(self, **overrides):
        return {
            "pid": 42,
            "start": "123",
            "scope": self.scope,
            "file": "file1",
            "name": "browser",
            "chrome": "150.0.7871.250",
            "electron": "43.8.7",
            "escaped": 0,
            "strict": False,
            **overrides,
        }

    def test_browser_process_warning_is_confirmed_and_deduplicated(self):
        alerts = ui.BrowserAlerts()
        alerts.update([self.browser(escaped=42)], 1)
        alerts.update([self.browser(escaped=42)], 1.1)
        self.assertFalse(list(alerts.messages()))
        alerts.update([self.browser()], 2)
        self.assertFalse(list(alerts.messages()))
        record = self.browser(escaped=71, chrome="", electron="")
        alerts.update([record], 3)
        self.assertFalse(list(alerts.messages()))
        alerts.update([record], 4)
        (first,) = alerts.messages()
        self.assertIn("Сетевой процесс (PID 71)", first)
        self.assertIn("Electron 43.8.7", first)
        self.assertIn("Chromium 150.0.7871.250", first)
        alerts.update([record], 5)
        self.assertFalse(list(alerts.messages()))
        alerts.update([self.browser()], 6)
        self.assertFalse(next(iter(alerts.rows.values()))["warning"])
        later = self.browser(file="file2", chrome="", electron="", start="124", strict=True)
        alerts.update([later], 7)
        self.assertFalse(list(alerts.messages()))
        later["escaped"] = 42
        alerts.update([later], 8)
        alerts.update([later], 9)
        (second,) = alerts.messages()
        self.assertIn("Основной процесс", second)
        self.assertIn("Версия движка неизвестна", second)
        self.assertIn("Отдельный DNS", second)
        alerts.update([], 10)
        self.assertFalse(alerts.rows or alerts.notified or alerts.pending)

    def test_tunnel_warning_requires_real_final_egress_for_this_scope(self):
        alerts = ui.BrowserAlerts()
        alerts.update([self.browser()], 0)
        dev = self.tmp / "unusual"
        dev.mkdir()
        sample = dict(iface="lan", devices=["tun0", "unusual"], generation="one")

        def traffic_sample(stamp, virtual, tunnel):
            values = dict(rx=0, tx=stamp * 1024, wan=stamp * 256, dev0_=virtual, dev1_=tunnel)
            return self.meter.update(dict(sample, time=stamp, values={self.scope: values}))

        with patch.object(ui, "NET_DEVICES", self.tmp):
            self.assertFalse(alerts.traffic(traffic_sample(1, 200, 200)))
            self.assertFalse(alerts.traffic(traffic_sample(2, 400, 400)))
            (dev / "tun_flags").write_text("0x1001")
            self.assertFalse(alerts.traffic(traffic_sample(3, 500, 400)))
            result = traffic_sample(4, 600, 800)
            self.assertFalse(alerts.traffic({**result, "finalDevices": False}))
            (item,) = result["items"]
            for change in ({"scope": "other"}, {"mode": "vpn"}, {"measured": False}):
                self.assertFalse(alerts.traffic({**result, "items": [{**item, **change}]}))
            self.assertTrue(alerts.traffic(result))
            (warning,) = alerts.messages()
            self.assertIn("туннель unusual", warning)
            self.assertIn("выбран lan", warning)
            self.assertFalse(alerts.traffic(traffic_sample(5, 800, 900)))
            self.assertFalse(list(alerts.messages()))
            sample["generation"] = "reset"
            self.assertFalse(alerts.traffic(traffic_sample(6, 880, 1200)))

    def test_socket_inode_not_counted_twice(self):
        lines = "pid=500,pid=501 ino:50 bytes_sent:33 bytes_received:100\npid=500 ino:50 bytes_sent:33 bytes_received:100\npid=666 ino:51 bytes_received:9999"
        result = ui.tcp_counters(lines, {"500": self.scope, "501": self.scope})
        self.assertEqual(result, {(self.scope, "50"): (100, 33)})

    def sample(self, second, rx, tx, wan, gen="1"):
        return self.meter.update(
            dict(time=second, iface="lan", generation=gen, values={self.scope: dict(rx=rx, tx=tx, wan=wan)})
        )

    def test_rates_and_observed_interfaces(self):
        first = self.sample(1, 0, 0, 0)
        self.assertFalse(first["measured"])
        second = self.sample(3, 4096, 1024, 1024)
        self.assertEqual(second["rx"], "2,0 КиБ/с")
        self.assertEqual(second["tx"], "512 Б/с")
        self.assertEqual(second["items"][0]["path"], "lan")
        self.assertEqual(self.sample(4, 4096, 4096, 2048)["items"][0]["path"], "Несколько путей")
        self.assertEqual(self.sample(5, 4096, 8192, 2048)["items"][0]["path"], "Другой интерфейс")
        self.assertEqual(self.sample(6, 4096, 8192, 2048)["items"][0]["path"], "")
        self.assertFalse(self.sample(7, 10000, 9200, 8000, "2")["measured"])
        self.assertFalse(self.sample(50, 15000, 10000, 9000, "2")["measured"])

    def test_history_cleanup(self):
        for i in range(100):
            last = self.sample(i, i, i, i)
        self.assertEqual(len(last["history"]), 60)
        self.assertEqual(len(last["items"][0]["history"]), 60)
        self.meter.rows = {}
        self.sample(100, 0, 0, 0)
        self.assertNotIn(self.scope, self.meter.history)
        self.meter.close()
        self.assertFalse(self.meter.history)

    def test_tcp_fallback_ignores_initial_totals_and_closed_sockets(self):
        self.meter.owners = {"2": self.scope}
        start = "pid=2 ino:3 bytes_sent:20000 bytes_received:30000"
        next_line = "pid=2 ino:3 bytes_sent:20020 bytes_received:30001"
        with (
            patch.object(ui.sp, "check_output", side_effect=[start, next_line, "", start]),
            patch.object(ui.time, "monotonic", side_effect=[1, 2, 3, 4]),
        ):
            first = self.meter.update(self.meter.fallback())
            self.assertFalse(first["measured"])
            sample = self.meter.update(self.meter.fallback())
            self.assertEqual(sample["source"], "tcp")
            self.assertEqual(sample["rx"], "1 Б/с")
            self.assertEqual(sample["tx"], "20 Б/с")
            for _ in range(2):
                sample = self.meter.update(self.meter.fallback())
                self.assertEqual(sample["rx"], "0 Б/с")
                self.assertEqual(sample["tx"], "0 Б/с")

    def test_kernel_json_counters(self):
        paths = {"b": ("second.scope", 7), "a": ("first.scope", 6)}
        doc = {
            "nftables": [
                dict(rule=dict(comment=name, expr=[dict(counter=dict(bytes=i))]))
                for i, name in enumerate(["rx0", "tx0", "wan0", "rx1", "tx1", "wan1", "wan2", "foreign"])
            ]
        }
        self.assertEqual(
            reference_meter.counters(doc, paths), dict(a=dict(rx=0, tx=1, wan=2), b=dict(rx=3, tx=4, wan=5))
        )
        script = reference_meter.program("novpn_meter_7", paths, "lan")
        self.assertIn('oifname "lan"', script)
        self.assertNotIn("mark set", script)
        self.assertNotIn("drop", script)

    def test_native_wire_format_and_eof(self):
        # The real service is exercised in tests/kernel_guest.py including
        # counter deletion, regeneration, peer isolation and final cleanup.
        sample = dict(generation="test", time=5, iface="wifi", devices=[], values={})
        client, server = socket.socketpair()
        with client, server:
            self.meter.sock = client
            server.sendall((json.dumps(sample) + "\n").encode())
            with patch.object(Path, "is_socket", return_value=True):
                self.assertEqual(self.meter.full(), sample)
            self.meter.close()
            self.assertEqual(server.recv(100), b"")


class DiagnosticTests(unittest.TestCase):
    def test_listener_follows_applied_dns_mode(self):
        for enabled, addr in (("0", "127.0.0.55"), ("1", "127.0.0.56")):
            def response(*args, **kwargs):
                if args[0] == "ss":
                    self.assertEqual(args[-1], "src " + addr + " and sport = :53")
                    return "udp UNCONN\ntcp LISTEN"
                return None

            with patch.object(diag, "output", response), patch.object(diag, "config", return_value={"DNS_TLS": enabled}):
                result = next(x for x in diag.extra_checks() if x["title"] == "Локальный DNS")
                self.assertIn(addr, result["detail"])
                self.assertTrue(result["ok"])

    def test_adapter_dns_needs_running_listener_pairs(self):
        cfg = {"IFACE": "lan", "DNS_TLS": "0", "ADAPTER_DNS_TLS": "1"}
        files = {
            "dns.conf": "# novpn-dot-v1 lan 0x2024\n# novpn-adapter-dot-v1\nno-resolv\n",
            "resolv-direct": "# novpn-direct-dns-v1\nnameserver 127.0.0.57\n",
        }
        def pair(addr):
            return f"udp UNCONN 0 0 {addr} *:*\ntcp LISTEN 0 4096 {addr} *:*\n"

        with (
            patch.object(diag, "config", return_value=cfg),
            patch.object(diag, "route", return_value="lan"),
            patch.object(diag, "read", lambda p: files.get(p.name, "")),
            patch.object(Path, "is_file", return_value=True),
            patch.object(diag, "service", return_value="Работает"),
            patch.object(diag, "output") as output,
        ):
            output.return_value = pair("127.0.0.56:53") + pair("127.0.0.58:535")
            self.assertFalse(diag.diagnostics()["dnsOk"])
            output.return_value += pair("[::1]:535")
            result = diag.diagnostics()
            self.assertTrue(result["dnsOk"] and result["adapterDnsTls"] and result["dnsTls"])
            files["dns.conf"] = files["dns.conf"].replace("# novpn-adapter-dot-v1\n", "")
            self.assertFalse(diag.diagnostics()["dnsOk"])

    def test_secure_status_requires_runtime_templates_and_live_service(self):
        cfg = {"IFACE": "lan", "DNS_TLS": "1"}
        files = {
            "dns.conf": "# novpn-dot-v1 lan 0x2024\nno-resolv\n",
            "resolv-direct": "# novpn-direct-dns-v1\nnameserver 127.0.0.57\n"
        }
        with (
            patch.object(diag, "config", return_value=cfg),
            patch.object(diag, "route", return_value="lan"),
            patch.object(diag, "read", lambda p: files.get(p.name, "")),
            patch.object(Path, "is_file", return_value=True),
            patch.object(diag, "service", return_value="Работает") as service,
        ):
            self.assertTrue(diag.diagnostics()["dnsOk"])
            service.return_value = "Остановлена"
            self.assertFalse(diag.diagnostics()["dnsOk"])
            service.return_value = "Работает"
            files.pop("resolv-direct")
            self.assertFalse(diag.diagnostics()["dnsOk"])

    def test_ping_loss(self):
        self.assertEqual(
            diag.ping_summary(
                "6 packets transmitted, 6 received, 0% packet loss\nrtt min/avg/max/mdev = 7.9/9.154/11.2/0.048 ms"
            ),
            "9,2 мс  ·  потери 0%",
        )
        self.assertEqual(diag.ping_summary("100% packet loss"), "Нет ответов  ·  потери 100%")
        self.assertEqual(diag.ping_summary("error"), "Нет результата")

    def test_no_arbitrary_destinations(self):
        for action, target in [("ping", "127.0.0.1"), ("probe", "1.1.1.1")]:
            with patch.object(diag, "sample_path") as proc, self.assertRaises(ValueError):
                diag.compare(action, target)
            proc.assert_not_called()
        with patch.object(diag, "output") as run, self.assertRaises(ValueError):
            diag.inspect_route("invalid; other")
        run.assert_not_called()

    def test_route_marks_and_family(self):
        with patch.object(diag, "output", return_value='[{"dev":"lan"}]') as run:
            self.assertEqual(diag.route("0x2024", "2001:db8::1"), "lan")
            self.assertIn("-6", run.call_args.args)
            self.assertIn("0x2024", run.call_args.args)
            self.assertEqual(diag.route("not-a-mark"), "")
            self.assertEqual(run.call_count, 1)

    def test_guard_diagnostic_depends_on_installed_version(self):
        rows = [
            dict(priority=1000, fwmark="0x2024", table=254, suppress_prefixlen=1),
            dict(priority=1001, fwmark="0x2024", table=100),
        ]

        def result(tag):
            def answer(*cmd, **kwargs):
                return json.dumps(rows) if "rule" in cmd else ""

            with (
                patch.object(diag.updates, "installed", return_value=tag),
                patch.object(diag, "output", answer),
                patch.object(diag, "config", return_value={}),
            ):
                return next(r for r in diag.extra_checks() if r["title"] == "Политика IPv4")

        self.assertTrue(result("v2.1.0-rc.7")["ok"])
        self.assertFalse(result("v2.1.0-rc.8")["ok"])
        rows.append(dict(priority=1002, fwmark="0x2024", protocol="242", action="7"))
        self.assertTrue(result("v2.1.0-rc.8")["ok"])
        rows[-1]["iif"] = "tun0"
        self.assertFalse(result("v2.1.0-rc.8")["ok"])

    def test_conflict_detection(self):
        def answer(*cmd, **kwargs):
            if cmd[0] == "ip" and "rule" in cmd:
                return json.dumps(
                    [
                        dict(priority=999, fwmark="0x88", table=300),
                        dict(priority=1001, fwmark="0x2024", table=100),
                    ]
                )
            if cmd[0] == "ip" and "link" in cmd:
                return json.dumps([dict(ifname="amn0", flags=["UP"])])
            if cmd[0] == "pgrep":
                return "42"
            return ""

        with patch.object(diag, "output", answer), patch.object(diag, "config", return_value={}):
            results = {r["title"]: r for r in diag.extra_checks()}
        self.assertIn("пересечения", results["Политика IPv4"]["value"])
        self.assertFalse(results["Политика IPv6"]["ok"])
        self.assertEqual(results["Туннели"]["value"], "amn0")
        self.assertIn("активен", results["zapret"]["value"])

    def test_external_ip_response_validated(self):
        with patch.object(
            diag.sp, "check_output", side_effect=["198.51.100.1\n", "<h1>search</h1>"]
        ) as cmd:
            self.assertEqual(diag.sample_path("launcher", "ip", ""), "198.51.100.1")
            self.assertEqual(diag.sample_path("launcher", "ip", ""), "Проверка не удалась")
            self.assertIn("--noproxy", cmd.call_args.args[0])
