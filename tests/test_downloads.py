"""The manual Steam edge report is local and never accepts arbitrary rich text."""
import copy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "gui"), str(ROOT / "lib")]
import diagnostics

HOST = "cache1-fra1.steamcontent.com"
OTHER = "cache9-tyo3.steamcontent.com"


def sample():
    return dict(schema=1, state="saved", via="vpn", examples=False, rows=[
        dict(host=HOST, ip="151.8.8.7", ms=92, status="timeout", first=False),
        dict(host=OTHER, status="dns"),
        dict(host=HOST, ip="151.8.8.8", ms=76, status="ok", first=True),
        dict(host=HOST, ip="151.8.8.9", ms=51, status="ok", first=False),
    ])


class DownloadsTests(unittest.TestCase):
    def test_guest_and_release_use_the_same_activation_limit(self):
        # The socket worker exits after 450 ms of inactivity. Reopening the
        # window and waiting on a silent server are normal new activations.
        def limits(folder):
            unit = ROOT / folder / "systemd/novpn-apps@.service"
            return {line for line in unit.read_text().splitlines() if line.startswith("StartLimit")}

        actual = limits("extension")
        self.assertTrue(actual)
        self.assertEqual(limits("lab"), actual)

    def test_group_by_host_and_separate_dns_failures(self):
        report = diagnostics.download_report(sample())
        self.assertEqual((report["tested"], report["passed"]), (3, 2))
        self.assertEqual((report["servers"], report["available"]), (2, 1))
        self.assertEqual([r["preferred"] for r in report["rows"]], [False, True, False, False])
        self.assertEqual(report["rows"][1]["address"], "151.8.8.8")
        self.assertEqual([r["label"] for r in report["rows"][1:3]], ["Приоритет", "Резерв"])
        self.assertEqual(report["rows"][3]["label"], "Нет адреса DNS")

    def test_dedicated_cdn_hosts_and_explicit_examples(self):
        for name in ("steampipe.akamaized.net", "x.cdn.steampipe.steamcontent.com",
                     "a-b2.cdn.steampipe.steamcontent.com", "x" * 63 + ".cdn.steampipe.steamcontent.com"):
            value = sample()
            value["rows"][1]["host"] = name
            self.assertFalse(diagnostics.download_report(value)["examples"])
        for name in ("-bad", "a.b", "", "abc-", "x" * 64, "a_b"):
            value = sample()
            value["rows"][1]["host"] = name + ".cdn.steampipe.steamcontent.com"
            with self.assertRaises(ValueError):
                diagnostics.download_report(value)
        self.assertTrue(diagnostics.download_report({**sample(), "examples": True})["examples"])
        with self.assertRaises(ValueError):
            diagnostics.download_report({**sample(), "examples": 1})

    def test_directory_is_distinct_from_history_and_only_uses_vpn(self):
        report = diagnostics.download_report
        self.assertEqual(report(sample())["source"], "history")
        self.assertEqual(report({**sample(), "source": "directory"})["source"], "directory")
        offline = {**sample(), "state": "offline", "via": "dot", "examples": True, "source": "examples"}
        self.assertEqual(report(offline)["source"], "examples")
        for value in (dict(source="bad"), dict(source="directory", via="dot", state="offline"),
                      dict(source="directory", examples=True), dict(source="examples", examples=True),
                      dict(source="<b>Valve</b>"), dict(source="examples", via="dot",state="offline")):
            with self.assertRaises(ValueError):
                report({**sample(), **value})
        with self.assertRaisesRegex(ValueError, "каталога Valve через VPN"):
            report(dict(schema=1, state="error", reason="directory"))

    def test_no_saved_claim_for_preview_or_stale_route(self):
        for state in ("offline", "unsaved", "changed"):
            value = sample()
            value.update(state=state, via="dot" if state == "offline" else "vpn")
            rows = diagnostics.download_report(value)["rows"]
            self.assertFalse(any(r["preferred"] for r in rows))
            self.assertEqual([r["label"] for r in rows if r["ok"]], ["Доступен", "Доступен"])
        value = sample()
        value.update(state="empty")
        value["rows"][2].update(status="http-403", first=False)
        value["rows"][3].update(status="tls")
        report = diagnostics.download_report(value)
        self.assertEqual(report["available"], 0)
        self.assertEqual(report["rows"][1]["label"], "HTTP 403")

    def test_invalid_claims_and_unsafe_input(self):
        for changes in ({"schema": True}, {"via": "dot"}, {"state": "empty"},
                        {"state": "bad"}, {"rows": []}, {"rows": sample()["rows"]*4}):
            with self.assertRaises(ValueError):
                diagnostics.download_report({**sample(), **changes})
        for row in ({"first": True}, {"first": 0}, {"ip": "0.0.0.0"}, {"ip": "192.168.3.4"},
                    {"ip": "198.18.96.5"}, {"ip": "224.0.0.1"}, {"ip": "my.domain"},
                    {"host": "<b>login</b>"}, {"host": "cache1-fra1.steamcontent.com.evil"},
                    {"ms": -1}, {"ms": True}, {"ms": 100000}, {"status": "http-200"},
                    {"status": "http-302 <a href='url'>"}, {"status": "ok"}):
            value = sample()
            value["rows"][0].update(row)
            with self.assertRaises(ValueError):
                diagnostics.download_report(value)
        for replacement in (0, 1, 2):
            value = sample()
            value["rows"][3] = copy.deepcopy(value["rows"][replacement])
            with self.assertRaises(ValueError):
                diagnostics.download_report(value)

    def test_steam_check_cannot_be_started_by_arbitrary_site_diagnostics(self):
        with self.assertRaises(ValueError):
            diagnostics.connection_args({}, dict(mode="direct", profile="steam-downloads"))
        for reason in ("route", "tunnel"):
            with self.assertRaises(ValueError):
                diagnostics.download_report(dict(schema=1, state="error", reason=reason))


if __name__ == "__main__":
    unittest.main()
