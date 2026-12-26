import os
import subprocess as sp
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gui"))
import diagnostics
import rules

DESKTOP = b"""[Desktop Entry]
Type=Application
Name=Example
DBusActivatable=true
Exec=/example %U
[Desktop Action More]
Exec=/example --more
"""
BRIDGE = (ROOT / "bin/steam-bridge").read_bytes()


class DesktopTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = self.home = Path(temp.name)
        env = patch.dict(
            os.environ,
            HOME=str(home),
            XDG_DATA_HOME=str(home / "local"),
            XDG_CONFIG_HOME=str(home / "config"),
            XDG_DATA_DIRS=str(home / "system"),
            XDG_STATE_HOME=str(home / "state"),
        )
        env.start()
        self.addCleanup(env.stop)
        self.r = r = rules.Rules(BRIDGE)
        for folder in (r.local, r.auto, r.system[0]):
            folder.mkdir(parents=True)
        self.name = "app.desktop"
        self.src = r.system[0] / self.name
        self.src.write_bytes(DESKTOP)
        self.dest = r.local / self.name
        self.auto = r.auto / self.name
        self.library = home / ".local/share/Steam/steamapps"
        self.library.mkdir(parents=True)
        lib = home / "other disk"
        (self.library / "libraryfolders.vdf").write_text(f'"path" "{lib}"')
        (lib / "steamapps").mkdir(parents=True)
        (lib / "steamapps/appmanifest_42.acf").write_text('"appid" "42"\n"name" "Test"')
        r.scan()

    def apply(self, choices):
        self.r.apply(choices)
        self.r.scan()

    def test_exact_autostart_round_trip(self):
        other = self.r.auto / "myapp.desktop"
        other.write_bytes(rules.patched(DESKTOP))
        self.auto.write_bytes(DESKTOP)
        self.apply({self.name: 1})
        direct = self.dest.read_text()
        self.assertNotIn("DBusActivatable", direct)
        self.assertEqual(direct.count("Exec=/usr/local/bin/novpn "), 2)
        self.assertEqual(self.auto.read_text(), direct)
        self.apply({self.name: 0})
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.auto.read_bytes(), DESKTOP)
        self.assertEqual(self.src.read_bytes(), DESKTOP)
        self.assertEqual(other.read_text(), direct)

    def test_local_restored(self):
        self.dest.write_bytes(DESKTOP)
        self.dest.chmod(0o700)
        self.apply({self.name: 1})
        self.apply({self.name: 0})
        self.assertEqual(rules.snapshot(self.dest), (DESKTOP, 0o700))

    def test_refuse_changed_local(self):
        self.apply({self.name: 1})
        self.dest.write_bytes(self.dest.read_bytes() + b"# change\n")
        with self.assertRaises(ValueError):
            self.apply({self.name: 0})
        self.assertTrue(self.dest.read_bytes().endswith(b"# change\n"))

    def test_batch_rollback(self):
        real = rules.write

        def fail(path, value):
            if path == self.r.helper:
                raise OSError("disk error")
            real(path, value)

        with patch.object(rules, "write", fail), self.assertRaises(OSError):
            self.apply({self.name: 1, "42": 2})
        self.assertFalse(self.dest.exists())
        self.assertFalse((self.r.games / "42").exists())

    def test_preserve_custom_helper(self):
        self.r.helper.parent.mkdir(parents=True)
        self.r.helper.write_text("custom")
        with self.assertRaises(ValueError):
            self.apply({self.name: 1, "42": 1})
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.r.helper.read_text(), "custom")

    def test_steam_game_routes(self):
        self.assertEqual(self.r.entries["42"]["title"], "Test")
        conf = self.home / "novpn.conf"
        conf.write_text("NOVPN_IFACE=wifi\nNOVPN_STEAM_FIRST_SOCKET=0\n")
        helper = self.home / "helper"
        helper.write_bytes((ROOT / "bin/novpn-steam-shell").read_bytes())
        helper.chmod(0o755)
        stub = self.home / "novpn-first"
        sp.run(["rustc", "--edition=2021", ROOT / "tests/steam_stub.rs", "-o", stub], check=True)
        core = self.home / "novpn-core"
        core.touch(mode=0o755)
        for choice, prefix, result in [
            (2, "", "vpn 1 none"),
            (2, "novpn ", "direct 0 wifi"),
            (1, "", "direct 0 wifi"),
            (1, "viavpn ", "vpn 1 none"),
            (0, "", "direct 0 wifi"),
        ]:
            self.apply({"42": choice})
            script = self.r.helper.read_text().replace(
                "/run/host/usr/local/lib/novpn/novpn-steam-shell", str(helper)
            )
            cmd = (
                prefix
                + 'echo "$NOVPN_ROUTE" "$STEAM_LAUNCH_WRAPPER_SCOPE" "${SYSTEMD_NSS_RESOLVE_INTERFACE-none}"'
            )
            cmd += ' "$NOVPN_GAME_SOURCE"'
            result += " explicit" if prefix else (" rule" if choice else " client")
            for args in [[cmd], ["-c", cmd]]:
                result_text = sp.check_output(
                    ["sh", "-c", script, "bridge", *args],
                    text=True,
                    env=dict(
                        HOME=str(self.home),
                        SteamAppId="42",
                        NOVPN_ROUTE="direct",
                        SYSTEMD_NSS_RESOLVE_INTERFACE="old",
                    ),
                )
                self.assertEqual(result_text.strip(), result)
        self.assertFalse((self.r.games / "42").exists())

    def test_native_torrent_autostart_round_trip(self):
        raw = DESKTOP.replace(b"/example", b"/usr/bin/qbittorrent")
        self.src.write_bytes(raw)
        self.auto.write_bytes(raw)
        self.r.scan()
        self.assertTrue(self.r.entries[self.name]["strict"])
        self.apply({self.name: 3})
        self.assertEqual(self.r.entries[self.name]["mode"], 3)
        for file in (self.dest, self.auto):
            self.assertEqual(file.read_text().count("Exec=/usr/local/bin/novpn --torrent "), 2)
            self.assertIn("qbittorrent %U", file.read_text())
            self.assertNotIn("DBusActivatable", file.read_text())
        self.apply({self.name: 0})
        self.assertEqual(self.auto.read_bytes(), raw)
        self.assertFalse(self.dest.exists())

    def test_hydra_launcher(self):
        for cmd in (
            "/opt/hydra/hydra",
            "/opt/hydra-neo/hydra",
            "hydralauncher",
            "hydra-launcher",
            '"/home/user/My Apps/hydralauncher-4.4.3.AppImage"',
            "Hydra-Neo-5.0-abc-x86_64.AppImage",
        ):
            with self.subTest(cmd=cmd):
                raw = (
                    f"[Desktop Entry]\nType=Application\nName=Hydra\nCategories=Game;\nExec={cmd} %U\n"
                ).encode()
                self.src.write_bytes(raw)
                self.auto.write_bytes(raw)
                self.r.scan()
                self.assertEqual(rules.category_choices(self.r.entries, "torrents", 3), ({self.name: 3}, []))
                self.assertEqual(self.r.entries[self.name]["mode"], 0)
                self.apply({self.name: 3})
                self.assertEqual(self.r.entries[self.name]["category"], "torrents")
                for path in (self.dest, self.auto):
                    self.assertIn(f"Exec={rules.NOVPN} --torrent {cmd} %U", path.read_text())
                self.apply({self.name: 0})
                self.assertEqual(self.auto.read_bytes(), raw)
                self.assertFalse(self.dest.exists())

    def test_hydra_exclusions(self):
        for cmd in ("hydra", "/usr/bin/hydra", "hydraulic", "Hydra-Editor.AppImage"):
            self.src.write_bytes(DESKTOP.replace(b"/example", cmd.encode()))
            row = rules.desktop_entry(self.src)
            self.assertNotEqual(row["category"], "torrents")
            self.assertFalse(row["strict"])
        for cmd in ("flatpak run io.example.Hydra", "hydralauncher %U\n[Desktop Action Web]\nExec=firefox"):
            self.src.write_text(
                "[Desktop Entry]\nType=Application\nName=Hydra\nCategories=Game;\n"
                f"MimeType=x-scheme-handler/hydralauncher;\nExec={cmd}\n"
            )
            row = rules.desktop_entry(self.src)
            self.assertEqual(row["category"], "torrents")
            self.assertFalse(row["strict"])
            with self.assertRaises(ValueError):
                rules.patched(self.src.read_bytes(), 3)

    def test_bulk_category_selection(self):
        for name, cmd in (
            ("t", "transmission-qt"),
            ("flat", "flatpak run org.qbittorrent.qBittorrent"),
            ("vpn", "AmneziaVPN"),
            ("box", "/opt/Pinokio/pinokio"),
            ("web", "chrome"),
        ):
            (self.r.system[0] / (name + ".desktop")).write_text(
                f"[Desktop Entry]\nType=Application\nName={name}\nExec={cmd} %U\nCategories=Network;WebBrowser;\n"
                + ("MimeType=x-scheme-handler/magnet;\n" if name == "flat" else "")
            )
        self.r.scan()
        bulk, skipped = rules.category_choices(self.r.entries, "torrents", 3)
        self.assertEqual(bulk, {"t.desktop": 3})
        self.assertEqual(skipped, ["flat.desktop"])
        self.assertEqual(self.r.entries["vpn.desktop"]["category"], "vpn")
        self.assertEqual(self.r.entries["box.desktop"]["category"], "ai")
        self.assertEqual(self.r.entries["web.desktop"]["category"], "browsers")
        for group, mode in [("vpn", 1), ("ai", 3), ("torrents", 2), ("unknown", 1)]:
            with self.assertRaises(ValueError):
                rules.category_choices(self.r.entries, group, mode)
        for key in ["flat.desktop", "vpn.desktop", "web.desktop", "42"]:
            with self.assertRaises(ValueError):
                self.apply({key: 3})
        self.apply(bulk)
        self.assertEqual(self.r.entries["t.desktop"]["mode"], 3)
        self.assertEqual(self.r.entries["web.desktop"]["mode"], 0)
        self.assertEqual(self.r.entries["vpn.desktop"]["mode"], 0)

    def test_cli_category_preview(self):
        self.src.write_bytes(DESKTOP.replace(b"/example", b"qbittorrent"))
        with (
            patch.object(rules, "refresh_menus"),
            patch.object(rules, "check_torrent") as guard,
            patch.object(sys, "argv", ["novpn-desktop", "category", "torrents", "--mode=torrent"]),
        ):
            rules.desktop_cli()
            self.assertFalse(self.dest.exists())
            guard.assert_not_called()
            sys.argv.append("--apply")
            guard.side_effect = ValueError("no guard")
            with self.assertRaisesRegex(ValueError, "no guard"):
                rules.desktop_cli()
            self.assertFalse(self.dest.exists())
            guard.side_effect = None
            rules.desktop_cli()
            self.assertEqual(guard.call_count, 2)
            self.assertIn("--torrent qbittorrent %U", self.dest.read_text())
            sys.argv[3] = "--mode=system"
            rules.desktop_cli()
            self.assertFalse(self.dest.exists())

    def test_cli_preflight_failures(self):
        with patch.object(rules, "strict_support", return_value=""), patch.object(rules.sp, "run") as run:
            run.return_value.returncode = 1
            run.return_value.stderr = "invalid scope"
            with self.assertRaisesRegex(ValueError, "invalid scope"):
                rules.check_torrent()
            self.assertEqual(run.call_args.args[0], [rules.NOVPN, "--torrent", "--check"])
            run.side_effect = rules.sp.TimeoutExpired("probe", 18)
            with self.assertRaisesRegex(ValueError, "не ответила"):
                rules.check_torrent()

    def test_cli_no_accidental_downgrade(self):
        for command in [b"qbittorrent", b"AmneziaVPN"]:
            self.src.write_bytes(DESKTOP.replace(b"/example", command))
            for name in (self.name, str(self.src)):
                with (
                    patch.object(sys, "argv", ["novpn-desktop", "add", name]),
                    self.assertRaises(ValueError),
                ):
                    rules.desktop_cli()
                self.assertFalse(self.dest.exists())

    def test_invalid_key(self):
        with self.assertRaises(ValueError):
            self.apply({"../app.desktop": 1})
        self.assertFalse(self.dest.exists())

    def test_no_service_data(self):
        with patch.object(diagnostics, "output", return_value=None):
            self.assertFalse(diagnostics.diagnostics()["good"])
            self.assertIsNone(diagnostics.processes())

    def test_live_status(self):
        def fake(*args):
            if args[0] == "ip":
                return '[{"dev":"lan"}]' if "mark" in args else '[{"dev":"tun0"}]'
            if args[0] == "systemctl":
                return "active"
            return "direct   example.scope: example x2\nvia VPN  test.scope: test"

        with (
            patch.object(diagnostics, "output", fake),
            patch.object(diagnostics, "config", return_value={"IFACE": "lan"}),
        ):
            info = diagnostics.diagnostics()
            self.assertTrue(info["good"])
            self.assertEqual([row["value"] for row in info["rows"][:2]], ["lan", "tun0"])
            self.assertEqual([row["ok"] for row in diagnostics.processes()], [True, False])

    def test_upstream_shortcut_changed(self):
        self.apply({self.name: 1})
        latest = DESKTOP.replace(b"/example", b"/updated")
        self.src.write_bytes(latest)
        self.apply({self.name: 2})
        self.assertIn(b"--dns=system /updated", self.dest.read_bytes())
        self.apply({self.name: 0})
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.src.read_bytes(), latest)

    def test_remove_after_uninstall(self):
        self.apply({self.name: 1})
        self.src.unlink()
        self.apply({self.name: 0})
        self.assertFalse(self.dest.exists())

    def test_no_loss_of_local_edits_when_system_changed(self):
        self.apply({self.name: 1})
        self.src.write_bytes(DESKTOP + b"# updated package\n")
        self.dest.write_bytes(self.dest.read_bytes() + b"# local edit\n")
        with self.assertRaisesRegex(ValueError, "изменён"):
            self.apply({self.name: 0})
        self.assertTrue(self.dest.read_bytes().endswith(b"# local edit\n"))

    def test_transaction_rechecks_user_file(self):
        self.dest.write_bytes(DESKTOP)

        def concurrently(actual, tx):
            self.dest.write_bytes(DESKTOP + b"# simultaneous edit\n")

        with self.assertRaisesRegex(ValueError, "изменился"):
            self.r.apply({self.name: 1}, concurrently)
        self.assertTrue(self.dest.read_bytes().endswith(b"# simultaneous edit\n"))
        self.assertFalse(self.dest.with_suffix(".desktop.novpn-bak").exists())

    def test_cli_ambiguous_names(self):
        other = self.r.system[0] / "app-alt.desktop"
        other.write_bytes(DESKTOP)
        with (
            patch.object(sys, "argv", ["novpn-desktop", "add", "example"]),
            self.assertRaisesRegex(ValueError, "Уточните"),
        ):
            rules.desktop_cli()
        self.assertFalse(self.dest.exists())

    def test_known_bridge_backup(self):
        self.r.helper.parent.mkdir(parents=True)
        self.r.helper.write_bytes(b"old")
        with patch.object(rules, "OLD_BRIDGES", {rules.hashlib.sha256(b"old").hexdigest()}):
            self.assertTrue(self.r.install_bridge())
        self.assertTrue(self.r.install_bridge())
        self.assertEqual(self.r.helper.with_suffix(".novpn-bak").read_bytes(), b"old")
        self.assertEqual(self.r.helper.read_bytes(), BRIDGE)

    def test_artwork_in_all_steam_layouts(self):
        cache = self.home / ".local/share/Steam/appcache/librarycache"
        for filename in [
            "42_header.jpg",
            "42/header.jpg",
            "42/abc/header.jpg",
            "42/library_header_russian.jpg",
            "42/hash/library_header_russian.jpg",
            "42/hash/library_header.jpg",
            "42/library_hero.jpg",
        ]:
            path = cache / filename
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            with self.subTest(filename=filename):
                self.assertEqual(next(self.r.steam())["icon"], path.as_uri())
            path.unlink()
