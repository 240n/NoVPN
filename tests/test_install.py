import subprocess as sp
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import install as inst


def gateway(name, metric=10):
    return dict(dev=name, metric=metric, gateway="192.0.2.1", dst="default")


def device(name, kind=None, state="UP"):
    return dict(
        ifname=name,
        operstate=state,
        flags=["UP"],
        link_type="ether",
        linkinfo={"info_kind": kind} if kind else {},
    )


class Networks(unittest.TestCase):
    def pick(self, routes, devices, override=None):
        return inst.select_interface(routes, devices, {d["ifname"] for d in devices}, override)

    def test_vpn_lower_metric(self):
        routes = [gateway("amn1", 1), gateway("wire", 2), gateway("wifi", 100)]
        links = [device("amn1", "tun"), device("wire", "wireguard"), device("wifi")]
        self.assertEqual(self.pick(routes, links), "wifi")

    def test_down_and_virtual(self):
        for link in [
            device("lan", state="DOWN"),
            device("wg9"),
            device("lo"),
            device("virtual", "veth"),
            device("virtual", "bridge"),
            device("tun7"),
        ]:
            with self.subTest(link=link), self.assertRaises(ValueError):
                self.pick([gateway(link["ifname"])], [link], link["ifname"])

    def test_route_selection(self):
        routes = [gateway("wifi", 600), gateway("lan", 100)]
        links = [device("lan"), device("wifi", "wireless")]
        self.assertEqual(self.pick(routes, links), "lan")
        self.assertEqual(self.pick(routes, links, "wifi"), "wifi")
        routes[1]["metric"] = 600
        with self.assertRaisesRegex(ValueError, "--iface"):
            self.pick(routes, links)
        self.assertEqual(self.pick(routes, links, "wifi"), "wifi")
        routes[1]["flags"] = ["linkdown"]
        self.assertEqual(self.pick(routes, links), "wifi")

    def test_no_gateway(self):
        for routes in [[], [dict(dev="lan", dst="default")], [gateway("other")]]:
            with self.assertRaises(ValueError):
                self.pick(routes, [device("lan")])
        with self.assertRaises(ValueError):
            inst.select_interface([gateway("lan")], [device("lan")], set())

    def test_installed_version_is_not_offered_again(self):
        version = (inst.SRC / "VERSION").read_text().strip()
        with (
            patch.object(inst, "output", return_value="installed"),
            patch.object(inst.updates, "installed", return_value=version),
            patch("builtins.input") as prompt,
            patch("builtins.print"),
        ):
            self.assertFalse(inst.confirm_state(None, False))
            self.assertFalse(inst.confirm_state("installed", False))
            self.assertTrue(inst.confirm_state("installed", False, repair=True))
            self.assertTrue(inst.confirm_state(None, True))
            prompt.assert_not_called()
            with self.assertRaises(ValueError):
                inst.confirm_state("fresh", False)

    def test_update(self):
        old = 'NOVPN_IFACE=old\nNOVPN_STEAM_VIA_VPN="123"\nNOVPN_VIA_VPN=""\n'
        cfg = inst.config(old, "wifi")
        self.assertIn("NOVPN_IFACE=wifi\n", cfg)
        self.assertNotIn("old", cfg)
        self.assertIn('NOVPN_STEAM_VIA_VPN="123"', cfg)
        self.assertIn('NOVPN_VIA_VPN=""', cfg)
        self.assertEqual(inst.config(cfg, "wifi"), cfg)
        with self.assertRaises(ValueError):
            inst.config(old, "bad;name")
        with self.assertRaises(ValueError):
            inst.config(old + old, "wifi")

    def test_new_install(self):
        files = inst.payload("ethernet")
        self.assertIn(b"NOVPN_IFACE=ethernet", files[inst.CONF][0])
        self.assertIn(b"2.21.0.0/16", files[inst.CONF][0])
        dns = files[Path("/etc/novpn-dns.conf")][0]
        self.assertEqual(dns.count(b"@ethernet"), 2)
        self.assertNotIn(b"{{", dns)
        self.assertEqual(len(files), 46)
        index = inst.integrity.parse_index(files[inst.integrity.INDEX][0])
        self.assertEqual(len(index["files"]), 43)
        self.assertNotIn(str(inst.CONF), index["files"])
        self.assertEqual(files[inst.build_native.DIAG_DEST][0][:4], b"\x7fELF")
        self.assertNotIn(inst.OLD_TIMER, files)
        self.assertIn(Path("/etc/systemd/system/novpn-network.service"), files)
        self.assertIn(Path("/etc/systemd/system/novpn-domains.service"), files)
        self.assertEqual(files[inst.build_native.NET_DEST][0][:4], b"\x7fELF")
        self.assertEqual(files[inst.build_native.CORE_DEST][0][:4], b"\x7fELF")
        self.assertTrue(set(files).isdisjoint(inst.RETIRED))
        for path, (data, _) in files.items():
            if path.name.endswith(".service"):
                self.assertNotIn(b"python", data)
        self.assertEqual(files[Path("/usr/local/lib/novpn/novpn-steam-rs")][0][:4], b"\x7fELF")

    def test_game_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "novpn.conf"
            conf.write_text('NOVPN_IFACE=wifi\nNOVPN_STEAM_FIRST_SOCKET=0\nNOVPN_STEAM_VIA_VPN="123"\n')
            helper = Path(tmp) / "novpn-first"
            sp.run(["rustc", "--edition=2021", inst.SRC / "tests/steam_stub.rs", "-o", helper], check=True)
            for app, prefix, result in [
                ("42", "", "0 wifi"),
                ("42", "viavpn ", "1 unset"),
                ("123", "", "1 unset"),
                ("123", "novpn ", "0 wifi"),
            ]:
                cmd = prefix + 'echo "$STEAM_LAUNCH_WRAPPER_SCOPE" "${SYSTEMD_NSS_RESOLVE_INTERFACE-unset}"'
                env = dict(NOVPN_ROUTE="direct", SteamAppId=app, SYSTEMD_NSS_RESOLVE_INTERFACE="old")
                cmd += ' "$NOVPN_GAME_ID" "$NOVPN_GAME_MODE" "$NOVPN_GAME_SOURCE"'
                source = "explicit" if prefix else ("global" if app == "123" else "client")
                mode = "direct" if result.startswith("0") else "vpn"
                result += f" {app} {mode} {source}"
                actual = sp.check_output([helper, cmd], env=env, text=True)
                self.assertEqual(actual.strip(), result)

    def test_first_socket_guard_arguments_and_packet_only_mode(self):
        with tempfile.TemporaryDirectory(prefix="Steam launch ") as tmp:
            root = Path(tmp)
            conf = root / "novpn.conf"
            helper = root / "novpn-steam-shell"
            # Script under a path containing spaces. No host paths or services.
            helper.write_bytes((inst.SRC / "bin/novpn-steam-shell").read_bytes())
            helper.chmod(0o755)
            stub = root / "novpn-first"
            sp.run(["rustc", "--edition=2021", inst.SRC / "tests/steam_stub.rs", "-o", stub], check=True)

            def run(cfg, prefix, command):
                conf.write_text("NOVPN_IFACE=wifi\nNOVPN_MARK=0xf0002024\n" + cfg + "\n")
                return sp.check_output(
                    [helper, "-c", prefix + command, "arg 0", "arg 1"],
                    text=True,
                    env={
                        "NOVPN_ROUTE": "direct",
                        "NOVPN_DNS": "direct",
                        "SYSTEMD_NSS_RESOLVE_INTERFACE": "old",
                        "SteamAppId": "570",
                    },
                ).splitlines()

            cmd = 'printf "%s" "not executed before verification"'
            self.assertEqual(
                run("", "", cmd), ["shell", "0xf0002024", cmd, "arg 0", "arg 1", "direct", "wifi", "0"]
            )
            for cfg, prefix in [
                ("NOVPN_BPF=0", "viavpn "),
                ("NOVPN_STEAM_GAMES=0", ""),
                ("NOVPN_STEAM_VIA_VPN=570", ""),
            ]:
                self.assertEqual(
                    run(cfg, prefix, cmd), ["shell", "vpn", cmd, "arg 0", "arg 1", "none", "none", "0"]
                )
            self.assertEqual(run("NOVPN_BPF=0", "", "echo packet-only"), ["packet-only"])
            self.assertEqual(run("NOVPN_STEAM_FIRST_SOCKET=0", "", "echo legacy"), ["legacy"])
            self.assertEqual(
                run("NOVPN_STEAM_FIRST_SOCKET=0", "viavpn ", "echo legacy-via"), ["legacy-via"]
            )

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new = root / "one", root / "two"
            old.write_bytes(b"before")
            user = SimpleNamespace(pw_name="demo", pw_uid=1234, pw_dir=tmp)

            def fake(*args, **kwargs):
                if args[0] == "start" and kwargs.get("check", True):
                    raise RuntimeError("simulated failure")
                return False

            with (
                patch.object(inst, "BACKUPS", root / "backups"),
                patch.object(inst.addon_install, "Addon"),
                patch.object(inst, "other_sessions", return_value=[]),
                patch.object(inst, "system", fake),
                patch.object(inst.sp, "run") as run,
            ):
                with self.assertRaisesRegex(RuntimeError, "simulated failure"):
                    inst.apply({old: (b"update", 0o644), new: (b"new", 0o644)}, user)
                run.assert_not_called()
            self.assertEqual(old.read_bytes(), b"before")
            self.assertFalse(new.exists())
