"""Session sockets must not turn a late network service into a boot prerequisite."""
import configparser
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMON = ROOT / "systemd/system"


def unit(path):
    # Some service templates have more than one ConditionPathExists.
    parser = configparser.ConfigParser(interpolation=None, strict=path.suffix == ".socket")
    with path.open() as stream:
        parser.read_file(stream)
    return parser


class SocketOrdering(unittest.TestCase):
    def test_explicit_socket_lifecycle(self):
        expected = (
            COMMON / "novpn-traffic@.socket",
            COMMON / "novpn-torrent@.socket",
            ROOT / "extension/systemd/novpn-apps@.socket",
            ROOT / "lab/systemd/novpn-apps@.socket",
        )
        for path in expected:
            with self.subTest(path=path):
                config = unit(path)
                props = config["Unit"]
                self.assertFalse(props.getboolean("DefaultDependencies", fallback=True))
                self.assertNotIn("sockets.target", props["Before"].split())
                for key in ("Requires", "After"):
                    self.assertIn("sysinit.target", props[key].split())
                for key in ("Conflicts", "Before"):
                    self.assertIn("shutdown.target", props[key].split())
                self.assertIn("user@%i.service", props["BindsTo"].split())
                self.assertEqual(config["Socket"]["SocketUser"], "%i")
                self.assertEqual(config["Socket"]["SocketMode"], "0600")
                self.assertTrue(config["Socket"].getboolean("RemoveOnStop"))

    def test_routing_is_still_ordered_before_clients(self):
        for name in ("traffic", "torrent"):
            props = unit(COMMON / f"novpn-{name}@.socket")["Unit"]
            for key in ("After", "PartOf"):
                self.assertIn("novpn-route.service", props[key].split())
        for base in ("extension", "lab"):
            session = unit(ROOT / base / "systemd/novpn-split-session@.service")["Unit"]
            for key in ("Requires", "After"):
                self.assertIn("novpn-route.service", session[key].split())
            self.assertIn("novpn-apps@%i.socket", session["Wants"].split())
            self.assertIn("novpn-apps@%i.socket", session["Before"].split())
            self.assertIn("user@%i.service", session["Before"].split())
        socket = unit(ROOT / "extension/systemd/novpn-apps@.socket")["Unit"]
        self.assertIn("user@%i.service", socket["Before"].split())


if __name__ == "__main__":
    unittest.main()
