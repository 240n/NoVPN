import os
from pathlib import Path
import subprocess as sp
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import install as inst


def gateway(name, metric=10):
    return dict(dev=name, metric=metric, gateway='192.0.2.1', dst='default')


def device(name, kind=None, state='UP'):
    return dict(ifname=name, operstate=state, flags=['UP'], link_type='ether',
                linkinfo={'info_kind': kind} if kind else {})


class Networks(unittest.TestCase):
    def pick(self, routes, devices, override=None):
        return inst.select_interface(routes, devices, {d['ifname'] for d in devices}, override)

    def test_vpn_lower_metric(self):
        routes = [gateway('amn1', 1), gateway('wire', 2), gateway('wifi', 100)]
        links = [device('amn1', 'tun'), device('wire', 'wireguard'), device('wifi')]
        self.assertEqual(self.pick(routes, links), 'wifi')

    def test_down_and_virtual(self):
        for link in [device('lan', state='DOWN'), device('wg9'), device('lo'),
                     device('virtual', 'veth'), device('virtual', 'bridge'), device('tun7')]:
            with self.subTest(link=link), self.assertRaises(ValueError):
                self.pick([gateway(link['ifname'])], [link], link['ifname'])

    def test_route_selection(self):
        routes = [gateway('wifi', 600), gateway('lan', 100)]
        links = [device('lan'), device('wifi', 'wireless')]
        self.assertEqual(self.pick(routes, links), 'lan')
        self.assertEqual(self.pick(routes, links, 'wifi'), 'wifi')
        routes[1]['metric'] = 600
        with self.assertRaisesRegex(ValueError, '--iface'):
            self.pick(routes, links)
        self.assertEqual(self.pick(routes, links, 'wifi'), 'wifi')
        routes[1]['flags'] = ['linkdown']
        self.assertEqual(self.pick(routes, links), 'wifi')

    def test_no_gateway(self):
        for routes in [[], [dict(dev='lan', dst='default')], [gateway('other')]]:
            with self.assertRaises(ValueError):
                self.pick(routes, [device('lan')])
        with self.assertRaises(ValueError):
            inst.select_interface([gateway('lan')], [device('lan')], set())

    def test_update(self):
        old = 'NOVPN_IFACE=old\nNOVPN_STEAM_VIA_VPN="123"\nNOVPN_VIA_VPN=""\n'
        cfg = inst.config(old, 'wifi')
        self.assertIn('NOVPN_IFACE=wifi\n', cfg)
        self.assertNotIn('old', cfg)
        self.assertIn('NOVPN_STEAM_VIA_VPN="123"', cfg)
        self.assertIn('NOVPN_VIA_VPN=""', cfg)
        self.assertEqual(inst.config(cfg, 'wifi'), cfg)
        with self.assertRaises(ValueError):
            inst.config(old, 'bad;name')
        with self.assertRaises(ValueError):
            inst.config(old+old, 'wifi')

    def test_new_install(self):
        files = inst.payload('ethernet')
        self.assertIn(b'NOVPN_IFACE=ethernet', files[inst.CONF][0])
        self.assertIn(b'2.21.0.0/16', files[inst.CONF][0])
        dns = files[Path('/etc/novpn-dns.conf')][0]
        self.assertEqual(dns.count(b'@ethernet'), 2)
        self.assertNotIn(b'{{', dns)
        self.assertEqual(len(files), 18)

    def test_game_shell(self):
        script = (inst.SRC/'bin/novpn-steam-shell').read_text()
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp)/'novpn.conf'
            conf.write_text('NOVPN_IFACE=wifi\nNOVPN_STEAM_VIA_VPN="123"\n')
            script = script.replace('/run/host/etc/novpn.conf', str(conf)).replace('conf=/etc/novpn.conf', 'conf='+str(conf))
            for app, prefix, result in [('42', '', '0 wifi'), ('42', 'viavpn ', '1 unset'),
                                         ('123', '', '1 unset'), ('123', 'novpn ', '0 wifi')]:
                cmd = prefix + 'echo "$STEAM_LAUNCH_WRAPPER_SCOPE" "${SYSTEMD_NSS_RESOLVE_INTERFACE-unset}"'
                env = dict(os.environ, NOVPN_ROUTE='direct', SteamAppId=app, SYSTEMD_NSS_RESOLVE_INTERFACE='old')
                actual = sp.check_output(['/bin/sh', '-c', script, 'test', cmd], env=env, text=True)
                self.assertEqual(actual.strip(), result)

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old, new = root/'one', root/'two'
            old.write_bytes(b'before')
            user = SimpleNamespace(pw_name='demo', pw_uid=1234, pw_dir=tmp)
            def fake(*args, **kwargs):
                if args[0] == 'start' and kwargs.get('check', True):
                    raise RuntimeError('simulated failure')
                return False
            with patch.object(inst, 'BACKUPS', root/'backups'), patch.object(inst, 'system', fake), \
                 patch.object(inst.sp, 'run') as run:
                with self.assertRaisesRegex(RuntimeError, 'simulated failure'):
                    inst.apply({old:(b'update', 0o644), new:(b'new', 0o644)}, user)
                run.assert_not_called()
            self.assertEqual(old.read_bytes(), b'before')
            self.assertFalse(new.exists())
