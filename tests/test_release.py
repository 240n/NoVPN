import base64
import hashlib
import io
import os
from pathlib import Path
import subprocess as sp
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import install

ROOT = Path(__file__).resolve().parents[1]


class ReleaseTests(unittest.TestCase):
    def test_fresh_machine(self):
        # An absent unit returns non-zero until NoVPN is installed.
        def system(*args, check=True):
            self.assertFalse(check)
            return args[-1] in ('NetworkManager.service', 'systemd-resolved.service')

        def answer(*args):
            return '' if args[0] == 'ss' else '[]'

        with patch.object(install, 'system', system), patch.object(install, 'output', answer), \
             patch.object(install.sp, 'run'), patch.object(Path, 'exists', lambda p: p.name == 'cgroup.controllers'), \
             patch.object(Path, 'is_symlink', return_value=False):
            install.preflight(install.payload('demo0'))

    def test_installer(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)/'release test'
            script = dest/'NoVPN-Linux.sh'
            cmd = ['python3', str(ROOT/'packaging/build.py'), 'v1.0.0', '--output', str(dest)]
            sp.run(cmd, check=True, capture_output=True)
            data = script.read_bytes()
            sp.run(cmd, check=True, capture_output=True)
            self.assertEqual(data, script.read_bytes())
            self.assertEqual((dest/'SHA256SUMS').read_text().split()[0], hashlib.sha256(data).hexdigest())
            self.assertEqual(sp.check_output(['bash', script, '--version'], text=True).strip(), 'NoVPN v1.0.0')
            encoded = data.split(b"<<'NOVPN_PAYLOAD'\n")[1].split(b'\nNOVPN_PAYLOAD\n')[0]
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(encoded)), mode='r:gz') as tar:
                self.assertEqual(len(tar.getmembers()), 21)
                for entry in tar:
                    self.assertTrue(entry.isfile())
                    self.assertEqual((entry.uid, entry.gid, entry.mtime), (0, 0, 0))
                    self.assertEqual(tar.extractfile(entry).read(), (ROOT/entry.name).read_bytes())
            script.write_bytes(data.replace(encoded, b'A'+encoded[1:], 1))
            res = sp.run(['bash', script, '--check'], text=True, capture_output=True,
                         env={**os.environ, 'DISPLAY':'', 'WAYLAND_DISPLAY':''})
            self.assertNotEqual(res.returncode, 0)
            self.assertIn('повреждён', res.stderr)
