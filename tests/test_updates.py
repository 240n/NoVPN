"""Black-box checks of the release client, with no network or administrator access."""

import hashlib
import json
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gui"))
import updates as u


class UpdateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for key, path in [("INSTALLED", "VERSION"), ("SIGNERS", "trusted")]:
            patcher = patch.object(u, key, self.root / path)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.tag = "v2.0.0"
        self.asset = self.root / u.ASSET
        self.payload = b"#!/usr/bin/bash\nversion='v2.0.0'\nexit 99\n"
        self.asset.write_bytes(self.payload)
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.sums = self.root / "SHA256SUMS"
        self.sums.write_text(self.digest + "  " + u.ASSET + "\n")
        self.reply = json.dumps(
            {
                "tagName": self.tag,
                "body": "changes",
                "assets": [{"name": k, "size": 256} for k in (u.ASSET, "SHA256SUMS", u.ASSET + ".sig")],
            }
        )

    def test_numeric_versions(self):
        tags = ["v1.9.9", "v1.10.0", "v2.0.0-rc.2", "v2.0.0-rc.10", "v2.0.0", "v2.0.1-rc.1"]
        self.assertEqual(sorted(reversed(tags), key=u.version), tags)
        for bad in ["v2", "v01.2.0", "-v1.0.1", "v1.2.3-beta", "v1.2.3/../", "v1.2.3-rc.0", "v1.0.0\nmore"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                u.version(bad)

    def test_stable_and_installed_floor(self):
        with patch.object(u, "gh", return_value=self.reply):
            result = u.check("v2.0.0-rc.1")
            self.assertTrue(result["available"] and result["newer"] and result["signed"])
            u.INSTALLED.write_text("v2.1.0")
            self.assertFalse(u.check("v2.0.0-rc.1")["newer"])
            self.assertFalse(u.check("v3.0.0")["newer"])

    def test_stable_replaces_its_candidate_once(self):
        release = json.loads(self.reply)
        release.update(tagName="v2.2.0", isDraft=False, isPrerelease=False)
        with patch.object(u, "gh", return_value=json.dumps(release)):
            for installed in ("v1.0.0", "v2.2.0-rc.1"):
                u.INSTALLED.write_text(installed)
                self.assertTrue(u.check(installed)["newer"])
            u.INSTALLED.write_text("v2.2.0")
            self.assertFalse(u.check("v2.2.0-rc.1")["newer"])
        for flag in ("isDraft", "isPrerelease"):
            with (
                self.subTest(flag=flag),
                patch.object(u, "gh", return_value=json.dumps({**release, flag: True})),
                self.assertRaises(ValueError),
            ):
                u.check("v2.2.0-rc.1")

    def test_prerelease_rejected(self):
        with (
            patch.object(u, "gh", return_value=self.reply.replace("v2.0.0", "v2.0.0-rc.2")),
            self.assertRaises(ValueError),
        ):
            u.check("v1.0.0")

    def test_release_changed_before_download(self):
        with (
            patch.object(u, "gh", return_value=self.reply) as cli,
            self.assertRaisesRegex(ValueError, "изменился"),
        ):
            u.install_release("v1.0.0", "v1.1.0", self.fail)
        self.assertEqual(cli.call_count, 1)

    def test_reject_modified_ambiguous_or_symlink(self):
        self.asset.write_bytes(self.payload + b"changed")
        with self.assertRaisesRegex(ValueError, "Контрольная сумма"):
            u.verify(self.root, self.tag)
        self.asset.write_bytes(self.payload)
        self.sums.write_text(self.sums.read_text() * 2)
        with self.assertRaisesRegex(ValueError, "Контрольная сумма"):
            u.verify(self.root, self.tag)
        self.asset.unlink()
        self.asset.symlink_to(self.sums)
        with self.assertRaisesRegex(ValueError, "Неполный комплект"):
            u.verify(self.root, self.tag)

    def test_github_provenance(self):
        with patch.object(u, "gh", return_value="") as gh:
            self.assertEqual(u.verify(self.root, self.tag), self.digest)
            args = gh.call_args.args
            self.assertIn("--deny-self-hosted-runners", args)
            self.assertIn("refs/tags/" + self.tag, args)
            self.assertIn(u.REPO + "/.github/workflows/release.yml", args)
            with self.assertRaisesRegex(ValueError, "Версия установщика"):
                u.verify(self.root, "v2.0.1")
        with (
            patch.object(u, "gh", side_effect=ValueError("not verified")),
            self.assertRaisesRegex(ValueError, "происхождение"),
        ):
            u.verify(self.root, self.tag)

    def test_no_downgrade_to_untrusted_signer(self):
        u.SIGNERS.write_text("invalid")
        u.SIGNERS.chmod(0o666)
        with patch.object(u, "gh") as gh, self.assertRaisesRegex(ValueError, "владельца"):
            u.verify(self.root, self.tag)
        gh.assert_not_called()

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH unavailable")
    def test_real_openssh_signature_and_wrong_context(self):
        key = self.root / "throwaway"
        sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(key)], check=True)
        u.SIGNERS.write_text("novpn " + key.with_suffix(".pub").read_text())
        sp.run(
            [
                sys.executable,
                "-I",
                str(ROOT / "packaging/sign_release.py"),
                str(self.asset),
                "--key",
                str(key),
            ],
            check=True,
            capture_output=True,
        )
        # Only simulate root ownership. Use real verification of the bytes, signer and namespace.
        original = Path.lstat

        def owner(path):
            if path == u.SIGNERS:
                return SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644)
            return original(path)

        with patch.object(Path, "lstat", owner), patch.object(u, "gh") as cli:
            self.assertEqual(u.verify(self.root, self.tag), self.digest)
            with self.assertRaisesRegex(ValueError, "Подпись"):
                u.verify(self.root, "v2.0.1")
            self.asset.write_bytes(self.payload + b"#modified")
            self.sums.write_text(
                hashlib.sha256(self.asset.read_bytes()).hexdigest() + "  " + u.ASSET + "\n"
            )
            with self.assertRaisesRegex(ValueError, "Подпись"):
                u.verify(self.root, self.tag)
            (self.root / (u.ASSET + ".sig")).unlink()
            with self.assertRaisesRegex(ValueError, "Нет подписи"):
                u.verify(self.root, self.tag)
            cli.assert_not_called()

    def test_local_wrong_hash_and_downgrade(self):
        with self.assertRaisesRegex(ValueError, "Контрольная сумма"):
            u.install_local(self.asset, "0" * 64, self.tag, self.fail)
        with self.assertRaisesRegex(ValueError, "разных версий"):
            u.install_local(self.asset, self.digest, "v2.0.1", self.fail)
        for tag in [self.tag, "v2.1.0", "malformed"]:
            u.INSTALLED.write_text(tag)
            with self.assertRaisesRegex(ValueError, "Установленная версия"):
                u.install_local(self.asset, self.digest, self.tag, self.fail)

    def test_local_installer_is_private_copy(self):
        backup = Mock()

        def installer(args, **kwargs):
            backup.assert_called_once_with()
            file = Path(args[1])
            self.assertEqual(args[0], "/usr/bin/bash")
            self.assertNotEqual(file, self.asset)
            self.assertEqual(file.read_bytes(), self.payload)
            self.assertEqual(file.parent.stat().st_mode & 0o077, 0)
            u.INSTALLED.write_text(self.tag)
            return SimpleNamespace(returncode=0)

        with patch.object(u.sp, "run", side_effect=installer):
            self.assertEqual(u.install_local(self.asset, self.digest, self.tag, backup), self.tag)

    def test_cancelled_install_is_not_success(self):
        with (
            patch.object(u.sp, "run", return_value=SimpleNamespace(returncode=1)),
            self.assertRaisesRegex(ValueError, "отменена"),
        ):
            u.install_local(self.asset, self.digest, self.tag, lambda: None)

    def test_unsigned_download_does_not_run(self):
        def github(*args, **kwargs):
            if args[:2] == ("release", "view"):
                return self.reply
            if args[:2] == ("release", "download"):
                name = Path(args[args.index("--dir") + 1])
                for path in (self.asset, self.sums):
                    shutil.copyfile(path, name / path.name)
                return ""
            raise ValueError("not verified")

        with (
            patch.object(u, "gh", side_effect=github),
            patch.object(u.sp, "run") as launch,
            self.assertRaisesRegex(ValueError, "происхождение"),
        ):
            u.install_release("v1.0.0", self.tag, self.fail)
        launch.assert_not_called()

    def test_cli_errors_do_not_echo_environment(self):
        proc = sp.CompletedProcess([], 1, stdout="", stderr="not-for-display")
        with (
            patch.object(u, "github", return_value="gh"),
            patch.object(u.sp, "run", return_value=proc),
            self.assertRaises(ValueError) as err,
        ):
            u.gh("release", "view")
        self.assertNotIn("not-for-display", str(err.exception))
