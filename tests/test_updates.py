"""Black-box checks of the release client, with no network or administrator access."""

import hashlib
import io
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gui"))
import updates as u
sys.path.insert(0, str(ROOT / "tests"))
from public_release import PublicRelease


class UpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private = tempfile.TemporaryDirectory()
        cls.addClassCleanup(private.cleanup)
        cls.key = Path(private.name) / "test-publisher"
        if shutil.which("ssh-keygen"):
            sp.run([u.KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", cls.key], check=True)

    def sign(self, data, archive=False):
        if not self.key.exists():
            self.skipTest("OpenSSH unavailable")
        key = self.key.with_suffix(".pub").read_bytes()
        self.enterContext(patch.object(u, "PUBLISHER", b" ".join(key.split()[:2])))
        namespace = "novpn-linux-" + self.tag + ("-zip" if archive else "")
        return sp.check_output(
            [u.KEYGEN, "-q", "-Y", "sign", "-f", self.key, "-n", namespace], input=data
        )

    def sign_installer(self):
        self.signature.write_bytes(self.sign(self.payload))

    def mock_installer(self, handler):
        self.sign_installer()
        run = sp.run

        def commands(argv, **kwargs):
            if argv[0] == u.KEYGEN:
                return run(argv, **kwargs)
            self.assertEqual(argv[0], "/usr/bin/bash")
            return handler(argv, **kwargs)

        return patch.object(u.sp, "run", side_effect=commands)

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
        self.signature = self.root / (u.ASSET + ".sig")
        self.payload = b"#!/usr/bin/bash\nversion='v2.0.0'\nexit 99\n"
        self.asset.write_bytes(self.payload)
        self.digest = hashlib.sha256(self.payload).hexdigest()
        self.sums = self.root / "SHA256SUMS"
        self.sums.write_text(self.digest + "  " + u.ASSET + "\n")
        self.remote = PublicRelease(self.tag)
        self.release = self.remote.info
        self.remote.add(self.asset.name, self.payload)
        self.remote.add(self.sums.name, self.sums.read_bytes())
        self.remote.add(self.signature.name, b"placeholder")
        self.metadata = self.enterContext(patch.object(u.release_http, "metadata", side_effect=self.remote.metadata))
        self.download = self.enterContext(patch.object(u.release_http, "download", side_effect=self.remote.download))

    def add_zip(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr(u.ASSET, self.payload)
        self.zipped = payload.getvalue()
        self.name = f"NoVPN-{self.tag}-linux-x86_64.zip"
        self.archive = self.remote.add(self.name, self.zipped)
        self.zip_signature = self.sign(self.zipped, archive=True)
        self.zip_proof = self.remote.add(self.name + ".sig", self.zip_signature)
        self.folder = self.root / "Загрузки 1"
        self.expected = u.check("v1.0.0")

    def test_numeric_versions(self):
        tags = ["v1.9.9", "v1.10.0", "v2.0.0-rc.2", "v2.0.0-rc.10", "v2.0.0", "v2.0.1-rc.1"]
        self.assertEqual(sorted(reversed(tags), key=u.version), tags)
        for bad in ["v2", "v01.2.0", "-v1.0.1", "v1.2.3-beta", "v1.2.3/../", "v1.2.3-rc.0", "v1.0.0\nmore"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                u.version(bad)

    def test_public_stable_and_installed_floor(self):
        release = u.check("v2.0.0-rc.1")
        self.assertTrue(release["available"] and release["newer"] and release["signed"])
        self.assertNotIn("account", release)
        self.assertNotIn("accountId", release)
        self.assertEqual(release["notes"], "changes")
        self.assertEqual(self.remote.requests, [self.remote.path, self.remote.path + "/releases/latest"])
        u.INSTALLED.write_text("v2.1.0")
        self.assertFalse(u.check("v2.0.0-rc.1")["newer"])
        self.assertFalse(u.check("v3.0.0")["newer"])

    def test_stable_replaces_its_candidate_once(self):
        for installed in ("v1.0.0", "v2.0.0-rc.1"):
            u.INSTALLED.write_text(installed)
            self.assertTrue(u.check(installed)["newer"])
        u.INSTALLED.write_text(self.tag)
        self.assertFalse(u.check("v2.0.0-rc.1")["newer"])
        for bad in (dict(prerelease=True), dict(draft=True), dict(prerelease=None), dict(tag_name="v2.0.1-rc.1")):
            with self.subTest(bad=bad), patch.dict(self.release, bad), self.assertRaises(ValueError):
                u.check("v1.0.0")

    def test_only_newer_releases_have_update_actions(self):
        self.add_zip()
        for desktop, core in [
            (self.tag, self.tag), ("v1.0.0", self.tag), (self.tag, "v1.0.0"),
            ("v1.0.0", "v2.0.1-rc.1"), ("v2.0.1", self.tag), (self.tag, None)
        ]:
            with self.subTest(desktop=desktop, core=core):
                if core:
                    u.INSTALLED.write_text(core + "\n")
                else:
                    u.INSTALLED.unlink(missing_ok=True)
                result = u.check(desktop)
                self.assertFalse(result["newer"] or result["available"] or result["archive"])
        u.INSTALLED.write_text("v2.0.0-rc.10")
        current = u.check("v1.0.0")
        self.assertTrue(current["newer"] and current["available"] and current["archive"])
        u.INSTALLED.write_text(self.tag)
        self.assertFalse(u.for_installation("v1.0.0", current)["newer"])

    def test_external_install_cancels_pending_actions(self):
        self.add_zip()
        u.INSTALLED.write_text(self.tag)
        with self.assertRaisesRegex(ValueError, "уже установлена"):
            u.download_archive("v1.0.0", self.expected, self.folder)
        with self.assertRaisesRegex(ValueError, "уже установлена"):
            u.install_release("v1.0.0", self.expected, self.fail)
        self.download.assert_not_called()
        self.assertFalse(self.folder.exists())
        u.INSTALLED.write_text("v1.0.0")

        def finish_download(*args):
            u.INSTALLED.write_text(self.tag)
            return self.remote.download(*args)

        self.download.side_effect = finish_download
        with self.assertRaisesRegex(ValueError, "уже установлена"):
            u.download_archive("v1.0.0", self.expected, self.folder)
        self.assertEqual(list(self.folder.iterdir()), [])
        u.INSTALLED.write_text("v1.0.0")
        with self.mock_installer(self.fail), self.assertRaisesRegex(ValueError, "уже обновлена"):
            u.install_local(self.asset, self.digest, self.tag, lambda: u.INSTALLED.write_text(self.tag))

    def test_unknown_installed_version_cannot_trigger_an_offer(self):
        u.INSTALLED.write_text("corrupt")
        with self.assertRaisesRegex(ValueError, "VERSION"):
            u.check("v1.0.0")
        u.INSTALLED.unlink()
        u.INSTALLED.symlink_to(self.root / "missing")
        with self.assertRaisesRegex(ValueError, "VERSION"):
            u.check("v1.0.0")

    def test_only_original_project_and_complete_metadata(self):
        for bad in (dict(id=42), dict(private=True), dict(id=True), dict(full_name="other/NoVPN")):
            with self.subTest(bad=bad), patch.dict(self.remote.repo, bad), self.assertRaises(ValueError):
                u.check("v1.0.0")
        duplicate = self.release["assets"] * 2
        for bad in [dict(url="https://example.org/releases/123"), dict(body=2), dict(id=0),
                    dict(assets=duplicate), dict(assets=[None]), dict(assets=None), dict(tag_name="../fake")]:
            with self.subTest(bad=bad), patch.dict(self.release, bad), self.assertRaises(ValueError):
                u.check("v1.0.0")
        self.download.assert_not_called()

    def test_release_changed_before_download(self):
        expected = u.check("v1.0.0")
        self.release["assets"][0]["id"] += 44
        with self.assertRaisesRegex(ValueError, "изменился"):
            u.install_release("v1.0.0", expected, self.fail)
        self.download.assert_not_called()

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

    def test_embedded_key_without_system_policy_and_no_fallback(self):
        with patch.object(u.release_http, "metadata") as client:
            with self.assertRaisesRegex(ValueError, "Нет подписи"):
                u.verify(self.root, self.tag)
            self.sign_installer()
            self.assertEqual(u.verify(self.root, self.tag), self.digest)
            with self.assertRaisesRegex(ValueError, "Подпись"):
                u.verify(self.root, "v2.0.1")
            self.asset.write_bytes(self.payload + b"# changed")
            altered = hashlib.sha256(self.asset.read_bytes()).hexdigest()
            self.sums.write_text(altered + "  " + u.ASSET + "\n")
            with self.assertRaisesRegex(ValueError, "Подпись"):
                u.verify(self.root, self.tag)
            client.assert_not_called()

    def test_no_downgrade_to_untrusted_signer(self):
        u.SIGNERS.write_text("invalid")
        u.SIGNERS.chmod(0o666)
        with patch.object(u.release_http, "metadata") as client, self.assertRaisesRegex(ValueError, "владельца"):
            u.verify(self.root, self.tag)
        client.assert_not_called()

    def test_existing_admin_policy_never_falls_back_to_embedded_key(self):
        self.sign_installer()
        self.assertEqual(u.verify(self.root, self.tag), self.digest)
        u.SIGNERS.symlink_to(self.root / "missing")
        with self.assertRaisesRegex(ValueError, "владельца"):
            u.verify(self.root, self.tag)
        u.SIGNERS.unlink()
        u.SIGNERS.write_text("# No publishers are trusted\n")
        lstat = Path.lstat

        def admin(path):
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o644) if path == u.SIGNERS else lstat(path)

        with patch.object(Path, "lstat", admin), self.assertRaisesRegex(ValueError, "Подпись"):
            u.verify(self.root, self.tag)

    def test_no_signature_no_update_buttons(self):
        self.add_zip()
        for size in (0, True, u.MAX_SIGNATURE + 1):
            for item in self.release["assets"]:
                if item["name"].endswith(".sig"):
                    item["size"] = size
            result = u.check("v1.0.0")
            self.assertTrue(result["newer"])
            self.assertFalse(result["archive"] or result["signed"] or result["zipSigned"] or result["available"])

    def test_signing_tool_errors_and_untrusted_signatures_block_local_install(self):
        self.sign_installer()
        good = self.signature.read_bytes()
        with patch.object(u, "run_installer") as install:
            for content in [b"", b"x" * (u.MAX_SIGNATURE + 1), good[:-10]]:
                self.signature.write_bytes(content)
                with self.assertRaises(ValueError):
                    u.install_local(self.asset, self.digest, self.tag, self.fail)
            self.signature.unlink()
            self.signature.symlink_to(self.sums)
            with self.assertRaises(ValueError):
                u.install_local(self.asset, self.digest, self.tag, self.fail)
            self.signature.unlink()
            self.signature.write_bytes(good)
            for exc in (FileNotFoundError(), sp.TimeoutExpired("ssh-keygen", 20)):
                with patch.object(u.sp, "run", side_effect=exc), self.assertRaisesRegex(ValueError, "OpenSSH"):
                    u.install_local(self.asset, self.digest, self.tag, self.fail)
            install.assert_not_called()

    def test_compromised_zip_checksum_and_wrong_namespace_do_not_publish(self):
        self.add_zip()
        changed = self.zipped + b"modified"
        self.remote.add(self.name, changed)
        for proof in (self.zip_signature, self.sign(changed, archive=False)):
            self.remote.add(self.name + ".sig", proof)
            with self.assertRaisesRegex(ValueError, "Подпись ZIP"):
                u.download_archive("v1.0.0", u.check("v1.0.0"), self.folder)
            self.assertEqual(list(self.folder.iterdir()), [])

    def test_updated_signature_identity_invalidates_a_queued_action(self):
        self.add_zip()
        self.zip_proof["id"] += 6
        with self.assertRaisesRegex(ValueError, "изменился"):
            u.download_archive("v1.0.0", self.expected, self.folder)
        self.download.assert_not_called()
        self.assertFalse(self.folder.exists())

    def test_manual_check_never_launches_and_install_repeats_verification(self):
        self.sign_installer()
        self.remote.add(self.signature.name, self.signature.read_bytes())
        expected = u.check("v1.0.0")
        with patch.object(u, "run_installer") as launch:
            self.assertEqual(u.checked_installer("v1.0.0", expected), self.payload)
            launch.assert_not_called()
            self.remote.add(self.signature.name, b"forged")
            with self.assertRaisesRegex(ValueError, "изменился"):
                u.install_release("v1.0.0", expected, self.fail)
            with self.assertRaisesRegex(ValueError, "Подпись"):
                u.install_release("v1.0.0", u.check("v1.0.0"), self.fail)
            launch.assert_not_called()
            self.remote.add(self.signature.name, self.signature.read_bytes())
            u.install_release("v1.0.0", expected, self.fail)
            launch.assert_called_once_with(self.payload, self.tag, self.fail, signature=self.signature.read_bytes(),
                                           before_replace=None, language=None)
            launch.reset_mock()
            u.INSTALLED.write_text(self.tag)
            current = u.check(self.tag)
            self.assertTrue(current["canVerify"])
            self.assertFalse(current["newer"] or current["available"] or current["archive"])
            self.assertEqual(u.checked_installer(self.tag, current, check_only=True), self.payload)
            with self.assertRaisesRegex(ValueError, "уже установлена"):
                u.install_release(self.tag, current, self.fail)
            launch.assert_not_called()
            u.INSTALLED.write_text("v2.0.1")
            with self.assertRaisesRegex(ValueError, "уже установлена"):
                u.checked_installer(self.tag, current, check_only=True)

    def test_publisher_signs_complete_zip_with_separate_namespace(self):
        self.sign_installer()
        archive = self.root / f"NoVPN-{self.tag}-linux-x86_64.zip"
        with zipfile.ZipFile(archive, "w") as kit:
            for file in (self.asset, self.signature):
                kit.write(file, archive.stem + "/" + file.name)
        cmd = [sys.executable, "-IB", ROOT / "packaging/sign_release.py", archive, "--key", self.key]
        sp.run(cmd, check=True, capture_output=True)
        proof = archive.with_suffix(".zip.sig")
        u.verify_signature(archive.read_bytes(), proof, self.tag, archive=True)
        with self.assertRaisesRegex(ValueError, "Подпись"):
            u.verify_signature(archive.read_bytes(), proof, self.tag)
        self.assertNotEqual(sp.run(cmd, capture_output=True).returncode, 0)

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

        with patch.object(Path, "lstat", owner), patch.object(u.release_http, "metadata") as cli:
            self.assertEqual(u.verify(self.root, self.tag), self.digest)
            with self.assertRaisesRegex(ValueError, "Подпись"):
                u.verify(self.root, "v2.0.1")
            self.asset.write_bytes(self.payload + b"#modified")
            self.sums.write_text(hashlib.sha256(self.asset.read_bytes()).hexdigest() + "  " + u.ASSET + "\n")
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
            self.assertEqual(kwargs["env"]["NOVPN_UI_LANGUAGE"], "en")
            file = Path(args[1])
            self.assertEqual(args[0], "/usr/bin/bash")
            self.assertNotEqual(file, self.asset)
            self.assertEqual(file.read_bytes(), self.payload)
            self.assertEqual(file.parent.stat().st_mode & 0o077, 0)
            u.INSTALLED.write_text(self.tag)
            return SimpleNamespace(returncode=0)

        with self.mock_installer(installer):
            self.assertEqual(u.install_local(self.asset, self.digest, self.tag, backup, language="en"), self.tag)

    def test_cancelled_install_is_not_success(self):
        with (
            self.mock_installer(lambda *a, **k: SimpleNamespace(returncode=1)),
            self.assertRaisesRegex(ValueError, "отменена"),
        ):
            u.install_local(self.asset, self.digest, self.tag, lambda: None)

    def test_apps_must_not_close_before_authentication_and_backup(self):
        closed=Mock()
        with self.assertRaises(ValueError):
            u.run_installer(self.payload,self.tag,self.fail,signature=b"invalid",before_replace=closed)
        closed.assert_not_called()
        self.sign_installer()
        with self.assertRaisesRegex(ValueError,"backup"):
            u.install_local(self.asset,self.digest,self.tag,Mock(side_effect=ValueError("backup")),before_replace=closed)
        closed.assert_not_called()

    def test_refused_exit_prevents_installer(self):
        launched=Mock()
        with self.mock_installer(launched):
            with self.assertRaisesRegex(ValueError,"running"):
                u.install_local(self.asset,self.digest,self.tag,lambda:None,
                                before_replace=Mock(side_effect=ValueError("running")))
        launched.assert_not_called()

    def test_unsigned_download_does_not_run(self):
        self.release["assets"].pop()
        expected = u.check("v1.0.0")
        with patch.object(u.sp, "run") as launch, self.assertRaisesRegex(ValueError, "Нет подписи"):
            u.install_release("v1.0.0", expected, self.fail)
        self.download.assert_not_called()
        launch.assert_not_called()

    def test_invalid_or_missing_zip_cannot_be_requested(self):
        self.add_zip()
        for changes in ({"size": 0}, {"size": u.MAX_SIZE + 1}, {"size": True}, {"size": "999"},
                        {"id": None}, {"state": "starter"}, {"digest": None}, {"digest": "sha256:abc"},
                        {"browser_download_url": "https://other.example/file"}, {"name": "../foo.zip"}):
            with self.subTest(changes=changes), patch.dict(self.archive, changes):
                self.assertIsNone(u.check("v1.0.0")["archive"])
                with self.assertRaises(ValueError):
                    u.download_archive("v1.0.0", self.expected, self.folder)
        self.download.assert_not_called()
        self.assertFalse(self.folder.exists())

    def test_release_changed_while_downloading(self):
        self.add_zip()

        def transfer(path, size):
            self.archive["id"] += 1
            return self.remote.download(path, size)

        self.download.side_effect = transfer
        with self.assertRaisesRegex(ValueError, "изменился"):
            u.download_archive("v1.0.0", self.expected, self.folder)
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_release_changed_while_checking_installer(self):
        self.sign_installer()
        self.remote.add(self.signature.name, self.signature.read_bytes())
        expected = u.check("v1.0.0")

        def transfer(path, size):
            self.release["assets"][0]["id"] += 1
            return self.remote.download(path, size)

        self.download.side_effect = transfer
        with patch.object(u, "run_installer") as launch, self.assertRaisesRegex(ValueError, "изменился"):
            u.install_release("v1.0.0", expected, self.fail)
        launch.assert_not_called()

    def test_zip_corruption_invalid_format_and_cleanup(self):
        self.add_zip()
        for content in (self.zipped[:-1], self.zipped[:-1] + b"!", b"not an archive"):
            self.remote.files[self.name] = content
            if content == b"not an archive":
                self.remote.add(self.name, content)
                self.remote.add(self.name + ".sig", self.sign(content, archive=True))
            with self.assertRaises(u.SignatureError):
                u.download_archive("v1.0.0", u.check("v1.0.0"), self.folder)
            self.assertEqual(list(self.folder.iterdir()), [])

    def test_save_only_does_not_overwrite_or_run_anything(self):
        self.add_zip()
        self.folder.mkdir()
        existing = self.folder / self.name
        existing.symlink_to(self.asset)
        self.archive["download_count"] = 42
        with patch.object(u.sp, "run", wraps=sp.run) as run:
            saved = u.download_archive("v1.0.0", self.expected, self.folder)
            self.assertEqual(saved.name, existing.stem + " (1).zip")
            self.assertEqual(saved.read_bytes(), self.zipped)
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
            self.assertTrue(existing.is_symlink())
            self.assertEqual(self.asset.read_bytes(), self.payload)
            self.assertEqual(len(list(self.folder.iterdir())), 2)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][:3], [u.KEYGEN, "-Y", "verify"])

    def test_local_installer_ignores_legacy_gh(self):
        directory = self.root / "support"
        directory.mkdir()
        (directory / "gh").write_bytes(b"unknown")

        def installer(args, **kwargs):
            self.assertFalse((Path(args[1]).parent / "support").exists())
            u.INSTALLED.write_text(self.tag)
            return SimpleNamespace(returncode=0)

        with self.mock_installer(installer):
            self.assertEqual(u.install_local(self.asset, self.digest, self.tag, lambda: None), self.tag)
        self.assertEqual((directory / "gh").read_bytes(), b"unknown")
