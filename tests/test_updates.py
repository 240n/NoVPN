"""Black-box checks of the release client, with no network or administrator access."""

import hashlib
import io
import json
import os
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
        self.viewer = {"id": "test-actor", "login": "test-user"}
        self.release = {
            "id": "test-release",
            "tagName": self.tag,
            "description": "changes",
            "isDraft": False,
            "isPrerelease": False,
            "releaseAssets": {
                "nodes": [{"name": k, "size": 256} for k in (u.ASSET, "SHA256SUMS", u.ASSET + ".sig")]
            },
        }
        self.repo = {"nameWithOwner": u.REPO, "databaseId": u.REPO_ID, "latestRelease": self.release}
        self.response = {"data": {"viewer": self.viewer, "repository": self.repo}}
        self.expected = {
            "tag": self.tag,
            "accountId": self.viewer["id"],
            "releaseId": self.release["id"],
            "archive": None,
            "proofs": [*self.release["releaseAssets"]["nodes"], None],
        }

    @property
    def reply(self):
        return json.dumps(self.response)

    def add_zip(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr(u.ASSET, self.payload)
        self.zipped = payload.getvalue()
        self.archive = {
            "id": "zip-id",
            "name": f"NoVPN-{self.tag}-linux-x86_64.zip",
            "size": len(self.zipped),
            "digest": "sha256:" + hashlib.sha256(self.zipped).hexdigest(),
        }
        self.zip_signature = self.sign(self.zipped, archive=True)
        proof = {"name": self.archive["name"] + ".sig", "size": len(self.zip_signature), "id": "zip-proof"}
        self.release["releaseAssets"]["nodes"].extend([proof, self.archive])
        self.expected["proofs"][-1] = proof.copy()
        self.expected["archive"] = self.archive.copy()
        self.folder = self.root / "Загрузки 1"

    def transfer(self, *args, **kwargs):
        if args[:2] == ("api", "graphql"):
            return self.reply
        self.assertEqual(args[:3], ("release", "download", self.tag))
        self.assertEqual(args[args.index("--repo") + 1], u.REPO)
        self.assertEqual(args[args.index("--pattern") + 1], self.archive["name"])
        dest = Path(args[args.index("--dir") + 1])
        (dest / self.archive["name"]).write_bytes(self.zipped)
        self.assertIn(self.archive["name"] + ".sig", args)
        (dest / (self.archive["name"] + ".sig")).write_bytes(self.zip_signature)
        return ""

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
        self.release.update(tagName="v2.2.0", isDraft=False, isPrerelease=False)
        with patch.object(u, "gh", return_value=self.reply):
            for installed in ("v1.0.0", "v2.2.0-rc.1"):
                u.INSTALLED.write_text(installed)
                self.assertTrue(u.check(installed)["newer"])
            u.INSTALLED.write_text("v2.2.0")
            self.assertFalse(u.check("v2.2.0-rc.1")["newer"])
        for flag in ("isDraft", "isPrerelease"):
            self.release.update(isDraft=False, isPrerelease=False)
            self.release[flag] = True
            with (
                self.subTest(flag=flag),
                patch.object(u, "gh", return_value=self.reply),
                self.assertRaises(ValueError),
            ):
                u.check("v2.2.0-rc.1")

    def test_only_newer_releases_have_update_actions(self):
        self.add_zip()
        with patch.object(u, "gh", return_value=self.reply):
            for desktop, core in [
                (self.tag, self.tag),
                ("v1.0.0", self.tag),
                (self.tag, "v1.0.0"),
                ("v1.0.0", "v2.0.1-rc.1"),
                ("v2.0.1", self.tag),
                (self.tag, None),
            ]:
                with self.subTest(desktop=desktop, core=core):
                    if core:
                        u.INSTALLED.write_text(core + "\n")
                    else:
                        u.INSTALLED.unlink(missing_ok=True)
                    result = u.check(desktop)
                    self.assertFalse(result["newer"] or result["available"] or result["archive"])
                    self.assertEqual((result["account"], result["notes"]), ("test-user", "changes"))
            u.INSTALLED.write_text("v2.0.0-rc.10")
            current = u.check("v1.0.0")
            self.assertTrue(current["newer"] and current["available"] and current["archive"])
            u.INSTALLED.write_text(self.tag)
            self.assertFalse(u.for_installation("v1.0.0", current)["newer"])

    def test_external_install_cancels_pending_actions(self):
        self.add_zip()
        u.INSTALLED.write_text(self.tag)
        with patch.object(u, "gh", return_value=self.reply) as cli:
            with self.assertRaisesRegex(ValueError, "уже установлена"):
                u.download_archive("v1.0.0", self.expected, self.folder)
            with self.assertRaisesRegex(ValueError, "уже установлена"):
                u.install_release("v1.0.0", self.expected, self.fail)
            self.assertTrue(all(c.args[:2] == ("api", "graphql") for c in cli.call_args_list))
        self.assertFalse(self.folder.exists())
        u.INSTALLED.write_text("v1.0.0")

        def finish_download(*args, **kwargs):
            if args[0] == "release":
                u.INSTALLED.write_text(self.tag)
            return self.transfer(*args, **kwargs)

        with (
            patch.object(u, "gh", side_effect=finish_download),
            self.assertRaisesRegex(ValueError, "уже установлена"),
        ):
            u.download_archive("v1.0.0", self.expected, self.folder)
        self.assertEqual(list(self.folder.iterdir()), [])
        u.INSTALLED.write_text("v1.0.0")
        with self.mock_installer(self.fail), self.assertRaisesRegex(ValueError, "уже обновлена"):
            u.install_local(self.asset, self.digest, self.tag, lambda: u.INSTALLED.write_text(self.tag))

    def test_unknown_installed_version_cannot_trigger_an_offer(self):
        self.add_zip()
        with patch.object(u, "gh", return_value=self.reply):
            u.INSTALLED.write_text("corrupt")
            with self.assertRaisesRegex(ValueError, "VERSION"):
                u.check("v1.0.0")
            u.INSTALLED.unlink()
            u.INSTALLED.symlink_to(self.root / "missing")
            with self.assertRaisesRegex(ValueError, "VERSION"):
                u.check("v1.0.0")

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
            u.install_release("v1.0.0", {**self.expected, "tag": "v1.1.0"}, self.fail)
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

    def test_embedded_key_without_system_policy_and_no_fallback(self):
        with patch.object(u, "gh") as gh:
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
            gh.assert_not_called()

    def test_no_downgrade_to_untrusted_signer(self):
        u.SIGNERS.write_text("invalid")
        u.SIGNERS.chmod(0o666)
        with patch.object(u, "gh") as gh, self.assertRaisesRegex(ValueError, "владельца"):
            u.verify(self.root, self.tag)
        gh.assert_not_called()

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
            for item in self.release["releaseAssets"]["nodes"]:
                if item["name"].endswith(".sig"):
                    item["size"] = size
            with patch.object(u, "gh", return_value=self.reply):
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
        self.zipped += b"modified"
        self.archive["size"] = len(self.zipped)
        self.archive["digest"] = "sha256:" + hashlib.sha256(self.zipped).hexdigest()
        self.expected["archive"] = self.archive.copy()
        for proof in (self.zip_signature, self.sign(self.zipped, archive=False)):
            self.zip_signature = proof
            with patch.object(u, "gh", side_effect=self.transfer), self.assertRaisesRegex(ValueError, "Подпись ZIP"):
                u.download_archive("v1.0.0", self.expected, self.folder)
            self.assertEqual(list(self.folder.iterdir()), [])

    def test_updated_signature_identity_invalidates_a_queued_action(self):
        self.add_zip()
        self.release["releaseAssets"]["nodes"][-2]["id"] = "changed"
        with patch.object(u, "gh", return_value=self.reply) as cli, self.assertRaisesRegex(ValueError, "изменился"):
            u.download_archive("v1.0.0", self.expected, self.folder)
        self.assertEqual(cli.call_count, 1)
        self.assertFalse(self.folder.exists())

    def test_manual_check_never_launches_and_install_repeats_verification(self):
        self.sign_installer()

        def transfer(*args, **kwargs):
            if args[0] == "api":
                return self.reply
            self.assertIn(self.signature.name, args)
            dest = Path(args[args.index("--dir") + 1])
            for file in (self.asset, self.sums, self.signature):
                shutil.copyfile(file, dest / file.name)
            return ""

        with patch.object(u, "gh", side_effect=transfer), patch.object(u, "run_installer") as launch:
            self.assertEqual(u.checked_installer("v1.0.0", self.expected), self.payload)
            launch.assert_not_called()
            self.signature.write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "Подпись"):
                u.install_release("v1.0.0", self.expected, self.fail)
            launch.assert_not_called()
            self.sign_installer()
            u.install_release("v1.0.0", self.expected, self.fail)
            launch.assert_called_once_with(self.payload, self.tag, self.fail, signature=self.signature.read_bytes())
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

        with patch.object(Path, "lstat", owner), patch.object(u, "gh") as cli:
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
            file = Path(args[1])
            self.assertEqual(args[0], "/usr/bin/bash")
            self.assertNotEqual(file, self.asset)
            self.assertEqual(file.read_bytes(), self.payload)
            self.assertEqual(file.parent.stat().st_mode & 0o077, 0)
            u.INSTALLED.write_text(self.tag)
            return SimpleNamespace(returncode=0)

        with self.mock_installer(installer):
            self.assertEqual(u.install_local(self.asset, self.digest, self.tag, backup), self.tag)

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
        def github(*args, **kwargs):
            if args[:2] == ("api", "graphql"):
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
            self.assertRaisesRegex(ValueError, "Нет подписи"),
        ):
            u.install_release("v1.0.0", self.expected, self.fail)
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

    def test_selected_user_and_private_release_are_checked_together(self):
        self.add_zip()
        with patch.object(u, "gh", return_value=self.reply) as cli:
            found = u.check("v1.0.0")
            cli.assert_called_once()
            self.assertEqual(cli.call_args.args[:4], ("api", "graphql", "--hostname", "github.com"))
            self.assertIn("viewer", cli.call_args.args[-1])
            self.assertIn("latestRelease", cli.call_args.args[-1])
            self.assertEqual(found["account"], "test-user")
            self.assertEqual(found["archive"], self.archive)
            self.assertEqual(found["notes"], "changes")
            self.assertIsNone(u.check("v3.0.0")["archive"])

    def test_no_access_or_partial_answers_are_rejected(self):
        data = self.response["data"]
        for reply in (
            {"data": {**data, "viewer": None}},
            {"data": {**data, "repository": None}},
            {"data": {**data, "repository": {**self.repo, "databaseId": 1}}},
            {"data": {**data, "repository": {**self.repo, "nameWithOwner": "other/NoVPN"}}},
            {"data": {**data, "repository": {**self.repo, "latestRelease": None}}},
            {"data": data, "errors": [{"type": "FORBIDDEN", "message": "DO NOT DISPLAY"}]},
            {"data": None},
            {},
        ):
            with (
                patch.object(u, "gh", return_value=json.dumps(reply)) as cli,
                self.assertRaises(ValueError) as err,
            ):
                u.download_archive("v1.0.0", self.expected, self.root)
            cli.assert_called_once()
            self.assertNotIn("DO NOT DISPLAY", str(err.exception))

    def test_invalid_or_missing_zip_cannot_be_requested(self):
        self.add_zip()
        for changes in (
            {"size": 0},
            {"size": u.MAX_SIZE + 1},
            {"size": True},
            {"size": "999"},
            {"id": None},
            {"digest": None},
            {"digest": "sha256:abc"},
            {"name": "../foo.zip"},
        ):
            self.release["releaseAssets"]["nodes"][-1] = {**self.archive, **changes}
            with patch.object(u, "gh", return_value=self.reply) as cli:
                self.assertIsNone(u.check("v1.0.0")["archive"])
                with self.assertRaises(ValueError):
                    u.download_archive("v1.0.0", self.expected, self.folder)
                self.assertTrue(all(c.args[:2] == ("api", "graphql") for c in cli.call_args_list))
        self.assertFalse(self.folder.exists())

    def test_switch_before_download_blocks_both_paths(self):
        self.add_zip()
        self.viewer["id"] = "different-id-same-login"
        with patch.object(u, "gh", return_value=self.reply) as cli:
            with self.assertRaisesRegex(ValueError, "Аккаунт"):
                u.download_archive("v1.0.0", self.expected, self.folder)
            with self.assertRaisesRegex(ValueError, "Аккаунт"):
                u.install_release("v1.0.0", self.expected, self.fail)
            self.assertEqual(cli.call_count, 2)
            self.assertTrue(all(c.args[:2] == ("api", "graphql") for c in cli.call_args_list))
        self.assertFalse(self.folder.exists())

    def test_account_or_release_changed_while_downloading(self):
        self.add_zip()
        orig = self.reply
        for change in ("access", "actor", "zip", "release"):
            altered = json.loads(orig)
            data = altered["data"]
            if change == "access":
                data["repository"] = None
            elif change == "actor":
                data["viewer"]["id"] = "other"
            elif change == "zip":
                data["repository"]["latestRelease"]["releaseAssets"]["nodes"][-1]["id"] = "new-asset"
            else:
                data["repository"]["latestRelease"]["id"] = "new-release"
            answers = iter((orig, json.dumps(altered)))

            def serve(*args, answers=answers, **kwargs):
                return next(answers) if args[0] == "api" else self.transfer(*args, **kwargs)

            with (
                self.subTest(change=change),
                patch.object(u, "gh", side_effect=serve),
                self.assertRaises(ValueError),
            ):
                u.download_archive("v1.0.0", self.expected, self.folder)
            self.assertEqual(list(self.folder.iterdir()), [])

    def test_zip_corruption_invalid_format_and_cleanup(self):
        self.add_zip()
        original = self.zipped
        with patch.object(u, "gh", side_effect=self.transfer):
            for content in (original[:-1], original[:-1] + b"!", b"not an archive"):
                self.zipped = content
                if content == b"not an archive":
                    self.archive.update(
                        size=len(content), digest="sha256:" + hashlib.sha256(content).hexdigest()
                    )
                    self.expected["archive"] = self.archive.copy()
                with self.assertRaisesRegex(ValueError, "целостности"):
                    u.download_archive("v1.0.0", self.expected, self.folder)
                self.assertEqual(list(self.folder.iterdir()), [])

    def test_save_only_does_not_overwrite_or_run_anything(self):
        self.add_zip()
        self.folder.mkdir()
        self.viewer["login"] = "renamed-account"
        existing = self.folder / self.archive["name"]
        existing.symlink_to(self.asset)
        with patch.object(u, "gh", side_effect=self.transfer), patch.object(u.sp, "run", wraps=sp.run) as run:
            saved = u.download_archive("v1.0.0", self.expected, self.folder)
            self.assertEqual(saved.name, existing.stem + " (1).zip")
            self.assertEqual(saved.read_bytes(), self.zipped)
            self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)
            self.assertTrue(existing.is_symlink())
            self.assertEqual(self.asset.read_bytes(), self.payload)
            self.assertEqual(len(list(self.folder.iterdir())), 2)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][:3], [u.KEYGEN, "-Y", "verify"])

    def test_no_inherited_token_override_or_cli_debug_output(self):
        with patch.dict(
            os.environ, GH_TOKEN="private", GITHUB_TOKEN="private", GH_DEBUG="api", GH_HOST="example.org"
        ):
            for login in (True, False):
                env = u.environment(login=login)
                self.assertNotIn("GH_TOKEN", env)
                self.assertNotIn("GITHUB_TOKEN", env)
                self.assertNotIn("GH_DEBUG", env)
                self.assertNotIn("GH_HOST", env)
                self.assertEqual("GH_PROMPT_DISABLED" in env, not login)
            self.assertEqual(os.environ["GH_TOKEN"], "private")

    def test_empty_profile_not_confused_with_rate_limit(self):
        for code, text, hint in ((4, "", "Войдите"), (1, "API rate limit exceeded (HTTP 403)", "лимит")):
            proc = sp.CompletedProcess([], code, stdout="", stderr=text)
            with (
                patch.object(u, "github", return_value="gh"),
                patch.object(u.sp, "run", return_value=proc) as call,
                patch.dict(os.environ, GH_HOST="github.com"),
                self.assertRaisesRegex(ValueError, hint),
            ):
                u.check("v1.0.0")
            self.assertNotIn("GH_HOST", call.call_args.kwargs["env"])
            self.assertIn("github.com", call.call_args.args[0])

    def test_pinned_cli_selection_and_invalid_sidecar(self):
        private = self.root / "private" / "gh"
        private.parent.mkdir()
        support = self.root / "support"
        support.mkdir()
        portable = support / "gh"
        portable.write_bytes(self.payload)
        portable.chmod(0o755)
        fixture = {"gh": (len(self.payload), self.digest)}
        with (
            patch.object(u, "SUPPORT", fixture),
            patch.object(u, "PRIVATE_GH", private),
            patch.object(u.sys, "argv", [str(self.root / "NoVPN-Desktop.sh")]),
            patch.object(u.shutil, "which", return_value=None),
        ):
            self.assertEqual(u.github(), str(portable))
            private.write_bytes(self.payload)
            private.chmod(0o755)
            self.assertEqual(u.github(), str(private))
            private.write_bytes(b"X" + self.payload[1:])
            with self.assertRaisesRegex(ValueError, "Контрольная сумма"):
                u.github()
            private.unlink()
            portable.unlink()
            portable.symlink_to(self.asset)
            self.assertIsNone(u.github_path())
            with self.assertRaises(ValueError):
                u.support_file(support, "gh")

    def test_local_setup_copies_only_pinned_cli_files(self):
        support = self.root / "support"
        support.mkdir()
        (support / "gh").write_bytes(self.payload)
        (support / "unrelated").write_bytes(b"external")

        def installer(args, **kwargs):
            folder = Path(args[1]).parent / "support"
            self.assertEqual(list(folder.iterdir()), [folder / "gh"])
            self.assertEqual((folder / "gh").read_bytes(), self.payload)
            u.INSTALLED.write_text(self.tag)
            return SimpleNamespace(returncode=0)

        with (
            patch.object(u, "SUPPORT", {"gh": (len(self.payload), self.digest)}),
            self.mock_installer(installer),
        ):
            self.assertEqual(u.install_local(self.asset, self.digest, self.tag, lambda: None), self.tag)

    def test_gh_errors_show_safe_account_or_login_prompt(self):
        err = json.dumps(
            {"data": {"viewer": self.viewer, "repository": None}, "errors": [{"message": "sensitive"}]}
        )
        for output, stderr, hint in (
            (err, "sensitive", "@test-user"),
            ("", "HTTP 401 sensitive", "Войдите"),
            ("", "gh auth login sensitive", "Войдите"),
            ("", "HTTP 404 sensitive", "доступ"),
        ):
            proc = sp.CompletedProcess([], 1, stdout=output, stderr=stderr)
            with (
                patch.object(u, "github", return_value="gh"),
                patch.object(u.sp, "run", return_value=proc),
                self.assertRaisesRegex(ValueError, hint) as exc,
            ):
                u.check("v1.0.0")
            self.assertNotIn("sensitive", str(exc.exception))
