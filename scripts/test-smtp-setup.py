import importlib.util
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("smtp_setup", Path(__file__).with_name("configure-gmail-smtp.py"))
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class SmtpSetupTests(unittest.TestCase):
    def settings(self):
        return setup.make_settings("sender@gmail.com", "abcd efgh ijkl mnop")

    def test_password_spaces_and_sender_case(self):
        values = setup.make_settings(" Sender@Gmail.com ", "abcd efgh ijkl mnop")
        self.assertEqual(values["SMTP_USER"], "sender@gmail.com")
        self.assertEqual(values["SMTP_FROM"], values["SMTP_USER"])
        self.assertEqual(values["SMTP_PASSWORD"], "abcdefghijklmnop")
        self.assertEqual(values["SMTP_HOST"], "smtp.gmail.com")
        self.assertEqual(values["SMTP_PORT"], "465")

    def test_invalid_password_and_sender(self):
        for password in ("", "short", "x" * 17, "abcd;efghijklmno", "abcdefghijklmn\x00p"):
            with self.assertRaises(ValueError):
                setup.make_settings("sender@gmail.com", password)
        for sender in ("user@example.com", "x@gmail.com\nBcc:x@example.com", "Name <x@gmail.com>"):
            with self.assertRaises(ValueError):
                setup.make_settings(sender, "a" * 16)

    def test_code_secret_is_independent_and_random(self):
        a, b = self.settings(), self.settings()
        self.assertRegex(a["EMAIL_CODE_SECRET"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(a["EMAIL_CODE_SECRET"], b["EMAIL_CODE_SECRET"])
        self.assertNotEqual(a["EMAIL_CODE_SECRET"], a["SMTP_PASSWORD"])

    @unittest.skipUnless(os.name == "posix", "Atomic installation targets Linux")
    def test_write_and_existing_destination_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "config" / "smtp.env"
            setup.save_settings(target, self.settings())
            original = target.read_bytes()
            self.assertEqual(len(original.decode("ascii").splitlines()), 6)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                setup.save_settings(target, self.settings())
            self.assertEqual(target.read_bytes(), original)
            self.assertEqual(list(target.parent.glob(".smtp-*")), [])

    def test_failed_flush_leaves_no_partial_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "smtp.env"
            with patch.object(setup.os, "fsync", side_effect=OSError("test failure")):
                with self.assertRaises(OSError):
                    setup.save_settings(target, self.settings())
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(folder).iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "Atomic installation targets Linux")
    def test_concurrent_destination_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "smtp.env"
            real_link = os.link
            def race(source, destination, **kwargs):
                target.write_text("existing configuration", encoding="ascii")
                return real_link(source, destination, **kwargs)
            with patch.object(setup.os, "link", side_effect=race):
                with self.assertRaises(FileExistsError):
                    setup.save_settings(target, self.settings())
            self.assertEqual(target.read_text(), "existing configuration")
            self.assertEqual(list(target.parent.glob(".smtp-*")), [])

    def test_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            original = Path(folder) / "original"
            original.write_text("preserve", encoding="ascii")
            link = Path(folder) / "smtp.env"
            try:
                link.symlink_to(original)
            except OSError:
                self.skipTest("Symlink creation unavailable")
            with self.assertRaises(FileExistsError):
                setup.save_settings(link, self.settings())
            link.unlink()
            parent_link = Path(folder) / "linked"
            parent_link.symlink_to(Path(folder), target_is_directory=True)
            with self.assertRaises(FileExistsError):
                setup.save_settings(parent_link / "new.env", self.settings())
            self.assertEqual(original.read_text(), "preserve")

    def test_env_injection_rejected_before_creating_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "not-created" / "smtp.env"
            values = self.settings()
            values["SMTP_PASSWORD"] = "value\nBAD=value"
            with self.assertRaises(ValueError):
                setup.save_settings(target, values)
            self.assertFalse(target.parent.exists())


if __name__ == "__main__":
    unittest.main()
