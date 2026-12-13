import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("preflight", Path(__file__).with_name("check-server-pro-email.py"))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class PreflightTests(unittest.TestCase):
    def test_hashes_accept_line_endings_but_reject_content_change(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            file = root / "app.js"
            expected = {"app.js": hashlib.sha256(b"line1\nline2\n").hexdigest()}
            file.write_bytes(b"line1\r\nline2\r\n")
            self.assertEqual(check.file_matches(root, expected), {"app.js": "match"})
            file.write_bytes(b"changed")
            self.assertEqual(check.file_matches(root, expected), {"app.js": "different"})
            file.unlink()
            self.assertEqual(check.file_matches(root, expected), {"app.js": "missing_or_unreadable"})

    def test_container_report_does_not_disclose_env_or_commands(self):
        info = {"Config": {"Env": ["SMTP_PASSWORD=secret-value"], "Cmd": ["secret-command"],
                         "Labels": {"com.docker.compose.project": "backend",
                                    "com.docker.compose.project.working_dir": "/opt/abysscore/backend",
                                    "com.docker.compose.project.config_files": "/one.yaml,/two.yaml"}},
                "State": {"Running": True, "Health": {"Status": "healthy"}}}
        summary = check.container_summary(info)
        serialized = json.dumps(summary)
        self.assertNotIn("secret", serialized)
        self.assertEqual(summary["configFiles"], ["/one.yaml", "/two.yaml"])
        self.assertTrue(summary["running"])

    def test_lock_requires_the_reviewed_package_and_integrity(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            package = {"dependencies": {"nodemailer": "10.6.6"}}
            lock = {"packages": {"": {"dependencies": package["dependencies"]},
                     "node_modules/nodemailer": {"version": "10.6.6",
                       "resolved": "https://registry.npmjs.org/nodemailer/-/nodemailer-10.6.6.tgz",
                       "integrity": check.NODEMAILER_INTEGRITY}}}
            (root / "package.json").write_text(json.dumps(package))
            (root / "package-lock.json").write_text(json.dumps(lock))
            self.assertTrue(check.lock_matches(root))
            for key, value in [("integrity", "unexpected"), ("resolved", "https://untrusted.example/package.tgz"),
                               ("version", "10.6.5")]:
                changed = json.loads(json.dumps(lock))
                changed["packages"]["node_modules/nodemailer"][key] = value
                (root / "package-lock.json").write_text(json.dumps(changed))
                self.assertFalse(check.lock_matches(root))
            (root / "package-lock.json").write_text("{}")
            self.assertFalse(check.lock_matches(root))

    def test_missing_private_file_is_not_ready(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertFalse(check.private_smtp_file(Path(folder) / "missing.env"))


if __name__ == "__main__":
    unittest.main()
