import importlib.util
import io
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch

def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

checker = module("smtp_checker", "check-gmail-smtp.py")
setup = module("smtp_setup", "configure-gmail-smtp.py")


class DeliveryTests(unittest.TestCase):
    def settings(self):
        return setup.make_settings("sender@gmail.com", "abcdefghijklmnop")

    def test_settings_round_trip(self):
        values = self.settings()
        self.assertEqual(checker.parse_settings(setup.render_settings(values)), values)

    def test_invalid_or_injected_settings_refused(self):
        original = self.settings()
        for key, value in [("SMTP_HOST", "untrusted.example"), ("SMTP_PORT", "25"),
                           ("SMTP_FROM", "other@gmail.com"), ("SMTP_USER", "x@gmail.com,Bcc:y@example.com"),
                           ("SMTP_PASSWORD", "short"), ("EMAIL_CODE_SECRET", "bad")]:
            values = {**original, key: value}
            with self.assertRaises(ValueError):
                checker.parse_settings(setup.render_settings(values))
        text = setup.render_settings(original)
        for invalid in [text + "SMTP_HOST=smtp.gmail.com\n", text + "OTHER=value\n", "x" * 8193]:
            with self.assertRaises(ValueError):
                checker.parse_settings(invalid)

    def test_delivery_uses_verified_tls_and_sends_only_to_sender(self):
        values = self.settings()
        factory = MagicMock()
        smtp = factory.return_value.__enter__.return_value
        smtp.send_message.return_value = {}
        checker.send_test(values, factory=factory)
        args, kwargs = factory.call_args
        self.assertEqual(args, ("smtp.gmail.com", 465))
        self.assertTrue(kwargs["context"].check_hostname)
        self.assertEqual(kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        self.assertGreaterEqual(kwargs["context"].minimum_version, ssl.TLSVersion.TLSv1_2)
        smtp.login.assert_called_once_with(values["SMTP_USER"], values["SMTP_PASSWORD"])
        smtp.send_message.assert_called_once()
        message = smtp.send_message.call_args.args[0]
        self.assertEqual(str(message["To"]), values["SMTP_USER"])
        for secret in [values["SMTP_PASSWORD"], values["EMAIL_CODE_SECRET"]]:
            self.assertNotIn(secret, message.as_string())

    def test_recipient_refusal_is_not_reported_as_success(self):
        factory = MagicMock()
        factory.return_value.__enter__.return_value.send_message.return_value = {"sender@gmail.com": (550, b"rejected")}
        with self.assertRaises(checker.smtplib.SMTPRecipientsRefused):
            checker.send_test(self.settings(), factory=factory)

    def test_auth_failure_does_not_expose_exception_secrets(self):
        values = self.settings()
        failure = checker.smtplib.SMTPAuthenticationError(535, values["SMTP_PASSWORD"].encode())
        output = io.StringIO()
        with patch.object(checker.os, "name", "posix"), patch.object(checker.os, "geteuid", return_value=0, create=True), \
             patch.object(checker, "read_settings", return_value=values), patch.object(checker, "send_test", side_effect=failure), \
             redirect_stdout(output):
            self.assertEqual(checker.main(["--send-test"]), 1)
        self.assertIn("535", output.getvalue())
        self.assertNotIn(values["SMTP_PASSWORD"], output.getvalue())
        self.assertNotIn(values["EMAIL_CODE_SECRET"], output.getvalue())

    @unittest.skipUnless(os.name == "posix", "Private-file validation targets Linux")
    def test_private_file_and_permissions(self):
        if os.geteuid() != 0:
            self.skipTest("VPS operation requires root")
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "smtp.env"
            values = self.settings()
            setup.save_settings(target, values)
            self.assertEqual(checker.read_settings(target), values)
            target.chmod(0o644)
            with self.assertRaises(ValueError):
                checker.read_settings(target)


if __name__ == "__main__":
    unittest.main()

