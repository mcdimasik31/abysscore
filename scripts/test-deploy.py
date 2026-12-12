import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("deploy", Path(__file__).with_name("deploy-server.py"))
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


class DeploymentTests(unittest.TestCase):
    def test_rollback_restores_previous_domain_and_credentials_exactly(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / ".env"
            deploy.environment(file, "api.example.com")
            original = file.read_bytes()
            deploy.environment(file, "api2.example.com")
            deploy.write_environment(file, original)
            self.assertEqual(file.read_bytes(), original)
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_existing_database_passwords_survive_redeployment_and_domain_change(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / ".env"
            deploy.environment(file, "api.example.com")
            first = dict(line.split("=", 1) for line in file.read_text().splitlines())
            deploy.environment(file, "api2.example.com")
            second = dict(line.split("=", 1) for line in file.read_text().splitlines())
            self.assertEqual(first["POSTGRES_ADMIN_PASSWORD"], second["POSTGRES_ADMIN_PASSWORD"])
            self.assertEqual(first["POSTGRES_APP_PASSWORD"], second["POSTGRES_APP_PASSWORD"])
            self.assertNotEqual(first["POSTGRES_ADMIN_PASSWORD"], first["POSTGRES_APP_PASSWORD"])
            self.assertEqual(os.stat(file).st_mode & 0o777, 0o600)

    def test_unknown_environment_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / ".env"
            file.write_text("POSTGRES_APP_PASSWORD=existing-user-value\n")
            with self.assertRaises(ValueError):
                deploy.environment(file, "api.example.com")
            self.assertEqual(file.read_text(), "POSTGRES_APP_PASSWORD=existing-user-value\n")

    def test_symlink_cannot_replace_another_file(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "unrelated"
            target.write_text("preserve")
            link = Path(folder) / ".env"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                deploy.environment(link, "api.example.com")
            self.assertEqual(target.read_text(), "preserve")

    def test_host_does_not_accept_shell_or_url_payload(self):
        for host in ["https://example.com", "$(id).example.com", "a;id.example.com", "a..com", "-bad.example.com"]:
            with self.assertRaises(ValueError):
                deploy.valid_domain(host)


if __name__ == "__main__":
    unittest.main()
