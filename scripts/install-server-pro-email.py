#!/usr/bin/env python3
"""Install the vetted SERVER PRO email module, keeping email registration disabled."""
import argparse
import copy
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request

LIVE = Path("/opt/abysscore/backend")
CANDIDATE = Path("/root/abysscore-email-test/backend")
SMTP = Path("/etc/abysscore/smtp.env")
STATUS = Path("/root/abysscore-email-install-status.json")
BACKUPS = Path("/root/abysscore-email-backups")
CHECKER_SHA = "b5711618429edcfeac4d0a6fc57d9e16e414c0d7783a9ca602fc42309af39c03"
BUILD_FILES = {"Dockerfile": "390f76e93103bc3970af51f969e0b86986af04c6366f18920170470db47975d1",
               ".dockerignore": "6fdbbf6cdeebea468e7d26ac7359641f776585902c268d960385ab5393a2485b"}
MAIL_KEYS = {"SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "EMAIL_CODE_SECRET"}
CHANGED_ENV = MAIL_KEYS | {"ABYSSCORE_EMAIL_REGISTRATION"}
FILES = ("src/app.js", "src/migrate.js", "src/email-registration.js",
         "db/023_email_verification.sql", "package.json", "package-lock.json", "compose.yaml")


BUILD_SOURCE = {
    "admin-web/app.js": "81db7d7a6efbbae864ec9c4ba5f6a7393cda4b78377a4db38fdd85762961f583",
    "admin-web/index.html": "806cf15ae5b392c358cf195637d6bddce6656de3aca01c4045de2c2abeda89f7",
    "admin-web/style.css": "c98a458e6efa3c4a2205231dc41c0dd0185831f14ce47491356185fad0b512e9",
    "db/001_accounts.sql": "b008717e614ea043c1eb25ee55c51e4007e3af5c57c6b7d8decce4cfe3fdc15b",
    "db/002_account_security.sql": "2f794418a61b80e63ad69eaa5b7e7838a4f432dd595c9755c8bdc057cdc4f85d",
    "db/003_mfa.sql": "19c3d1c9fafedbedff031874cf5ff5fe27b6b1ddca54c36f07f5e14478698a74",
    "db/004_vpn_catalog.sql": "f2e782c950aa9ef8329757425ab09c254467655ebee629c7d76f4c9d7e596b8a",
    "db/005_vpn_nodes.sql": "8da233b6175f671730898dd7f1e62df4be46e49aaf0cfb66512b3a46521021da",
    "db/006_managed_peers.sql": "a25e68e23d887e55ff0995ba59996f58414f89d853cd0d3268f5436fb3cd4aa6",
    "db/007_connection_parameters.sql": "d9d7756c1d429ba7f28715416ceba8c2e1acf8781a72f68274a882ac3de3e616",
    "db/008_admin.sql": "9669a031f984790d4ba17ce7c04f27c4b5dd57b505299da281f441db95dee5bf",
    "db/009_admin_nodes.sql": "8c82f488ef957ea7c1198d669a0e9b48b0971ba6a8030ad3df387c002fec045d",
    "db/010_vpn_limits.sql": "7c84af6d9fe2499626c44adaff4352efe99f1d0cec2c7b90113f996d158db90c",
    "db/011_subscription_plans.sql": "9208aee9d7541f169728aeab5c316e44e174774a0ddf4fb68c848db799897de5",
    "db/012_access_keys.sql": "b41b4e2120eb668868f47977f8a5063dd7038132b3399c503ca4ebb8f31077dc",
    "db/013_device_vpn.sql": "c9d5fb093ead8c5653343ebc4b96efa4e5f2908b72caeef12debb80385e9c8c0",
    "db/014_subscription_history.sql": "ef98de99202cfa0025a2eb25daf6d35705faa5e9dbb009338e698ff24d06c17a",
    "db/015_promotions.sql": "d47a8f52c015e0f03ebca951a5d067979bf23c321ab72bd582b6a23711136706",
    "db/016_orders.sql": "514be2b88bb9e80abb2a1de2c2dcbb3e3e925cc4065db5def3fbb53ef3e1bf18",
    "db/017_node_security.sql": "82ceafc3fea2d057c55233ff7fa3fea9fd9646d5d99e4f360ce8f61f77c8704e",
    "db/018_query_indexes.sql": "4d2c55aeb7dde9c57a775b025b942b52b4520fb86641e29a7d0220941fa70a88",
    "db/019_server_backup_jobs.sql": "2d357c28eea9c65e276d61422a5ecda45cd21144a7f38b9582655913785b534c",
    "db/020_vpn_traffic.sql": "73db2ffadde7e9bc081c5df02ab72af31d2f88d85f17710982e15debc5dbd505",
    "db/021_server_control.sql": "cd17b9387056e6de648e5115db44e73a90c81f2fb833c7179e2f217bb75dd1f8",
    "db/022_server_alerts.sql": "87bfda2282e58cb2545d0f02fc5584c55fb3abb60cac7c51713bb1ade2aca29d",
    "src/access-routes.js": "b4809871fa0603c6b41efb9e381d8d002bb6a86f7b7935575f447bdf6ceee46c",
    "src/admin-alert-routes.js": "5d7dac8e7543126b438f77fef8ccbba2f4c8c57109690f337a37795ed515573f",
    "src/admin-backup-routes.js": "609883231b3288f2324b09b0c598b8ff7c88018ca82e9daf015d9ab846e879b2",
    "src/admin-node-routes.js": "cedf4e34a5c2efa684f9093c147bc9e4eb21152901270b398833f969ff27eb61",
    "src/admin-routes.js": "218d5c55c241bcf71cddaff54464117339f07defc0e0988ce775a5eef697cf39",
    "src/admin-traffic-routes.js": "0740cf614ccd2c7f66dc7fe4ff51d02b32128510c70946229a2a601d1fb09e90",
    "src/admin-web.js": "668a422ba880828992313b92d869096e9d9033bcc2f6aaa2cf4af0dc3854ce2b",
    "src/agent-routes.js": "5a3310da528ddcde83f5e2b832caa00e3f858e51dedbcdc7fcea3ac27543bdc6",
    "src/api-security.js": "272977c14696eaadb14747e2be8daea839278a42705c74af4e3a4759ca9d6d29",
    "src/app.js": "8387c496b031ad8ccc26345df0183d44e76ea6c1d7ecbed9090926001a1e758e",
    "src/auth-policy.js": "902d15f3a2b4dc165fd555a9e80c0c96a398452a4987b9aef46af052c632d76e",
    "src/bootstrap-admin.js": "7d4fda6c0062348bd24e5570ecd33f91881b048ea35ec96918775be93b4a4f25",
    "src/check-node.js": "46dce41624abdac2257bd8a0566144b6cc8ac5d3733eaa59c325eadd83e88c76",
    "src/connection-parameters.js": "b7cad4a9d0b2c96c74e237e3bed529393f66d9daa3b8cb3eaa4bb6737ddbf2d9",
    "src/db.js": "f48e13d4d1937851845f988a711cca615e14ec8e2a04b9d81fd908159db3e108",
    "src/host-metrics.js": "2f03c0672ea0b0c72ea2f3706ea73d64eb36fc1c34e391555aab9fb3056070fa",
    "src/host-operations.js": "d534e5947600d66fdc9554913334087ec228607caeec64102a3a15d4188dbd50",
    "src/host-updates.js": "d829bd10d203e92e16c97c7b706d3fd5948a54adec1a1f933888fad77d480b57",
    "src/index.js": "180a138ed8bff51e045e51b146729c1d1bd5e29208a75a4ec6d187d0e83c188d",
    "src/infrastructure-status.js": "e467b020caef732dc20fc228198162dbc28521ba129b2810a850f5af54b4cb41",
    "src/migrate.js": "051323b9b45bb714f6457b86cdff7f6a58acdadb6b16dcb8f0621c218a7edeaa",
    "src/node-agent.js": "269c5f4af3176882d2e7673fd03bd2587fa4cc2a9e195d930a9bbcb41ef77ea1",
    "src/node-lease.js": "30eb66d66679ffbd6b63eaa9fd784997955cf194ba3a7b9aaab65b5ca838c5d0",
    "src/node-registration.js": "7ffeb52119aeea2ed26eab22fb1d4772cf895ce0ca76d9b788a9108414a66ca5",
    "src/node-utils.js": "ab866b4bc0036ab61850d8416ce50cdaa06abfcba1e3114cd65d159ff0db06a6",
    "src/order-routes.js": "286b662bf74b4bc97c5ae0251771b2d4afe4aae596c8168cef5bc1a724333597",
    "src/peer-reconcile.js": "3f5d8d9e31d621abf6be7575ac970e8f114f20b45c98192095fcd945fc29613a",
    "src/promo-routes.js": "094bbef416e3bf7e84140395566ff7a3bc1715ed879748f19efb331c537d1ed4",
    "src/provision-routes.js": "49f752bf803192517928cfcb199ecdcc699ba42540a03550a0e8cc357abebac8",
    "src/proxy-policy.js": "7c56af87dac5d66f36545e8dfceb977922eeb4120c0f32243b1b47423d13aa68",
    "src/register-node.js": "40b97fae4a4d939927bc5f1d352c3ecdf2265a2ff85bf7e3270b8ca28d093c0f",
    "src/runtime.js": "d07b7799028654302a2bba0409febb48c7e4140d0923704cfb5a3868d4e4a910",
    "src/security.js": "ce0b7aa612b0d155b2f7ee2f7b836ac81100375dd4c9326f9255d1d7fc96e250",
    "src/server-alerts.js": "5c75d16840fe0e88ff479cd70268c537d08d05fd2a8dc55de98d260700339dd7",
    "src/server-catalog.js": "d736a1cf640ab4ebeb2cda28f919c6006d357a008f8ff34f82696a1fad7b01d0",
    "src/subscription-center.js": "4f1fa07218a496bb0cba4d2c5c1b83ce7560610269fd997cf22104505dee6f72",
    "src/subscriptions.js": "6f7d90a164608b82bd532b5dc014a8ec8dfe5f44bc8ca2e0f9bc8b986f24947e",
    "src/totp.js": "886a21331763e2ec2d2168f7fc84f57763e195c575536ba231f2ba0902f2c2ac"
}


class InstallError(Exception):
    pass


def checker():
    file = Path(__file__).with_name("check-server-pro-email.py")
    if hashlib.sha256(file.read_bytes().replace(b"\r\n", b"\n")).hexdigest() != CHECKER_SHA:
        raise InstallError("checker_version_mismatch")
    spec = importlib.util.spec_from_file_location("email_preflight", file)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def atomic_write(path, data, mode=0o600):
    path = Path(path)
    if path.is_symlink() or path.parent.is_symlink():
        raise InstallError("symlink_destination")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".email-write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def smtp_values(text):
    values = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in MAIL_KEYS or key in values:
            raise InstallError("smtp_settings_invalid")
        values[key] = value
    if (set(values) != MAIL_KEYS or values["SMTP_HOST"] != "smtp.gmail.com" or values["SMTP_PORT"] != "465"
        or not re.fullmatch(r"[a-z0-9._%+-]+@gmail\.com", values["SMTP_USER"])
        or values["SMTP_FROM"] != values["SMTP_USER"]
        or not re.fullmatch(r"[A-Za-z0-9]{16}", values["SMTP_PASSWORD"])
        or not re.fullmatch(r"[a-fA-F0-9]{64}", values["EMAIL_CODE_SECRET"])):
        raise InstallError("smtp_settings_invalid")
    return values


def merge_environment(text, values):
    updates = {**values, "ABYSSCORE_EMAIL_REGISTRATION": "false"}
    seen, lines = set(), []
    for line in text.splitlines(keepends=True):
        match = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        key = match.group(1) if match else None
        if key in updates:
            if key not in seen:
                lines.append(key + "=" + updates[key] + "\n")
                seen.add(key)
        else:
            lines.append(line)
    result = "".join(lines)
    if result and not result.endswith("\n"):
        result += "\n"
    return result + "".join(key + "=" + updates[key] + "\n" for key in sorted(updates) if key not in seen)


def env_map(info):
    return dict(item.split("=", 1) for item in info.get("Config", {}).get("Env", []) if "=" in item)


def assert_effective_environment(configured, actual, image_defaults):
    configured = {key: str(value) for key, value in configured.items() if value is not None}
    if any(actual.get(key) != value for key, value in configured.items()):
        raise InstallError("compose_environment_differs_from_running_container")
    if any(key not in configured and image_defaults.get(key) != value for key, value in actual.items()):
        raise InstallError("unrecorded_container_environment")


def assert_preserved_plan(before, after, values):
    left, right = copy.deepcopy(before), copy.deepcopy(after)
    for model in (left, right):
        env = model["services"]["api"].get("environment", {})
        for key in CHANGED_ENV:
            env.pop(key, None)
    if left != right:
        raise InstallError("unexpected_compose_change")
    env = after["services"]["api"]["environment"]
    if str(env.get("ABYSSCORE_EMAIL_REGISTRATION")).lower() != "false":
        raise InstallError("email_registration_must_remain_disabled")
    if any(env.get(key) != value for key, value in values.items()):
        raise InstallError("smtp_not_connected_to_compose")


def execute_install(ops):
    dirty = False
    try:
        ops.preflight()
        ops.backup()
        dirty = True
        ops.stage()
        ops.verify_plan()
        ops.build()
        ops.migrate()
        ops.restart()
        ops.verify()
        ops.finish("installed")
        return 0
    except Exception as error:
        reason = str(error) if isinstance(error, InstallError) else type(error).__name__
        if dirty:
            try:
                ops.rollback()
                ops.finish("rolled_back", reason)
            except Exception:
                ops.finish("manual_recovery", reason)
        else:
            ops.finish("failed_before_changes", reason)
        return 1


class Installer:
    def __init__(self):
        self.check = checker()
        self.folder = None
        self.log = None
        self.records = {}
        self.api_changed = False
        self.state = {"status": "running", "phase": "preflight", "backupPath": None}
        self.compose = ["docker", "compose", "--project-name", "backend", "--project-directory", str(LIVE),
                        "--env-file", str(LIVE / ".env"), "-f", str(LIVE / "compose.yaml"),
                        "-f", str(LIVE / "compose.server-pro.yaml")]
        self.old = None

    def phase(self, value):
        self.state["phase"] = value
        atomic_write(STATUS, json.dumps(self.state, indent=2).encode())
        print("EMAIL_INSTALL: " + value, flush=True)

    def call(self, args, name, timeout=60, capture=True, stdin=None, stdout=None):
        target = self.log if self.log else subprocess.DEVNULL
        log = open(target, "ab") if self.log else open(os.devnull, "ab")
        try:
            result = subprocess.run(args, cwd=LIVE, stdin=stdin,
                                    stdout=subprocess.PIPE if capture else (stdout or log),
                                    stderr=log, timeout=timeout)
            if result.returncode:
                raise InstallError(name + "_failed")
            return result.stdout if capture else b""
        finally:
            log.close()

    def inspect(self, value, image=False):
        args = ["docker", "image", "inspect", value] if image else ["docker", "inspect", value]
        return json.loads(self.call(args, "inspect"))[0]

    def model(self):
        return json.loads(self.call(self.compose + ["config", "--format", "json"], "compose_config"))

    def preflight(self):
        self.phase("preflight")
        if any(value != "match" for value in self.check.file_matches(LIVE, {**self.check.EXPECTED["production"], **BUILD_FILES}).values()):
            raise InstallError("production_version_changed")
        if any(value != "match" for value in self.check.file_matches(CANDIDATE, self.check.EXPECTED["candidate"]).values()) or not self.check.lock_matches(CANDIDATE):
            raise InstallError("candidate_version_changed")
        if any(value != "match" for value in self.check.file_matches(LIVE, BUILD_SOURCE).values()):
            raise InstallError("unreviewed_build_source")
        allowed_extra = {"src/email-registration.js", "db/023_email_verification.sql"}
        for directory in ("src", "db", "admin-web"):
            for path in (LIVE / directory).rglob("*"):
                if path.is_symlink():
                    raise InstallError("build_source_symlink")
                if path.is_file() and path.relative_to(LIVE).as_posix() not in set(BUILD_SOURCE) | allowed_extra:
                    raise InstallError("unexpected_build_file")
        if not self.check.private_smtp_file(SMTP):
            raise InstallError("smtp_file_not_private")
        self.values = smtp_values(SMTP.read_text(encoding="ascii"))
        env_file = LIVE / ".env"
        if env_file.is_symlink() or not env_file.is_file():
            raise InstallError("environment_file_requires_review")
        for name in FILES:
            path = LIVE / name
            if path.is_symlink() or path.parent.is_symlink():
                raise InstallError("source_path_requires_review")
            if name in ("src/email-registration.js", "db/023_email_verification.sql") and path.exists():
                if self.check.file_matches(LIVE, {name:self.check.EXPECTED["candidate"][name]})[name] != "match":
                    raise InstallError("unexpected_existing_email_file")
        self.old = self.inspect("backend-api-1")
        summary = self.check.container_summary(self.old)
        expected = [str(LIVE / "compose.yaml"), str(LIVE / "compose.server-pro.yaml")]
        if (summary["project"] != "backend" or summary["workingDirectory"] != str(LIVE)
            or summary["configFiles"] != expected or summary["environmentFiles"] or not summary["running"]):
            raise InstallError("compose_invocation_requires_review")
        self.before = self.model()
        defaults = env_map(self.inspect(self.old["Image"], image=True))
        assert_effective_environment(self.before["services"]["api"]["environment"], env_map(self.old), defaults)
        if shutil.disk_usage(LIVE).free < 2 * 1024**3:
            raise InstallError("not_enough_disk_space")
        db_id = self.call(self.compose + ["ps", "--quiet", "db"], "find_database").decode().strip()
        if not re.fullmatch(r"[a-f0-9]{12,64}", db_id):
            raise InstallError("database_not_found")
        self.db_id = db_id
        self.old_env = env_file.read_bytes()
        self.new_env = merge_environment(self.old_env.decode("utf-8"), self.values).encode("utf-8")

    def backup(self):
        self.phase("backup")
        if BACKUPS.is_symlink():
            raise InstallError("backup_path_requires_review")
        BACKUPS.mkdir(mode=0o700, exist_ok=True)
        self.folder = BACKUPS / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4))
        self.folder.mkdir(mode=0o700)
        self.state["backupPath"] = str(self.folder)
        self.log = self.folder / "operation.log"
        atomic_write(self.log, b"")
        for name in (*FILES, ".env", "compose.server-pro.yaml"):
            path = LIVE / name
            existed = path.exists()
            self.records[name] = {"existed":existed, "mode":stat.S_IMODE(path.stat().st_mode) if existed else 0o644}
            if existed:
                atomic_write(self.folder / "source" / name, path.read_bytes())
        atomic_write(self.folder / "snapshot.json", json.dumps(self.records, indent=2).encode())
        dump = self.folder / "database-before.dump"
        with open(dump, "xb") as stream:
            os.chmod(dump, 0o600)
            self.call(["docker", "exec", self.db_id, "sh", "-c",
                       'PGPASSWORD="$POSTGRES_PASSWORD" exec pg_dump --no-password --format=custom --username="$POSTGRES_USER" --dbname="$POSTGRES_DB"'],
                      "database_backup", timeout=300, capture=False, stdout=stream)
        if dump.stat().st_size == 0:
            raise InstallError("empty_database_backup")
        with open(dump, "rb") as stream:
            toc = self.call(["docker", "exec", "-i", self.db_id, "pg_restore", "--list"],
                            "verify_database_archive", timeout=120, stdin=stream)
        if not toc:
            raise InstallError("database_archive_unreadable")
        self.tag = "abysscore-email-rollback:" + self.folder.name.lower()
        self.call(["docker", "image", "tag", self.old["Image"], self.tag], "preserve_old_image")
        atomic_write(self.folder / "rollback.compose.json",
                     json.dumps({"services":{"api":{"image":self.tag}}}).encode())
        self.phase("backup_ready")

    def stage(self):
        self.phase("stage")
        for name in FILES:
            atomic_write(LIVE / name, (CANDIDATE / name).read_bytes(), self.records[name]["mode"])
        atomic_write(LIVE / ".env", self.new_env, 0o600)

    def verify_plan(self):
        self.phase("verify_plan")
        self.after = self.model()
        assert_preserved_plan(self.before, self.after, self.values)

    def build(self):
        self.phase("build")
        self.call(self.compose + ["build", "api", "migrate"], "build", timeout=900, capture=False)

    def migrate(self):
        self.phase("migrate")
        self.call(self.compose + ["run", "--rm", "--no-deps", "migrate"], "migrate", timeout=180, capture=False)

    def restart(self):
        self.phase("restart_api")
        self.api_changed = True
        self.call(self.compose + ["up", "-d", "--no-deps", "--no-build", "--pull", "never",
                                 "--force-recreate", "--wait", "--wait-timeout", "90", "api"],
                  "restart_api", timeout=150, capture=False)

    def verify(self):
        self.phase("verify_api")
        current = self.inspect("backend-api-1")
        assert_effective_environment(self.after["services"]["api"]["environment"], env_map(current),
                                     env_map(self.inspect(current["Image"], image=True)))
        if env_map(current).get("ABYSSCORE_EMAIL_REGISTRATION") != "false":
            raise InstallError("registration_flag_changed")
        self.health()
        code = ("const m=await import('./src/email-registration.js');"
                "if(process.env.ABYSSCORE_EMAIL_REGISTRATION!=='false'||!await m.createRegistrationMailer())process.exit(1);"
                "console.log('MAILER_READY')")
        result = self.call(["docker","exec","backend-api-1","node","--input-type=module","-e",code],
                           "verify_mailer")
        if result.strip() != b"MAILER_READY":
            raise InstallError("mailer_not_ready")
        query = ("SELECT to_regclass('email_registration_pending') IS NOT NULL "
                 "AND to_regclass('email_registration_limits') IS NOT NULL")
        result = self.call(["docker","exec",self.db_id,"sh","-c",
                            'PGPASSWORD="$POSTGRES_PASSWORD" exec psql --no-password -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -v ON_ERROR_STOP=1 -c "$1"',
                            "psql-check",query], "verify_migration")
        if result.strip() != b"t":
            raise InstallError("migration_not_ready")
        if self.call(self.compose + ["ps","--quiet","db"], "verify_database_identity").decode().strip() != self.db_id:
            raise InstallError("database_container_changed")

    def health(self):
        with urllib.request.urlopen("http://127.0.0.1:18080/health",timeout=10) as response:
            if response.status != 200 or json.load(response).get("status") != "ok":
                raise InstallError("api_health_failed")

    def rollback(self):
        self.phase("rollback")
        for name, metadata in self.records.items():
            if name == "compose.server-pro.yaml":
                continue  # This override is backed up for reference, but never modified.
            path = LIVE / name
            if metadata["existed"]:
                atomic_write(path, (self.folder / "source" / name).read_bytes(), metadata["mode"])
            elif path.exists():
                path.unlink()
        self.call(["docker","image","tag",self.old["Image"],self.old["Config"]["Image"]],
                  "restore_image_tag")
        if self.api_changed:
            cmd = self.compose + ["-f",str(self.folder / "rollback.compose.json")]
            self.call(cmd + ["up","-d","--no-deps","--no-build","--pull","never",
                             "--force-recreate","--wait","--wait-timeout","90","api"],
                      "restore_api", timeout=150, capture=False)
        self.health()

    def finish(self, status, reason=None):
        self.state.update(status=status, phase=status)
        if status == "installed":
            self.state.update(emailModuleInstalled=True, emailRegistrationEnabled=False, apiHealthy=True)
        if reason:
            self.state["reason"] = reason
        self.phase(status)


def interrupted(*_):
    raise InterruptedError()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--status", action="store_true")
    args = parser.parse_args(argv)
    if os.name != "posix" or os.geteuid() != 0:
        print("Run on the VPS through SSH as root.")
        return 2
    os.umask(0o077)
    if args.status:
        if STATUS.is_file() and not STATUS.is_symlink():
            print(STATUS.read_text())
            return 0
        print('{"status":"not_started"}')
        return 0
    import fcntl
    lock = os.open("/run/abysscore-email-install.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            print("Installation already running. Use --status.")
            return 2
        if STATUS.exists() or STATUS.is_symlink():
            print("Existing installation status found. Use --status before any retry.")
            return 2
        signal.signal(signal.SIGTERM, interrupted)
        return execute_install(Installer())
    finally:
        os.close(lock)


if __name__ == "__main__":
    raise SystemExit(main())

