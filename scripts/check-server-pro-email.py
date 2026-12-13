#!/usr/bin/env python3
"""Read-only preflight for the existing SERVER PRO email candidate. Never prints environment values."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

PRODUCTION = Path("/opt/abysscore/backend")
CANDIDATE = Path("/root/abysscore-email-test/backend")
SMTP_FILE = Path("/etc/abysscore/smtp.env")
EXPECTED = {
    "production": {
        "src/app.js": "8387c496b031ad8ccc26345df0183d44e76ea6c1d7ecbed9090926001a1e758e",
        "src/migrate.js": "051323b9b45bb714f6457b86cdff7f6a58acdadb6b16dcb8f0621c218a7edeaa",
        "package.json": "3ec87493a63a715c90b4b736c739ab430063e471c8909eb3292b8a81e866b578",
        "compose.yaml": "bfe66ec40913bc8a87c19986823e8ab3bee589106d9e8cf1f4c4c04677b90e59"
    },
    "candidate": {
        "src/app.js": "6e37a4e364fa2759c185a08c346e7890e1a431fafc971da749689b1c9826d096",
        "src/migrate.js": "460e9466f9ebad293350c30f35377edd21d486bd7a41d1ff8e5ca83e347a36d8",
        "package.json": "b4289ff4c6fbab9b175dafd174b68926f1d516903b4115858692d68c384e0291",
        "compose.yaml": "957f880c681a00d00a5cb0f72f24945874787c7c1ff9f0d4957a2a7d2b1be572",
        "src/email-registration.js": "8c909fcb592e6ad2a7210565628ffabbe45ebbb3729f6a614f8bebe29fa3e106",
        "db/023_email_verification.sql": "e121186ad4dd81a03c89a844db4168ec2f4f02563da7d242d376ce0a51f270ea"
    }
}
NODEMAILER_INTEGRITY = "sha512-ExGtgSByaI7csV6iLLlyFGMRo8c9xvVR+p8zvnguI4/ndjIHpAiSlA3mK7G6GGzl6IkCUvdt2ibUnf4SBDOHoA=="


def file_matches(root, expected):
    result = {}
    for name, wanted in expected.items():
        path = root / name
        try:
            if path.is_symlink() or path.parent.is_symlink():
                raise ValueError()
            data = path.read_bytes()
            if len(data) > 2 * 1024 * 1024:
                raise ValueError()
            actual = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
            result[name] = "match" if actual == wanted else "different"
        except (OSError, ValueError):
            result[name] = "missing_or_unreadable"
    return result


def lock_matches(root):
    try:
        package = json.loads((root / "package.json").read_text())
        lock = json.loads((root / "package-lock.json").read_text())
        entry = lock["packages"]["node_modules/nodemailer"]
        return (package["dependencies"].get("nodemailer") == "10.6.6"
                and lock["packages"][""]["dependencies"] == package["dependencies"]
                and entry["version"] == "10.6.6"
                and entry["resolved"] == "https://registry.npmjs.org/nodemailer/-/nodemailer-10.6.6.tgz"
                and entry["integrity"] == NODEMAILER_INTEGRITY)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def container_summary(info):
    # Explicit whitelist: Docker Env and command arguments may contain secrets.
    labels = info.get("Config", {}).get("Labels") or {}
    config_files = labels.get("com.docker.compose.project.config_files", "")
    environment_files = labels.get("com.docker.compose.project.environment_file", "")
    return {
        "project": labels.get("com.docker.compose.project", ""),
        "workingDirectory": labels.get("com.docker.compose.project.working_dir", ""),
        "configFiles": [value for value in config_files.split(",") if value],
        "environmentFiles": [value for value in environment_files.split(",") if value],
        "running": info.get("State", {}).get("Running") is True,
        "health": (info.get("State", {}).get("Health") or {}).get("Status", "not_reported"),
    }


def private_smtp_file(path=SMTP_FILE):
    try:
        if path.is_symlink() or path.parent.is_symlink():
            return False
        metadata = path.stat()
        return (stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
                and stat.S_IMODE(metadata.st_mode) & 0o077 == 0)
    except OSError:
        return False


def main():
    if os.name != "posix" or os.geteuid() != 0:
        print("Run on the VPS through SSH as root.")
        return 2
    try:
        result = subprocess.run(["docker", "inspect", "backend-api-1"],
                                check=True, capture_output=True, text=True, timeout=15)
        info = json.loads(result.stdout)[0]
        compose = container_summary(info)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        print(json.dumps({"ready": False, "error": "API container inspection failed"}))
        return 2
    production = file_matches(PRODUCTION, EXPECTED["production"])
    candidate = file_matches(CANDIDATE, EXPECTED["candidate"])
    lock_ok = lock_matches(CANDIDATE)
    smtp_ok = private_smtp_file()
    paths_ok = (bool(compose["project"]) and compose["workingDirectory"] == str(PRODUCTION)
                and bool(compose["configFiles"])
                and all(Path(name).is_file() for name in compose["configFiles"]))
    ready = (all(value == "match" for value in production.values())
             and all(value == "match" for value in candidate.values())
             and lock_ok and smtp_ok and paths_ok and compose["running"])
    print(json.dumps({"productionFiles": production, "candidateFiles": candidate,
                      "candidateLockMatches": lock_ok, "smtpFilePrivate": smtp_ok,
                      "compose": compose, "defaultEnvironmentFileExists": (PRODUCTION / ".env").is_file(),
                      "ready": ready}, indent=2))
    return 0 if ready else 2


if __name__ == "__main__":
    raise SystemExit(main())
