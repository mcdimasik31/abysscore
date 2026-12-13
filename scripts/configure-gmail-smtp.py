#!/usr/bin/env python3
"""Save Gmail SMTP settings on the VPS with hidden input. Never deploys or restarts services."""
import argparse
import getpass
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile

TARGET = Path("/etc/abysscore/smtp.env")
FIELDS = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "EMAIL_CODE_SECRET")


def make_settings(sender, password):
    sender = sender.strip().lower()
    if len(sender) > 254 or not re.fullmatch(r"[a-z0-9._%+-]+@gmail\.com", sender):
        raise ValueError("Expected a Gmail sender address.")
    password = "".join(password.split())
    if not re.fullmatch(r"[A-Za-z0-9]{16}", password):
        raise ValueError("Expected the 16-character Google app password.")
    return dict(zip(FIELDS, ("smtp.gmail.com", "465", sender, password, sender, secrets.token_hex(32))))


def render_settings(settings):
    if set(settings) != set(FIELDS):
        raise ValueError("Unexpected settings.")
    if any(not isinstance(value, str) or not value or "\n" in value or "\r" in value
           for value in settings.values()):
        raise ValueError("Invalid setting value.")
    # All fields produced by make_settings are safe unquoted ASCII env values.
    return "".join(key + "=" + settings[key] + "\n" for key in FIELDS)


def save_settings(target, settings):
    target = Path(target)
    text = render_settings(settings)
    if os.path.lexists(target) or target.parent.is_symlink():
        raise FileExistsError("Destination exists or parent is a symlink.")
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".smtp-", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii", newline="") as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o600)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        # Atomic exclusive installation: even a concurrent run cannot replace an existing file.
        os.link(temporary, target, follow_symlinks=False)
    finally:
        os.unlink(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sender", required=True, help="Gmail address used for SMTP_USER and SMTP_FROM")
    args = parser.parse_args(argv)
    if os.name != "posix" or os.geteuid() != 0:
        print("Run this script on the VPS through SSH as root.")
        return 2
    if not sys.stdin.isatty():
        print("Interactive SSH is required: connect using ssh -tt.")
        return 2
    if os.path.lexists(TARGET) or TARGET.parent.is_symlink():
        print("STOP: existing smtp.env or symlink; settings unchanged.")
        return 3
    try:
        # Validate the sender before requesting any credential.
        make_settings(args.sender, "a" * 16)
        password = getpass.getpass("Google app password (hidden): ")
        save_settings(TARGET, make_settings(args.sender, password))
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled; existing settings unchanged.")
        return 1
    except FileExistsError:
        print("STOP: destination already exists; settings unchanged.")
        return 3
    except (OSError, ValueError):
        print("Setup failed: check the sender, app password and destination. Existing settings unchanged.")
        return 1
    print("SMTP settings saved to /etc/abysscore/smtp.env; services unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
