#!/usr/bin/env python3
"""Read private SMTP settings and send one test message to the configured sender."""
import argparse
from email.message import EmailMessage
import os
from pathlib import Path
import re
import smtplib
import ssl
import stat

TARGET = Path("/etc/abysscore/smtp.env")
FIELDS = {"SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "EMAIL_CODE_SECRET"}


def parse_settings(text):
    if len(text) > 8192:
        raise ValueError("Oversized settings.")
    values = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key not in FIELDS or key in values or not value:
            raise ValueError("Invalid settings.")
        values[key] = value
    if set(values) != FIELDS:
        raise ValueError("Incomplete settings.")
    if values["SMTP_HOST"] != "smtp.gmail.com" or values["SMTP_PORT"] != "465":
        raise ValueError("Expected Gmail TLS on port 465.")
    if not re.fullmatch(r"[a-z0-9._%+-]+@gmail\.com", values["SMTP_USER"]):
        raise ValueError("Invalid sender.")
    if values["SMTP_FROM"] != values["SMTP_USER"]:
        raise ValueError("Test delivery must target the configured sender.")
    if not re.fullmatch(r"[A-Za-z0-9]{16}", values["SMTP_PASSWORD"]):
        raise ValueError("Invalid app password.")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", values["EMAIL_CODE_SECRET"]):
        raise ValueError("Invalid registration secret.")
    return values


def read_settings(target=TARGET):
    target = Path(target)
    if target.is_symlink() or target.parent.is_symlink():
        raise ValueError("Symlink settings are refused.")
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="ascii") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) & 0o077:
            raise ValueError("Settings must be a root-owned private file.")
        return parse_settings(stream.read(8193))


def send_test(values, factory=None):
    values = parse_settings("".join(key + "=" + value + "\n" for key, value in values.items()))
    message = EmailMessage()
    message["From"] = "ABYSSCORE <" + values["SMTP_FROM"] + ">"
    message["To"] = values["SMTP_USER"]
    message["Subject"] = "ABYSSCORE: test email"
    message.set_content("Test email from ABYSSCORE. This message checks email delivery from your VPS.")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    factory = factory or smtplib.SMTP_SSL
    with factory("smtp.gmail.com", 465, timeout=15, context=context) as smtp:
        smtp.login(values["SMTP_USER"], values["SMTP_PASSWORD"])
        refused = smtp.send_message(message)
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--send-test", action="store_true", required=True,
                        help="Explicitly send one email to the configured sender")
    parser.parse_args(argv)
    if os.name != "posix" or os.geteuid() != 0:
        print("Run on the VPS through SSH as root.")
        return 2
    try:
        send_test(read_settings())
    except smtplib.SMTPAuthenticationError as error:
        print("SMTP_AUTH_FAILED (code=" + str(error.smtp_code) + "). Check the Gmail app password.")
        return 1
    except smtplib.SMTPResponseException as error:
        print("SMTP_FAILED (code=" + str(error.smtp_code) + ").")
        return 1
    except smtplib.SMTPException as error:
        print("SMTP_FAILED (" + type(error).__name__ + ").")
        return 1
    except ssl.SSLError:
        print("SMTP_TLS_FAILED. Certificate verification remains enabled.")
        return 1
    except (OSError, ValueError):
        print("SMTP_TEST_FAILED. Check the private settings file and outbound connectivity.")
        return 1
    print("SMTP_ACCEPTED: Gmail accepted the test email. Check the configured sender inbox.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

