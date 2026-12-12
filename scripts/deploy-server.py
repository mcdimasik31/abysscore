#!/usr/bin/env python3
"""Install the API release without modifying Amnezia, firewall or existing web services."""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import time

BASE = Path("/opt/abysscore")


def command(args, capture=False):
    return subprocess.run(args, check=True, text=True, capture_output=capture)


def valid_domain(value):
    value = value.lower()
    if len(value) > 253 or "." not in value or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in value.split(".")
    ):
        raise ValueError("Укажите DNS-имя без протокола и пути.")
    return value


def environment(path, domain):
    """Existing database credentials are preserved exactly, including on repeated deployment."""
    if path.is_symlink():
        raise ValueError("Файл окружения не должен быть символической ссылкой.")
    if path.exists():
        values = dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)
        for key in ("POSTGRES_ADMIN_PASSWORD", "POSTGRES_APP_PASSWORD"):
            if not re.fullmatch(r"[a-f0-9]{64}", values.get(key, "")):
                raise ValueError("Проверьте существующий .env вручную; пароли не изменены.")
    else:
        values = {"POSTGRES_ADMIN_PASSWORD": secrets.token_hex(32), "POSTGRES_APP_PASSWORD": secrets.token_hex(32)}
    values["API_DOMAIN"] = valid_domain(domain)
    write_environment(path, ("\n".join(key + "=" + value for key, value in values.items()) + "\n").encode())


def write_environment(path, data):
    """Atomic private write, also used to restore the previous release configuration."""
    temporary = path.with_name(".env-" + secrets.token_hex(8))
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def own_proxy_ports():
    ports = set()
    containers = command(["docker", "ps", "--filter", "label=com.docker.compose.project=abysscore",
                          "--filter", "label=com.docker.compose.service=proxy", "--format", "{{.ID}}"], True).stdout.split()
    for container in containers:
        info = json.loads(command(["docker", "inspect", container], True).stdout)[0]
        for mappings in info.get("HostConfig", {}).get("PortBindings", {}).values():
            ports.update(int(item["HostPort"]) for item in mappings or [])
    return ports


def check_ports():
    allowed = own_proxy_ports()
    for port in (80, 443):
        if port in allowed:
            continue
        for family, address in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")]:
            try:
                with socket.socket(family) as probe:
                    if family == socket.AF_INET6:
                        probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    probe.bind((address, port))
            except OSError as error:
                if family == socket.AF_INET6 and error.errno in (97, 99):
                    continue
                raise RuntimeError(f"Порт {port} занят. Существующий веб-сервис не изменён; нужен отдельный маршрут reverse proxy.") from error


def compose(release, env_file, *args):
    command(["docker", "compose", "--project-name", "abysscore", "--env-file", str(env_file),
             "-f", str(release / "backend/deploy/compose.yml"), *args])


def main(args):
    domain = valid_domain(args.domain)
    expected = [str(ipaddress.ip_address(value)) for value in args.expected_ip]
    if os.geteuid() != 0:
        raise RuntimeError("Запуск установки требует root. Самостоятельно права не повышаются.")
    release = Path(__file__).resolve().parents[1]
    if not re.fullmatch(r"[a-f0-9]{40}", args.release) or release != BASE / "releases" / args.release:
        raise ValueError("Неожиданный путь выпуска.")
    if not shutil.which("docker"):
        raise RuntimeError("Docker отсутствует; установка/переустановка VPN не выполняется.")
    command(["docker", "compose", "version"], True)
    spec = importlib.util.spec_from_file_location("preflight", release / "scripts/server-preflight.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    checked = module.inspect(domain, expected)
    print(json.dumps(checked), flush=True)
    if not checked["dns_matches"]:
        raise RuntimeError("DNS должен указывать только на подтверждённые IP этого VPS.")
    check_ports()
    if shutil.disk_usage(BASE).free < 2 * 1024**3:
        raise RuntimeError("Для сборки нужно минимум 2 ГиБ свободного места.")
    migrations = sorted((release / "backend/migrations").glob("*.sql"))
    digest = hashlib.sha256(b"".join(p.name.encode() + b"\0" + p.read_bytes() for p in migrations)).hexdigest()
    shared = BASE / "shared"
    if shared.is_symlink():
        raise ValueError("Каталог shared не должен быть символической ссылкой.")
    schema_file = shared / "schema.sha256"
    if schema_file.exists() and schema_file.read_text().strip() != digest:
        raise RuntimeError("Схема изменилась. Требуются резервная копия и отдельное применение миграции.")
    exists = subprocess.run(["docker", "volume", "inspect", "abysscore_database"], capture_output=True).returncode == 0
    if exists and not schema_file.exists():
        raise RuntimeError("Найден существующий том БД без метаданных. Данные не изменены; требуется ручная проверка.")
    print("Проверки DNS, Docker, портов, диска и схемы пройдены.", flush=True)
    if args.check_only:
        return
    current = BASE / "current"
    if current.exists() and not current.is_symlink():
        raise RuntimeError("Путь current занят обычным каталогом. Он не изменён.")
    previous = current.resolve() if current.is_symlink() else None
    shared.mkdir(mode=0o700, exist_ok=True)
    os.chmod(shared, 0o700)
    env_file = shared / ".env"
    if env_file.is_symlink():
        raise ValueError("Файл окружения не должен быть символической ссылкой.")
    previous_environment = env_file.read_bytes() if env_file.exists() else None
    environment(env_file, domain)
    schema_file.write_text(digest + "\n")
    try:
        compose(release, env_file, "config", "--quiet")
        compose(release, env_file, "up", "-d", "--build", "--wait", "--wait-timeout", "120")
        for attempt in range(24):
            if module.inspect(domain, expected)["https_api_healthy"]:
                break
            time.sleep(5)
        else:
            raise RuntimeError("HTTPS API не прошёл проверку сертификата и /health.")
        temporary = BASE / (".current-" + args.release)
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(release)
        os.replace(temporary, current)
        print("API готов: https://" + domain, flush=True)
    except Exception:
        if previous and previous != release and previous.parent == BASE / "releases" and re.fullmatch(r"[a-f0-9]{40}", previous.name):
            print("Восстанавливается предыдущий API. Том PostgreSQL сохраняется.", flush=True)
            if previous_environment is not None:
                write_environment(env_file, previous_environment)
            compose(previous, env_file, "up", "-d", "--build", "--wait", "--wait-timeout", "120")
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", required=True)
    parser.add_argument("--expected-ip", required=True, action="append")
    parser.add_argument("--release", required=True)
    parser.add_argument("--check-only", action="store_true")
    try:
        main(parser.parse_args())
    except Exception as error:
        print("Развёртывание остановлено: " + str(error), file=__import__("sys").stderr)
        raise SystemExit(1)
