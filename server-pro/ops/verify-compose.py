#!/usr/bin/env python3
"""Check resolved Docker Compose configuration without emitting values or secrets."""
import ipaddress
import json
import re
import sys
from urllib.parse import urlsplit

HEX = re.compile(r"[0-9a-fA-F]{64}\Z")
def verify(config):
    problems = []
    def check(condition, message):
        if not condition:
            problems.append(message)
    services = config.get("services", {})
    if set(services) != {"api", "db", "migrate"}:
        return ["Unexpected Compose services"]
    db, api, migrate = (services[x] for x in ("db", "api", "migrate"))
    for name, service in services.items():
        check(not service.get("privileged", False), name + ": privileged mode forbidden")
        check(service.get("network_mode") not in ("host", "container"), name + ": unexpected network mode")
    check(not db.get("ports"), "Database must not publish host ports")
    check(not migrate.get("ports"), "Migration must not publish host ports")
    ports = api.get("ports", [])
    check(len(ports) == 1, "API must have exactly one published port")
    if len(ports) == 1:
        port = ports[0]
        check(isinstance(port, dict) and port.get("host_ip") == "127.0.0.1" and str(port.get("target")) == "8080" and port.get("protocol", "tcp") == "tcp", "API must bind IPv4 loopback only")
    denv, aenv, menv = (s.get("environment", {}) for s in (db,api,migrate))
    password = denv.get("POSTGRES_PASSWORD") or ""
    mfa = aenv.get("MFA_ENCRYPTION_KEY") or ""
    def strong(value):
        return isinstance(value,str) and HEX.fullmatch(value) is not None and len(set(value.lower())) >= 8
    check(strong(password), "Database password must be a random 64-hex value")
    check(strong(mfa), "MFA key must be a random 64-hex value")
    check(password.lower() != mfa.lower(), "Database and MFA secrets must differ")
    for e in (aenv, menv):
        try:
            url = urlsplit(e.get("DATABASE_URL", ""))
            matches = (url.scheme == "postgresql" and url.hostname == "db" and url.port == 5432
                       and url.username == "abysscore" and url.password == password
                       and url.path == "/abysscore" and not url.query and not url.fragment)
        except (ValueError,TypeError):
            matches = False
        check(matches, "Database URL does not match expected internal service and credentials")
    check(denv.get("POSTGRES_USER") == "abysscore" and denv.get("POSTGRES_DB") == "abysscore", "Unexpected database identity")
    secret = aenv.get("ABYSSCORE_PROXY_SECRET") or ""
    peer = aenv.get("ABYSSCORE_PROXY_PEER") or ""
    if secret or peer:
        check(strong(secret) and secret.lower() not in (password.lower(), mfa.lower()), "Proxy proof must use its own random 64-hex secret")
        try:
            ip = ipaddress.IPv4Address(peer)
            valid = any(ip in ipaddress.IPv4Network(n) for n in ("127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
        except (ValueError, TypeError):
            valid = False
        check(valid, "Proxy peer must be a specific private IPv4 address")
    check(aenv.get("ABYSSCORE_ADMIN_WEB","false") in ("true","false"), "Invalid admin web setting")
    return problems

def main():
    try:
        problems = verify(json.load(sys.stdin))
    except Exception:
        print("Invalid resolved Compose configuration (details withheld)",file=sys.stderr)
        return 1
    for problem in problems:
        print("FAIL: "+problem,file=sys.stderr)
    if problems:
        return 1
    print("Resolved Compose network and secret configuration: OK")
    return 0

if __name__ == "__main__":
    sys.exit(main())
