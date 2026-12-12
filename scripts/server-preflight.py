#!/usr/bin/env python3
"""Read-only DNS/HTTPS check; never uses SSH or credentials."""
import argparse
import ipaddress
import json
import socket
import ssl
import urllib.request


def inspect(host, expected):
    expected = {str(ipaddress.ip_address(value)) for value in expected}
    result = {"host": host, "expected": sorted(expected), "addresses": [], "dns_matches": False, "https_api_healthy": False}
    try:
        addresses = {str(ipaddress.ip_address(row[4][0])) for row in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        result["addresses"] = sorted(addresses)
        result["dns_matches"] = bool(addresses) and addresses.issubset(expected)
    except OSError:
        result["dns_error"] = "DNS lookup failed"
        return result
    if not result["dns_matches"]:
        return result
    try:
        with urllib.request.urlopen("https://" + host + "/health", timeout=10, context=ssl.create_default_context()) as response:
            data = response.read(4096)
            result["https_api_healthy"] = response.status == 200 and json.loads(data).get("status") == "ok"
    except (OSError, ValueError):
        result["https_error"] = "Verified HTTPS API is not available yet"
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--expected-ip", required=True, action="append")
    parser.add_argument("--require-dns", action="store_true")
    args = parser.parse_args()
    result = inspect(args.host, args.expected_ip)
    print(json.dumps(result, ensure_ascii=False))
    if args.require_dns and not result["dns_matches"]:
        raise SystemExit(2)
