"""Examples in the code, the tests and the documents use the same reserved or invented values everywhere.

A failure names the file and the line. Use a value from the lists, or add an invented one.
"""
import ipaddress
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).parent.parent
# Loopback, documentation (RFC 5737), and the two private ranges that the tests use as examples
NETWORKS = [ipaddress.ip_network(net) for net in ("127.0.0.0/8", "0.0.0.0/32", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/24", "192.168.1.0/24")]
MACHINES = {"backup-01", "box", "box 9", "db", "db-01", "elevated host", "extension machine", "file scope machine", "fixture", "host", "keyed", "lab box", "lab-01", "loopback",
            "machine", "nas", "old", "one", "pi4", "review machine", "two", "web", "web-01", "win-01"}
NAMES_ALLOWED = re.compile(r"(^|\.)(example|example\.com|example\.net|example\.org|localhost|test|invalid|tail1234\.ts\.net|example\.ts\.net)$")
DYNAMIC = re.compile(r"\b[\w-]+\.(?:ddns\.net|duckdns\.org|dyndns\.\w+|freemyip\.com|home\.arpa|hopto\.org|mooo\.com|no-ip\.\w+|ts\.net)\b", re.I)
MAIL = re.compile(r"\b[\w.+-]+@((?:[\w-]+\.)+[a-zA-Z]{2,})\b")
MAIL_OK = {"anthropic.com", "fcm.googleapis.com"}  # the second is part of an address that has to be refused


def lines():
    files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
    for name in files:
        if "vendor/" in name or name.startswith("licenses/") or name.endswith(("package-lock.json", ".svg")):
            continue
        try:
            text = (ROOT / name).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            yield f"{name}:{number}", line


def test_addresses_are_examples():
    found = []
    for place, line in lines():
        for text in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)", line):
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                continue
            if not any(address in network for network in NETWORKS):
                found.append(place)
    assert not found, f"An address that is not reserved for examples: {found}"


def test_server_names_and_mail_are_examples():
    found = [place for place, line in lines() if any(not NAMES_ALLOWED.search(name[0].lower()) for name in DYNAMIC.finditer(line))]
    found += [place for place, line in lines() for domain in MAIL.findall(line)
              if not NAMES_ALLOWED.search(domain.lower()) and domain.lower() not in MAIL_OK]
    assert not found, f"A server name or e-mail address that is not an example: {found}"


def test_machine_names_are_examples():
    found = [place for place, line in lines() if place.startswith("tests/")
             for name in re.findall(r'"name": ?"([^"]*)",\s*"host"|"connection": ?"([^"]*)"', line)
             if "".join(name).lower() not in MACHINES | {"m1"}]
    assert not found, f"A machine name that is not on the list: {found}"
