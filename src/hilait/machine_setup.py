"""Owner-only, short-lived setup drafts, login checks and verification receipts."""

import asyncio
import hashlib
import json
import socket
import threading
import time
import uuid

import paramiko
from fastapi.responses import JSONResponse

from .keys import load_private_key
from .sessions import HostKeyApprovalNeeded, _TrustPolicy

DRAFTS = "machine-drafts.enc"
PRIVATE = {"secret", "sudo_secret", "private_key_upload"}
FIELDS = PRIVATE | {"name", "host", "port", "username", "platform", "group_id", "group_name", "id",
                    "auth_method", "key_source", "private_key", "agent_idle_timeout_minutes", "extra_checks",
                    "allowed_agent_ids", "sudo_policy", "clear_sudo_secret", "generate_key"}
IDENTITY = ("id", "host", "port", "username", "auth_method", "key_source", "private_key")


def problem(field, message):
    return JSONResponse({"error": message, "field": field}, status_code=422)


class MachineSetup:
    def __init__(self, store):
        self.store = store
        self.checks = {}
        self.receipts = {}

    def drafts(self):
        rows = self.store.read_secure(DRAFTS, {})
        fresh = {k: v for k, v in rows.items() if v["expires"] > time.time()}
        if len(fresh) != len(rows):
            self.store.write_secure(DRAFTS, fresh)
        return fresh

    def listing(self):
        return [{"id": key, "values": {k: v for k, v in row["data"].items() if k not in PRIVATE},
                 "kept": [k for k in PRIVATE if row["data"].get(k)]} for key, row in self.drafts().items()]

    def write(self, key, values):
        rows = self.drafts()
        if values is None:
            rows.pop(key, None)
        else:
            if key not in rows and len(rows) >= 20:
                raise ValueError("Discard an old machine draft before adding another.")
            data = self.restore({**values, "draft": key})
            safe = {k: v for k, v in data.items() if k in FIELDS}
            if len(json.dumps(safe)) > 131072:
                raise ValueError("The draft is too large. Check the key file.")
            rows[key] = {"data": safe, "expires": time.time() + 86400}
        self.store.write_secure(DRAFTS, rows)

    def restore(self, values):
        if not values.get("reuse"):
            return values
        previous = self.drafts().get(values["draft"], {}).get("data")
        if not previous:
            raise ValueError("This draft expired. Enter your login again.")
        if any(previous.get(k) != values.get(k) for k in IDENTITY):
            raise ValueError("The login or address changed. Enter the credentials again.")
        return {**{k: previous[k] for k in PRIVATE if previous.get(k) and k in values["reuse"]}, **values}

    def stop(self, session, key):
        handle = self.checks.pop((session, key), None)
        if handle:
            cancelled, client = handle
            cancelled.set()
            client.close()
        self.receipts.pop((session, key), None)

    @staticmethod
    def binding(values, old):
        data = {k: values.get(k) for k in (*IDENTITY, "secret", "private_key_upload", "platform", "fingerprint")}
        return hashlib.sha256(json.dumps([data, old], sort_keys=True).encode()).digest()

    def consume(self, session, values, old):
        slot = (session, values["draft"])
        saved = self.receipts.get(slot)
        if (not saved or saved[0] < time.monotonic() or saved[1] != values.get("verification")
                or saved[2] != self.binding(values, old)):
            raise ValueError("The machine details changed or the check expired. Check the connection again.")
        del self.receipts[slot]
        return saved[3:]

    async def check(self, session, values, old, profile):
        key = values["draft"]
        self.stop(session, key)
        self.receipts = {k: v for k, v in self.receipts.items() if v[0] > time.monotonic()}
        if len(self.checks) >= 6 or len(self.receipts) >= 40:
            raise ValueError("Too many checks are open. Stop a check or try again later.")
        cancelled, client = threading.Event(), paramiko.SSHClient()
        slot = (session, key)
        self.checks[slot] = cancelled, client
        host, port = profile["host"], profile["port"]
        endpoint = f"[{host.lower()}]:{port}"
        previous = self.store.read("known-hosts.json", {}).get(endpoint)
        key_login = profile["auth_method"] == "key"
        credential = self.store.decrypt(profile.get("secret")) or None

        class Verify(_TrustPolicy):
            def missing_host_key(self, client, hostname, key):
                if cancelled.is_set():
                    raise InterruptedError()
                try:
                    super().missing_host_key(client, hostname, key)
                except HostKeyApprovalNeeded as exc:
                    if exc.previous != previous or exc.fingerprint != values.get("fingerprint"):
                        raise
                    self.seen = exc.fingerprint
                else:
                    self.seen = self.store.read("known-hosts.json", {}).get(endpoint)
                if cancelled.is_set():
                    raise InterruptedError()

        policy = Verify(self.store, host, port)
        client.set_missing_host_key_policy(policy)

        def login():
            data = profile.get("private_key_data")
            pkey = load_private_key(self.store.decrypt(data), credential) if key_login and data else None
            if cancelled.is_set():
                raise InterruptedError()
            try:
                client.connect(host, port=port, username=profile["username"], pkey=pkey,
                               key_filename=profile["private_key"] if key_login and not data else None,
                               password=None if key_login else credential, passphrase=credential if key_login else None,
                               allow_agent=False, look_for_keys=False, timeout=20, auth_timeout=20, banner_timeout=20)
            finally:
                client.close()

        try:
            if not key_login and not credential:
                return problem("secret", "Enter a password or save without connecting. Agents need a saved login.")
            try:
                await asyncio.to_thread(login)
            except HostKeyApprovalNeeded:
                raise
            except socket.gaierror:
                return problem("host", "We couldn’t find this address. Check the spelling or try the machine’s IP address.")
            except (ConnectionRefusedError, paramiko.ssh_exception.NoValidConnectionsError):
                return problem("port", f"Couldn’t connect on port {port}. Check the port and the SSH service.")
            except (paramiko.AuthenticationException, ValueError, FileNotFoundError):
                if key_login:
                    return problem("private_key", "The key was refused. Check the username, key and passphrase.")
                return problem("secret", "The machine rejected this login. Check the username and password, then try again.")
            except (OSError, EOFError, paramiko.SSHException):
                return problem("port" if port != 22 else "host",
                               f"No SSH response on port {port}. Check the address, port, power and network. "
                               "Try again or save for later.")
            if cancelled.is_set() or not policy.seen:
                raise ValueError("Connection check stopped.")
            receipt = str(uuid.uuid4())
            self.receipts[slot] = (time.monotonic() + 600, receipt, self.binding(values, old),
                                   endpoint, previous, policy.seen)
            return {"verified": True, "verification": receipt}
        finally:
            if not cancelled.is_set():
                self.checks.pop(slot, None)


def parse_address(text):
    """Read a destination and common port/user switches. Never interpret shell syntax."""
    import ipaddress
    import re
    import shlex

    invalid = "Enter a hostname or IP address, or paste an SSH command with only a username and port."
    try:
        words = shlex.split(str(text).strip())
    except ValueError:
        raise ValueError(invalid) from None
    port = user = None
    if words[:1] == ["ssh"]:
        words.pop(0)
        while words and words[0].startswith("-"):
            switch = words.pop(0)
            value = switch[2:] or (words.pop(0) if words else "")
            if switch.startswith("-p") and port is None:
                port = value
            elif switch.startswith("-l") and user is None:
                user = value
            else:
                raise ValueError(invalid)
    if len(words) != 1:
        raise ValueError(invalid)
    host = words[0]
    if "@" in host:
        if user is not None:
            raise ValueError("Use only one username.")
        user, host = host.split("@", 1)
    if user is not None and not re.fullmatch(r"[\w.\\-]+", user):
        raise ValueError("Check the username before the @ sign.")
    if host.startswith("[") or host.count(":") == 1:
        match = re.fullmatch(r"(?:\[([:\w.%\-]+)\]|([^:]+))(?::([^:]*))?", host)
        if not match:
            raise ValueError(invalid)
        host = match[1] or match[2]
        if match[3] is not None:
            if port is not None:
                raise ValueError("Use only one port.")
            port = match[3]
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError(invalid) from None
    elif not re.fullmatch(r"[\w][\w.-]*", host) or ".." in host:
        raise ValueError(invalid)
    if port is not None and (not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535):
        raise ValueError("Enter a port from 1 to 65535.")
    return {"host": host, "username": user, "port": int(port) if port else None}
