"""Secrets that agents may use in a command without ever getting them.

Values go in and never come out: no method returns one to the page or to an agent. Only `payload` decrypts
them, for the approved command, and a backup carries them under its own passphrase.
"""
from __future__ import annotations

import re
import threading
import uuid
from datetime import date, datetime, timezone

from .hiding import SHORTEST, Hiding
from .storage import Store, utc_now

FILE = "secrets.enc"
NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
MAX_SECRETS, MAX_VALUE = 200, 64 * 1024
# Variables that a shell or a program obeys; a secret with such a name would change how the command runs.
RESERVED = {"PATH", "HOME", "IFS", "ENV", "SHELL", "USER", "LOGNAME", "PWD", "OLDPWD", "TERM", "LANG", "PS1", "PS2", "PS4", "CDPATH",
            "TMPDIR", "MAIL", "OPTIND", "OPTARG", "EDITOR", "VISUAL", "PAGER", "SHELLOPTS", "BASHOPTS", "PROMPT_COMMAND",
            "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PERL5LIB", "PERL5OPT", "RUBYOPT", "RUBYLIB", "NODE_OPTIONS",
            "GCONV_PATH", "HOSTALIASES", "JAVA_TOOL_OPTIONS"}
RESERVED_STARTS = ("LD_", "DYLD_", "BASH", "LC_", "GIT_", "SUDO_", "XDG_", "HILAIT")


def _line(value, what: str, limit: int, *, required: bool = False) -> str:
    text = " ".join(str(value or "").split())
    if required and not text:
        raise ValueError(f"Fill in {what}.")
    if len(text) > limit:
        raise ValueError(f"Use at most {limit} characters for {what}.")
    return text


def check_value(value) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Enter the value of the secret.")
    if "\0" in value:
        raise ValueError("A secret can't contain a zero byte.")
    value = value.replace("\r\n", "\n").strip()
    if "\n" in value:
        value += "\n"  # key and certificate files end with one, and some programs insist on it
    if len(value) < SHORTEST or len(set(value)) < 4:
        raise ValueError(f"Use at least {SHORTEST} characters. Hilait hides the value wherever it appears, "
                         "and a short one would also hide ordinary text.")
    if len(value.encode()) > MAX_VALUE:
        raise ValueError("A secret can be at most 64 KB.")
    return value


class Secrets:
    def __init__(self, store: Store, hiding: Hiding) -> None:
        self.store, self.hiding = store, hiding
        self.lock = threading.RLock()

    def load(self) -> None:
        """After unlocking: from now on nothing may show these values."""
        for item in self._all():
            self.hiding.add(item["name"], self.store.decrypt(item["value"]))

    def _all(self) -> list[dict]:
        return self.store.read_secure(FILE, [])

    def get(self, secret_id: str) -> dict:
        item = next((item for item in self._all() if item["id"] == secret_id), None)
        if item is None:
            raise KeyError("Secret not found.")
        return self._public(item)

    @staticmethod
    def _public(item: dict) -> dict:
        return {key: value for key, value in item.items() if key != "value"}

    def public(self) -> list[dict]:
        """For the owner's page: everything except the value, and nothing that hints at it."""
        return [self._public(item) for item in sorted(self._all(), key=lambda item: item["name"])]

    def save(self, payload: dict) -> tuple[dict, dict]:
        """Add a secret, or change the one with this id. Returns it and what happened, for the log."""
        with self.lock:
            items = self._all()
            current = next((item for item in items if item["id"] == payload.get("id")), None) if payload.get("id") else None
            if payload.get("id") and current is None:
                raise KeyError("Secret not found.")
            name = str(payload.get("name") or "").strip()
            if not NAME.fullmatch(name):
                raise ValueError("Use capital letters, digits and _ for the name, starting with a letter. Example: GITHUB_DEPLOY")
            if name in RESERVED or name.startswith(RESERVED_STARTS):
                raise ValueError(f"{name} has a meaning of its own on the machines. Choose another name, such as MY_{name}.")
            if any(item["name"] == name and item is not current for item in items):
                raise ValueError("There is already a secret with that name.")
            if current is None and len(items) >= MAX_SECRETS:
                raise ValueError(f"Hilait keeps at most {MAX_SECRETS} secrets.")
            details = {"name": name, "description": _line(payload.get("description"), "the description", 300),
                       "service": _line(payload.get("service"), "the service", 200, required=True),
                       "account": _line(payload.get("account"), "the account", 200),
                       "profile_ids": self._chosen(payload.get("profile_ids"), self.store.profiles(), "machine", all_allowed=True),
                       "agent_ids": self._chosen(payload.get("agent_ids") or [], self.store.agents(), "agent"),
                       "expires": self._date(payload.get("expires")), "once": bool(payload.get("once"))}
            replaced = payload.get("value") not in (None, "")
            if current is None or replaced:
                value = check_value(payload.get("value"))
                self.hiding.add(name, value)  # before it is saved: from here on it may be seen nowhere
                details["value"] = self.store.encrypt(value)
            elif name != current["name"]:
                self.hiding.add(name, self.store.decrypt(current["value"]))
            if current is None:
                current = {"id": str(uuid.uuid4()), "created_utc": utc_now(), "replaced_utc": None,
                           "last_used_utc": None, "last_used_by": None}
                items.append(current)
                event = "secret_added"
            else:
                event = "secret_replaced" if replaced else "secret_changed"
                if replaced:
                    details["replaced_utc"] = utc_now()
            current.update(details)
            self.store.write_secure(FILE, items)
            return self._public(current), {"event": event}

    @staticmethod
    def _chosen(ids, known: list[dict], what: str, *, all_allowed: bool = False) -> list[str] | None:
        if ids is None and all_allowed:
            return None
        if not isinstance(ids, list) or not set(ids) <= {item["id"] for item in known}:
            raise ValueError(f"Unknown {what} for this secret.")
        if all_allowed and not ids:
            raise ValueError("Choose at least one machine for this secret, or all of them.")
        return sorted(set(ids))

    @staticmethod
    def _date(value) -> str | None:
        if not value:
            return None
        try:
            return date.fromisoformat(str(value)).isoformat()
        except ValueError:
            raise ValueError("Enter the expiry date as year-month-day.") from None

    def delete(self, secret_id: str) -> dict:
        with self.lock:
            item = self.get(secret_id)
            self.store.write_secure(FILE, [other for other in self._all() if other["id"] != secret_id])
            return item

    # -- for agents ------------------------------------------------------------
    @staticmethod
    def expired(item: dict) -> bool:
        return bool(item.get("expires")) and datetime.now(timezone.utc).date().isoformat() > item["expires"]

    def for_agent(self, agent_id: str, connections: list[dict]) -> list[dict]:
        """What this agent may ask for, and on which of the machines that it can see anyway."""
        found = []
        for item in self.public():
            machines = [{"id": machine["id"], "name": machine["name"]} for machine in connections
                        if item["profile_ids"] is None or machine["id"] in item["profile_ids"]]
            if agent_id in item["agent_ids"] and machines and not self.expired(item):
                found.append({"name": item["name"], "description": item["description"], "service": item["service"],
                              "account": item["account"], "connections": machines, "expires": item["expires"],
                              "deletedAfterUse": item["once"]})
        return found

    def allowed(self, names, agent_id: str, profile_id: str) -> list[dict]:
        """The secrets with these names, if this agent may use every one of them on this machine."""
        if not isinstance(names, list) or not 1 <= len(names) <= 5 or len(set(map(str, names))) != len(names):
            raise ValueError("Name one to five different secrets.")
        items, found = {item["name"]: item for item in self.public()}, []
        for name in names:
            item = items.get(name)
            # One answer for all cases, so that an agent does not learn which other secrets exist.
            if (item is None or agent_id not in item["agent_ids"]
                    or item["profile_ids"] is not None and profile_id not in item["profile_ids"]):
                raise PermissionError(f"The secret {str(name)[:64]} is not available to you on this machine. Call secrets to see "
                                      "what you may ask for; the owner can allow more in Settings, Secrets.")
            if self.expired(item):
                raise PermissionError(f"The secret {name} has expired. Its owner can change it in Settings, Secrets.")
            found.append(item)
        return found

    def payload(self, secret_ids: list[str]) -> list[str]:
        """The values, for the approved command only."""
        with self.lock:
            items = {item["id"]: item for item in self._all()}
            return [self.store.decrypt(items[secret_id]["value"]) for secret_id in secret_ids]

    def used(self, secret_ids: list[str], agent: str, *, worked: bool) -> list[str]:
        """Note the use, and delete the ones meant for a single use if the command worked. Returns their names."""
        with self.lock:
            items, deleted = self._all(), []
            for item in items:
                if item["id"] in secret_ids:
                    item.update(last_used_utc=utc_now(), last_used_by=agent)
                    if item["once"] and worked:
                        deleted.append(item["id"])
            self.store.write_secure(FILE, [item for item in items if item["id"] not in deleted])
            return [item["name"] for item in items if item["id"] in deleted]

    # -- backup ----------------------------------------------------------------
    def export(self) -> list[dict]:
        """With values, for the encrypted backup. One-time secrets stay out: a copy could be used again."""
        return [{**item, "value": self.store.decrypt(item["value"])} for item in self._all() if not item["once"]]

    def restore(self, items: list[dict]) -> None:
        self.store.write_secure(FILE, [{**item, "value": self.store.encrypt(item["value"])} for item in items])
        self.load()
