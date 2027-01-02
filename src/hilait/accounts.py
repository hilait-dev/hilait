"""Machines and their accounts. An account is called what it is called on the machine: its SSH username.

The `id` of an account never changes. Grants, approvals and revisions refer to it, never to a name.
"""

import ipaddress
import re
import shlex

from .keys import KeyPassphraseNeeded, describe_private_key

LOGIN = ("username", "auth_method", "private_key_data", "private_key_info", "secret", "sudo_secret", "allowed_agent_ids")
CREDENTIALS = set(LOGIN) - {"allowed_agent_ids", "private_key_info"}


class FieldError(ValueError):
    """Something that the owner typed cannot be used. `field` is the box where the page shows it."""

    def __init__(self, field: str, message: str, **details) -> None:
        super().__init__(message)
        self.field, self.details = field, details


def endpoint(profile):
    """The name under which the fingerprint of a machine is saved."""
    return f"[{profile['host'].lower()}]:{int(profile.get('port', 22))}"


def accounts(profile):
    return profile["accounts"]


def account(profile, key=None):
    """The account with this id. Without one: the earlier default, or the only account there is."""
    if key is None:
        key = profile.get("default_account") or (len(accounts(profile)) == 1 and accounts(profile)[0]["id"])
        if not key:
            raise ValueError(f"Say which account: {listed(row['username'] for row in accounts(profile))}.")
    for item in accounts(profile):
        if item["id"] == key:
            return item
    raise ValueError("Choose an available account for this machine.")


def listed(names):
    *first, last = names
    return f"{', '.join(first)} or {last}" if first else last


def called(profile, name):
    """The account that an agent means: by its username, or by the name that it had before usernames were shown."""
    found = [row for row in accounts(profile) if name in (row["username"], row.get("old_name"))]
    return found[0] if len(found) == 1 else found or None


def sudo_available(profile, row):
    return profile.get("platform") != "windows" and bool(row.get("sudo_secret"))


def sudo_line(profile, row):
    """What the owner has to know about sudo: root, free (without a password), asks, no, or unknown."""
    if profile.get("platform") == "windows":
        return "no"
    if row["username"] == "root":
        return "root"
    return {"free": "free", "no": "asks" if row.get("sudo_secret") else "no"}.get(row.get("sudo"), "unknown")


def sudo_uses_login(row):
    """Whether the login password is also the one for sudo: then it is saved as the very same encrypted text."""
    return row["auth_method"] == "password" and bool(row.get("sudo_secret")) and row["sudo_secret"] == row.get("secret")


def allowed(item, agent_id):
    return agent_id in item["allowed_agent_ids"]


def validate(rows):
    if len({row["id"] for row in rows}) != len(rows) or len({row["username"] for row in rows}) != len(rows) or not rows:
        raise ValueError("Each account of a machine needs a username of its own.")


# ---- What the owner types ----

_LABEL = re.compile(r"[^\W_](?:[\w-]*[^\W_])?|_[\w-]+")


def read_address(text):
    """(username or None, host, port) from what people really paste. Nothing of it is ever run."""
    wrong = FieldError("address", "Hilait cannot read this address. Enter a name such as web-01.example.com, or an IP address.")
    text = str(text or "").strip()
    if not text:
        raise FieldError("address", "Enter the address.")
    user = port = None
    if re.match(r"ssh\s", text):
        try:
            words = shlex.split(text)[1:]
        except ValueError:
            raise wrong from None
        while words and words[0].startswith("-"):
            flag, word = words[0][:2], words.pop(0)
            if flag in ("-p", "-l", "-i"):
                value = word[2:] or (words.pop(0) if words else "")
                port, user = (value if flag == "-p" else port), (value if flag == "-l" else user)
            elif not re.fullmatch(r"-[46AaCkTtvXxYq]+", word):
                raise wrong  # an option such as a jump host would lead to another machine
        text = words[0] if words else ""
    before, _, rest = text.removeprefix("ssh://").rstrip("/").rpartition("@")
    user = before or user
    if found := re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", rest):
        host, given = found.groups()
        if ":" not in host:
            raise wrong
    elif rest.count(":") > 1:
        host, given = rest, None
    else:
        host, colon, given = rest.partition(":")
        if colon and not given:
            raise wrong
    port = given or port or "22"
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise wrong from None
    elif len(host) > 253 or not all(_LABEL.fullmatch(part) and len(part) < 64 for part in host.removesuffix(".").split(".")):
        raise wrong
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535 or user and not valid_username(user):
        raise wrong
    return user or None, host, int(port)


def valid_username(name):
    return 0 < len(name) <= 256 and name.isprintable()


def is_ip(host):
    try:
        return bool(ipaddress.ip_address(host))
    except ValueError:
        return False


def free_name(wanted, profiles):
    """A name for a new machine: letters, digits, dots and hyphens, and a number if it is taken."""
    name = re.sub(r"[^A-Za-z0-9.-]+", "-", wanted)[:60].strip(".-") or "machine"
    taken, number, found = {p["name"].lower() for p in profiles}, 1, name
    while found.lower() in taken:
        number += 1
        found = f"{name}-{number}"
    return found


# ---- What earlier versions saved ----

def _old_rows(profile):
    """The accounts of a machine as versions up to 1.3.5 saved them, each with the name that agents used."""
    if "accounts" in profile:
        return profile["accounts"]
    first = "normal" if profile.get("access_mode") == "tiered" else "legacy"
    rows = [{**{k: profile[k] for k in (*LOGIN, "private_key") if k in profile}, "id": first,
             "name": "main" if first == "legacy" else first}]
    if first == "normal" and profile.get("elevated_username") and profile.get("platform") != "windows":
        rows.append({**{k: profile["elevated_" + k] for k in (*LOGIN, "private_key") if "elevated_" + k in profile},
                     "id": "elevated", "name": "elevated"})
        rows[-1].setdefault("allowed_agent_ids", [])
    return rows


def _old_key(row, store, problems):
    """A key file on the Hilait server is read once. None: the account cannot sign in before its key is entered again."""
    try:
        with open(row["private_key"], encoding="utf-8") as file:
            text = file.read(65536)
        try:
            info = describe_private_key(text, store.decrypt(row.get("secret")) or None)
        except KeyPassphraseNeeded:
            info = {"type": None, "fingerprint": None, "encrypted": True}
        return {"private_key_data": store.encrypt(text.strip() + "\n"), "private_key_info": info}
    except (OSError, ValueError) as exc:
        problems.append((row["username"], row["private_key"], type(exc).__name__))
        return None


def modern(profile, store, agents, problems=None):
    """This machine in the form of today. It changes nothing that is in that form already."""
    if "accounts" in profile and not any("name" in row for row in profile["accounts"]):
        return profile
    rows = []
    for old in _old_rows(profile):
        row = {"id": old["id"], **{k: old.get(k) for k in LOGIN}}
        row["auth_method"] = row["auth_method"] or ("key" if old.get("private_key_data") or old.get("private_key") else "password")
        row["username"] = row["username"] or ""
        if row["allowed_agent_ids"] is None:  # every agent, also future ones: those of today
            row["allowed_agent_ids"] = sorted(agent["id"] for agent in agents if agent["active"])
        if old["id"] == "normal":  # agents could never use sudo with it
            row["sudo_secret"] = None
        if old["name"] != row["username"]:
            row["old_name"] = old["name"]
        if row["auth_method"] == "key" and not row["private_key_data"]:
            key = _old_key({**old, "username": row["username"]}, store, [] if problems is None else problems) if old.get("private_key") else None
            row.update(key or {"unchecked": True})
        if row["private_key_info"]:
            row["private_key_info"] = {k: row["private_key_info"].get(k) for k in ("type", "fingerprint", "encrypted")}
        rows.append(row)
    return {**{k: profile[k] for k in ("id", "name", "host") if k in profile}, "port": int(profile.get("port", 22)),
            "platform": profile.get("platform", "unix"), "credential_revisions": profile.get("credential_revisions", {}),
            "accounts": rows, "default_account": profile.get("default_account") or rows[0]["id"]}


def mark_unchecked(profiles, known, unchecked):
    """Machines whose fingerprint was confirmed, but where no login has worked since (`unchecked-logins.json`, up to 1.3.5)."""
    for profile in profiles:
        place = endpoint(profile)
        if place in unchecked and unchecked[place] == known.get(place):
            for row in accounts(profile):
                row["unchecked"] = True
