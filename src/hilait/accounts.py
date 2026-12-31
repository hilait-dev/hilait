"""Named SSH logins. Old tier keys remain stable identities, never aliases for the default."""

import re
import uuid

LOGIN = ("username", "auth_method", "private_key", "private_key_data", "private_key_info",
         "secret", "sudo_secret", "sudo_policy", "setup_password_hash", "allowed_agent_ids")
CREDENTIALS = set(LOGIN) - {"allowed_agent_ids", "private_key_info", "setup_password_hash"}
RESERVED = {"legacy", "normal", "elevated"}


def accounts(profile):
    if "accounts" in profile:
        return profile["accounts"]
    # Read old profiles without rewriting the disk during unlock or backup.
    primary = "normal" if profile.get("access_mode") == "tiered" else "legacy"
    rows = []
    for key in (primary, "elevated"):
        prefix = ""
        if key == "elevated":
            if primary != "normal" or not profile.get("elevated_username") or profile.get("platform") == "windows":
                continue
            prefix = "elevated_"
        row = {k: profile[prefix + k] for k in LOGIN if prefix + k in profile}
        row.setdefault("allowed_agent_ids", [] if prefix else None)
        row.setdefault("auth_method", "key" if row.get("private_key_data") or row.get("private_key") else "password")
        row.setdefault("sudo_policy", "per_request")
        rows.append(dict(row, id=key, name="main" if key == "legacy" else key,
                         description="", extra_checks=bool(prefix) or profile.get("extra_checks", False)))
    return rows


def default_id(profile):
    return profile["default_account"] if "accounts" in profile else accounts(profile)[0]["id"]


def account(profile, key=None):
    if key is None:
        key = default_id(profile)
    for item in accounts(profile):
        if item["id"] == key:
            return item
    raise ValueError("Choose an available account for this machine.")


def sudo_available(profile, row):
    return profile.get("platform") != "windows" and row["id"] != "normal" and bool(row.get("sudo_secret"))


def only_removed_sudo(old, new, key):
    """Allow removal during access, but keep the active-session lock on other login changes."""
    if any(old.get(k) != new.get(k) for k in ("host", "port", "platform")):
        return False
    before = account(old, key)
    after = next((a for a in accounts(new) if a["id"] == key), None)
    return (after is not None and bool(before.get("sudo_secret")) and not after.get("sudo_secret")
            and all(before.get(k) == after.get(k) for k in (CREDENTIALS - {"sudo_secret"}) | {"extra_checks"}))


def allowed(item, agent_id):
    ids = item.get("allowed_agent_ids", [])
    return ids is None or agent_id in ids


def named(profile):
    return {**{k: v for k, v in profile.items() if k not in LOGIN and not k.startswith("elevated_")},
            "access_mode": "named", "accounts": accounts(profile), "default_account": default_id(profile)}


def validate(rows):
    names, users, ids = set(), set(), set()
    for row in rows:
        key, name, user = row["id"], row["name"], row["username"]
        if key in ids or (key not in RESERVED and str(uuid.UUID(key)) != key):
            raise ValueError("Invalid account identifier.")
        ids.add(key)
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}", name):
            raise ValueError("Use up to 48 letters, digits, dots, underscores or hyphens. Start with a letter or digit.")
        if name.lower() in names or (name.lower() in RESERVED and name.lower() != key):
            raise ValueError("That account name is taken or reserved. Choose another name.")
        names.add(name.lower())
        if not user or user in users:
            raise ValueError("Use a different SSH username for each account.")
        users.add(user)
        if len(row["description"]) > 200:
            raise ValueError("Use at most 200 characters for the account description.")
