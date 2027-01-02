"""What versions up to 1.3.5 saved about machines stays usable: no login, permission or approval is lost."""
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, NoEncryption, PrivateFormat

from hilait import backup
from hilait.agents import login_profile
from hilait.server import create_app
from soft_authenticator import sign_in

PURPOSE = "Render the trailer for Moon Orchard and save the finished clip in the project folder."
WORDS = "an invented backup phrase for the test"


def pem(passphrase=None):
    how = BestAvailableEncryption(passphrase.encode()) if passphrase else NoEncryption()
    return Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, how).decode()


def old_machines(encrypt, agent, folder):
    """One machine for each form, with the fields that 1.3.5 wrote."""
    (folder / "plain.key").write_text(keys["plain"])
    (folder / "locked.key").write_text(keys["locked"])
    (folder / "no-passphrase.key").write_text(keys["locked"])
    shared = {"port": 22, "platform": "unix", "agent_idle_timeout_minutes": 30, "group_id": None, "sudo_policy": "per_request"}
    row = {"description": "For clips", "auth_method": "password", "private_key": "", "private_key_data": None, "private_key_info": None,
           "sudo_secret": None, "sudo_policy": "never", "extra_checks": False}
    return [
        {**shared, "id": "single", "name": "web-01", "host": "web-01.example.com", "username": "deploy", "access_mode": "legacy", "port": 2222,
         "secret": encrypt("web-password"), "sudo_secret": encrypt("web-sudo"), "allowed_agent_ids": None, "credential_revisions": {"legacy": 3}},
        {**shared, "id": "pair", "name": "db-01", "host": "db-01.example.com", "access_mode": "tiered", "credential_revisions": {"normal": 1, "elevated": 2},
         "username": "viewer", "secret": encrypt("viewer-password"), "sudo_secret": encrypt("never-used"), "allowed_agent_ids": [agent],
         "elevated_username": "operator", "elevated_auth_method": "password", "elevated_secret": encrypt("operator-password"),
         "elevated_sudo_secret": encrypt("operator-sudo"), "elevated_sudo_policy": "per_connection", "elevated_allowed_agent_ids": [agent]},
        {**shared, "id": "named", "name": "lab-01", "host": "lab-01.example.com", "access_mode": "named", "default_account": "a2",
         "credential_revisions": {"a1": 4, "a2": 1}, "accounts": [
             {**row, "id": "a1", "name": "admin", "username": "deploy", "secret": encrypt("one"), "allowed_agent_ids": [agent]},
             {**row, "id": "a2", "name": "videos", "username": "admin", "secret": encrypt("two"), "allowed_agent_ids": None, "extra_checks": True},
             {**row, "id": "a3", "name": "reader", "username": "reader", "secret": encrypt("three"), "allowed_agent_ids": []}]},
        *({**shared, "id": name, "name": name, "host": name + ".example.com", "username": "deploy", "auth_method": "key",
           "private_key": str(folder / (name + ".key")), "secret": encrypt("pass") if name == "locked" else None, "allowed_agent_ids": [agent]}
          for name in ("plain", "locked", "no-passphrase", "missing")),
    ]


keys = {"plain": pem(), "locked": pem("pass")}
PLACES = {"web-01": 2222, "db-01": 22, "lab-01": 22, "plain": 22, "locked": 22, "no-passphrase": 22, "missing": 22}
KNOWN = {f"[{name}.example.com]:{port}": "SHA256:" + "A" * 43 for name, port in PLACES.items()}


@pytest.fixture
def updated(tmp_path, unlock):
    """Hilait after the first unlock with a new version, on the data of an old one."""
    before = create_app(tmp_path / "data").state.runtime
    unlock(before)
    store = before.store
    agents = [store.create_agent(name)[0]["id"] for name in ("Codex", "Claude Code")]
    machines = old_machines(store.encrypt, agents[0], tmp_path)
    store.write("connections.json", machines)
    store.write("known-hosts.json", KNOWN)
    store.write_secure("unchecked-logins.json", {"[db-01.example.com]:22": "SHA256:" + "A" * 43, "[web-01.example.com]:2222": "SHA256:" + "B" * 43})
    later = "2100-01-01T00:00:00+00:00"
    store.write("authorizations.json", [
        {"id": "for-operator", "agent_id": agents[0], "profile_id": "pair", "expires_utc": later, "permanent": False, "privilege": "elevated",
         "credential_revision": 2, "file_access": "Remote", "revoked": False},
        {"id": "without-tier", "agent_id": agents[1], "profile_id": "single", "expires_utc": None, "permanent": True, "credential_revision": 3,
         "file_access": "None", "revoked": False}])
    runtime = create_app(tmp_path / "data").state.runtime
    sign_in(runtime.passkeys, before.authenticator)
    runtime.load_unlocked()
    return SimpleNamespace(runtime=runtime, agents=agents, machines=machines, before=before, folder=tmp_path)


def facts(runtime, agents):
    """Everything that has to be true after the change, wherever the old data came from."""
    store = runtime.store
    rows = {p["id"]: {a["id"]: a for a in p["accounts"]} for p in store.profiles()}
    assert {key: list(value) for key, value in rows.items()} == {
        "single": ["legacy"], "pair": ["normal", "elevated"], "named": ["a1", "a2", "a3"],
        "plain": ["legacy"], "locked": ["legacy"], "no-passphrase": ["legacy"], "missing": ["legacy"]}
    assert store.profile("single")["port"] == 2222

    def secrets(row):
        return store.decrypt(row["secret"]), store.decrypt(row["sudo_secret"])
    assert secrets(rows["single"]["legacy"]) == ("web-password", "web-sudo")
    assert secrets(rows["pair"]["elevated"]) == ("operator-password", "operator-sudo")
    assert secrets(rows["pair"]["normal"]) == ("viewer-password", ""), "agents could never use sudo with it"
    assert [store.decrypt(row["secret"]) for row in rows["named"].values()] == ["one", "two", "three"]
    assert [row["username"] for row in rows["named"].values()] == ["deploy", "admin", "reader"]
    assert not any({"sudo_policy", "extra_checks"} & set(row) for machine in rows.values() for row in machine.values()), "every approval asks"

    assert rows["single"]["legacy"]["allowed_agent_ids"] == rows["named"]["a2"]["allowed_agent_ids"] == sorted(agents), "all agents of that day"
    assert rows["named"]["a1"]["allowed_agent_ids"] == [agents[0]] and rows["named"]["a3"]["allowed_agent_ids"] == []
    assert store.profile("named")["credential_revisions"] == {"a1": 4, "a2": 1}
    assert {item["id"] for item in runtime.agents.active_authorizations()} == {"for-operator", "without-tier"}, "approvals go on"

    shown = {p["id"]: p for p in runtime.state()["profiles"]}
    assert {key: p["check"] for key, p in shown.items()} == {
        "single": "ready", "pair": "unchecked", "named": "ready", "plain": "ready", "locked": "ready",
        "no-passphrase": "ready", "missing": "unchecked"}
    assert "For clips" not in json.dumps(shown) and "old_name" not in json.dumps(shown) and "videos" not in json.dumps(shown)


@pytest.mark.real_identity
async def test_nothing_is_lost_at_the_update(updated):
    runtime, agents = updated.runtime, updated.agents
    facts(runtime, agents)
    store = runtime.store
    saved = store.read("connections.json", [])
    assert saved == store.profiles() and "description" not in json.dumps(saved) and "elevated_" not in json.dumps(saved)
    assert not (store.files / "unchecked-logins.json").exists()

    # A key in a file on the server is read once and kept encrypted.
    for name in ("plain", "locked"):
        row = store.profile(name)["accounts"][0]
        assert store.decrypt(row["private_key_data"]).strip() == keys[name].strip() and row["private_key_info"]["type"] == "ssh-ed25519"
        assert "PRIVATE KEY" not in row["private_key_data"] and "private_key" not in row
    problems = [r["data"] for r in runtime.audit.records() if r["kind"] == "key_file_not_read"]
    assert problems == [{"username": "deploy", "path": str(updated.folder / "missing.key"), "problem": "FileNotFoundError"}]

    # The next start finds the new form and changes nothing.
    (updated.folder / "plain.key").unlink()
    again = create_app(updated.folder / "data").state.runtime
    sign_in(again.passkeys, updated.before.authenticator)
    again.load_unlocked()
    assert again.store.read("connections.json", []) == saved


@pytest.mark.real_identity
@pytest.mark.parametrize("version", [1, 2, 3])
def test_a_backup_from_before_changes_in_the_same_way(updated, tmp_path, unlock, version):
    store = updated.before.store
    content = backup.unseal(backup.create(store, updated.before.audit, WORDS, updated.before.secrets), WORDS)
    content["format"] = version
    content["connections"] = old_machines(lambda text: text, updated.agents[0], updated.folder)
    content["secure"]["unchecked-logins.json"] = {"[db-01.example.com]:22": "SHA256:" + "A" * 43}
    fresh = create_app(tmp_path / "new").state.runtime
    unlock(fresh)
    backup.restore(fresh.store, fresh.audit, backup.seal(content, WORDS), WORDS, fresh.secrets)
    facts(fresh, updated.agents)
    assert not (fresh.store.files / "unchecked-logins.json").exists()


async def test_agents_may_go_on_with_the_old_names(updated):
    runtime = updated.runtime
    runtime.agents.on_pending = None
    codex, claude = (next(a for a in runtime.store.agents() if a["id"] == key) for key in updated.agents)

    async def asked(agent, machine, **how):
        runtime.agents.grants.clear()
        return (await runtime.agents.request(agent, machine, PURPOSE, **how)).privilege
    assert await asked(codex, "single") == await asked(codex, "single", account="main") == await asked(codex, "single", account="deploy") == "legacy"
    assert await asked(codex, "pair") == "normal"
    for name in ("elevated", "operator"):
        assert await asked(codex, "pair", account=name) == "elevated"
    assert await asked(codex, "pair", privilege="elevated") == "elevated"
    assert await asked(codex, "named") == await asked(codex, "named", account="videos") == "a2", "the earlier default"

    # "admin" was the name of one account and is the username of another one: the agent has to say which.
    with pytest.raises(PermissionError) as refused:
        await asked(codex, "named", account="admin")
    assert str(refused.value) == ('"admin" can mean two accounts on lab-01. '
                                  'For the account that had this name before, now deploy, leave out account and ask with privilege "a1". '
                                  'For the username admin, leave out account and ask with privilege "a2".')
    assert await asked(codex, "named", privilege="a1") == "a1" and await asked(codex, "named", privilege="a2") == "a2"
    with pytest.raises(PermissionError) as refused:
        await asked(claude, "named", account="admin")
    assert "a1" not in str(refused.value), "nothing about an account that it may not ask for"


def test_an_agent_that_connects_later_gets_nothing_by_itself(updated):
    store = updated.runtime.store
    late = store.create_agent("Gemini CLI")[0]
    assert updated.runtime.agents.visible_connections(late) == []
    assert login_profile(store.profile("pair"), "elevated")["username"] == "operator"
