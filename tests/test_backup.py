"""Encrypted backups: complete, unreadable without the passphrase, and restorable only on a new server."""
import base64
import io
import json
import os
import zlib

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from hilait import backup, cli, log_export
from hilait.server import create_app
from soft_authenticator import confirmed, sign_in
from test_storage import forget

WORDS = "copper lantern river ostrich velvet map"


def client_for(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


async def restore(client, headers, blob, passphrase=WORDS):
    return await client.post("/api/backup/restore", headers=headers,
                             content=json.dumps({"passphrase": passphrase}).encode() + b"\n" + blob)


async def test_backup_rebuilds_a_new_server_exactly(tmp_path, unlock):
    old_app = create_app(tmp_path / "old")
    old = old_app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(old)}
    async with client_for(old_app) as client:
        agent, token = old.store.create_agent("Claude")
        login = {"agents": [agent["id"]], "unchecked": True}
        machine = (await client.post("/api/profiles", headers=headers, json={
            **login, "address": "10.0.0.1", "username": "ada", "secret": "ssh-password", "sudo": True, "sudo_secret": "sudo-password"})).json()["profile"]
        key = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()).decode()
        keyed = (await client.post("/api/profiles", headers=headers, json={
            **login, "address": "10.0.0.2", "username": "ada", "auth_method": "key", "private_key": key})).json()["profile"]
        old.agents.create_authorization(agent["id"], machine["id"], None, permanent=True)
        old.store.write("known-hosts.json", {"[10.0.0.1]:22": "SHA256:abc"})
        old.reviewer.save_settings({"provider": "openai", "model": "m", "api_key": "sk-secret", "alert_thresholds": {"safety": 4}})
        old.save_retention(90)
        old.audit.write("access_requested", {"grant": "g1", "agent": "Claude"}, {"purpose": "one"})
        old.audit.write("access_requested", {"grant": "g2", "agent": "Claude"}, {"purpose": "two"})
        forget(old.audit, "g1")

        for weak in ("", "short", "a" * 40):
            assert (await client.post("/api/backup", headers=headers, json={"passphrase": weak})).status_code == 400
        assert (await client.post("/api/backup", headers=headers, json={"passphrase": WORDS})).status_code == 403
        made = await client.post("/api/backup", headers=headers, json={
            "passphrase": WORDS, **await confirmed(client, headers, old.authenticator, "backup_create")})
        assert made.status_code == 200 and "hilait-backup-" in made.headers["content-disposition"]
        blob = made.content
        assert (await restore(client, headers, blob)).status_code == 400  # not over existing data
    for private in (b"10.0.0.1", b"ssh-password", b"Claude", token.encode()):
        assert private not in blob
    assert not [p for p in tmp_path.rglob("*") if p.is_file() and p.read_bytes().startswith(backup.MAGIC)]

    app = create_app(tmp_path / "new")
    new = app.state.runtime
    async with client_for(app) as client:
        assert (await restore(client, {}, blob)).status_code == 401
        headers = {"Authorization": "Bearer " + unlock(new)}
        assert (await client.get("/api/state", headers=headers)).json()["canRestore"] is True
        wrong = await restore(client, headers, blob, WORDS + "s")
        damaged = await restore(client, headers, blob[:-1] + bytes([blob[-1] ^ 1]))
        for refused in (wrong, damaged):
            assert refused.status_code == 400 and "passphrase is wrong" in refused.json()["error"]
        assert (await restore(client, headers, b"PK\x03\x04")).status_code == 400
        assert backup.is_fresh(new.store)
        done = await restore(client, headers, blob)
        assert done.status_code == 200, done.text
        assert done.json()["connections"] == 2 and done.json()["agents"] == 1
        assert (await client.get("/api/state", headers=headers)).json()["canRestore"] is False

    restarted = create_app(tmp_path / "new").state.runtime
    sign_in(restarted.passkeys, new.authenticator)
    restarted.load_unlocked()
    for original, copy in zip(old.store.profiles(), restarted.store.profiles(), strict=True):
        for before, after in zip(original.pop("accounts"), copy.pop("accounts"), strict=True):
            for name in backup.SECRET_FIELDS:
                assert old.store.decrypt(before.pop(name)) == restarted.store.decrypt(after.pop(name))
            assert before == after and before["unchecked"], "still not checked"
        assert original == copy
    assert restarted.store.decrypt(restarted.store.profile(keyed["id"])["accounts"][0]["private_key_data"]).strip() == key.strip()
    assert restarted.store.agent_for_token(token)["name"] == "Claude"  # agents need no new setup
    assert len(restarted.agents.active_authorizations()) == 1
    assert restarted.store.read("known-hosts.json", {}) == {"[10.0.0.1]:22": "SHA256:abc"}
    assert restarted.store.decrypt(restarted.reviewer.settings()["api_key"]) == "sk-secret"
    assert restarted.audit.retention_days == 90 and restarted.audit.problems == []
    assert restarted.audit.grant_ids() == []  # the log is not in a backup
    kinds = [r["kind"] for r in restarted.audit.records()]
    assert "backup_restored" in kinds and kinds.count("passkey_registered") == 1


def test_older_backups_with_an_activity_log_still_restore(tmp_path, unlock):
    old, new = create_app(tmp_path / "a").state.runtime, create_app(tmp_path / "b").state.runtime
    unlock(old), unlock(new)
    old.audit.write("access_requested", {"grant": "g1"}, {"purpose": "one"})
    old.audit.write("access_requested", {"grant": "g2"}, {"purpose": "two"})
    old.audit.write("terminal_input_sent", {"grant": "g2"}, {"base64": "bHM="})
    forget(old.audit, "g1")
    content = backup.unseal(backup.create(old.store, old.audit, WORDS, old.secrets), "  " + WORDS + " ")
    assert content["activity"] is None and "passkeys" not in json.dumps(content)
    content["activity"], content["secure"]["reviews.enc"] = old.audit.export(), {"g2": {"safety": 9}}  # as 1.0.0 wrote it
    content["plain"]["connection-groups.json"], content["secure"]["ntfy.enc"] = [{"id": "g", "name": "Homelab"}], {"topic": "t"}  # gone since
    backup.restore(new.store, new.audit, backup.seal(content, WORDS), WORDS, new.secrets)
    # Reviews refer to record numbers, so they are kept.
    assert [r["sequence"] for r in new.audit.session("g2")] == [r["sequence"] for r in old.audit.session("g2")]
    assert new.reviewer.results() == {"g2": {"safety": 9}} and new.audit.problems == []
    assert not {"connection-groups.json", "ntfy.enc"} & {path.name for path in new.store.root.rglob("*")}


def sealed(parts, passphrase):
    """An export of the log, as versions up to 1.3.5 wrote it."""
    salt, packer = os.urandom(16), zlib.compressobj(wbits=31)
    data = b"".join(map(packer.compress, parts)) + packer.flush()
    frames, cipher = [data[at:at + log_export.FRAME] for at in range(0, len(data), log_export.FRAME)], AESGCM(backup._key(passphrase, salt))
    header = log_export.MAGIC + salt
    result = [header]
    for number, frame in enumerate(frames):
        box = cipher.encrypt(number.to_bytes(12, "big"), frame, header + bytes([number == len(frames) - 1]))
        result += [len(box).to_bytes(4, "big"), box]
    return b"".join(result)


def test_an_exported_log_of_an_earlier_version_still_opens(tmp_path, monkeypatch):
    source, text = tmp_path / "log.jsonl.hilait", '{"kind": "export_started"}\n{"kind": "export_finished"}\n'
    source.write_bytes(sealed([text.encode()], WORDS))
    monkeypatch.setattr("sys.argv", ["hilait", "open-log", str(source)])
    monkeypatch.setattr("getpass.getpass", lambda prompt: "wrong passphrase, but long enough")
    with pytest.raises(SystemExit):
        cli.main()
    assert [p.name for p in tmp_path.glob("log*")] == ["log.jsonl.hilait"]
    monkeypatch.setattr("getpass.getpass", lambda prompt: WORDS)
    cli.main()
    assert (tmp_path / "log.jsonl").read_text(encoding="utf-8") == text


def test_encrypted_export_detects_damage_and_cuts():
    content = b"".join(json.dumps({"n": n, "x": base64.b64encode(n.to_bytes(40, "big") * 9).decode()}).encode() for n in range(9000))
    content += os.urandom(3 * log_export.FRAME)
    blob = sealed([content[:70], content[70:]], WORDS)
    opened = lambda data: b"".join(log_export.unseal(io.BytesIO(data), WORDS))
    assert opened(blob) == content
    first = len(log_export.MAGIC) + 16
    whole_frames = first + 2 * (4 + log_export.FRAME + 16)
    for bad in (blob[:-1], blob[:whole_frames], blob[:whole_frames + 2], blob + b"x",
                blob[:-9] + bytes([blob[-9] ^ 1]) + blob[-8:], b"PK", blob[:first]):
        with pytest.raises(ValueError):
            opened(bad)
