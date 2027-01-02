"""Uploaded SSH private keys: validation, encrypted storage, secrecy and key-based login."""
import asyncio
import sys
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

from machines import add_machine
from hilait.keys import KeyPassphraseNeeded, describe_private_key, load_private_key
from hilait.agents import login_profile
from hilait.server import create_app


def pem(key, fmt=s.PrivateFormat.OpenSSH, passphrase=None):
    encryption = s.BestAvailableEncryption(passphrase.encode()) if passphrase else s.NoEncryption()
    return key.private_bytes(s.Encoding.PEM, fmt, encryption).decode()


def test_key_formats_and_readable_errors():
    ed, rs, ecd = ed25519.Ed25519PrivateKey.generate(), rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP256R1())
    assert describe_private_key(pem(ed))["type"] == "ssh-ed25519"
    assert describe_private_key(pem(rs, s.PrivateFormat.TraditionalOpenSSL))["type"] == "ssh-rsa"
    assert describe_private_key(pem(ecd, s.PrivateFormat.PKCS8))["type"] == "ecdsa-sha2-nistp256"
    # Windows line endings from a browser upload still parse.
    assert load_private_key(pem(ed).replace("\n", "\r\n")).get_name() == "ssh-ed25519"
    locked = pem(ed, passphrase="correct horse")
    with pytest.raises(KeyPassphraseNeeded):
        describe_private_key(locked)
    unlocked = describe_private_key(locked, "correct horse")
    assert unlocked["encrypted"] is True and unlocked["fingerprint"].startswith("SHA256:")
    with pytest.raises(KeyPassphraseNeeded):
        load_private_key(locked)
    with pytest.raises(ValueError, match="does not unlock"):
        describe_private_key(locked, "wrong")
    with pytest.raises(ValueError, match="does not unlock"):
        describe_private_key(pem(rs, s.PrivateFormat.PKCS8, "pw"), "wrong")
    # A passphrase supplied for an unencrypted key is ignored rather than rejected.
    assert describe_private_key(pem(ed), "unneeded")["encrypted"] is False
    public = ed.public_key().public_bytes(s.Encoding.OpenSSH, s.PublicFormat.OpenSSH).decode()
    for text, message in ((public, "public key"), ("PuTTY-User-Key-File-3: ssh-ed25519", "PuTTY"),
                          ("hello", "not an SSH private key"), ("x" * 40000, "too large"),
                          (pem(dsa.generate_private_key(1024), s.PrivateFormat.PKCS8), "not supported")):
        with pytest.raises(ValueError, match=message):
            describe_private_key(text)


@pytest.mark.asyncio
async def test_a_key_is_encrypted_hidden_and_replaced(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    first = pem(ed25519.Ed25519PrivateKey.generate(), passphrase="pp-one")
    second = pem(ed25519.Ed25519PrivateKey.generate())
    login = {"username": "viewer", "auth_method": "key", "unchecked": True}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        async def add(**key):
            return await client.post("/api/profiles", json={**login, "address": "127.0.0.1", **key})
        for key, field, text in (({}, "private_key", "Paste or choose the key."),
                                 ({"private_key": "hello"}, "private_key", "This is not a private key that Hilait can read. Choose the file without .pub at the end."),
                                 ({"private_key": first}, "passphrase", "Enter the passphrase of the key."),
                                 ({"private_key": first, "passphrase": "nope"}, "passphrase", "This passphrase does not open the key.")):
            refused = await add(**key)
            assert refused.status_code == 400 and refused.json() == {"error": text, "field": field}
        assert not runtime.store.profiles()

        saved = await add(private_key=first, passphrase="pp-one")
        assert saved.status_code == 200, saved.text
        profile, account = saved.json()["profile"], saved.json()["account"]
        shown = profile["accounts"][0]
        assert shown["has_key"] and shown["has_saved_secret"] and "private_key_data" not in shown and "PRIVATE KEY" not in saved.text

        def stored():
            return runtime.store.profile(profile["id"])
        before = stored()
        key = before["accounts"][0]["private_key_data"]
        assert "PRIVATE KEY" not in key and runtime.store.decrypt(key).strip() == first.strip()
        assert "PRIVATE KEY" not in (tmp_path / "data" / "connections.json").read_text(encoding="utf-8")
        state = (await client.get("/api/state")).text
        assert "PRIVATE KEY" not in state and key not in state
        assert runtime.store.public_profile(before, agent=True).keys() == {"id", "name", "platform", "capabilities"}

        # Without a new key, the saved one and its passphrase stay, and nothing that uses them ends.
        agent = runtime.store.create_agent("Codex")[0]["id"]
        path, change = f"/api/profiles/{profile['id']}/accounts", {**login, "account": account}
        assert (await client.post(path, json={**change, "agents": [agent]})).status_code == 200
        after = stored()
        assert {**after["accounts"][0], "allowed_agent_ids": []} == before["accounts"][0]
        assert after["credential_revisions"] == before["credential_revisions"]

        # Another key drops the old passphrase, and what was approved for the old login ends.
        assert (await client.post(path, json={**change, "private_key": second})).status_code == 200
        changed = stored()
        assert changed["accounts"][0]["secret"] is None and changed["accounts"][0]["private_key_info"]["encrypted"] is False
        assert changed["credential_revisions"][account] == after["credential_revisions"].get(account, 1) + 1

        # The two ways to sign in stay apart: changing to a password forgets the key, and the other way around.
        refused = await client.post(path, json={**change, "auth_method": "password"})
        assert refused.json() == {"error": "Enter the password.", "field": "secret"}
        assert (await client.post(path, json={**change, "auth_method": "password", "secret": "sample-password"})).status_code == 200
        row = stored()["accounts"][0]
        assert row["private_key_data"] is None and row["private_key_info"] is None and runtime.store.decrypt(row["secret"]) == "sample-password"
        assert (await client.post(path, json={**change, "private_key": second})).status_code == 200
        assert stored()["accounts"][0]["secret"] is None


@pytest.fixture
async def key_server(tmp_path):
    key = ed25519.Ed25519PrivateKey.generate()
    authorized = tmp_path / "authorized_keys"
    authorized.write_text(key.public_key().public_bytes(s.Encoding.OpenSSH, s.PublicFormat.OpenSSH).decode() + "\n")
    process = await asyncio.create_subprocess_exec(sys.executable, str(Path(__file__).parent / "ssh_fixture.py"),
                                                    str(tmp_path / "remote"), str(authorized),
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    port = int((await asyncio.wait_for(process.stdout.readline(), 15)).decode())
    try:
        yield port, key
    finally:
        process.terminate()
        await asyncio.wait_for(process.wait(), 10)


@pytest.mark.asyncio
async def test_uploaded_key_logs_in_over_ssh(tmp_path, key_server, unlock):
    port, key = key_server
    app = create_app(tmp_path / "data")
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        login = {"address": f"harbor-test@127.0.0.1:{port}", "auth_method": "key", "private_key": pem(key, passphrase="unlock-me")}
        needs = await client.post("/api/profiles", json=login)
        assert needs.status_code == 400 and needs.json()["field"] == "passphrase"
        profile = await add_machine(client, **login, passphrase="unlock-me")  # asks for the fingerprint before the key is used
        assert [row["username"] for row in profile["accounts"]] == ["harbor-test"]
        opened = await runtime.sessions.open(login_profile(runtime.store.profile(profile["id"]), None), owner="Agent")
        await runtime.sessions.close(opened.id, "test done")
