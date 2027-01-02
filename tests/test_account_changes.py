"""What gives more access asks for the passkey, and nothing is saved or sent before it. What takes access away never asks."""
import httpx
import pytest

from hilait.server import create_app
from soft_authenticator import confirmed

LOGIN = {"auth_method": "password", "secret": "sample-password", "unchecked": True}


@pytest.fixture
async def page(tmp_path, unlock):
    """A signed-in page, and web-01 with the accounts viewer and reader."""
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    account = {"auth_method": "password", "secret": runtime.store.encrypt("sample-password"), "allowed_agent_ids": []}
    runtime.store.save_profiles([{"id": "web", "name": "web-01", "host": "localhost", "port": 22, "platform": "unix", "accounts": [
        {**account, "id": "first", "username": "viewer"}, {**account, "id": "second", "username": "reader"}]}])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        yield runtime, client, headers


async def test_an_account_and_a_machine_go_without_the_passkey(page):
    runtime, client, _ = page
    assert (await client.post("/api/profiles/web/accounts/first/remove", json={})).status_code == 200
    assert [row["id"] for row in runtime.store.profile("web")["accounts"]] == ["second"]
    assert (await client.delete("/api/profiles/web")).status_code == 200
    assert runtime.store.profiles() == []


async def test_what_does_not_change_the_login_keeps_it(page):
    runtime, client, _ = page
    agent = runtime.store.create_agent("Codex")[0]["id"]
    answer = await client.post("/api/profiles/web/accounts", json={"account": "first", "username": "viewer", "auth_method": "password", "agents": [agent]})
    assert answer.status_code == 200, answer.text
    assert runtime.store.profile("web")["accounts"][0]["allowed_agent_ids"] == [agent]
    assert (await client.post("/api/profiles/web/name", json={"name": "db-01"})).status_code == 200


@pytest.mark.parametrize("login", ["password", "key"])
async def test_a_machine_gets_a_new_address_only_after_the_passkey(page, login):
    """Also without a saved password: agents and secrets would go to the other machine."""
    runtime, client, headers = page
    if login == "key":
        change = {"auth_method": "key", "secret": None, "private_key_data": runtime.store.encrypt("sample key")}
        profile = runtime.store.profile("web")
        runtime.store.save_profiles([{**profile, "accounts": [{**row, **change} for row in profile["accounts"]]}])
    before = runtime.store.profiles()

    async def move(to, **proof):
        return await client.post("/api/profiles/web/address", json={"address": to, "unchecked": True, **proof})
    denied = await move("studio.example.com")
    assert denied.status_code == 403 and denied.json()["detail"]["step"]["action"] == "connection_address"
    step = denied.json()["detail"]["step"]
    assert (await move("other.example.com", **await confirmed(client, headers, runtime.authenticator, **step))).status_code == 403, \
        "it counts for the address that was confirmed"
    assert runtime.store.profiles() == before
    proof = await confirmed(client, headers, runtime.authenticator, **step)
    assert (await move("studio.example.com", **proof)).status_code == 200
    assert runtime.store.profile("web")["host"] == "studio.example.com"
    assert (await move("localhost", **proof)).status_code == 403, "it counts once"


async def test_a_saved_password_goes_to_a_new_address_only_after_the_passkey(page, monkeypatch):
    runtime, client, headers = page
    sent = []

    async def examine(profile, fingerprint=None, name=False):
        sent.append(profile["host"])
        return {"fingerprint": "SHA256:" + "A" * 43, "platform": "unix", "name": "", "sudo": "no"}
    monkeypatch.setattr(runtime.sessions, "examine", examine)
    runtime.store.write("known-hosts.json", {"[studio.example.com]:22": "SHA256:" + "A" * 43})
    move = {"address": "studio.example.com"}
    denied = await client.post("/api/profiles/web/address", json=move)
    assert denied.status_code == 403 and not sent
    assert denied.json()["detail"]["step"]["action"] == "connection_address"
    proof = await confirmed(client, headers, runtime.authenticator, **denied.json()["detail"]["step"])
    assert (await client.post("/api/profiles/web/address", json={**move, **proof})).status_code == 200
    assert set(sent) == {"studio.example.com"} and runtime.store.profile("web")["host"] == "studio.example.com"


@pytest.mark.parametrize("by, change", [
    ("renamed", {"account": "first", "username": "root"}),
    ("twice", {"address": "LOCALHOST.", "username": "viewer"})])
async def test_another_login_for_an_account_asks_for_the_passkey(page, monkeypatch, by, change):
    """Agents that may use viewer would get another account, or the same login could be reached a second way."""
    runtime, client, headers = page
    sent = []

    async def examine(profile, fingerprint=None, name=False):
        sent.append(profile["username"])
        return {"fingerprint": "SHA256:" + "A" * 43, "platform": "unix", "name": "", "sudo": "no"}
    monkeypatch.setattr(runtime.sessions, "examine", examine)
    runtime.store.write("known-hosts.json", {f"[{name}]:22": "SHA256:" + "A" * 43 for name in ("localhost", "localhost.")})
    path, before = "/api/profiles" + ("/web/accounts" if by == "renamed" else ""), runtime.store.profiles()

    async def save(**more):
        return await client.post(path, json={"auth_method": "password", "secret": "sample-password", **change, **more})
    denied = await save()
    assert denied.status_code == 403 and denied.json()["detail"]["step"]["action"] == "account_change"
    assert (await save(unchecked=True)).status_code == 403
    step = denied.json()["detail"]["step"]
    assert (await save(username="reader2" if by == "renamed" else "reader",
                       **await confirmed(client, headers, runtime.authenticator, **step))).status_code == 403, "it counts for this login"
    assert runtime.store.profiles() == before and not sent
    saved = await save(**await confirmed(client, headers, runtime.authenticator, **step))
    assert saved.status_code == 200, saved.text
    assert sent == [change["username"]]


async def test_a_new_login_and_another_password_go_without_the_passkey(page):
    runtime, client, _ = page
    for body in ({"username": "admin"}, {"account": "first", "username": "viewer", "secret": "other-password"}):
        answer = await client.post("/api/profiles/web/accounts", json={**LOGIN, **body})
        assert answer.status_code == 200, answer.text


async def test_a_login_that_is_saved_never_gives_an_agent_its_permission_back(page, monkeypatch):
    """The owner takes the permission away in one window while another one still shows it, or is just saving."""
    import asyncio
    import threading

    import hilait.server as server_module
    runtime, client, _ = page
    codex, claude = (runtime.store.create_agent(name)[0]["id"] for name in ("Codex", "Claude Code"))
    allowed = lambda: runtime.store.profile("web")["accounts"][0]["allowed_agent_ids"]
    login = {"account": "first", "username": "viewer", "secret": "other-password", "unchecked": True}

    async def let(agent, yes):
        assert (await client.post(f"/api/agents/{agent}/permissions", json={"accounts": {"web": ["first"]} if yes else {}})).status_code == 200
    await let(codex, True)
    await let(codex, False)
    saved = await client.post("/api/profiles/web/accounts", json={**login, "agents_before": [codex], "agents": [codex, claude]})
    assert saved.status_code == 200 and allowed() == [claude], "only what was changed in this window counts"
    saved = await client.post("/api/profiles/web/accounts", json={**login, "agents_before": [claude, codex], "agents": [codex]})
    assert saved.status_code == 200 and allowed() == []

    await let(codex, True)
    began, goes_on = threading.Event(), threading.Event()

    def slow(*_):
        began.set()
        goes_on.wait(10)
        return {"type": "ssh-ed25519", "fingerprint": "SHA256:x", "encrypted": False}
    monkeypatch.setattr(server_module, "describe_private_key", slow)
    saving = asyncio.create_task(client.post("/api/profiles/web/accounts", json={
        "account": "first", "username": "viewer", "auth_method": "key", "private_key": "sample key", "agents": [codex], "agents_before": [codex], "unchecked": True}))
    await asyncio.to_thread(began.wait, 10)
    await let(codex, False)
    goes_on.set()
    refused = await saving
    assert refused.status_code == 400 and "Try again" in refused.text and allowed() == []


async def test_a_login_that_is_saved_never_brings_sudo_back(page):
    """The owner switches sudo off in one window while another one still shows it. Only what was changed in a window counts."""
    runtime, client, _ = page
    row = lambda: runtime.store.profile("web")["accounts"][0]
    sudo = lambda: row()["sudo_secret"] and runtime.store.decrypt(row()["sudo_secret"])
    login = {"account": "first", "username": "viewer", "auth_method": "password", "unchecked": True}

    async def save(**more):
        return await client.post("/api/profiles/web/accounts", json={**login, **more})
    assert (await save(sudo=True, sudo_before=False)).status_code == 200 and sudo() == "sample-password"
    assert (await save(sudo=False, sudo_before=True)).status_code == 200 and sudo() is None
    assert (await save(sudo=True, sudo_before=True, secret="other-password")).status_code == 200
    assert sudo() is None and runtime.store.decrypt(row()["secret"]) == "other-password"
    before = runtime.store.profiles()
    refused = await save(sudo=True, sudo_before=True, secret="third-password", sudo_secret="sudo-password")
    assert refused.status_code == 400 and "Try again" in refused.text and runtime.store.profiles() == before, "a typed sudo password is not lost without a word"

    assert (await save(sudo=True, sudo_before=False, sudo_secret="sudo-password")).status_code == 200 and sudo() == "sudo-password"
    assert (await save(sudo=False, sudo_before=False, secret="third-password")).status_code == 200
    assert sudo() == "sudo-password", "the other way round, it does not go either"
    for odd in (None, "x", 5, []):
        assert (await save(sudo=True, sudo_before=odd)).status_code == 200 and sudo() == "sudo-password"
    assert (await save(username="root", sudo=True, sudo_before=True)).status_code == 403, "another login asks as before"
