"""Changing a login that asks for a confirmation needs the passkey, and nothing is saved or sent before it."""
import httpx
import pytest

from hilait.server import create_app
from soft_authenticator import confirmed

LOGIN = {"auth_method": "password", "secret": "sample-password", "unchecked": True}


@pytest.fixture
async def page(tmp_path, unlock):
    """A signed-in page, and web-01 with the protected account viewer and the ordinary account reader."""
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    runtime.passkeys.set_policy("elevated")
    account = {"auth_method": "password", "secret": runtime.store.encrypt("sample-password"), "allowed_agent_ids": [], "sudo_policy": "per_request"}
    runtime.store.save_profiles([{"id": "web", "name": "web-01", "host": "localhost", "port": 22, "platform": "unix", "accounts": [
        {**account, "id": "first", "username": "viewer", "extra_checks": True}, {**account, "id": "second", "username": "reader", "extra_checks": False}]}])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        yield runtime, client, headers


CHANGES = {
    "username": ("POST", "/api/profiles/web/accounts", {**LOGIN, "account": "first", "username": "editor"}),
    "remove": ("POST", "/api/profiles/web/accounts/first/remove", {}),
    "machine": ("DELETE", "/api/profiles/web", {}),
    "address": ("POST", "/api/profiles/web/address", {"address": "studio.example.com", "unchecked": True}),
    "twin": ("POST", "/api/profiles", {**LOGIN, "address": "LOCALHOST.", "username": "viewer"}),
    "twin account": ("POST", "/api/profiles/copy/accounts", {**LOGIN, "username": "viewer"}),
}


@pytest.mark.parametrize("case", CHANGES)
async def test_protected_change(page, case):
    runtime, client, headers = page
    method, path, data = CHANGES[case]
    store = runtime.store
    if case == "twin account":
        store.save_profiles([*store.profiles(), {**store.profile("web"), "id": "copy", "name": "db-01", "host": "localhost.",
                                                 "accounts": [store.profile("web")["accounts"][1]]}])
    before = store.profiles()
    denied = await client.request(method, path, json=data)
    assert denied.status_code == 403, denied.text
    assert store.profiles() == before
    proof = await confirmed(client, headers, runtime.authenticator, **denied.json()["detail"]["step"])
    result = await client.request(method, path, json={**data, **proof})
    assert result.status_code == 200, result.text
    assert store.profiles() != before


@pytest.mark.parametrize("policy", ["off", "all", "elevated"])
async def test_a_confirmation_counts_for_one_change(page, policy):
    runtime, client, headers = page
    runtime.passkeys.set_policy(policy)
    path = "/api/profiles/web/accounts"

    async def rename(name, **proof):
        return await client.post(path, json={**LOGIN, "account": "first", "username": name, **proof})
    response = await rename("editor")
    if policy == "off":
        assert response.status_code == 200
        return
    step = response.json()["detail"]["step"]
    proof = await confirmed(client, headers, runtime.authenticator, **step)
    assert (await rename("somebody", **proof)).status_code == 403
    proof = await confirmed(client, headers, runtime.authenticator, **step)
    assert (await rename("editor", **proof)).status_code == 200
    assert (await rename("viewer")).status_code == 403
    assert (await rename("viewer", **proof)).status_code == 403


async def test_what_does_not_change_the_login_needs_no_confirmation(page):
    runtime, client, _ = page
    agent = runtime.store.create_agent("Codex")[0]["id"]
    answer = await client.post("/api/profiles/web/accounts", json={"account": "first", "username": "viewer", "auth_method": "password", "agents": [agent]})
    assert answer.status_code == 200, answer.text
    assert runtime.store.profile("web")["accounts"][0]["allowed_agent_ids"] == [agent]
    assert (await client.post("/api/profiles/web/name", json={"name": "db-01"})).status_code == 200


async def test_a_saved_password_goes_to_a_new_address_only_after_the_passkey(page, monkeypatch):
    runtime, client, headers = page
    sent = []

    async def examine(profile, fingerprint=None, sudo_passwords=(), name=False):
        sent.append(profile["host"])
        return {"fingerprint": "SHA256:" + "A" * 43, "platform": "unix", "name": "", "sudo": "no", "sudo_password": None}
    monkeypatch.setattr(runtime.sessions, "examine", examine)
    runtime.store.write("known-hosts.json", {"[studio.example.com]:22": "SHA256:" + "A" * 43})
    move = {"address": "studio.example.com"}
    denied = await client.post("/api/profiles/web/address", json=move)
    assert denied.status_code == 403 and not sent
    assert denied.json()["detail"]["step"]["action"] == "connection_address"
    proof = await confirmed(client, headers, runtime.authenticator, **denied.json()["detail"]["step"])
    assert (await client.post("/api/profiles/web/address", json={**move, **proof})).status_code == 200
    assert set(sent) == {"studio.example.com"} and runtime.store.profile("web")["host"] == "studio.example.com"
