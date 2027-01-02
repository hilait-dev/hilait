from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from hilait.agents import login_profile
from hilait.server import create_app
from hilait import backup
from soft_authenticator import confirmed

PURPOSE = "Render the trailer for Moon Orchard and save the finished clip in the project folder."


@pytest.fixture
async def page(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    runtime.sessions.open = AsyncMock(return_value=SimpleNamespace(id="session"))
    runtime.agents.on_pending = None
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        yield runtime, client


async def test_an_agent_asks_for_an_account_by_its_username(page, tmp_path, unlock):
    runtime, client = page
    agent, _ = runtime.store.create_agent("Frame Finch")
    agents, uid = runtime.agents, agent["id"]
    login = {"secret": "sample-password", "unchecked": True}

    async def save(path, **data):
        response = await client.post(path, json={**login, **data})
        if response.status_code == 403:  # another username
            step = response.json()["detail"]["step"]
            proof = await confirmed(client, dict(client.headers), runtime.authenticator, **step)
            response = await client.post(path, json={**login, **data, **proof})
        assert response.status_code == 200, response.text
        assert "sample-password" not in response.text
        return response.json()
    first = await save("/api/profiles", address="localhost", username="viewer", agents=[uid])
    machine, viewer = first["profile"]["id"], first["account"]
    assert (await agents.request(agent, machine, PURPOSE)).account == "viewer", "the only account needs no name"
    path = f"/api/profiles/{machine}/accounts"
    renderer = (await save(path, username="renderer"))["account"]
    assert [a["name"] for a in agents.visible_connections(agent)[0]["accounts"]] == ["viewer"]
    with pytest.raises(PermissionError, match="Available accounts: viewer"):
        await agents.request(agent, machine, PURPOSE, account="renderer")
    assert (await agents.request(agent, machine, PURPOSE)).account == "viewer", "the only one that it may ask for"

    standing = agents.create_authorization(uid, machine, 1, privilege=viewer)
    await save(path, account=renderer, username="renderer", agents=[uid])
    assert agents.active_authorization(uid, machine, viewer)["id"] == standing["id"]
    assert [a["name"] for a in agents.visible_connections(agent)[0]["accounts"]] == ["viewer", "renderer"]
    with pytest.raises(ValueError, match="^Say which account: viewer or renderer.$"):
        await agents.request(agent, machine, PURPOSE)
    pending = await agents.request(agent, machine, PURPOSE, account="renderer")
    assert pending.state == "Pending" and pending.privilege == renderer

    agents.create_authorization(uid, machine, 1, privilege=renderer)
    await save(path, account=renderer, username="editor", agents=[uid])
    assert pending.state == "Revoked" and not agents.active_authorization(uid, machine, renderer)
    assert agents.active_authorization(uid, machine, viewer)

    words = "an invented backup phrase for the test"
    blob = backup.create(runtime.store, runtime.audit, words, runtime.secrets)
    fresh = create_app(tmp_path / "restore").state.runtime
    unlock(fresh)
    backup.restore(fresh.store, fresh.audit, blob, words, fresh.secrets)
    assert fresh.store.decrypt(login_profile(fresh.store.profile(machine), renderer)["secret"]) == "sample-password"
    assert fresh.agents.active_authorization(uid, machine, viewer)["id"] == standing["id"]

    assert (await client.post(f"{path}/{renderer}/remove", json={})).status_code == 200
    last = await client.post(f"{path}/{viewer}/remove", json={})
    assert last.status_code == 400 and last.json()["error"] == "This is the last account. Remove the machine instead."
    assert (await save(path, username="editor"))["account"] != renderer, "what was approved for the old one never counts for it"


async def test_permission_changes_keep_other_pending_requests(tmp_path, unlock):
    app = create_app(tmp_path)
    rt = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(rt)}
    agent, _ = rt.store.create_agent("Frame Finch")
    uid = agent["id"]
    rt.agents.on_pending = None
    rt.store.save_profiles([dict(id="studio", name="Studio", host="localhost", username="viewer",
                                 access_mode="tiered", elevated_username="operator",
                                 elevated_allowed_agent_ids=[uid])])
    ordinary = await rt.agents.request(agent, "studio", PURPOSE)
    other = await rt.agents.request(agent, "studio", PURPOSE, privilege="elevated")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        response = await client.post(f"/api/agents/{uid}/permissions", json={"accounts": {"studio": ["normal"]}})
        assert response.status_code == 200
        assert ordinary.state == "Pending"
        assert other.state == "Revoked"
