"""The agents: what Hilait does when one is removed, and what came from earlier versions."""
import httpx
import pytest

from hilait.server import create_app
from machines import with_accounts
from test_tiered_access import PURPOSE


@pytest.fixture
async def world(tmp_path, unlock):
    runtime = (app := create_app(tmp_path)).state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    runtime.store.save_profiles([{"id": "web", "name": "web-01", "host": "localhost", "username": "deploy", "allowed_agent_ids": []}])
    runtime.store.save_profiles([with_accounts(runtime.store.profile("web"), "deploy", "admin")])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        yield runtime, client


async def test_removing_an_agent_ends_everything_and_keeps_the_log(world):
    runtime, client = world
    (codex, token), (other, _) = runtime.store.create_agent("Codex"), runtime.store.create_agent("Claude Code")
    for agent in (codex, other):
        assert (await client.post(f"/api/agents/{agent['id']}/permissions", json={"accounts": {"web": ["deploy", "admin"]}})).status_code == 200
        runtime.agents.create_authorization(agent["id"], "web", None, permanent=True, privilege="admin")
    grants = [await runtime.agents.request(agent, "web", PURPOSE, account="deploy") for agent in (codex, other)]
    runtime.agents.change(grants[0], "Approved", "Test")
    grants[0].session_id, closed = "open", []

    async def close(session_id, reason):
        closed.append(session_id)
    runtime.sessions.close = close

    assert (await client.delete(f"/api/agents/{codex['id']}")).json() == {"deleted": codex["id"]}
    assert [grant.state for grant in grants] == ["Revoked", "Pending"] and closed == ["open"]
    assert [item["agent_id"] for item in runtime.agents.authorizations()] == [other["id"]]
    assert all(row["allowed_agent_ids"] == [other["id"]] for row in runtime.store.profile("web")["accounts"])
    assert (await client.post("/agent/connections", headers={"Authorization": f"Bearer {token}"}, json={})).status_code == 403
    assert any(record["kind"] == "access_requested" for record in runtime.audit.session(grants[0].id))
    assert (await client.delete(f"/api/agents/{codex['id']}")).status_code == 404


async def test_an_agent_that_was_revoked_before_the_update_can_be_removed(world):
    runtime, client = world
    agent, _ = runtime.store.create_agent("Old agent")
    runtime.store.write("agents.json", [{**agent, "active": False}])
    assert (await client.get("/api/state")).json()["agents"][0]["active"] is False
    assert (await client.delete(f"/api/agents/{agent['id']}")).status_code == 200
    assert runtime.store.agents() == []


async def test_approvals_are_not_given_in_advance_or_made_longer(world):
    runtime, client = world
    agent, _ = runtime.store.create_agent("Codex")
    await client.post(f"/api/agents/{agent['id']}/permissions", json={"accounts": {"web": ["deploy"]}})
    saved = runtime.agents.create_authorization(agent["id"], "web", 1, privilege="deploy")
    for path in ("/api/authorizations", f"/api/authorizations/{saved['id']}/extend"):
        assert (await client.post(path, json={"agent_id": agent["id"], "profile_id": "web", "hours": 9})).status_code in (404, 405)
    assert runtime.agents.active_authorizations()[0]["expires_utc"] == saved["expires_utc"]


async def test_the_notification_about_a_new_agent_opens_exactly_its_request(world):
    runtime, _ = world
    sent = []

    async def notify(kind, context, **message):
        sent.append(message["url"])
    runtime.push.notify = notify
    request = runtime.enrollment.create("Gemini CLI", "I look after the backups of the example website.", "192.0.2.7")
    await runtime.push.notify_agent_token(request)
    assert sent == [f"/#agent={request['id']}"]
