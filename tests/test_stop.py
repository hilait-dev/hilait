"""Stop ends everything that lets an agent use an account without asking: its sessions, its requests and its approvals."""
import asyncio
from types import SimpleNamespace

import httpx
import pytest

from machines import allow_all
from hilait.server import _terminal_input, create_app
from hilait.sessions import Session

PURPOSE = "Inspect the fixture machine and report its state without changing any files or services."


@pytest.fixture
async def world(tmp_path, monkeypatch, unlock):
    """One machine with two accounts, two agents, and SSH sessions that exist only here."""
    runtime = (app := create_app(tmp_path)).state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    account = {"description": "", "auth_method": "password", "allowed_agent_ids": None, "extra_checks": False, "sudo_policy": "per_request"}
    runtime.store.save_profiles([{
        "id": "web", "name": "web-01", "host": "localhost", "port": 22, "platform": "unix", "default_account": "deploy",
        "accounts": [{**account, "id": name, "name": name, "username": name} for name in ("deploy", "admin")]}])

    async def open_session(profile, *, owner="You", purpose="", grant_id=None, **_):
        session = Session(f"session-{len(runtime.sessions.sessions)}-{grant_id}", profile, owner, purpose,
                          SimpleNamespace(close=lambda: None), None, grant_id=grant_id)
        runtime.sessions.sessions[session.id] = session
        return session
    monkeypatch.setattr(runtime.sessions, "open", open_session)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        codex, claude = (runtime.store.create_agent(name)[0] for name in ("Codex", "Claude Code"))
        allow_all(runtime.store)
        yield SimpleNamespace(runtime=runtime, agents=runtime.agents, client=client, codex=codex, claude=claude)


async def work(world, agent, account="deploy", **how):
    grant = await world.agents.request(agent, "web", PURPOSE, account=account)
    return await world.agents.approve(grant.id, **how) if grant.state == "Pending" else grant


async def press_stop(world, agent, account="deploy"):
    answer = await world.client.post(f"/api/agents/{agent['id']}/stop", json={"profile": "web", "privilege": account})
    assert answer.status_code == 200
    assert answer.json() == {"stopped": agent["id"], "profile": "web", "privilege": account}


@pytest.mark.parametrize("how", [{}, {"duration_hours": 1}, {"permanent": True}])
async def test_after_stop_the_agent_has_to_ask_again(world, how):
    grant = await work(world, world.codex, **how)
    second = await world.agents.request(world.codex, "web", PURPOSE)
    await press_stop(world, world.codex)
    assert grant.state == "Revoked" and not world.runtime.sessions.sessions
    assert second.state == ("Revoked" if how else "Denied"), "another session, or a request that still waited"
    assert world.agents.active_authorizations() == []
    assert (await world.agents.request(world.codex, "web", PURPOSE)).state == "Pending"


async def test_stop_ends_only_this_agent_on_this_account(world):
    await work(world, world.codex, permanent=True)
    others = [await work(world, world.codex, "admin", permanent=True), await work(world, world.claude, permanent=True)]
    await press_stop(world, world.codex)
    assert [grant.state for grant in others] == ["Approved", "Approved"]
    assert set(world.runtime.sessions.sessions) == {grant.session_id for grant in others}
    assert {(item["agent_id"], item["privilege"]) for item in world.agents.active_authorizations()} == {
        (world.codex["id"], "admin"), (world.claude["id"], "deploy")}


async def test_stop_also_works_when_the_session_is_already_gone(world):
    """A press that arrives late, or after a restart, and one that arrives twice."""
    grant = await work(world, world.codex, permanent=True)
    await world.runtime.sessions.close(grant.session_id)
    world.agents.grants.clear()
    await press_stop(world, world.codex)
    await press_stop(world, world.codex)
    assert world.agents.active_authorizations() == []


async def test_stop_reaches_a_request_that_is_just_being_approved(world, monkeypatch):
    opened, go = world.runtime.sessions.open, asyncio.Event()

    async def slow(*args, **kwargs):
        await go.wait()
        return await opened(*args, **kwargs)
    monkeypatch.setattr(world.runtime.sessions, "open", slow)
    grant = await world.agents.request(world.codex, "web", PURPOSE)
    approving = asyncio.create_task(world.agents.approve(grant.id, permanent=True))
    await asyncio.sleep(0)
    await press_stop(world, world.codex)
    go.set()
    with pytest.raises(PermissionError, match="Access changed"):
        await approving
    assert grant.state == "Denied" and not world.runtime.sessions.sessions and world.agents.active_authorizations() == []


async def test_stop_closes_the_session_even_if_something_cannot_be_saved(world, monkeypatch):
    grant = await work(world, world.codex, permanent=True)

    def full(*_):
        raise OSError("No space left on device")
    monkeypatch.setattr(world.runtime.store, "write", full)
    with pytest.raises(OSError):
        await world.agents.stop(world.codex["id"], "web", "deploy")
    assert grant.state == "Revoked" and not world.runtime.sessions.sessions


async def test_closing_the_session_of_an_agent_is_the_same_stop(world):
    grant = await work(world, world.codex, permanent=True)
    assert (await world.client.delete(f"/api/sessions/{grant.session_id}")).status_code == 200
    assert grant.state == "Revoked" and world.agents.active_authorizations() == []


async def test_stop_needs_the_owner(world):
    answer = await world.client.post(f"/api/agents/{world.codex['id']}/stop", json={}, headers={"Authorization": "Bearer no"})
    assert answer.status_code == 401


async def test_the_owner_types_only_while_the_agent_is_paused(world):
    grant = await work(world, world.codex)
    session = world.runtime.sessions.sessions[grant.session_id]
    act = lambda action: world.client.post(f"/api/grants/{grant.id}/{action}", json={})  # noqa: E731
    assert not _terminal_input(world.runtime, session)
    assert (await act("continue")).status_code == 400
    await act("pause")
    assert _terminal_input(world.runtime, session)
    with pytest.raises(PermissionError, match="Paused"):
        world.agents.owned(world.codex, grant.id, active=True)
    await act("continue")
    assert grant.state == "Approved" and not _terminal_input(world.runtime, session)
    assert _terminal_input(world.runtime, await world.runtime.sessions.open({}))
    for old in ("takeover", "resume", "revoke"):
        assert (await act(old)).status_code == 400


async def test_a_paused_agent_is_not_ended_for_doing_nothing(world):
    grant = await work(world, world.codex)
    await world.client.post(f"/api/grants/{grant.id}/pause", json={})
    grant.last_activity -= 3600
    await world.agents.close_idle()
    assert grant.state == "Paused"
    await world.client.post(f"/api/grants/{grant.id}/continue", json={})
    await world.agents.close_idle()
    assert grant.state == "Approved", "the ten minutes begin again"


async def test_the_owner_sees_how_the_work_ended(world):
    async def ending(end):
        grant = await work(world, world.codex)
        assert shown(grant)["ending"] is None
        await end(grant)
        return shown(grant)["ending"], shown(grant)["idleMinutes"]

    def shown(grant):
        return next(item for item in world.runtime.state()["grants"] if item["access"] == grant.id)

    async def idle(grant):
        grant.last_activity -= 3600
        await world.agents.close_idle()
    assert await ending(lambda grant: press_stop(world, world.codex)) == ("stopped", None)
    assert await ending(lambda grant: world.agents.release(world.codex, grant.id)) == ("finished", None)
    assert await ending(lambda grant: world.runtime.sessions.close(grant.session_id, "SSH connection closed")) == ("finished", None)
    assert await ending(idle) == ("idle", 10)
