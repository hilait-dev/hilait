"""The link is a locator, never permission to see or decide a request."""
import asyncio
import uuid
from pathlib import Path

import httpx
import pytest

from hilait.server import create_app


@pytest.mark.parametrize('kind', ['sudo', 'secret'])
async def test_one_notification_one_private_request(tmp_path, unlock, kind, monkeypatch):
    app = create_app(tmp_path)
    rt = app.state.runtime
    auth = {"Authorization": "Bearer " + unlock(rt)}
    queue = rt.sudo_requests if kind == "sudo" else rt.secret_use.requests
    messages = []

    async def capture(_, context, **message):
        messages.append(message)

    monkeypatch.setattr(rt.push, "notify", capture)
    for command in ("first", "second"):
        key = str(uuid.uuid4())
        item = dict(id=key, grant="g", connection="Studio", command=command, purpose="Check output",
                    reason="Check output", agent="Frame Finch", account="videos", multipleAccounts=True,
                    secrets=[{"name": "Archive key"}])
        if kind == "secret":
            item["covers"] = "never send this"
        queue[key] = item, asyncio.get_running_loop().create_future()
        await getattr(rt.push, "notify_" + kind)(item)
    path = f"/approve/{kind}/{key}"
    assert messages[-1]["url"] == path
    wants = "run a sudo command" if kind == "sudo" else "use Archive key"
    assert messages[-1]["title"] == f"Frame Finch wants to {wants} with the account videos on Studio"
    await getattr(rt.push, "notify_" + kind)({**item, "sudo": True, "multipleAccounts": False})
    assert messages[-1]["title"] == f"Frame Finch wants to {wants}{' with sudo' if kind == 'secret' else ''} on Studio"
    if kind == "secret":
        await rt.push.notify_secret({**item, "sudo": True})
        assert messages[-1]["title"] == "Frame Finch wants to use Archive key with sudo and the account videos on Studio"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        page = await client.get(path)
        assert page.status_code == 200 and 'approve.js' in page.text and 'Frame Finch' not in page.text
        endpoint = f"/api/requests/{kind}/{key}"
        assert (await client.get(endpoint)).status_code == 401
        result = await client.get(endpoint, headers=auth)
        assert result.headers["cache-control"] == "no-store"
        assert result.json()["command"] == "second" and "covers" not in result.json()
        assert "first" not in result.text
        other = "sudo" if kind == "secret" else "secret"
        assert (await client.get(endpoint.replace(kind, other), headers=auth)).status_code == 404
        queue[key][1].set_result({"approved": False})
        assert (await client.get(endpoint, headers=auth)).status_code == 404


async def test_only_name_an_account_when_there_is_a_choice(tmp_path, unlock):
    rt = create_app(tmp_path).state.runtime
    unlock(rt)
    rt.agents.on_pending = None
    agent, _ = rt.store.create_agent("Frame Finch")
    machine = dict(host="localhost", name="Studio", username="demo")
    rt.store.save_profiles([dict(machine, id="one"), dict(machine, id="two", access_mode="tiered",
                                                           elevated_username="other")])
    purpose = "Check the final movie for missing frames and report the number of files in the output folder."
    one = await rt.agents.request(agent, "one", purpose)
    two = await rt.agents.request(agent, "two", purpose)
    assert one.notification_title() == "Frame Finch wants to use Studio"
    assert two.notification_title() == "Frame Finch wants to use the account normal on Studio"
    assert not one.public()["multipleAccounts"] and two.public()["multipleAccounts"]


def test_phone_and_workspace_share_the_decision_view():
    static = Path(__file__).parents[1] / 'src/hilait/static'
    for shell in ('index.html', 'approve.html'):
        assert 'decision.js' in (static / shell).read_text(encoding='utf-8')
    page = (static / 'approve.html').read_text(encoding='utf-8')
    assert 'id="host-trust"' not in page and '<select' not in page
    script = (static / 'decision.js').read_text(encoding='utf-8')
    for label in ('This once', 'One hour', 'Until I revoke it', 'Approve', 'Deny', 'How long'):
        assert label in script
    assert 'innerHTML' not in script
