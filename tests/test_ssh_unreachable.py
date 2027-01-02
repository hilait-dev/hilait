"""An unreachable machine must produce a clear 502, not a bare 500, and never reveal its host."""
import socket

import httpx
import pytest

from machines import allow_all
from hilait.agents import login_profile
from hilait.server import create_app
from hilait.sessions import SSHConnectionError
from soft_authenticator import approve


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.asyncio
async def test_unreachable_machine_reports_502_without_host(tmp_path, unlock):
    app = create_app(tmp_path / "data")
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    profile = {"id": "m1", "name": "web-01", "host": "127.0.0.1", "port": closed_port(), "username": "nobody",
               "secret": runtime.store.encrypt("x"), "platform": "unix", "allowed_agent_ids": None}
    runtime.store.save_profiles([profile])
    runtime.store.write("known-hosts.json", {f"[127.0.0.1]:{profile['port']}": "SHA256:abc"})
    agent, _ = runtime.store.create_agent("Agent")
    allow_all(runtime.store)
    grant = await runtime.agents.request(agent, "m1", "Look at the log of the web server and say what is wrong. Change nothing. " * 2)
    with pytest.raises(SSHConnectionError) as failure:
        await runtime.sessions.open(login_profile(runtime.store.profiles()[0], None), owner="Agent")
    assert "web-01" in str(failure.value) and "127.0.0.1" not in str(failure.value)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        response = await approve(client, headers, runtime.authenticator, grant.id)
    assert response.status_code == 502
    assert "web-01" in response.json()["error"] and "127.0.0.1" not in response.json()["error"]
