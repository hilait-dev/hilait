"""Reading a request and denying it, and one that waited too long."""

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from machines import allow_all
from hilait.server import create_app
from soft_authenticator import approve


@pytest.mark.asyncio
async def test_only_the_owner_reads_and_denies_a_request(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    admin = {"Authorization": "Bearer " + unlock(runtime)}
    runtime.store.save_profiles([{"id": "machine-1", "name": "web-01", "host": "localhost", "port": 22,
                                  "username": "hidden-user", "allowed_agent_ids": None}])
    agent, _ = runtime.store.create_agent("Reviewer agent")
    allow_all(runtime.store)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        purpose = "Inspect the selected machine, verify service health, and report findings without modifying its files or settings."
        grant = await runtime.agents.request(agent, "machine-1", purpose)
        assert (await client.get(f"/approve/{grant.id}")).status_code == 200
        assert (await client.get(f"/api/grants/{grant.id}")).status_code == 401
        detail = await client.get(f"/api/grants/{grant.id}", headers=admin)
        assert detail.json()["purpose"] == purpose
        assert "fileAccess" not in detail.json()
        denied = await client.post(f"/api/grants/{grant.id}/reject", headers=admin, json={})
        assert denied.json()["state"] == "Denied"
        assert (await client.post(f"/api/grants/{grant.id}/reject", headers=admin, json={})).status_code == 400


@pytest.mark.asyncio
async def test_expired_request_cannot_be_approved_or_denied(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    admin = {"Authorization": "Bearer " + unlock(runtime)}
    runtime.store.save_profiles([{"id": "machine-1", "name": "Machine", "host": "localhost", "port": 22,
                                  "username": "user", "allowed_agent_ids": None}])
    agent, _ = runtime.store.create_agent("Agent")
    allow_all(runtime.store)
    grant = await runtime.agents.request(agent, "machine-1", "Inspect this machine and report what is available without changing unrelated data or system settings.")
    grant.requested_utc = (datetime.now(timezone.utc) - timedelta(minutes=11)).isoformat()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.get(f"/api/grants/{grant.id}", headers=admin)).json()["state"] == "Expired"
        assert (await approve(client, admin, runtime.authenticator, grant.id)).status_code == 400
        assert (await client.post(f"/api/grants/{grant.id}/reject", headers=admin, json={})).status_code == 400

