from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from soft_authenticator import confirmed

from hilait.agents import login_profile
from hilait.server import create_app
from hilait import backup

PURPOSE = "Render the trailer for Moon Orchard and save the finished clip in the project folder."


async def test_named_accounts(tmp_path, unlock):
    app = create_app(tmp_path)
    rt = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(rt)}
    agent, _ = rt.store.create_agent("Frame Finch")
    uid = agent["id"]
    rt.sessions.open = AsyncMock(return_value=SimpleNamespace(id="session"))
    rt.agents.on_pending = None
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        p = (await client.post("/api/profiles", json=dict(name="Studio", host="localhost", username="viewer",
                                                          secret="sample-password", allowed_agent_ids=[uid]))).json()
        mid = p["id"]
        api = f"/api/profiles/{mid}/accounts"
        old = rt.agents.create_authorization(uid, mid, 1, "None")
        async def save(**data):
            response = await client.post(api, json=data)
            assert response.status_code == 200, response.text
            assert "sample-password" not in response.text
            return response.json()
        p = await save(name="videos", description="Render clips", username="renderer", secret="sample-password")
        video = p["accounts"][1]["id"]
        assert p["default_account"] == "legacy"
        assert rt.agents.active_authorization(uid, mid)["id"] == old["id"]
        assert "videos" not in str(rt.agents.visible_connections(agent))
        with pytest.raises(PermissionError):
            await rt.agents.request(agent, mid, PURPOSE, account="videos")
        await save(id=video, allowed_agent_ids=[uid])
        p = await save(name="admin", description="Maintain system", username="operator", extra_checks=True,
                       allowed_agent_ids=[uid])
        admin = p["accounts"][2]["id"]
        visible = str(rt.agents.visible_connections(agent))
        assert "Render clips" in visible and "renderer" not in visible and "operator" not in visible
        pending = await rt.agents.request(agent, mid, PURPOSE, account="videos")
        assert pending.state == "Pending"
        await save(default_account=admin)
        assert pending.privilege == video
        assert (await client.post(api, json=dict(delete=admin))).status_code == 400
        grant = await rt.agents.request(agent, mid, PURPOSE)
        assert grant.extra_checks and grant.used_default and grant.account == "admin"
        assert (await client.post(f"/api/grants/{grant.id}/approve", json={})).status_code == 400
        rt.agents.create_authorization(uid, mid, None, "None", permanent=True, privilege=admin)
        assert (await rt.agents.request(agent, mid, PURPOSE)).state == "Approved"
        assert rt.sessions.open.call_args.args[0]["username"] == "operator"
        await save(id=admin, allowed_agent_ids=[])
        with pytest.raises(PermissionError, match="videos"):
            await rt.agents.request(agent, mid, PURPOSE)
        rt.agents.create_authorization(uid, mid, 1, "None", privilege=video)
        await save(id=video, username="editor")
        assert not rt.agents.active_authorization(uid, mid, video)
        assert rt.agents.active_authorization(uid, mid, "legacy")
        words = "an invented backup phrase for the test"
        blob = backup.create(rt.store, rt.audit, words, rt.secrets)
        fresh = create_app(tmp_path / "restore").state.runtime
        unlock(fresh)
        backup.restore(fresh.store, fresh.audit, blob, words, fresh.secrets)
        restored = fresh.store.profile(mid)
        assert fresh.store.decrypt(login_profile(restored, video)["secret"]) == "sample-password"
        assert restored["default_account"] == admin
        assert fresh.agents.active_authorization(uid, mid, "legacy")["id"] == old["id"]
        await save(delete=video)
        p = await save(name="videos", description="Render clips", username="renderer")
        assert p["accounts"][-1]["id"] != video

def test_old_pair(tmp_path, unlock):
    rt = create_app(tmp_path).state.runtime
    unlock(rt)
    agent, _ = rt.store.create_agent("Frame Finch")
    rt.store.save_profiles([dict(id="studio", name="Studio", host="localhost", username="viewer",
                                 access_mode="tiered", elevated_username="operator",
                                 elevated_allowed_agent_ids=[agent["id"]])])
    p = rt.store.public_profile(rt.store.profile("studio"))
    assert p["default_account"] == "normal"
    assert p["accounts"][1]["extra_checks"]
    assert login_profile(rt.store.profile("studio"), "elevated")["username"] == "operator"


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


async def test_confirmation_uses_policy_even_when_default(tmp_path, unlock):
    app = create_app(tmp_path)
    rt = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(rt)}
    agent, _ = rt.store.create_agent("Frame Finch")
    uid = agent["id"]
    rt.agents.on_pending = None
    rt.passkeys.set_policy("elevated")
    rt.store.save_profiles([dict(id="studio", name="Studio", host="localhost", username="viewer")])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        path = "/api/profiles/studio/accounts"
        added = await client.post(path, json=dict(name="videos", username="renderer", extra_checks=True,
                                                  allowed_agent_ids=[uid], auth_method="key", key_source="generate"))
        row = added.json()["accounts"][1]
        assert row["has_uploaded_key"] and "private_key_data" not in row
        assert "setup_password_hash" not in row
        await client.post(path, json=dict(default_account=row["id"]))
        grant = await rt.agents.request(agent, "studio", PURPOSE)
        approval = await client.post(f"/api/grants/{grant.id}/approve", json=dict(elevated_confirmed=True))
        assert approval.status_code == 403
        assert grant.state == "Pending"
        standing = await client.post("/api/authorizations", json=dict(agent_id=uid, profile_id="studio",
                                     elevated_confirmed=True, permanent=True))
        assert standing.status_code == 403
        assert not rt.agents.active_authorizations()
        changing = await client.post(path, json=dict(id=row["id"], extra_checks=False))
        assert changing.status_code == 403
        assert grant.state == "Pending"
        standing = await client.post("/api/authorizations", json=dict(agent_id=uid, profile_id="studio",
                                     elevated_confirmed=True, permanent=True))
        assert standing.status_code == 403
        assert not rt.agents.active_authorizations()
        proof = await confirmed(client, headers, rt.authenticator, **changing.json()["detail"]["step"])
        changing = await client.post(path, json=dict(id=row["id"], extra_checks=False, **proof))
        assert changing.status_code == 200
        assert grant.state == "Revoked"
