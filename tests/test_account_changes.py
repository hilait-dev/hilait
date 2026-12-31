"""Account edits use the authorization policy of the saved login."""

import httpx
import pytest

from hilait.server import create_app
from soft_authenticator import confirmed


@pytest.mark.parametrize("case", [
    "single", "convert", "named", "remove", "connection", "replace", "pair", "collapse",
    "duplicate", "move", "primary",
])
async def test_protected_change(tmp_path, unlock, case):
    app = create_app(tmp_path)
    rt = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(rt)}
    rt.passkeys.set_policy("elevated")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers=headers) as client:
        base = dict(name="Studio", host="localhost", username="viewer")
        pair = case in ("pair", "collapse")
        initial = dict(base, extra_checks=not pair)
        if pair:
            initial.update(access_mode="tiered", normal_unprivileged_confirmed=True, elevated_username="operator")
        mid = (await client.post("/api/profiles", json=initial)).json()["id"]
        route = f"/api/profiles/{mid}"
        accounts = route + "/accounts"
        path, data, method = "/api/profiles", dict(base, id=mid, extra_checks=False), "POST"
        if case == "convert":
            path, data = accounts, dict(id="legacy", extra_checks=False)
        elif case in ("named", "remove", "replace", "connection"):
            added = await client.post(accounts, json=dict(name="video", username="renderer", extra_checks=True))
            key = added.json()["accounts"][1]["id"]
            path, data = accounts, dict(id=key, extra_checks=False)
            if case == "remove":
                data = dict(delete=key)
            elif case == "replace":
                data = dict(id=key, username="editor")
            elif case == "connection":
                path, data, method = route, {}, "DELETE"
        elif case == "pair":
            data.update(elevated_username="")
        elif case == "collapse":
            data.update(access_mode="legacy")
        elif case == "duplicate":
            data = dict(base, name="Copy", host="LOCALHOST.")
        elif case == "move":
            data = dict(base, id=mid, host="studio.example.com")
        elif case == "primary":
            data = dict(base, id=mid, username="editor")

        before = rt.store.profiles()
        denied = await client.request(method, path, json=data)
        assert denied.status_code == 403, denied.text
        assert rt.store.profiles() == before
        step = denied.json()["detail"]["step"]
        proof = await confirmed(client, headers, rt.authenticator, **step)
        result = await client.request(method, path, json={**data, **proof})
        assert result.status_code == 200, result.text


@pytest.mark.parametrize("policy", ["off", "all", "elevated"])
async def test_saved_policy_and_scope(tmp_path, unlock, policy):
    app = create_app(tmp_path)
    rt = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(rt)}
    rt.passkeys.set_policy(policy)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers=headers) as client:
        base = dict(name="Studio", host="localhost", username="viewer")
        mid = (await client.post("/api/profiles", json=base)).json()["id"]
        url = f"/api/profiles/{mid}/accounts"
        assert (await client.post(url, json=dict(id="legacy", extra_checks=True))).status_code == 200
        assert (await client.post(url, json=dict(id="legacy", description="View clips"))).status_code == 200
        added = await client.post(url, json=dict(name="video", username="renderer", extra_checks=True))
        other = added.json()["accounts"][1]["id"]
        change = dict(id="legacy", extra_checks=False)
        response = await client.post(url, json=change)
        if policy == "off":
            assert response.status_code == 200
            return
        assert response.status_code == 403
        step = response.json()["detail"]["step"]
        proof = await confirmed(client, headers, rt.authenticator, **step)
        assert (await client.post(url, json=dict(change, id=other, **proof))).status_code == 403
        proof = await confirmed(client, headers, rt.authenticator, **step)
        assert (await client.post(url, json={**change, **proof})).status_code == 200
        assert (await client.post(url, json=dict(id="legacy", extra_checks=True))).status_code == 200
        assert (await client.post(url, json={**change, **proof})).status_code == 403


async def test_duplicate_named_login_retry(tmp_path, unlock):
    app = create_app(tmp_path)
    rt = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(rt)}
    rt.passkeys.set_policy("elevated")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers=headers) as client:
        base = dict(host="localhost", username="viewer", name="Studio")
        await client.post("/api/profiles", json=dict(base, extra_checks=True))
        second = await client.post("/api/profiles", json=dict(base, username="editor", name="Archive"))
        url = f"/api/profiles/{second.json()['id']}/accounts"
        data = dict(name="videos", username="viewer")
        denied = await client.post(url, json=data)
        assert denied.status_code == 403
        proof = await confirmed(client, headers, rt.authenticator, **denied.json()["detail"]["step"])
        assert (await client.post(url, json={**data, **proof})).status_code == 200


async def test_address_and_confirmation_change(tmp_path, unlock):
    app = create_app(tmp_path)
    rt = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(rt)}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers=headers) as client:
        base = dict(name="Studio", host="localhost", username="viewer")
        saved = await client.post("/api/profiles", json=dict(base, extra_checks=True, secret="sample-password"))
        mid = saved.json()["id"]
        rt.passkeys.set_policy("elevated")
        assert (await client.delete(f"/api/profiles/{mid}")).status_code == 403
        rt.passkeys.set_policy("off")
        move = dict(base, id=mid, host="studio.example.com", extra_checks=False)
        denied = await client.post("/api/profiles", json=move)
        assert denied.status_code == 403
        step = denied.json()["detail"]["step"]
        assert step["action"] == "connection_address"
        proof = await confirmed(client, headers, rt.authenticator, **step)
        assert (await client.post("/api/profiles", json={**move, **proof})).status_code == 200
