"""Groups sort the connection list. They never change what an agent may see or do."""
import httpx

from machines import allow_all
from hilait import backup
from hilait.server import create_app

WORDS = "copper lantern river ostrich velvet map"


def client_for(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


async def test_groups_from_the_first_one_to_the_last(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    async with client_for(app) as client:
        assert (await client.post("/api/groups", json={"name": "Work"})).status_code == 401

        async def send(path, body, code=200):
            answer = await client.post(path, headers=headers, json=body)
            assert answer.status_code == code, answer.text
            return answer.json()

        async def machine(name, **more):
            return (await send("/api/profiles", {"address": name, "username": "ada", "secret": "sample-password", "unchecked": True, **more}))["profile"]

        def groups_of():
            names = {g["id"]: g["name"] for g in runtime.state()["groups"]}
            return {p["name"]: names.get(p.get("group_id")) for p in runtime.state()["profiles"]}

        web, db, nas = [(await machine(name))["id"] for name in ("web", "db", "nas")]
        assert runtime.state()["groups"] == [] and set(groups_of().values()) == {None}
        _, token = runtime.store.create_agent("Claude")
        allow_all(runtime.store)
        agent = runtime.store.agent_for_token(token)
        before = runtime.agents.visible_connections(agent)

        work = await send("/api/groups", {"name": "  Work  ", "connection_ids": [web, db]})
        assert work["name"] == "Work" and groups_of() == {"web": "Work", "db": "Work", "nas": None}
        for bad in ({"name": ""}, {"name": "x" * 61}, {"name": "work"}, {"name": "Test", "connection_ids": ["nothing"]}):
            await send("/api/groups", bad, 400)
        await send("/api/groups", {"name": "Test", "id": "nothing"}, 404)
        assert [g["name"] for g in runtime.groups.all()] == ["Work"]

        # A new machine has no group, and changing a machine keeps the one that it has.
        pi = await machine("pi")
        assert groups_of()["pi"] is None
        home = (await send("/api/groups", {"name": "Homelab", "connection_ids": [pi["id"]]}))["id"]
        await send(f"/api/profiles/{pi['id']}/name", {"name": "pi4"})
        assert groups_of()["pi4"] == "Homelab"

        # A drag saves the order and the group in one request, or neither.
        order = [nas, web, db, pi["id"]]
        await send("/api/profiles/order", {"ids": order, "groups": {nas: "nothing"}}, 404)
        assert [p["id"] for p in runtime.store.profiles()] == [web, db, nas, pi["id"]]
        await send("/api/profiles/order", {"ids": order, "groups": {nas: home, db: None}})
        assert [p["id"] for p in runtime.store.profiles()] == order
        assert groups_of() == {"nas": "Homelab", "web": "Work", "db": None, "pi4": "Homelab"}
        await send("/api/profiles/order", {"ids": order})
        assert groups_of()["nas"] == "Homelab"

        await send("/api/groups/order", {"ids": [work["id"]]}, 400)
        await send("/api/groups/order", {"ids": [home, work["id"]]})
        await send("/api/groups", {"id": work["id"], "name": "Office", "connection_ids": [db]})
        assert groups_of() == {"nas": "Homelab", "web": None, "db": "Office", "pi4": "Homelab"}
        assert [g["name"] for g in runtime.state()["groups"]] == ["Homelab", "Office"]

        # Agents see the same machines as before, and nothing about groups.
        after = runtime.agents.visible_connections(agent)
        assert [c for c in after if c["name"] != "pi4"] == sorted(before, key=lambda c: order.index(c["id"]))
        assert "Homelab" not in str(after) and "group_id" not in str(after)
        assert b"Homelab" not in b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())

        blob = backup.create(runtime.store, runtime.audit, WORDS, runtime.secrets)
        gone = await client.delete(f"/api/groups/{home}", headers=headers)
        assert gone.status_code == 200 and (await client.delete(f"/api/groups/{home}", headers=headers)).status_code == 404
        assert groups_of() == {"nas": None, "web": None, "db": "Office", "pi4": None}

    fresh = create_app(tmp_path / "new").state.runtime
    unlock(fresh)
    backup.restore(fresh.store, fresh.audit, blob, WORDS, fresh.secrets)
    assert [g["name"] for g in fresh.state()["groups"]] == ["Homelab", "Office"]
    assert next(p for p in fresh.store.profiles() if p["name"] == "nas")["group_id"] == home
