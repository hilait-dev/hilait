"""Upgrade from approvals with file choices. Existing transfer files belong to the owner."""
import httpx
import pytest

from hilait.server import create_app, run_agent_tool
from hilait.sessions import HostKeyApprovalNeeded
from test_integration import fixture_server


@pytest.mark.parametrize("scope", ["None", "Remote", "LocalTransfers"])
async def test_old_approvals_gain_remote_files_without_changing_identity(tmp_path, fixture_server, unlock, scope):
    rt = create_app(tmp_path / "data").state.runtime
    unlock(rt)
    profile = {"id": "machine-transfer", "name": "Loopback", "host": "127.0.0.1", "port": fixture_server,
               "username": "harbor-test", "secret": rt.store.encrypt("loopback-fixture-only"),
               "platform": "unix", "allowed_agent_ids": None}
    rt.store.save_profiles([profile])
    with pytest.raises(HostKeyApprovalNeeded) as warning:
        await rt.sessions.open(profile)
    rt.store.write("known-hosts.json", {warning.value.host: warning.value.fingerprint})
    agent, _ = rt.store.create_agent("Finch")
    old = rt.agents.create_authorization(agent["id"], profile["id"], 1, scope)
    old.update(file_access=scope, local_folder="unused")
    rt.store.write("authorizations.json", [old])
    try:
        purpose = "Copy the recording to the archive and report the outcome without modifying the source."
        grant = await rt.agents.request(agent, profile["id"], purpose, "LocalTransfers")
        assert grant.state == "Approved" and grant.file_access == "Remote"
        assert "localFolder" not in grant.public()
        assert rt.store.read("authorizations.json", []) == [old]
        await run_agent_tool(rt, agent, "files", dict(action="list", access=grant.id, path="/"))
        for direction in ("upload", "download"):
            with pytest.raises(ValueError):
                await run_agent_tool(rt, agent, "copy", dict(access=grant.id, direction=direction, path="/x", destination="/y"))
    finally:
        for key in list(rt.sessions.sessions):
            await rt.sessions.close(key)


@pytest.mark.parametrize("custom", [False, True])
async def test_one_owner_notice_and_no_file_changes(tmp_path, unlock, monkeypatch, custom):
    monkeypatch.delenv("HILAIT_TRANSFER_DIR", raising=False)
    app = create_app(tmp_path / "data")
    rt = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(rt)}
    root = tmp_path / ("custom" if custom else "data-transfers")
    if custom:
        rt.store.write("transfer-settings.json", {"directory": str(root)})
    path = root / "agent" / "machine" / "recording"
    path.parent.mkdir(parents=True)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
        url = "/api/previous-transfers"
        assert (await c.get(url)).status_code == 401
        assert not (await c.get(url, headers=headers)).json()["directory"]
        path.write_bytes(b"recording")
        assert (await c.get(url, headers=headers)).json()["directory"] == str(root)
        assert (await c.delete(url, headers=headers)).status_code == 200
        assert not (await c.get(url, headers=headers)).json()["directory"]
        assert (await c.get("/api/transfers", headers=headers)).status_code == 404
        assert (await c.get("/api/transfers/file", headers=headers)).status_code == 404
        assert path.read_bytes() == b"recording"
