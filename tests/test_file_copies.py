"""Every approved session has the file tools, and a copy goes straight from one approved account to another."""
import base64
import json
import os
from pathlib import Path

import httpx
import pytest

from hilait import files as files_module
from hilait.server import create_app, run_agent_tool
from machines import allow_all
from soft_authenticator import sign_in
from test_hardening import PURPOSE, machine  # noqa: F401

CONTENT = b"the only copy of this text " * 30000  # more than one piece


async def tool(m, name, agent=None, **payload):
    return await run_agent_tool(m.runtime, agent or m.agent, name, payload)


@pytest.fixture
async def two(machine, tmp_path):  # noqa: F811
    """The same agent, approved for two accounts of one machine, and a file to copy."""
    saved = await machine.client.post(f"/api/profiles/{machine.profile['id']}/accounts", headers=machine.headers, json={
        "username": "admin", "secret": "loopback-fixture-only", "agents": [machine.agent["id"]]})
    assert saved.status_code == 200, saved.text
    machine.second = await machine.runtime.agents.request(machine.agent, machine.profile["id"], PURPOSE, account="admin")
    (tmp_path / "remote" / "site.tar").write_bytes(CONTENT)
    machine.remote = tmp_path / "remote"
    machine.copy = {"access": machine.grant.id, "path": "/site.tar", "destination": "/copied.tar", "destinationAccess": machine.second.id}
    return machine


@pytest.mark.parametrize("asked", [{}, {"fileAccess": None}, {"fileAccess": "None"}, {"fileAccess": "LocalTransfers"}])
async def test_every_approved_access_has_the_file_tools(machine, asked):  # noqa: F811
    access = await tool(machine, "request_access", connection=machine.profile["id"], purpose=PURPOSE, **asked)
    assert not {"fileAccess", "localFolder"} & set(access)
    with pytest.raises(PermissionError, match="Pending"):
        await tool(machine, "files", access=access["access"], action="list", path="/")
    await machine.runtime.agents.approve(access["access"])
    assert "entries" in await tool(machine, "files", access=access["access"], action="list", path="/")


async def test_copy_between_two_approved_accounts(two, tmp_path):
    with pytest.raises(PermissionError, match="Pending"):
        await tool(two, "copy", **two.copy)
    await two.runtime.agents.approve(two.second.id)
    await tool(two, "copy", **two.copy)
    assert (two.remote / "copied.tar").read_bytes() == CONTENT
    assert not list(two.remote.glob("*.part"))
    session = two.runtime.sessions.get(two.grant.session_id)
    assert session.notes[-1][1] == {"type": "file", "action": "copy", "path": "/site.tar",
                                    "destination": "the account admin on harbor-fixture"}
    record = next(r for r in reversed(two.runtime.audit.records()) if r["kind"] == "copy_completed")
    assert record["data"] | {"path": "/site.tar", "destination": "/copied.tar", "destinationSession": two.second.session_id} == record["data"]
    # Nothing of the file is on the Hilait server, not even in the log.
    assert CONTENT[:60] not in json.dumps(two.runtime.audit.records()).encode()
    assert not [p for p in (tmp_path / "data").rglob("*") if p.is_file() and CONTENT[:60] in p.read_bytes()]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["data", "remote"]


async def test_copy_needs_both_approvals_of_the_same_agent(two):
    runtime = two.runtime
    await runtime.agents.approve(two.second.id)
    other, _ = runtime.store.create_agent("Another agent")
    allow_all(runtime.store)
    foreign = await runtime.agents.request(other, two.profile["id"], PURPOSE, account="admin")
    await runtime.agents.approve(foreign.id)
    with pytest.raises(PermissionError, match="Unknown access"):
        await tool(two, "copy", **{**two.copy, "destinationAccess": foreign.id})
    with pytest.raises(PermissionError, match="Unknown access"):
        await tool(two, "copy", agent=other, **{**two.copy, "access": foreign.id, "destinationAccess": two.grant.id})
    runtime.agents.change(two.second, "Paused", "test")
    with pytest.raises(PermissionError, match="Paused"):
        await tool(two, "copy", **two.copy)
    await runtime.agents.stop(two.agent["id"], two.profile["id"], two.second.privilege)
    with pytest.raises(PermissionError, match="Revoked"):
        await tool(two, "copy", **two.copy)
    assert not list(two.remote.glob("copied*"))


@pytest.mark.parametrize("which", ["grant", "second"])
async def test_a_copy_ends_when_one_of_the_approvals_ends(two, monkeypatch, which):
    await two.runtime.agents.approve(two.second.id)
    grant, calls = getattr(two, which), []

    def piece(check):
        calls.append(1)
        if len(calls) == 3:
            grant.state = "Paused"  # the owner presses Pause while the file is on its way
        check()
    real = files_module.copy_remote
    monkeypatch.setattr(files_module, "copy_remote", lambda *args, check, **more: real(*args, check=lambda: piece(check), **more))
    with pytest.raises(PermissionError, match="Paused"):
        await tool(two, "copy", **two.copy)
    assert len(calls) == 3 and not list(two.remote.glob("copied*")), "no half file stays behind"


async def test_the_old_directions_say_what_to_do_instead(two):
    await two.runtime.agents.approve(two.second.id)
    for direction in ("upload", "download"):
        with pytest.raises(ValueError, match=r"^The transfer folder is gone\. Copy between two approved machines instead\.$"):
            await tool(two, "copy", **two.copy, direction=direction)
    with pytest.raises(ValueError, match="Unknown copy direction"):
        await tool(two, "copy", **two.copy, direction="sideways")
    await tool(two, "copy", **two.copy, direction="remote")
    assert (two.remote / "copied.tar").read_bytes() == CONTENT


async def test_an_approval_from_before_covers_the_file_tools(machine):  # noqa: F811
    runtime = machine.runtime
    runtime.agents.create_authorization(machine.agent["id"], machine.profile["id"], None, permanent=True)
    runtime.store.write("authorizations.json", [{**item, "file_access": "None"} for item in runtime.agents.authorizations()])
    access = await tool(machine, "request_access", connection=machine.profile["id"], purpose=PURPOSE, fileAccess="Remote")
    assert access["state"] == "Approved"
    written = await tool(machine, "files", access=access["access"], action="write", path="/new.txt", base64=base64.b64encode(b"x").decode())
    assert written["created"]


def restarted(folder, before):
    runtime = create_app(folder).state.runtime
    sign_in(runtime.passkeys, before.authenticator)
    runtime.load_unlocked()
    return runtime


@pytest.mark.parametrize("where", ["beside the data", "chosen", "environment"])
async def test_the_owner_is_told_once_where_the_old_files_are(tmp_path, unlock, monkeypatch, where):
    monkeypatch.delenv("HILAIT_TRANSFER_DIR", raising=False)
    data = tmp_path / "data"
    before = create_app(data).state.runtime
    unlock(before)
    assert before.state()["oldFiles"] is None, "a new installation has never had one"
    old = {"beside the data": tmp_path / "data-transfers"}.get(where, tmp_path / "elsewhere")
    if where == "chosen":
        before.store.write("transfer-settings.json", {"directory": str(old)})
    elif where == "environment":
        monkeypatch.setenv("HILAIT_TRANSFER_DIR", str(old))
    (old / "codex" / "web-01").mkdir(parents=True)
    assert restarted(data, before).state()["oldFiles"] is None, "folders without a file are nothing to look for"
    kept = old / "codex" / "web-01" / "report.txt"
    kept.write_text("mine")
    app = create_app(data)
    runtime = app.state.runtime
    sign_in(runtime.passkeys, before.authenticator)
    runtime.load_unlocked()
    headers = {"Authorization": "Bearer " + runtime.auth.create()}
    assert runtime.state()["oldFiles"] == str(old)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.post("/api/old-files/seen")).status_code == 401 and runtime.state()["oldFiles"]
        assert (await client.post("/api/old-files/seen", headers=headers)).status_code == 200
        assert runtime.state()["oldFiles"] is None
        assert (await client.get("/api/transfers", headers=headers)).status_code == 404
    assert restarted(data, before).state()["oldFiles"] is None
    assert kept.read_text() == "mine"


@pytest.mark.skipif(os.name == "nt", reason="POSIX links")
def test_the_old_folder_is_only_looked_at_where_it_can_be(tmp_path, unlock, monkeypatch):
    monkeypatch.setenv("HILAIT_TRANSFER_DIR", "relative")
    before = create_app(tmp_path / "data").state.runtime
    unlock(before)
    assert before.state()["oldFiles"] is None, "a setting that never worked must not keep Hilait locked"
    (tmp_path / "files").mkdir()
    (tmp_path / "files" / "a").write_text("a")
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    monkeypatch.setenv("HILAIT_TRANSFER_DIR", str(tmp_path / "loop"))
    assert restarted(tmp_path / "data", before).state()["oldFiles"] is None


def test_nothing_asks_about_files_any_more():
    static = Path(files_module.__file__).parent / "static"
    for page in ("app.js", "approve.js", "decision.js", "passkey.js", "index.html"):
        text = (static / page).read_text(encoding="utf-8")
        for gone in ("LocalTransfers", "file_access", "/api/transfers", "File transfers", "file tools"):
            assert gone not in text, f"{page}: {gone}"
