"""Two authenticated SSH sessions, including two accounts on a single host."""
import asyncio
import base64
import threading
import uuid

import pytest

from hilait.agents import Grant
from hilait.files import MAX_CHUNK
from hilait.server import create_app, run_agent_tool
from hilait.sessions import HostKeyApprovalNeeded
from test_integration import fixture_server


@pytest.fixture
async def pair(tmp_path, fixture_server, unlock):
    rt = create_app(tmp_path / "data").state.runtime
    unlock(rt)
    agent, _ = rt.store.create_agent("Finch")
    original = dict(id="studio", name="Studio", host="127.0.0.1", port=fixture_server,
                    username="harbor-test", secret=rt.store.encrypt("loopback-fixture-only"), platform="unix")
    with pytest.raises(HostKeyApprovalNeeded) as warning:
        await rt.sessions.open(original)
    rt.store.write("known-hosts.json", {warning.value.host: warning.value.fingerprint})
    grants = []
    try:
        for name in ("videos", "backups"):
            grant = Grant(str(uuid.uuid4()), agent["id"], agent["name"], original["id"], original["name"],
                          "Copy a sample recording for the archive", "Remote", privilege=str(uuid.uuid4()),
                          account=name, state="Approved")
            session = await rt.sessions.open(dict(original, account=name, privilege=grant.privilege),
                                             owner=agent["name"], grant_id=grant.id)
            grant.session_id = session.id
            grants.append(grant)
            rt.agents.grants[grant.id] = grant
        yield rt, agent, grants[0], grants[1], tmp_path / "remote"
    finally:
        for key in list(rt.sessions.sessions):
            await rt.sessions.close(key)


def copy(pair, **changes):
    rt, agent, source, target, _ = pair
    values = dict(access=source.id, destinationAccess=target.id, direction="remote", path="/clip", destination="/saved")
    return run_agent_tool(rt, agent, "copy", {**values, **changes})


@pytest.mark.parametrize("same_machine", [True, False])
async def test_named_accounts_copy_between_live_sessions(pair, same_machine):
    rt, _, source, target, root = pair
    if not same_machine:
        target.profile_id, target.connection = "vault", "Vault"
        rt.sessions.get(target.session_id).profile.update(id="vault", name="Vault")
    (root / "clip").mkdir()
    (root / "clip" / "part").write_bytes(b"sample" * 50000)
    answer = await copy(pair)
    assert (root / "saved" / "part").read_bytes() == (root / "clip" / "part").read_bytes()
    assert "sample" not in str(answer)
    for grant in (source, target):
        entry = next(e for e in rt.audit.session(grant.id) if e["kind"] == "copy_completed")
        assert all(v in str(entry) for v in ("videos", "backups", "Studio", target.connection))
    with pytest.raises(FileExistsError):
        await copy(pair)


async def test_legacy_scope_and_text_are_compatible_and_redacted(pair):
    rt, agent, source, _, root = pair
    source.file_access = "None"
    async def op(action, **opts):
        return await run_agent_tool(rt, agent, "files", dict(action=action, access=source.id, path="/clip", **opts))
    text = "café and snow ☃"
    result = await op("write", text=text)
    assert result["written"] == len(text.encode())
    read = await op("read")
    assert read["text"] == text and base64.b64decode(read["base64"]) == text.encode()
    with pytest.raises(ValueError):
        await op("write", text="changed", base64="AA==", overwrite=True)
    value = "fixture-secret-never-returned"
    rt.hiding.add("Example", value)
    (root / "clip").write_bytes(("one " + value + " two").encode())
    for opts in ({}, {"offset": 5, "count": 9}):
        masked = await op("read", **opts)
        assert "fixture" not in masked["text"] and b"fixture" not in base64.b64decode(masked["base64"])
        assert "note" in masked
    (root / "clip").write_bytes(b"\x00\xff")
    assert "text" not in await op("read")


@pytest.mark.parametrize("failure", ["Paused", "Revoked", "Closed", "other", "missing", "waiting"])
async def test_no_copy_without_two_approved_sessions(pair, failure):
    rt, _, _, dest, root = pair
    if failure == "other":
        dest.agent_id = "another"
    elif failure == "waiting":
        dest.waiting_for_sudo = True
    elif failure == "missing":
        dest.session_id = None
    else:
        dest.state = failure
    with pytest.raises(PermissionError):
        await copy(pair)
    assert not (root / "saved").exists()


@pytest.mark.parametrize("end", ["success", "error", "cancel", "lost", "revoke"])
async def test_stream_only_and_no_partial_destination(pair, tmp_path, end, monkeypatch):
    import paramiko
    rt, agent, _, dest, root = pair
    sample = b"only-in-the-remote-file-" * (MAX_CHUNK // 10)
    (root / "clip").mkdir()
    (root / "clip" / "data").write_bytes(sample)
    seen, resume = threading.Event(), threading.Event()
    write = paramiko.SFTPFile.write
    def interrupt(file, data):
        if not seen.is_set():
            seen.set()
            assert resume.wait(8)
            if end == "error":
                raise OSError("test write interrupted")
        return write(file, data)
    monkeypatch.setattr(paramiko.SFTPFile, "write", interrupt)

    def check_server():
        for path in (tmp_path / "data").rglob("*"):
            if path.is_file():
                assert sample[:160] not in path.read_bytes()
                assert not path.name.endswith(".part")
    job = asyncio.create_task(copy(pair))
    try:
        assert await asyncio.to_thread(seen.wait, 5)
        assert not (root / "saved").exists()
        check_server()
        if end == "cancel":
            job.cancel()
            await asyncio.sleep(0)
        if end == "lost":
            rt.sessions.get(dest.session_id).client.close()
        if end == "revoke":
            dest.state = "Revoked"
    finally:
        resume.set()
    if end == "success":
        await job
        assert (root / "saved" / "data").read_bytes() == sample
    else:
        with pytest.raises((OSError, PermissionError, EOFError, asyncio.CancelledError, paramiko.SSHException)):
            await job
        assert not (root / "saved").exists()
        if end != "lost":
            assert not list(root.glob("*.part"))
    check_server()
    create_app(tmp_path / "data")
    check_server()


async def test_bad_text_input_fails_before_disk_write(pair):
    rt, agent, source, _, root = pair
    with pytest.raises(ValueError, match="text or base64"):
        await run_agent_tool(rt, agent, "files", dict(action="write", access=source.id, path="/clip"))
    assert not (root / "clip").exists()
