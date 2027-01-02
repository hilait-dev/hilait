"""What Hilait did for an agent beside the terminal stands in it for the owner, at the place where it happened."""
import asyncio
import base64
from types import SimpleNamespace

import pytest

from hilait.server import run_agent_tool
from hilait.sessions import Session
from test_hardening import decide, machine, pending_sudo, sudo  # noqa: F401


def shown(session) -> list:
    return [base64.b64decode(item["base64"]).decode() if item["type"] == "output" else item for item in session.replay()]


def empty() -> Session:
    return Session("one", {"id": "web", "name": "web-01"}, "Codex", "", SimpleNamespace(), None)


async def test_notes_stand_between_the_output_around_them_and_agents_do_not_read_them():
    session = empty()
    queue = asyncio.Queue()
    session.listeners.add(queue)
    first, second = {"type": "file", "action": "read", "path": "/a"}, {"type": "file", "action": "read", "path": "/b"}
    session.note(first)
    session.append(b"one")
    session.note(second)
    session.append(b"two")
    assert shown(session) == [first, "one", second, "two"]
    assert [queue.get_nowait() for _ in range(4)] == [first, b"one", second, b"two"]
    assert session.read()["text"] == "onetwo"


async def test_old_notes_go_with_the_output_around_them():
    session = empty()
    session.note({"type": "file", "action": "read", "path": "/old"})
    session.append(b"x" * (2 * 1024 * 1024 + 10))
    last = {"type": "file", "action": "read", "path": "/new"}
    session.note(last)
    assert shown(session) == ["x" * 2 * 1024 * 1024, last]
    for _ in range(2000):
        session.note(last)
    assert len(session.notes) <= 1000


async def test_a_file_in_many_pieces_is_one_note():
    session = empty()
    for _ in range(3):
        session.note({"type": "file", "action": "read", "path": "/big"})
    assert len(shown(session)) == 1
    session.append(b"$ ")
    session.note({"type": "file", "action": "read", "path": "/big"})
    assert len(shown(session)) == 3


async def test_a_sudo_command_and_how_it_ended(machine):  # noqa: F811
    session = machine.runtime.sessions.get(machine.grant.session_id)
    task = sudo(machine, "ordinary")
    request = await pending_sudo(machine)
    assert not session.notes, "nothing before the owner said yes"
    await decide(machine, request, True)
    await task
    command, result = [item for _, item in session.notes]
    assert command == {"type": "command", "command": "ordinary", "sudo": True, "secrets": [], "approvedUtc": command["approvedUtc"]}
    assert command["approvedUtc"]
    assert result == {"type": "result", "exitCode": 0}
    parts = shown(session)
    assert "managed sudo succeeded" in parts[parts.index(result) + 1]
    task = sudo(machine, "ordinary")
    await decide(machine, await pending_sudo(machine), False)
    await task
    assert len(session.notes) == 2, "a command that did not run is not shown"


async def test_a_sudo_command_that_fails_on_the_way_has_an_end_too(machine, monkeypatch):  # noqa: F811
    def broken(*_args):
        raise TimeoutError("sudo did not accept the saved password")
    monkeypatch.setattr("hilait.remote_exec.sudo", broken)
    task = sudo(machine)
    await decide(machine, await pending_sudo(machine), True)
    with pytest.raises(TimeoutError):
        await task
    assert machine.runtime.sessions.get(machine.grant.session_id).notes[-1][1] == {"type": "result", "exitCode": None}


async def test_sudo_that_did_not_ask_does_not_say_that_you_approved_it(machine):  # noqa: F811
    profiles = machine.runtime.store.profiles()
    row = profiles[0]["accounts"][0] if "accounts" in profiles[0] else profiles[0]
    row["sudo_policy"] = "never"
    machine.runtime.store.save_profiles(profiles)
    await sudo(machine, "ordinary")
    assert machine.runtime.sessions.get(machine.grant.session_id).notes[0][1]["approvedUtc"] is None


async def test_files_that_the_agent_used(machine, tmp_path):  # noqa: F811
    runtime, grant = machine.runtime, machine.grant
    grant.file_access = "Remote"
    session = runtime.sessions.get(grant.session_id)

    async def files(action, path, **more):
        return await run_agent_tool(runtime, machine.agent, "files", {"access": grant.id, "action": action, "path": path, **more})
    await files("write", "/note.txt", base64=base64.b64encode(b"hello").decode())
    await files("read", "/note.txt")
    await files("rename", "/note.txt", destination="/other.txt")
    await run_agent_tool(runtime, machine.agent, "copy", {
        "access": grant.id, "direction": "remote", "path": "/other.txt", "destination": "/copy.txt"})
    with pytest.raises(Exception):
        await files("read", "/missing.txt")
    await runtime.files.operate(session.id, "read", "/copy.txt")  # the owner, in the file window
    assert [item for _, item in session.notes] == [
        {"type": "file", "action": "write", "path": "/note.txt", "destination": None},
        {"type": "file", "action": "read", "path": "/note.txt", "destination": None},
        {"type": "file", "action": "rename", "path": "/note.txt", "destination": "/other.txt"},
        {"type": "file", "action": "copy", "path": "/other.txt", "destination": "harbor-fixture"}]
