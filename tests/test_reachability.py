"""Access requests check that the machine's SSH service answers before asking a human to approve."""
import asyncio
import socket
import sys
from pathlib import Path

import httpx
import pytest

from machines import allow_all
from hilait.server import create_app, run_agent_tool
from hilait.sessions import SSHConnectionError, probe_ssh

pytestmark = pytest.mark.real_probe
PURPOSE = "Check the saved machine's state and report what is available, without changing files, services, settings, or other resources."


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def serve(banner: bytes | None):
    async def handle(reader, writer):
        if banner is not None:
            writer.write(banner)
            await writer.drain()
        await asyncio.sleep(3)
        writer.close()
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def test_probe_messages_name_the_machine_but_never_the_host():
    with pytest.raises(SSHConnectionError, match="Box is not reachable right now: it refused") as refused:
        await probe_ssh("Box", "127.0.0.1", closed_port())
    assert "127.0.0.1" not in str(refused.value)
    silent, port = await serve(None)
    async with silent:
        with pytest.raises(SSHConnectionError, match="did not answer within 0.5 seconds"):
            await probe_ssh("Box", "127.0.0.1", port, timeout=0.5)
    web, port = await serve(b"HTTP/1.1 400 Bad Request\r\n")
    async with web:
        with pytest.raises(SSHConnectionError, match="not an SSH service"):
            await probe_ssh("Box", "127.0.0.1", port)
    ssh, port = await serve(b"Welcome\r\nSSH-2.0-OpenSSH_9.9\r\n")  # pre-banner lines are allowed
    async with ssh:
        await probe_ssh("Box", "127.0.0.1", port)
    with pytest.raises(SSHConnectionError, match="could not be resolved"):
        await probe_ssh("Box", "no-such-host.invalid", 22)


async def test_unreachable_machine_refuses_request_immediately_without_a_grant(tmp_path, unlock):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    runtime.store.save_profiles([{"id": "box", "name": "backup-01", "host": "127.0.0.1", "port": closed_port(),
                                  "username": "ada"}])
    agent, _ = runtime.store.create_agent("Agent")
    allow_all(runtime.store)
    queue = asyncio.Queue()
    runtime.agents.notifications.add(queue)
    with pytest.raises(SSHConnectionError) as refused:
        await run_agent_tool(runtime, agent, "request_access", {"connection": "box", "purpose": PURPOSE})
    message = str(refused.value)
    assert message.startswith("backup-01 is not reachable right now") and "No access request was created" in message
    assert "127.0.0.1" not in message
    assert runtime.agents.grants == {} and queue.empty()  # nothing for the human to approve, no notification
    record = [r for r in runtime.audit.records() if r["kind"] == "access_request_unreachable"]
    assert record and record[-1]["context"]["connection"] == "backup-01"


async def test_hosted_agents_get_the_reason_too(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    unlock(runtime)
    runtime.store.save_profiles([{"id": "box", "name": "backup-01", "host": "127.0.0.1", "port": closed_port(),
                                  "username": "ada"}])
    _, token = runtime.store.create_agent("Agent")
    allow_all(runtime.store)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            answer = await client.post("/mcp", headers={"Authorization": "Bearer " + token,
                                                        "Accept": "application/json, text/event-stream"},
                                       json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                                           "name": "request_access", "arguments": {"connection": "box", "purpose": PURPOSE}}})
    assert "backup-01 is not reachable right now" in answer.text and "127.0.0.1" not in answer.text


async def test_reachable_machine_request_proceeds_to_approval(tmp_path, unlock):
    process = await asyncio.create_subprocess_exec(sys.executable, str(Path(__file__).parent / "ssh_fixture.py"),
                                                    str(tmp_path / "remote"), stdout=asyncio.subprocess.PIPE)
    port = int((await asyncio.wait_for(process.stdout.readline(), 15)).decode())
    try:
        runtime = create_app(tmp_path / "data").state.runtime
        unlock(runtime)
        runtime.store.save_profiles([{"id": "box", "name": "Box", "host": "127.0.0.1", "port": port, "username": "ada"}])
        agent, _ = runtime.store.create_agent("Agent")
        allow_all(runtime.store)
        result = await run_agent_tool(runtime, agent, "request_access", {"connection": "box", "purpose": PURPOSE})
        assert result["state"] == "Pending"
    finally:
        process.terminate()
        await asyncio.wait_for(process.wait(), 10)
