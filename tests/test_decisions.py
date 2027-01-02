"""Approving never ends in a dead end: what Hilait knows about a machine and about a request that is over."""
import asyncio
import socket
import sys
import uuid
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from hilait.server import create_app, run_agent_tool

pytestmark = pytest.mark.real_identity
PURPOSE = "Read the web server logs, find the line that causes the error page, and report it without changing anything."


class Machine:
    """A loopback SSH server. Starting it again gives it another fingerprint, like a machine that was reinstalled."""

    def __init__(self, root: Path) -> None:
        self.root, self.process, self.port = root, None, None

    async def start(self) -> int:
        self.process = await asyncio.create_subprocess_exec(
            sys.executable, str(Path(__file__).parent / "ssh_fixture.py"), str(self.root), stdout=asyncio.subprocess.PIPE)
        self.port = int((await asyncio.wait_for(self.process.stdout.readline(), 15)).decode())
        return self.port

    async def stop(self) -> None:
        if self.process and self.process.returncode is None:
            self.process.terminate()
            await asyncio.wait_for(self.process.wait(), 10)


@pytest.fixture
async def setup(tmp_path, unlock):
    machine = Machine(tmp_path / "remote")
    await machine.start()
    app = create_app(tmp_path / "data")
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    runtime.store.save_profiles([{
        "id": "web", "name": "web-01", "host": "127.0.0.1", "port": machine.port, "username": "harbor-test",
        "platform": "unix", "allowed_agent_ids": None, "secret": runtime.store.encrypt("loopback-fixture-only")}])
    agent, _ = runtime.store.create_agent("Claude Code")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers=headers) as client:
        yield runtime, client, agent, machine
    for session_id in list(runtime.sessions.sessions):
        await runtime.sessions.close(session_id)
    await machine.stop()


async def check(client) -> httpx.Response:
    """What the page does after "Check now" and "Yes, it is my machine"."""
    asked = await client.post("/api/profiles/web/check", json={})
    if asked.status_code != 409:
        return asked
    await client.post("/api/hosts/trust", json={key: asked.json()[key] for key in ("host", "fingerprint")})
    return await client.post("/api/profiles/web/check", json={})


async def machine_state(client) -> str:
    return (await client.get("/api/state")).json()["profiles"][0]["check"]


async def ask(runtime, agent) -> str:
    return (await run_agent_tool(runtime, agent, "request_access", {"connection": "web", "purpose": PURPOSE}))["access"]


async def waiting(client, kind: str) -> dict:
    for _ in range(500):
        if items := (await client.get("/api/state")).json()[kind]:
            return items[0]
        await asyncio.sleep(0.01)
    raise AssertionError("The request did not arrive.")


async def test_a_machine_that_was_never_checked_is_refused_before_the_owner_is_asked(setup):
    runtime, client, agent, machine = setup
    events = asyncio.Queue()
    runtime.agents.notifications.add(events)
    assert await machine_state(client) == "unchecked"
    with pytest.raises(PermissionError) as refused:
        await ask(runtime, agent)
    assert str(refused.value) == "web-01 is not ready. Ask its owner to check the login in Hilait."
    assert not runtime.agents.grants and events.empty()
    assert [r for r in runtime.audit.records() if r["kind"] == "access_request_not_ready"]

    first = await client.post("/api/profiles/web/check", json={})
    assert first.status_code == 409 and first.json()["previous"] is None and first.json()["key_type"] == "ed25519"
    assert (await check(client)).json() == {"checked": "web"}
    assert not runtime.sessions.sessions, "the check leaves no session open"
    assert await machine_state(client) == "ready"
    grant = await ask(runtime, agent)
    approved = await client.post(f"/api/grants/{grant}/approve", json={})
    assert approved.status_code == 200 and approved.json()["session"]


async def change_login(runtime, secret: str, **more) -> None:
    runtime.store.save_profiles([{**runtime.store.profiles()[0], "secret": runtime.store.encrypt(secret), **more}])


async def test_a_machine_stays_unchecked_until_its_login_worked_once(setup):
    runtime, client, agent, machine = setup
    await change_login(runtime, "wrong")
    refused = await check(client)
    assert refused.status_code == 502 and refused.json()["reason"] == "login"
    assert await machine_state(client) == "unchecked", "the fingerprint alone is not enough"
    with pytest.raises(PermissionError, match="web-01 is not ready"):
        await ask(runtime, agent)
    assert runtime.sessions.__class__(runtime.store, runtime.audit).readiness(runtime.store.profiles()[0]) == "unchecked", \
        "a restart does not forget it"

    await change_login(runtime, "loopback-fixture-only")
    assert await machine_state(client) == "unchecked"
    again = await client.post("/api/profiles/web/check", json={})
    assert again.status_code == 200, "the fingerprint is not asked again"
    assert await machine_state(client) == "ready"
    assert await ask(runtime, agent)
    await change_login(runtime, "wrong")
    assert (await client.post("/api/profiles/web/check", json={})).status_code == 502
    assert await machine_state(client) == "ready", "it worked once"


async def test_a_machine_that_goes_silent_after_the_fingerprint_stays_unchecked(setup):
    runtime, client, agent, machine = setup
    asked = (await client.post("/api/profiles/web/check", json={})).json()
    await client.post("/api/hosts/trust", json={key: asked[key] for key in ("host", "fingerprint")})
    assert await machine_state(client) == "unchecked"
    await machine.stop()
    off = await client.post("/api/profiles/web/check", json={})
    assert off.status_code == 502 and off.json()["code"] == "unreachable"
    assert await machine_state(client) == "unchecked"


async def test_every_check_leaves_a_record(setup):
    runtime, client, agent, machine = setup

    def records() -> list:
        return [(r["kind"], r["context"], r["data"]) for r in runtime.audit.records() if r["kind"].startswith("connection_check")]
    about = {"profile": "web", "connection": runtime.store.profiles()[0]["name"]}
    await client.post("/api/profiles/web/check", json={})
    assert records() == [], "the first question about a fingerprint is not a failure"
    await change_login(runtime, "wrong")
    assert (await check(client)).status_code == 502
    assert records() == [("connection_check_failed", about, {"reason": "login"})]
    await change_login(runtime, "loopback-fixture-only")
    assert (await check(client)).status_code == 200
    assert records()[1:] == [("connection_checked", about, {})]

    other = "SHA256:" + "A" * 43
    known = runtime.store.read("known-hosts.json", {})
    runtime.store.write("known-hosts.json", {key: other for key in known})
    asked = await client.post("/api/profiles/web/check", json={})
    assert asked.status_code == 409
    assert records()[2:] == [("connection_check_failed", about, {"reason": "identity_changed", "fingerprint": asked.json()["fingerprint"],
                                                                 "previous": other})]
    runtime.store.write("known-hosts.json", known)
    await machine.stop()
    assert (await client.post("/api/profiles/web/check", json={})).status_code == 502
    assert records()[3:] == [("connection_check_failed", about, {"reason": "refused"})]
    assert "127.0.0.1" not in str(records()) and "harbor-test" not in str(records())


@pytest.mark.parametrize("changed,status,reason", [
    ({"host": "web..example.com"}, 502, "unknown_name"),
    ({"host": "a" * 64 + ".example.com"}, 502, "unknown_name"),
    ({"auth_method": "key", "secret": None}, 400, "login"),
    ({"auth_method": "key", "secret": None, "private_key": "/nonexistent/key"}, 502, "key_file"),
    ({"port": "ssh"}, 400, "other"),
], ids=["empty part", "long part", "no key", "key file missing", "anything else"])
async def test_a_check_that_fails_in_an_unusual_way_leaves_a_true_record(setup, changed, status, reason):
    runtime, client, agent, machine = setup
    assert (await check(client)).status_code == 200
    saved = runtime.store.profiles()[0]
    runtime.store.save_profiles([{**saved, **changed}])
    before = len(list(runtime.audit.records()))
    refused = await client.post("/api/profiles/web/check", json={})
    assert refused.status_code == status, refused.text
    assert [(r["kind"], r["context"], r["data"]) for r in list(runtime.audit.records())[before:]] == [
        ("connection_check_failed", {"profile": "web", "connection": saved["name"]}, {"reason": reason})]
    if reason == "key_file":
        assert refused.json()["code"] == "login" and refused.json()["reason"] == reason, "the machine did answer"


async def test_a_terminal_of_the_owner_also_shows_that_the_login_works(setup):
    runtime, client, agent, machine = setup
    asked = (await client.post("/api/sessions", json={"profile": "web"})).json()
    await client.post("/api/hosts/trust", json={key: asked[key] for key in ("host", "fingerprint")})
    assert await machine_state(client) == "unchecked"
    assert (await client.post("/api/sessions", json={"profile": "web"})).status_code == 200
    assert await machine_state(client) == "ready"


async def test_a_fingerprint_from_an_earlier_version_still_counts(setup):
    runtime, client, agent, machine = setup
    asked = (await client.post("/api/profiles/web/check", json={})).json()
    runtime.store.write("known-hosts.json", {asked["host"]: asked["fingerprint"]})  # all that 1.3.3 saved
    assert await machine_state(client) == "ready"
    await client.post("/api/hosts/trust", json={key: asked[key] for key in ("host", "fingerprint")})
    assert await machine_state(client) == "ready", "confirming the same one again takes nothing away"


async def test_the_owner_learns_exactly_why_the_check_failed(setup, monkeypatch):
    runtime, client, agent, machine = setup
    await check(client)

    async def why(**changed) -> str:
        runtime.store.save_profiles([{**runtime.store.profiles()[0], **changed}])
        answer = await client.post("/api/profiles/web/check", json={})
        assert answer.status_code == 502
        for private in ("127.0.0.1", "harbor-test"):
            assert private not in answer.json()["error"], "agents may get this text"
        return answer.json()["reason"]

    async def greet(reader, writer):
        writer.write(b"220 mail.example.com ready\r\n")

    async def hang_up(reader, writer):
        writer.close()
    for answers in (greet, hang_up):
        server = await asyncio.start_server(answers, "127.0.0.1", 0)
        assert await why(port=server.sockets[0].getsockname()[1]) == "not_ssh"
        server.close()
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    assert await why(port=port) == "refused"  # closed first: macOS says nothing for a port that is only reserved

    def fails(problem):
        def connect(*args, **kwargs):
            raise problem
        return connect
    from paramiko.ssh_exception import NoValidConnectionsError
    for problem, reason in ((TimeoutError("timed out"), "no_answer"),
                            (NoValidConnectionsError({("192.0.2.1", 22): OSError(113, "No route to host")}), "no_answer"),
                            (socket.gaierror(-2, "Name or service not known"), "unknown_name")):
        monkeypatch.setattr("paramiko.SSHClient.connect", fails(problem))
        assert await why() == reason
    # Each version of Python says it in other words, so only the address counts.
    for words in ("label empty or too long", "encoding with 'idna' codec failed (UnicodeError: label empty or too long)", ""):
        monkeypatch.setattr("paramiko.SSHClient.connect", fails(UnicodeError(words)))
        for host in ("web..example.com", "a" * 64 + ".example.com"):
            assert await why(host=host) == "unknown_name", (words, host)
        assert await why(host="web-01.example.com") == "", "another text that cannot be written is not the address"


async def test_a_machine_with_another_identity_cannot_be_approved_until_it_is_checked(setup):
    runtime, client, agent, machine = setup
    assert (await check(client)).status_code == 200
    grant = await ask(runtime, agent)
    await machine.stop()
    port = await machine.start()
    known = runtime.store.read("known-hosts.json", {})
    runtime.store.write("known-hosts.json", {f"[127.0.0.1]:{port}": next(iter(known.values()))})
    runtime.store.save_profiles([{**runtime.store.profiles()[0], "port": port}])

    refused = await client.post(f"/api/grants/{grant}/approve", json={})
    assert refused.status_code == 409
    waiting = (await client.get(f"/api/grants/{grant}")).json()
    assert waiting["state"] == "Pending" and waiting["check"] == "changed"
    assert await machine_state(client) == "changed"
    with pytest.raises(PermissionError, match="web-01 is not ready"):
        await ask(runtime, agent)
    assert runtime.store.read("known-hosts.json", {}) == {f"[127.0.0.1]:{port}": next(iter(known.values()))}, \
        "approving never accepts a fingerprint"

    asked = (await client.post("/api/profiles/web/check", json={})).json()
    assert asked["previous"] == next(iter(known.values())) != asked["fingerprint"]
    await change_login(runtime, "wrong")
    assert (await check(client)).status_code == 502
    assert await machine_state(client) == "unchecked", "the new identity is confirmed, the login did not work yet"
    await change_login(runtime, "loopback-fixture-only")
    assert (await check(client)).status_code == 200
    assert (await client.get(f"/api/grants/{grant}")).json()["check"] == "ready"
    assert (await client.post(f"/api/grants/{grant}/approve", json={})).json()["state"] == "Approved"


async def test_the_page_learns_why_an_approval_failed(setup):
    runtime, client, agent, machine = setup
    await check(client)
    grant = await ask(runtime, agent)
    saved = runtime.store.profiles()[0]
    for secret in (runtime.store.encrypt("wrong"), None):
        runtime.store.save_profiles([{**saved, "secret": secret}])
        refused = await client.post(f"/api/grants/{grant}/approve", json={})
        assert refused.status_code == 502 and refused.json()["code"] == "login", refused.text
        assert (await client.get(f"/api/grants/{grant}")).json()["login"] == "harbor-test"
    runtime.store.save_profiles([saved])
    await machine.stop()
    off = await client.post(f"/api/grants/{grant}/approve", json={})
    assert off.status_code == 502 and off.json()["code"] == "unreachable"
    assert runtime.agents.grants[grant].state == "Pending", "the request stays, and can be approved later"


async def test_an_encrypted_key_without_its_passphrase_is_a_login_that_does_not_work(setup):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    runtime, client, agent, _ = setup
    await check(client)
    grant = await ask(runtime, agent)
    key = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                     serialization.BestAvailableEncryption(b"example")).decode()
    runtime.store.save_profiles([{**runtime.store.profiles()[0], "auth_method": "key", "secret": None,
                                  "private_key_data": runtime.store.encrypt(key)}])
    refused = await client.post(f"/api/grants/{grant}/approve", json={})
    assert refused.json()["code"] == "login"


async def test_an_access_request_that_is_over_says_how(setup):
    runtime, client, agent, _ = setup
    await check(client)
    answers = {}
    for name in ("Denied", "Withdrawn", "Expired"):
        grant = await ask(runtime, agent)
        before = (await client.get(f"/api/grants/{grant}")).json()
        assert before["answer"] is None and before["deciding"] is False
        if name == "Denied":
            await client.post(f"/api/grants/{grant}/reject", json={})
        elif name == "Withdrawn":
            await run_agent_tool(runtime, agent, "release_access", {"access": grant})
        else:
            runtime.agents.grants[grant].requested_utc = "2026-01-01T00:00:00+00:00"
        answers[name] = (await client.get(f"/api/grants/{grant}")).json()["answer"]
    assert answers == {name: name for name in answers}
    grant = await ask(runtime, agent)
    await client.post(f"/api/grants/{grant}/approve", json={})
    await run_agent_tool(runtime, agent, "release_access", {"access": grant})
    over = (await client.get(f"/api/grants/{grant}")).json()
    assert over["answer"] == "Approved" and over["state"] == "Revoked", "the decision stays known after the work ended"
    assert "answer" not in await run_agent_tool(runtime, agent, "access_status", {"access": grant})


async def test_a_sudo_request_that_is_over_says_how(setup, monkeypatch):
    runtime, client, agent, _ = setup
    profile = runtime.store.profiles()[0]
    runtime.store.save_profiles([{**profile, "sudo_secret": runtime.store.encrypt("fixture-sudo-secret")}])
    await check(client)

    async def sudo():
        access = (await ask(runtime, agent))
        await client.post(f"/api/grants/{access}/approve", json={})
        call = asyncio.create_task(run_agent_tool(runtime, agent, "request_sudo", {
            "access": access, "command": "systemctl reload nginx", "reason": "Use the corrected configuration"}))
        item = await waiting(client, "sudoRequests")
        assert item["requestedUtc"]
        return access, item["id"], call

    for approved, answer in ((True, "Approved"), (False, "Denied")):
        access, request, call = await sudo()
        await client.post(f"/api/sudo/{request}/decide", json={"approved": approved})
        over = (await client.get(f"/api/requests/sudo/{request}")).json()
        assert over["answer"] == answer and over["agent"] == "Claude Code" and over["session"]
        assert "command" not in over, "only what the page needs is kept"
        await call
        await run_agent_tool(runtime, agent, "release_access", {"access": access})
    access, request, call = await sudo()
    await run_agent_tool(runtime, agent, "release_access", {"access": access})
    await call
    assert (await client.get(f"/api/requests/sudo/{request}")).json()["answer"] == "Withdrawn"
    monkeypatch.setattr("hilait.server.SUDO_WAIT_SECONDS", 0.3)
    access, request, call = await sudo()
    with pytest.raises(TimeoutError):
        await call
    assert (await client.get(f"/api/requests/sudo/{request}")).json()["answer"] == "Expired"
    assert (await client.get(f"/api/requests/secret/{request}")).status_code == 404


async def test_a_secret_request_that_is_over_says_how(setup):
    runtime, client, agent, _ = setup
    await check(client)
    runtime.secrets.save({"name": "DEPLOY_TOKEN", "service": "git.example.com", "value": "invented-value-1234",
                          "agent_ids": [agent["id"]], "profile_ids": ["web"]})
    access = await ask(runtime, agent)
    await client.post(f"/api/grants/{access}/approve", json={})
    for answer in ("Denied", "Expired", "Withdrawn"):
        call = asyncio.create_task(run_agent_tool(runtime, agent, "use_secret", {
            "access": access, "command": "git pull", "secrets": ["DEPLOY_TOKEN"],
            "purpose": "Get the corrected version of the website."}))
        key = (await waiting(client, "secretRequests"))["id"]
        if answer == "Denied":
            await client.post(f"/api/secret-requests/{key}/decide", json={"approved": False})
        elif answer == "Expired":
            runtime.secret_use._expire(key)  # ten minutes later
        else:
            await run_agent_tool(runtime, agent, "release_access", {"access": access})
        await asyncio.gather(call, return_exceptions=True)
        over = (await client.get(f"/api/requests/secret/{key}")).json()
        assert over["answer"] == answer and "command" not in over and "invented" not in str(over)


def test_the_page_can_ask_whether_hilait_is_still_there(tmp_path, unlock):
    app = create_app(tmp_path)
    token = unlock(app.state.runtime)
    with TestClient(app, base_url="http://localhost") as client:
        with client.websocket_connect("/ws/events", headers={"Origin": "http://localhost", "Host": "localhost"}) as socket:
            socket.send_json({"type": "auth", "token": token})
            assert socket.receive_json()["type"] == "state"
            for _ in range(2):
                socket.send_json({"type": "ping"})
                assert socket.receive_json() == {"type": "pong"}
            app.state.runtime.auth.end_all()
            socket.send_json({"type": "ping"})
            assert socket.receive()["code"] == 4401, "a page that is signed out gets no answer"


async def test_unknown_requests_stay_unknown(setup):
    _, client, _, _ = setup
    for kind in ("sudo", "secret"):
        assert (await client.get(f"/api/requests/{kind}/{uuid.uuid4()}")).status_code == 404
