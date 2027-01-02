import asyncio
import base64
import json
import pathlib
import random
import subprocess
import sys
import urllib.parse

import httpx
import pytest

from machines import add_machine, change_account
from hilait import backup
from hilait.hiding import Hiding, reaches_arguments
from hilait.saved_secrets import check_value
from hilait.server import create_app, run_agent_tool
from soft_authenticator import confirmed

unix = pytest.mark.skipif(sys.platform == "win32", reason="needs a Unix shell")
VALUE = "tok_Q7x+Zr/92LmPw4&Kd"
KEY = "-----BEGIN TEST KEY-----\n" + "\n".join(base64.b64encode(bytes([n] * 40)).decode() for n in range(1, 6)) + "\n-----END TEST KEY-----\n"
WORDS = "correct horse battery staple again"
WHY = "Checks that a command can use a secret without showing it."


# ---- hiding -------------------------------------------------------------------------------------------------------
def test_a_value_is_found_in_the_usual_forms():
    hiding = Hiding()
    hiding.add("TOKEN", VALUE)
    for form in (VALUE, VALUE.encode().hex(), VALUE.encode().hex().upper(), urllib.parse.quote(VALUE, safe=""), json.dumps({"a": VALUE})):
        assert "[secret TOKEN]" in hiding.text(f"before {form} after") and VALUE[4:] not in hiding.text(form)
    for before in ("", "a", "ab", "user:"):  # base64 looks different depending on the position
        assert "[secret TOKEN]" in hiding.text(base64.b64encode(f"{before}{VALUE}\n".encode()).decode())
    assert hiding.text("an ordinary line") == "an ordinary line"
    record = hiding.everything({"data": [{"base64": base64.b64encode(b"x" + VALUE.encode()).decode()}], "n": 1, "none": None})
    assert base64.b64decode(record["data"][0]["base64"]) == b"x[secret TOKEN]" and record["n"] == 1


def test_a_value_split_over_pieces_of_output_is_hidden():
    hiding, text = Hiding(), f"one tok_ {VALUE} two tok_Q7 {VALUE}{VALUE} end".encode()
    hiding.add("TOKEN", VALUE)
    for seed in range(400):
        pick, stream, out, at = random.Random(seed), hiding.stream(), b"", 0
        while at < len(text):
            size = pick.choice([1, 2, 3, 9, 30])
            out, at = out + stream.feed(text[at:at + size]), at + size
        out += stream.feed(b"", last=True)
        assert out.count(b"[secret TOKEN]") == 3 and VALUE[:4].encode() + b"Q7x" not in out and out.endswith(b" end")


def test_lines_of_a_key_are_hidden_but_not_its_header():
    hiding = Hiding()
    hiding.add("KEY", KEY)
    lines = KEY.splitlines()
    assert hiding.text(f"got {lines[2]}") == "got [secret KEY]" and hiding.text(lines[0]) == lines[0]


def test_values_that_would_hide_ordinary_text_are_refused():
    for bad in ("", "short", "aaaaaaaaaaaa", "with\0zero bytes", None, "x1y2" * 20000):
        with pytest.raises(ValueError):
            check_value(bad)
    assert check_value("  password-1 \n") == "password-1" and check_value("line one\r\nline two") == "line one\nline two\n"


def test_warns_when_the_value_becomes_an_argument():
    assert reaches_arguments('tool --key="$TOKEN"', "TOKEN", "env") and reaches_arguments("tool ${TOKEN}", "TOKEN", "env")
    assert reaches_arguments('tool --key "$(cat $TOKEN_FILE)"', "TOKEN", "file")
    assert not reaches_arguments("tool --key=file:$TOKEN_FILE", "TOKEN", "file") and not reaches_arguments("tool $TOKEN_2", "TOKEN", "env")


def only_looked_at_sudo(world):
    """Hilait lists what sudo allows at the start of each session. That runs nothing."""
    lines = world.folder / "sudo-arguments"
    return not lines.exists() or set(lines.read_text().splitlines()) <= {"-k -n -l"}


@unix
async def test_no_password_goes_to_sudo_without_an_approved_command(world):
    """An agent that used the account before can have put a program of its own in the place of sudo."""
    store, path = world.runtime.store, f"/api/profiles/{world.profile}"
    account = lambda: store.profile(world.profile)["accounts"][0]

    async def save(**fields):
        saved = await world.call("POST", f"{path}/accounts", {"account": account()["id"], "username": "me", "secret": "", "agents": [world.agent["id"]], "sudo": True, **fields})
        assert saved.status_code == 200, saved.text
        row = saved.json()["profile"]["accounts"][0]
        return store.decrypt(account()["sudo_secret"]), row["sudo_uses_login"], row["sudo_line"]
    assert await save() == ("loopback", True, "asks"), "the password of the login, until the owner enters another one"
    assert (await save(secret="loopback-2", unchecked=True))[:2] == ("loopback-2", True), "it follows the login"
    assert await save(secret="loopback") == ("loopback", True, "asks")
    assert await save(sudo_secret="only-for-sudo") == ("only-for-sudo", False, "asks")
    assert await save(secret="loopback") == ("only-for-sudo", False, "asks"), "and this one does not"
    change_account(store, unchecked=True)
    assert (await world.call("POST", f"{path}/check", {})).status_code == 200
    assert not (world.folder / "sudo-typed").exists() and only_looked_at_sudo(world)


# ---- the whole way ------------------------------------------------------------------------------------------------
class World:
    """Hilait with one agent and one machine that has a real shell."""

    def __init__(self, app, runtime, client, token, agent, folder, profile):
        self.app, self.runtime, self.client, self.admin = app, runtime, client, {"Authorization": f"Bearer {token}"}
        self.agent, self.folder, self.profile, self.answers = agent, folder, profile, []

    async def call(self, method, path, body=None):
        response = await self.client.request(method, path, json=body, headers=self.admin)
        self.answers.append(response.text)
        return response

    async def save(self, **fields):
        body = {"name": "TOKEN", "value": VALUE,
                "agent_ids": [self.agent["id"]], "profile_ids": [self.profile], **fields}
        proof = await confirmed(self.client, self.admin, self.runtime.authenticator, "secret_save", str(body.get("id") or "new"))
        response = await self.call("POST", "/api/secrets", {**body, **proof})
        assert response.status_code == 200, response.text
        return response.json()

    async def tool(self, name, **payload):
        result = await run_agent_tool(self.runtime, self.agent, name, payload)
        self.answers.append(json.dumps(result))
        return result

    async def connect(self):
        access = await self.tool("request_access", connection=self.profile, purpose="Test secrets on this machine. " * 4, fileAccess="Remote")
        proof = await confirmed(self.client, self.admin, self.runtime.authenticator, "grant_approve", access["access"])
        assert (await self.call("POST", f"/api/grants/{access['access']}/approve", proof)).status_code == 200
        return access["access"]

    async def use(self, access, command, *, scope="once", approve=True, password="", **more):
        job = asyncio.create_task(self.tool("use_secret", access=access, command=command, purpose=WHY, **{"secrets": ["TOKEN"], **more}))
        for _ in range(100):
            await asyncio.sleep(0.02)
            if job.done() or self.runtime.secret_use.requests:
                break
        if self.runtime.secret_use.requests:
            request = (await self.call("GET", "/api/state")).json()["secretRequests"][0]
            proof = await confirmed(self.client, self.admin, self.runtime.authenticator, "secret_use", f"{request['id']}/{scope}") if approve else {}
            response = await self.call("POST", f"/api/secret-requests/{request['id']}/decide",
                                       {"approved": approve, "scope": scope, "password": password, **proof})
            assert response.status_code == 200, response.text
            self.asked = request
        else:
            self.asked = None
        return await job

    def nowhere(self, *values):
        """The value is in no answer, no buffer and no file, and in no record of the log."""
        for value in values:
            for answer in self.answers:
                assert value not in answer
            for session in self.runtime.sessions.sessions.values():
                assert value.encode() not in session.output
            for path in self.runtime.store.root.rglob("*"):
                assert not path.is_file() or value.encode() not in path.read_bytes()
            records = self.runtime.audit.records()
            assert len(records) > 3
            for record in records:
                for text in _texts(record):
                    assert value not in text, record


def _texts(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "base64" and isinstance(item, str):
                yield base64.b64decode(item).decode("utf-8", "replace")
            else:
                yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)
    elif isinstance(value, str):
        yield value


@pytest.fixture
async def world(tmp_path, unlock):
    if sys.platform == "win32":
        pytest.skip("needs a Unix shell")
    folder = tmp_path / "machine"
    folder.mkdir()
    server = subprocess.Popen([sys.executable, str(pathlib.Path(__file__).with_name("shell_fixture.py")), str(folder)],
                              stdout=subprocess.PIPE, text=True)
    try:
        port, fingerprint = int(server.stdout.readline()), server.stdout.readline().strip()
        data = tmp_path / "data"
        data.mkdir(mode=0o700)
        app = create_app(data)
        runtime = app.state.runtime
        token = unlock(runtime)
        agent, _ = runtime.store.create_agent("Tester")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://localhost") as client:
            admin = {"Authorization": f"Bearer {token}"}
            saved = await add_machine(client, admin, address=f"127.0.0.1:{port}", username="me", secret="loopback", agents=[agent["id"]])
            assert runtime.store.read("known-hosts.json", {}) == {f"[127.0.0.1]:{port}": fingerprint}
            await client.post(f"/api/profiles/{saved['id']}/name", headers=admin, json={"name": "box"})
            here = World(app, runtime, client, token, agent, folder, saved["id"])
            yield here
            for session in list(runtime.sessions.sessions):
                await runtime.sessions.close(session, "Test over")
    finally:
        server.kill()


@unix
async def test_an_agent_uses_a_secret_and_never_sees_it(world):
    await world.save()
    listed = await world.tool("secrets")
    assert listed == [{"name": "TOKEN", "connections": [{"id": world.profile, "name": "box"}]}]
    access = await world.connect()
    result = await world.use(access, 'wc -c < "$TOKEN_FILE"; cat "$TOKEN_FILE"; echo; stat -c %a "$TOKEN_FILE" 2>/dev/null; echo "$TOKEN_FILE" > path')
    assert result["exitCode"] == 0 and result["output"].split()[:3] == [str(len(VALUE)), "[secret", "TOKEN]"], result
    assert [set(secret) for secret in world.asked["secrets"]] == [{"id", "name"}]
    assert not pathlib.Path((world.folder / "path").read_text().strip()).exists()  # deleted when the command ended
    for delivery, command in (("env", 'printf %s "$TOKEN" | tee copy; exit 3'), ("stdin", "tee copy; exit 3")):
        result = await world.use(access, command, delivery=delivery)
        assert result == {"approved": True, "exitCode": 3, "output": "[secret TOKEN]", "truncated": False}
        assert (world.folder / "copy").read_text() == VALUE
    # The agent meets the value elsewhere: in the terminal, in a file, and in an error.
    await world.tool("terminal_write", access=access, text="cat copy; echo; echo DONE-$((1+1))\r")
    for _ in range(100):
        await asyncio.sleep(0.05)
        text = (await world.tool("terminal_read", access=access))["text"]
        if "DONE-2" in text:
            break
    assert "[secret TOKEN]" in text and "DONE-2" in text
    for offset, count in ((0, 1000), (0, 5), (3, 6), (9, 100)):
        read = await world.tool("files", access=access, action="read", path=str(world.folder / "copy"), offset=offset, count=count)
        assert base64.b64decode(read["base64"]) == b"[secret TOKEN]" and "note" in read and read["count"] <= count
    with pytest.raises(Exception) as problem:
        await world.tool("files", access=access, action="stat", path=f"/none/{VALUE}")
    assert VALUE not in str(problem.value)
    await world.tool("terminal_write", access=access, text=f"echo {VALUE}\r")
    await asyncio.sleep(0.3)
    world.nowhere(VALUE)
    kinds = {record["kind"] for record in world.runtime.audit.session(access)}
    assert {"secret_requested", "secret_approved", "secret_used", "secret_output", "secret_hidden"} <= kinds


@unix
async def test_a_command_can_give_a_secret_away_as_the_owner_is_told(world):
    await world.save()
    access = await world.connect()
    result = await world.use(access, 'printf %s "$TOKEN" | rev', delivery="env")
    # `rev` of macOS ends the line, the one of Linux does not.
    assert result["output"].strip()[::-1] == VALUE, "hiding knows the usual forms only: that is why the approval page warns for every command"
    assert world.asked["delivery"] == "env"  # the page says how the command gets it


@unix
async def test_an_approval_covers_one_exact_command_until_the_connection_closes(world):
    await world.save()
    access = await world.connect()
    command = 'wc -c < "$TOKEN_FILE"'
    assert (await world.use(access, command))["approved"] and world.asked
    assert (await world.use(access, command, scope="connection"))["approved"] and world.asked  # one time was one time
    assert (await world.use(access, command))["approved"] and world.asked is None
    for other in ({"command": command + " "}, {"command": command, "delivery": "env"}):  # anything else is asked again
        assert (await world.use(access, approve=False, **other))["approved"] is False and world.asked
    notes = [item for _, item in next(iter(world.runtime.sessions.sessions.values())).notes]
    first, second, third = [item for item in notes if item["type"] == "command"]
    assert first["command"] == command and first["secrets"] == ["TOKEN"] and not first["sudo"]
    assert first["approvedUtc"] < second["approvedUtc"] == third["approvedUtc"], "the time when the owner said yes"
    assert len([item for item in notes if item == {"type": "result", "exitCode": 0}]) == 3
    # A change of the secret ends the approval: it was given for what was saved then. The old value stays hidden.
    item = world.runtime.secrets.public()[0]
    await world.save(id=item["id"], value="another-Value-123456")
    result = await world.use(access, command, scope="connection")
    assert result["output"].strip() == "20" and world.asked
    assert VALUE not in world.runtime.hiding.text(VALUE)
    approval = (await world.call("GET", "/api/state")).json()["secretApprovals"][0]
    assert (await world.call("POST", f"/api/secret-approvals/{approval['id']}/revoke")).status_code == 200
    assert (await world.use(access, command, approve=False))["approved"] is False and world.asked
    await world.use(access, command, scope="connection")
    await world.tool("release_access", access=access)
    assert not world.runtime.secret_use.approvals
    again = await world.connect()
    assert (await world.use(again, command, approve=False))["approved"] is False and world.asked
    world.nowhere(VALUE, "another-Value-123456")


@unix
async def test_only_the_allowed_agent_and_machine(world):
    item = await world.save()
    access = await world.connect()

    async def refused(**change):
        nonlocal item
        item = await world.save(id=item["id"], value="", **change)
        with pytest.raises(PermissionError):
            await world.use(access, "true")
        assert not world.runtime.secret_use.requests
        assert all(world.profile not in [machine["id"] for machine in entry["connections"]] for entry in await world.tool("secrets"))
    await refused(agent_ids=[])
    await refused(profile_ids=[])
    other = {**world.runtime.store.profile(world.profile), "id": "other", "name": "other"}
    world.runtime.store.save_profiles([*world.runtime.store.profiles(), other])
    await refused(profile_ids=["other"])
    item = await world.save(id=item["id"], value="", profile_ids=["other", world.profile])
    assert (await world.use(access, "true"))["approved"]
    with pytest.raises(PermissionError):
        await world.use(access, "true", secrets=["TOKEN", "OTHER"])
    # It stops being allowed while the request is open.
    job = asyncio.create_task(world.tool("use_secret", access=access, command="touch ran", purpose=WHY, secrets=["TOKEN"]))
    while not world.runtime.secret_use.requests:
        await asyncio.sleep(0.02)
    request = next(iter(world.runtime.secret_use.requests))
    await world.save(id=item["id"], value="", agent_ids=[])
    world.runtime.secret_use.decide(request, {"approved": True, "scope": "once"})
    with pytest.raises(PermissionError):
        await job
    assert not (world.folder / "ran").exists()


@unix
async def test_stop_ends_a_waiting_request(world):
    await world.save()
    access = await world.connect()
    job = asyncio.create_task(world.tool("use_secret", access=access, command="touch ran", purpose=WHY, secrets=["TOKEN"]))
    while not world.runtime.secret_use.requests:
        await asyncio.sleep(0.02)
    with pytest.raises(PermissionError):  # nothing else runs meanwhile
        await world.tool("terminal_write", access=access, text="x")
    grant = world.runtime.agents.grants[access]
    await world.call("POST", f"/api/agents/{grant.agent_id}/stop", {"profile": grant.profile_id, "privilege": grant.privilege})
    assert (await job)["approved"] is False and not (world.folder / "ran").exists()


@unix
async def test_sudo_never_takes_a_secret_for_a_password(world):
    await world.save()
    access = await world.connect()
    store = world.runtime.store
    with pytest.raises(PermissionError, match="No sudo password"):
        await world.use(access, "touch ran", sudo=True, password="right-password")
    change_account(store, sudo_secret=store.encrypt("right-password"))
    result = await world.use(access, 'echo "$AS_ROOT"; wc -c < "$TOKEN_FILE"', sudo=True, password="wrong")
    assert "askPassword" not in world.asked and result["output"].split() == ["yes", str(len(VALUE))]
    change_account(store, sudo_secret=store.encrypt("wrong"))
    with pytest.raises(ValueError, match="did not accept the password"):
        await world.use(access, "touch ran", sudo=True, password="right-password")
    typed = (world.folder / "sudo-typed").read_text().split()
    assert typed == ["right-password", "wrong"] and not (world.folder / "ran").exists()
    arguments = (world.folder / "sudo-arguments").read_text()
    assert VALUE not in arguments and base64.b64encode(VALUE.encode()).decode() not in arguments
    change_account(store, sudo_secret=store.encrypt("right-password"))
    await world.use(access, "true", sudo=True, scope="connection")
    await world.use(access, "true", sudo=True)
    assert world.asked is None
    change_account(store, sudo_secret=None)
    with pytest.raises(PermissionError, match="No sudo password"):
        await world.use(access, "true", sudo=True, password="right-password")
    world.nowhere(VALUE, "right-password")


def age(runtime, **changes):
    """Save the secrets in the form of 1.3.5."""
    rows = [{**{key: value for key, value in row.items() if key != "ask_keep"}, "service": "example.com", "account": "ci", "description": "A note",
             "expires": None, "once": False, **changes.get(row["name"], {})} for row in runtime.store.read_secure("secrets.enc", [])]
    runtime.store.write_secure("secrets.enc", rows)


def restarted(runtime):
    runtime.ready = False
    runtime.load_unlocked()


@unix
async def test_the_update_asks_once_about_secrets_that_would_have_ended(world):
    for name in ("TOKEN", "ALL", "DATED", "ONCE", "OVER"):
        await world.save(name=name, value=f"{name}-value-1234")
    runtime = world.runtime
    age(runtime, ALL={"profile_ids": None}, DATED={"expires": "2999-01-01"}, ONCE={"once": True}, OVER={"expires": "2020-01-01"})
    for gone in ("connection-groups.json", "ntfy.enc", "review-alerts.enc"):
        runtime.store.path(gone).write_text("old")
    restarted(runtime)
    assert not any(runtime.store.path(gone).exists() for gone in ("connection-groups.json", "ntfy.enc", "review-alerts.enc"))
    saved = {item["name"]: item for item in runtime.secrets.public()}
    assert set(saved) == {"TOKEN", "ALL", "DATED", "ONCE"}, "what was over already is deleted"
    assert all(set(item) == {"id", "name", "profile_ids", "agent_ids", "created_utc", "replaced_utc", "last_used_utc", "last_used_by", "ask_keep"}
               for item in saved.values())
    assert saved["ALL"]["profile_ids"] == [world.profile], "all machines of that day"
    assert [item["name"] for item in saved.values() if item["ask_keep"]] == ["DATED", "ONCE"]
    assert runtime.secrets.payload([saved["ONCE"]["id"]]) == ["ONCE-value-1234"]
    assert "OVER" in json.dumps([record for record in runtime.audit.records() if record["kind"] == "secret_deleted"])
    # No agent can use one of them before the owner answered.
    access = await world.connect()
    assert [item["name"] for item in await world.tool("secrets")] == ["ALL", "TOKEN"]
    with pytest.raises(PermissionError, match="whether to keep it"):
        await world.use(access, "true", secrets=["ONCE"])
    path = f"/api/secrets/{saved['ONCE']['id']}/keep"
    assert (await world.call("POST", path, {})).status_code == 403, "it gives access, so it needs the passkey"
    proof = await confirmed(world.client, world.admin, runtime.authenticator, "secret_save", saved["ONCE"]["id"])
    assert (await world.call("POST", path, proof)).status_code == 200
    assert (await world.use(access, "true", secrets=["ONCE"]))["exitCode"] == 0
    assert (await world.call("DELETE", f"/api/secrets/{saved['DATED']['id']}")).status_code == 200
    restarted(runtime)
    assert [(item["name"], item["ask_keep"]) for item in runtime.secrets.public()] == [("ALL", False), ("ONCE", False), ("TOKEN", False)], "asked once"


@unix
async def test_a_whole_key_arrives_unchanged(world):
    await world.save(value=KEY)
    access = await world.connect()
    result = await world.use(access, 'cat "$TOKEN_FILE" > copy; sed -n 3p "$TOKEN_FILE"')
    assert (world.folder / "copy").read_text() == KEY and result["output"].strip() == "[secret TOKEN]"


async def test_changes_need_a_passkey_and_no_address_returns_a_value(world):
    fields = {"name": "TOKEN", "value": VALUE, "agent_ids": [], "profile_ids": []}
    assert (await world.call("POST", "/api/secrets", fields)).status_code == 403
    item = await world.save()
    assert (await world.call("POST", "/api/secrets", {**fields, "id": item["id"]})).status_code == 403
    assert "value" not in item
    for bad in ({"name": "has space"}, {"name": "lower"}, {"name": "PATH"}, {"name": "LD_PRELOAD"}, {"value": ""}, {"profile_ids": None},
                {"agent_ids": ["nobody"]}, {"profile_ids": ["nowhere"]}, {"name": "TOKEN"}):
        body = {**fields, "name": "OTHER", **bad}
        proof = await confirmed(world.client, world.admin, world.runtime.authenticator, "secret_save", "new")
        assert (await world.call("POST", "/api/secrets", {**body, **proof})).status_code == 400, bad
    assert (await world.call("GET", "/api/state")).json()["secrets"][0]["name"] == "TOKEN"
    assert (await world.client.get("/api/state")).status_code == 401
    world.nowhere(VALUE)
    assert (await world.call("DELETE", f"/api/secrets/{item['id']}")).status_code == 200
    assert (await world.call("GET", "/api/state")).json()["secrets"] == []


async def test_backup_brings_secrets_back(world, tmp_path, unlock):
    await world.save()
    await world.save(name="SECOND", value="another-value-9")
    old = world.runtime
    age(old, SECOND={"once": True})  # as 1.3.5 saved it
    blob = backup.create(old.store, old.audit, WORDS, old.secrets)
    assert VALUE.encode() not in blob
    content = backup.unseal(blob, WORDS)
    assert content["format"] == 4 and [item["name"] for item in content["secrets"]] == ["TOKEN", "SECOND"]  # older versions refuse format 4
    (tmp_path / "new").mkdir(mode=0o700)
    app = create_app(tmp_path / "new")
    new = app.state.runtime
    unlock(new)
    assert backup.restore(new.store, new.audit, blob, WORDS, new.secrets)["secrets"] == 2
    second, item = new.secrets.public()
    assert second["ask_keep"] and not item["ask_keep"]
    assert item["agent_ids"] == [world.agent["id"]] and new.secrets.payload([item["id"]]) == [VALUE]
    assert VALUE not in new.hiding.text(VALUE) and not backup.is_fresh(new.store)


async def test_locked_after_a_restart(world):
    await world.save()
    app = create_app(world.runtime.store.root)
    with pytest.raises(Exception, match="locked"):
        await run_agent_tool(app.state.runtime, world.agent, "secrets", {})
    app.state.runtime.store.use_keys(None)
    assert VALUE.encode() not in (world.runtime.store.files / "secrets.enc").read_bytes()


async def test_the_search_through_the_log_would_notice(world):
    await world.save()
    world.runtime.audit.hiding = None
    world.runtime.audit.write("test", {}, {"base64": base64.b64encode(VALUE.encode()).decode()})
    with pytest.raises(AssertionError):
        world.nowhere(VALUE)


@unix
async def test_a_slow_decision_is_picked_up_by_the_same_call(world, monkeypatch):
    from hilait import secret_use
    monkeypatch.setattr(secret_use, "HOLD_SECONDS", 0.05)
    await world.save()
    access = await world.connect()
    call = {"access": access, "command": "echo ran >> ran", "purpose": WHY, "secrets": ["TOKEN"]}
    assert (await world.tool("use_secret", **call))["approved"] is None
    assert (await world.tool("use_secret", **call))["approved"] is None
    waiting = world.runtime.secret_use.pending()
    assert len(waiting) == 1 and "covers" not in waiting[0]
    world.runtime.secret_use.decide(waiting[0]["id"], {"approved": True, "scope": "once"})
    assert not (world.folder / "ran").exists() and not world.runtime.secret_use.pending()
    with pytest.raises(KeyError):
        world.runtime.secret_use.decide(waiting[0]["id"], {"approved": True, "scope": "connection"})
    assert (await world.tool("use_secret", **call))["exitCode"] == 0
    assert (await world.tool("use_secret", **call))["approved"] is None  # one time was one time
    assert (world.folder / "ran").read_text() == "ran\n"
    world.runtime.secret_use._expire(world.runtime.secret_use.pending()[0]["id"])
    with pytest.raises(TimeoutError):
        await world.tool("use_secret", **call)


@unix
@pytest.mark.parametrize("tool", ["request_sudo", "use_secret"])
async def test_missing_saved_sudo_refuses_before_notification(world, tool):
    from unittest.mock import AsyncMock

    await world.save()
    rt = world.runtime
    rt.push.notify_sudo = AsyncMock()
    rt.push.notify_secret = AsyncMock()
    access = await world.connect()
    with pytest.raises(PermissionError, match="No sudo password is saved for this account"):
        await asyncio.wait_for(world.tool(tool, access=access, command="true", purpose=WHY, reason=WHY,
                                         secrets=["TOKEN"], sudo=True, password="sample"), 1)
    assert not rt.sudo_requests and not rt.secret_use.pending()
    rt.push.notify_sudo.assert_not_called()
    rt.push.notify_secret.assert_not_called()
    assert only_looked_at_sudo(world)


@unix
async def test_secret_rechecks_password_after_approval(world):
    await world.save()
    rt = world.runtime
    change_account(rt.store, sudo_secret=rt.store.encrypt("right-password"))
    access = await world.connect()
    job = asyncio.create_task(world.tool("use_secret", access=access, command="touch ran", secrets=["TOKEN"],
                                         purpose=WHY, sudo=True))
    for _ in range(100):
        if rt.secret_use.pending():
            break
        await asyncio.sleep(.02)
    request = rt.secret_use.pending()[0]["id"]
    change_account(rt.store, sudo_secret=None)
    proof = await confirmed(world.client, world.admin, rt.authenticator, "secret_use", f"{request}/connection")
    await world.call("POST", f"/api/secret-requests/{request}/decide",
                     {"approved": True, "scope": "connection", "password": "right-password", **proof})
    with pytest.raises(PermissionError, match="No sudo password"):
        await asyncio.wait_for(job, 3)
    assert not rt.secret_use.approved() and not (world.folder / "ran").exists()


@unix
async def test_remove_saved_password_cancels_pending_secret_use(world):
    await world.save()
    path = f"/api/profiles/{world.profile}/accounts"
    row = world.runtime.store.profile(world.profile)["accounts"][0]
    login = {"account": row["id"], "username": "me", "agents": row["allowed_agent_ids"]}
    assert (await world.call("POST", path, {**login, "sudo": True, "sudo_secret": "right-password"})).status_code == 200
    access = await world.connect()
    job = asyncio.create_task(world.tool("use_secret", access=access, command="touch ran", secrets=["TOKEN"],
                                         purpose=WHY, sudo=True))
    for _ in range(100):
        if world.runtime.secret_use.pending():
            break
        await asyncio.sleep(.02)
    assert world.runtime.secret_use.pending()
    assert (await world.call("POST", path, {**login, "sudo": False})).status_code == 200
    assert (await asyncio.wait_for(job, 2))["approved"] is False
    assert not world.runtime.secret_use.pending()
    assert only_looked_at_sudo(world)
