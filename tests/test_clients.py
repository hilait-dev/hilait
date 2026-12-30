"""The setups for each agent parse as the format each client reads."""

import json
import re
import shlex
import tomllib

from hilait.clients import client_setups, setup_messages

URL, TOKEN = "https://hilait.example.com/mcp", "ab" * 32
BEARER = f"Bearer {TOKEN}"
CLIENTS = {client["id"]: client for client in client_setups(URL, TOKEN)}


def test_every_setup_carries_the_address_and_token():
    assert len(CLIENTS) == len(client_setups(URL, TOKEN))
    for client in CLIENTS.values():
        assert client["name"] and client["reload"]
        assert client["text"].count(URL) == 1 and client["text"].count(BEARER) == 1


def test_commands():
    # Only double quotes, on one line, so PowerShell, cmd and POSIX shells read them the same way.
    for client in CLIENTS.values():
        if "file" not in client and client["id"] != "other":
            assert not set(client["text"]) & set("'\\\n$`")
    for client, program in (("claude-code", "claude"), ("gemini", "gemini")):
        assert shlex.split(CLIENTS[client]["text"]) == [
            program, "mcp", "add", "--scope", "user", "--transport", "http", "hilait", URL,
            "--header", f"Authorization: {BEARER}"]
    # OpenClaw takes headers as key=value.
    assert shlex.split(CLIENTS["openclaw"]["text"]) == [
        "openclaw", "mcp", "add", "hilait", "--url", URL, "--transport", "streamable-http",
        "--header", f"Authorization={BEARER}"]


def test_configuration_files():
    headers = {"Authorization": BEARER}
    assert tomllib.loads(CLIENTS["codex"]["text"]) == {"mcp_servers": {"hilait": {"url": URL, "http_headers": headers}}}

    def server(client):
        return json.loads(CLIENTS[client]["text"])["mcpServers"]["hilait"]
    assert server("antigravity") == {"serverUrl": URL, "headers": headers}
    assert server("cursor") == {"url": URL, "headers": headers}
    assert server("copilot") == {"type": "http", "url": URL, "headers": headers, "tools": ["*"]}
    assert server("other") == {"type": "http", "url": URL, "headers": headers}
    assert CLIENTS["hermes"]["text"].splitlines() == [
        "mcp_servers:", "  hilait:", f'    url: "{URL}"', "    headers:", f'      Authorization: "{BEARER}"']


async def test_the_owner_sees_when_an_agent_makes_contact(tmp_path, unlock):
    import httpx
    from hilait.server import create_app
    app = create_app(tmp_path)
    runtime = app.state.runtime
    admin = {"Authorization": "Bearer " + unlock(runtime)}
    sent = []
    runtime.agents._notify = sent.append
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        created = (await client.post("/api/agents", json={"name": "Codex"}, headers=admin)).json()
        token = created["token"]

        async def seen():
            return (await client.get("/api/state", headers=admin)).json()["agents"][0]["lastSeenUtc"]
        assert await seen() is None
        assert (await client.post("/agent/connections", json={}, headers={"Authorization": "Bearer " + "0" * 64})).status_code == 403
        assert await seen() is None and not sent
        for _ in range(3):
            assert (await client.post("/agent/connections", json={}, headers={"Authorization": f"Bearer {token}"})).status_code == 200
        assert await seen() == sent[0]["utc"] and [item["type"] for item in sent] == ["agent_seen"]


def test_setups_without_a_token_only_leave_the_header_out():
    for client in client_setups(URL, None):
        assert URL in client["text"] and not re.search(r"Bearer|None|eaders", client["text"])
    plain = {client["id"]: client["text"] for client in client_setups(URL, None)}
    assert tomllib.loads(plain["codex"]) == {"mcp_servers": {"hilait": {"url": URL}}}
    assert json.loads(plain["antigravity"]) == {"mcpServers": {"hilait": {"serverUrl": URL}}}
    assert plain["claude-code"] == f"claude mcp add --scope user --transport http hilait {URL}"
    assert plain["hermes"].splitlines()[-1] == f'    url: "{URL}"'


def test_every_message_is_about_its_own_client_only():
    messages = {item["id"]: item for item in setup_messages(URL)}
    assert set(messages) == set(CLIENTS) - {"other"} | {"any"}
    programs = {"claude-code": "claude", "codex": ".codex", "antigravity": ".gemini/config", "cursor": ".cursor",
                "openclaw": "openclaw", "hermes": ".hermes", "gemini": "gemini mcp", "copilot": ".copilot"}
    for identity, item in messages.items():
        assert URL in item["text"] and "request_agent_token" in item["text"] and "agent_token_status" in item["text"]
        assert {name for name, program in programs.items() if program in item["text"].lower()} == {identity} - {"any"}
        assert all(url_part == URL for url_part in re.findall(r"https?://\S+?(?=[\s\"]|$)", item["text"]))


async def test_the_page_gets_the_messages(tmp_path, unlock):
    import httpx
    from hilait.server import create_app
    app = create_app(tmp_path)
    admin = {"Authorization": "Bearer " + unlock(app.state.runtime)}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.get("/api/agent-setup-messages")).status_code in {401, 403}
        answer = (await client.get("/api/agent-setup-messages", headers=admin)).json()
    found = answer["messages"]
    # The page replaces the address with another one, so it must be in every message.
    assert answer["url"] == "http://testserver/mcp" and all(answer["url"] in item["text"] for item in found)
    assert found[0]["id"] == "any" and "http://testserver/mcp" in found[0]["text"]


def test_a_command_that_refuses_an_old_entry_says_how_to_remove_it():
    messages = {item["id"]: item["text"] for item in setup_messages(URL)}
    for client in ("claude-code", "openclaw"):
        assert CLIENTS[client]["replace"] in messages[client]
    assert all(CLIENTS[client]["reload"] in messages[client] for client in messages if client != "any")
