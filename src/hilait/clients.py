"""Setups that agents use to connect themselves to the hosted MCP endpoint.

Every command, file and reload step here was tried in the real program or taken from its own help. Do the same for a
change: tests/test_clients.py checks only the format.
"""

from __future__ import annotations

import json


def client_setups(url: str, token: str | None) -> list[dict]:
    """One entry per client, addressed to the agent. Without a token, the setups leave the header out.

    `text` is the setup: a command, or what belongs into `file`. `replace` removes an old entry first, where adding
    over it fails. `reload` is what the owner must do before the agent sees the tools. `check` connects and reports the
    result. The token is hexadecimal, so it needs no quoting in any of these formats.
    """
    bearer = f"Bearer {token}"

    def document(root: str, **server) -> str:
        return json.dumps({root: {"hilait": server}}, indent=2)

    headers = {"headers": {"Authorization": bearer}} if token else {}
    option = f' --header "Authorization: {bearer}"' if token else ""
    return [
        {"id": "claude-code", "name": "Claude Code",
         "replace": "claude mcp remove --scope user hilait",
         "text": f'claude mcp add --scope user --transport http hilait {url}{option}',
         "check": "claude mcp list",
         "reload": "close Claude Code and start it again with: claude --continue"},
        {"id": "codex", "name": "Codex", "file": "~/.codex/config.toml",
         "text": f'[mcp_servers.hilait]\nurl = "{url}"'
                 + (f'\nhttp_headers = {{ "Authorization" = "{bearer}" }}' if token else ""),
         "reload": "close Codex and open it again (in a terminal, with: codex resume --last)"},
        {"id": "antigravity", "name": "Antigravity", "file": "~/.gemini/config/mcp_config.json",
         "text": document("mcpServers", serverUrl=url, **headers),
         "reload": "close Antigravity, open it again, and come back to this conversation"},
        {"id": "cursor", "name": "Cursor", "file": "~/.cursor/mcp.json",
         "text": document("mcpServers", url=url, **headers),
         "check": "cursor-agent mcp list-tools hilait",
         "reload": "turn on hilait in Cursor's settings for MCP servers (in a terminal, run: cursor-agent mcp enable "
                   "hilait), and restart Cursor if I still do not see it"},
        {"id": "openclaw", "name": "OpenClaw",
         "replace": "openclaw mcp unset hilait",
         "text": f'openclaw mcp add hilait --url {url} --transport streamable-http'
                 + (f' --header "Authorization={bearer}"' if token else ""),
         "check": "openclaw mcp probe hilait",
         "reload": "restart the gateway with: openclaw gateway restart"},
        {"id": "hermes", "name": "Hermes", "file": "~/.hermes/config.yaml",
         "text": f'mcp_servers:\n  hilait:\n    url: "{url}"'
                 + (f'\n    headers:\n      Authorization: "{bearer}"' if token else ""),
         "check": "hermes mcp test hilait",
         "reload": "type /reload-mcp"},
        {"id": "gemini", "name": "Gemini CLI",
         "text": f'gemini mcp add --scope user --transport http hilait {url}{option}',
         "check": "gemini mcp list",
         "reload": "type /mcp reload (Gemini CLI uses MCP servers only in folders that you trust)"},
        {"id": "copilot", "name": "VS Code & Copilot", "file": "~/.copilot/mcp-config.json",
         "text": document("mcpServers", type="http", url=url, **headers, tools=["*"]),
         "reload": "in VS Code, run “MCP: List Servers” from the Command Palette and start hilait; in a terminal, close "
                   "Copilot and start it again with: copilot --continue"},
        {"id": "other", "name": "Other",
         "text": document("mcpServers", type="http", url=url, **headers),
         "reload": "restart you"},
    ]


def setup_messages(url: str) -> list[dict]:
    """What to send to an agent so that it connects itself and asks for its token.

    Every message names only the client it is for. The first one fits any agent. After the approval,
    `agent_token_status` tells the agent how its own client saves the token (`setups` in remote_mcp.py).
    """
    def message(first: str, reload: str) -> str:
        return f"""Please connect yourself to my Hilait server. It lets you ask me for access to my machines.

It is an MCP server (Streamable HTTP) at {url}

1. {first}
   Do not add a token yet. If you cannot change your own MCP servers, stop here and tell me.
2. You see the new tools only after a reload. Ask me to do this: {reload}. Then wait for me to say "go on".
3. Call request_agent_token with your name and the reason. Tell me the six-digit code you get, and wait until I say that I approved you.
4. Call agent_token_status and save your token as its answer says. Do not show me the token.
5. Ask me for the same reload as in step 2. When I say "go on", call connections and tell me which machines you see.

If you cannot reach the address, tell me what error you get."""

    messages = [{"id": "any", "name": "Any agent", "text": message(
        'Add it to your own MCP configuration with the name "hilait", in the way your program does that. If there is '
        'already an entry with that name, replace it.', "whatever your program needs to load a new MCP server")}]
    for client in client_setups(url, None):
        if client["id"] == "other":
            continue
        setup = "\n".join("   " + line for line in client["text"].splitlines())
        if "file" in client:
            first = (f"Add this to {client['file']}. Keep everything else in that file, and replace an old “hilait” "
                     f"entry if there is one:\n\n{setup}\n")
        else:
            again = f"\n   If it says that hilait already exists, run this first: {client['replace']}" if "replace" in client else ""
            first = f"Run this command:\n\n{setup}\n{again}"
        messages.append({"id": client["id"], "name": client["name"], "text": message(first, client["reload"])})
    return messages
