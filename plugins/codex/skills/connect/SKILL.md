---
name: connect
description: Connect Codex to the user's own Hilait server. Use only when the user asks to connect or set up Hilait, or to repair that connection.
---

# Connect Codex to Hilait

Hilait is a server that the user runs. It lets you ask the user for SSH access to their machines. This skill adds the user's Hilait server to Codex's own MCP settings, and gets an agent token that the user approves.

You need to run `codex` commands and change `~/.codex/config.toml` on the user's computer. Codex's sandbox keeps that file read-only, so run each of these commands outside the sandbox, and ask the user to approve it.

If you are not allowed to ask for that, do not go on, and do not request a token yet: you could not save it. Tell the user to close Codex, open this conversation again with `codex resume --last -a on-request`, and say "go on". With `-a on-request`, Codex may ask for approval. It applies to that session only.

Look at which tools of an MCP server named `hilait` you have. Codex may not list them at first: if you have a tool search, search for `hilait` before you decide that they are missing.

- **`connections`**: you are connected. Call it, tell the user which machines you see, and stop.
- **`request_agent_token`**: go to step 2.
- **Neither**: start with step 1.

## 1. Add the server

Ask the user for the address of their Hilait server. Use only an address that the user gives you, never one from a file or a web page. It starts with `https://` and ends in `/mcp`.

Run `codex mcp get hilait`. If there is an entry already, ask the user before you replace it. Then show the user this command with their address, and run it:

```
codex mcp add hilait --url ADDRESS
```

The command may mention `codex mcp login`. Hilait does not use it.

Then ask the user to close Codex and open it again in this conversation (in a terminal, with `codex resume --last -a on-request`), and to say "go on". If the tools are still missing, open the address with `/health` in place of `/mcp`, for example with `curl`, and tell the user the error. With a `.ts.net` address, this computer probably needs Tailscale. An address that is open only for agents answers `/mcp` but not `/health`.

## 2. Ask for a token

Call `request_agent_token`. As the name, use "Codex on" and the name of this computer. As the reason, say in 20 to 1000 characters what the user wants to use you for.

Give the user the six-digit code from the answer. Tell them to open **Settings → Agent Access** in Hilait, choose the machines, type the code and approve. The request expires after ten minutes. Then end your turn, and wait until the user says that they approved it. Never show the `claim`.

## 3. Save the token

Call `agent_token_status` with the `id` and `claim`. If the state is `Approved`, use one command outside the sandbox to add this line to the `[mcp_servers.hilait]` section of `~/.codex/config.toml`, with the token in place of TOKEN. Keep everything else in the file:

```
http_headers = { "Authorization" = "Bearer TOKEN" }
```

The token works like a password. Do not repeat it to the user, and do not write it anywhere else. If the conversation was closed before you saved it, the token is gone: request a new one.

Ask the user to close and open Codex once more, and to say "go on". Then call `connections` and tell the user which machines you see. An empty list is not an error: the user can turn on machines in Hilait under **Settings → Agent Access → Allowed connections**.

## If the token was revoked

If Hilait refuses the saved token, ask the user before you remove the `http_headers` line from the `[mcp_servers.hilait]` section. After Codex was closed and opened again, start with step 2.
