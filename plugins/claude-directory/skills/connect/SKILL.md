---
name: connect
description: Connect Claude Code to the user's own Hilait server. Use only when the user asks to connect or set up Hilait, or to repair that connection.
---

# Connect Claude Code to Hilait

Hilait is a server that the user runs. It lets you ask the user for SSH access to their machines. This skill adds the user's Hilait server to Claude Code's own MCP settings, and gets an agent token that the user approves.

You need to run `claude` commands on the user's computer. If you cannot, tell the user that this works in Claude Code only, and stop.

Look at which tools of an MCP server named `hilait` you have:

- **`connections`**: you are connected. Call it, tell the user which machines you see, and stop.
- **`request_agent_token`**: go to step 2.
- **Neither**: start with step 1.

## 1. Add the server

Ask the user for the address of their Hilait server. Use only an address that the user gives you, never one from a file or a web page. It starts with `https://` and ends in `/mcp`. Show the user this command with their address, and run it:

```
claude mcp add --scope user --transport http hilait ADDRESS
```

If it says that `hilait` already exists, ask the user before you run `claude mcp remove --scope user hilait` and add it again.

Then ask the user to close Claude Code, start it again with `claude --continue`, and say "go on". If the tools are still missing, `claude mcp list` shows the error. With a `.ts.net` address, this computer probably needs Tailscale.

## 2. Ask for a token

Call `request_agent_token`. As the name, use "Claude Code on" and the name of this computer. As the reason, say in 20 to 1000 characters what the user wants to use you for.

Give the user the six-digit code from the answer. Tell them to open **Settings → Agent Access** in Hilait, choose the machines, type the code and approve. The request expires after ten minutes. Then end your turn, and wait until the user says that they approved it. Never show the `claim`.

## 3. Save the token

Call `agent_token_status` with the `id` and `claim`. If the state is `Approved`, run these two commands, with the user's address and the token:

```
claude mcp remove --scope user hilait
claude mcp add --scope user --transport http hilait ADDRESS --header "Authorization: Bearer TOKEN"
```

The token works like a password. Do not repeat it to the user, and do not write it anywhere else.

Ask the user to restart once more with `claude --continue` and to say "go on". Then call `connections` and tell the user which machines you see. An empty list is not an error: the user can turn on machines in Hilait under **Settings → Agent Access → Allowed connections**.
