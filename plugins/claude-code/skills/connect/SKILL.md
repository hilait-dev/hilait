---
name: connect
description: Connect Claude Code to the user's Hilait server and get an agent token. Use when the user asks to connect or set up Hilait, when only Hilait's request_agent_token tool is offered, or when Hilait refuses the saved token.
---

# Connect to Hilait

Hilait lets you ask the user for SSH access to their machines. You need an agent token first, and only the user can approve it. The Hilait address in this plugin is: ${user_config.address}

Look at which tools of this plugin's `hilait` server you have:

- **`connections`**: you are already connected. Call it, tell the user which machines you see, and stop.
- **`request_agent_token`**: continue with step 1.
- **Neither**: the server does not answer, or it refuses the saved token. Go to "If the tools are missing".

## 1. Ask for a token

Call `request_agent_token`. As the name, use "Claude Code on" and the name of this computer. As the reason, say in 20 to 1000 characters what the user wants to use you for.

Give the user the six-digit code from the answer, and tell them to open **Settings → Agent Access** in Hilait, choose the machines, type the code and approve. The request expires after ten minutes. Then end your turn, and wait until the user says that they approved it. Never show the `claim`.

## 2. Save the token

Call `agent_token_status` with the `id` and `claim`. If the state is `Approved`, save the token with this one command, and put the token in place of TOKEN:

```
echo '{"token":"TOKEN"}' | claude plugin configure hilait@hilait --values-stdin
```

Ignore the `setups` in the answer: they are for a Hilait entry without this plugin. The token works like a password. Do not repeat it to the user, and do not write it anywhere else.

## 3. Load it

Ask the user to type `/reload-plugins`. If the machine tools do not appear, ask them to restart Claude Code with `claude --continue`. Then call `connections` and tell the user which machines you see. An empty list is not an error: the user can turn on machines in Hilait under **Settings → Agent Access → Allowed connections**.

## If the tools are missing

1. If the address above is empty or wrong, ask the user for it. It ends in `/mcp`. Save it with `echo '{"address":"ADDRESS"}' | claude plugin configure hilait@hilait --values-stdin`, and ask the user to type `/reload-plugins`.
2. Open the address with `/health` in place of `/mcp`, for example with `curl`. If it does not answer, this computer cannot reach Hilait: with a `.ts.net` address, it probably needs Tailscale. Tell the user the error. An address that is open only for agents answers `/mcp` but not `/health`.
3. If Hilait answers, the saved token was probably revoked. Ask the user before you clear it with `echo '{"token":""}' | claude plugin configure hilait@hilait --values-stdin`. After `/reload-plugins`, start again with step 1.
