# Hilait

[Hilait](https://hilait.org) stands between AI agents and your machines. Claude Code asks you for SSH access to a machine and says why. You approve or reject the request, watch the session live, and can stop it at any time. Claude never sees a password, a key or an address of your machines.

You need your own Hilait server, version 1.0.27 or later. Hilait is free and open source, and you run it yourself. This plugin works in Claude Code only.

## What this plugin does

The plugin contains one skill, `/hilait:connect`, and nothing else: no server, no hooks and no programs. When you use the skill, Claude:

1. asks you for the address of your own Hilait server,
2. adds that server to Claude Code's MCP settings with `claude mcp add`, which you see and can refuse,
3. asks your server for an agent token and gives you a six-digit code, with which you approve it in Hilait,
4. saves the token in the same entry of Claude Code's MCP settings.

From then on, Claude Code connects to your server, and to no server of ours. The server's tools let Claude run commands and work with files on a machine, but only after you approved a session on that machine in Hilait.

## Use it

Start Claude Code and type:

```
/hilait:connect
```

You restart Claude Code twice on the way, with `claude --continue`. Afterwards, ask for example:

- "Find out why the disk of web-01 is full. Don't delete anything."
- "Check on db-primary whether last night's backup finished, and show me the end of its log."
- "Compare the nginx configuration of web-01 and web-02, and tell me what is different."

## What it stores

The address and the token are in Claude Code's settings file on your computer (`~/.claude.json`). Claude sees the token while it saves it, so it is also in the log of that conversation on your computer. The publisher of Hilait receives none of this. See the [privacy policy](https://hilait.org/docs/privacy/).

## Problems and removal

`claude mcp list` shows whether Claude Code reaches your server. More help is in the [documentation](https://hilait.org/docs/), and you can [report a problem](https://github.com/hilait-dev/hilait/issues).

Uninstalling the plugin does not remove the server entry. To remove it, run `claude mcp remove --scope user hilait`, and delete the agent in Hilait under **Settings → Agent Access**.
