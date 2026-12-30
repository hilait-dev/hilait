# Hilait for Claude Code

[Hilait](https://hilait.org) stands between AI agents and your machines. With this plugin, Claude Code can ask you for SSH access to a machine. You read the purpose, approve or reject it, and watch the session live. Claude never sees a password, a key or an address.

You need your own Hilait server, version 1.0.27 or later, and Git, which Claude Code uses to download the plugin. This plugin talks only to the address that you enter.

## Install

```bash
claude plugin install hilait --marketplace hilait-dev/hilait --config address=https://hilait.example.com/mcp
```

Use your own address, ending in `/mcp`. If Hilait is private in your Tailscale network, this computer needs Tailscale too.

Then start Claude Code and type:

```
/hilait:connect
```

Claude gives you a six-digit code. In Hilait, open **Settings → Agent Access**, choose the machines, type the code and approve it with your passkey. Tell Claude that you approved it, and type `/reload-plugins` when it asks you to.

If you connected Claude Code to Hilait before, remove that entry: `claude mcp remove --scope user hilait`.

## Examples

- "Find out why the disk of web-01 is full. Don't delete anything."
- "Check on db-primary whether last night's backup finished, and show me the end of its log."
- "Compare the nginx configuration of web-01 and web-02, and tell me what is different."

Claude asks for access with a stated purpose. In Hilait you approve or reject it, and you can pause, take over or end the session at any time.

## If something does not work

Type `/hilait:connect` again: it checks whether the address answers and whether the token is still valid. `/mcp` shows whether Claude Code reaches Hilait. More help is in the [documentation](https://hilait.org/docs/), and you can [report a problem](https://github.com/hilait-dev/hilait/issues).

## What it connects to

The plugin connects only to the Hilait address that you enter. It has no hooks and no programs of its own. Commands that you approved run on your machines, through your Hilait server. Hilait records every session there.

## What it stores

The address is in Claude Code's settings. The token is in Claude Code's credential store. Claude sees the token while it saves it, so it is also in the log of that conversation on your computer. The token lets its holder ask for access; every session still needs your approval. Revoke it in Hilait at any time. See the [privacy policy](https://hilait.org/docs/privacy/).

## Remove

```bash
claude plugin uninstall hilait@hilait
```

Then delete the agent in Hilait under **Settings → Agent Access**.
