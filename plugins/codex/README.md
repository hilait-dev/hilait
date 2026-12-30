<p align="center"><img src="assets/logo.png" width="96" alt="Hilait logo"></p>

<h1 align="center">Hilait for Codex</h1>

<p align="center">Let Codex work on your servers, with you in control of every session.</p>

<p align="center"><a href="https://hilait.org">Website</a> · <a href="https://hilait.org/docs/codex-plugin/">Guide</a> · <a href="https://hilait.org/docs/privacy/">Privacy policy</a> · <a href="https://github.com/hilait-dev/hilait/issues">Support</a></p>

[Hilait](https://hilait.org) is an open-source workspace that you run yourself. It stands between AI agents and your machines. When Codex needs a machine, it asks for access and says why. You approve or reject the request, watch the terminal live, and can end the session at any time. Codex never gets the passwords, SSH keys or addresses of your machines.

## Requirements

- Your own Hilait server, version 1.0.27 or later
- Git, which Codex uses to download the plugin
- Codex on a computer that can reach that server. If Hilait is private in your Tailscale network, this computer needs Tailscale too.

## Install

```bash
codex plugin marketplace add hilait-dev/hilait
codex plugin add hilait@hilait
```

## Connect

1. Start Codex with `codex -a on-request`, so that it may ask you before it changes its own settings. Type `$hilait:connect`.
2. Give Codex the address of your Hilait server, such as `https://hilait.example.com/mcp`.
3. Close Codex and open the conversation again, in a terminal with `codex resume --last -a on-request`. Say "go on".
4. Codex gives you a six-digit code. In Hilait, open **Settings → Agent Access**, choose the machines, type the code and approve it with your passkey. Tell Codex that you approved it.
5. Close and open Codex once more, and say "go on". Codex lists the machines that it may ask for.

## Examples

- "Find out why the disk of web-01 is full. Don't delete anything."
- "Check on db-primary whether last night's backup finished, and show me the end of its log."
- "Compare the nginx configuration of web-01 and web-02, and tell me what is different."

## Security and privacy

| | |
| --- | --- |
| **What it contains** | One skill. No server, no hooks and no programs. |
| **What it changes** | The skill adds your Hilait server to `~/.codex/config.toml`, with the address and the agent token. |
| **What it connects to** | Only the address that you enter. |
| **What the token allows** | Asking for access. You approve each session in Hilait, unless you gave the agent a standing authorization. |
| **Where the token is** | In that settings file, and in Codex's history on your computer, because Codex sees the token while it saves it. You can revoke it in Hilait at any time. |
| **What the publisher receives** | Nothing. See the [privacy policy](https://hilait.org/docs/privacy/). |

## Update

```bash
codex plugin marketplace upgrade hilait
```

## Remove

```bash
codex plugin remove hilait@hilait
codex mcp remove hilait
```

The second command removes the address and the token. Then delete the agent in Hilait under **Settings → Agent Access**.

## Help

Type `$hilait:connect` again: Codex checks the connection and tells you what is wrong. The [guide](https://hilait.org/docs/codex-plugin/) lists common problems, and you can [report a problem](https://github.com/hilait-dev/hilait/issues).

Hilait is an independent project, under the [MIT License](https://github.com/hilait-dev/hilait/blob/main/LICENSE). It is not made or endorsed by OpenAI.
