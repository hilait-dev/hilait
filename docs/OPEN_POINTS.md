# Open points

What is unfinished or waits for a decision, as of 30 December 2026 and Hilait 1.1.0. Delete a point when it is done. How Hilait works is in [CODEBASE.md](CODEBASE.md).

This file is public. Problems with the security of Hilait that are not fixed do not belong here.

## Waiting for the owner's decision

### Plugin directories

The plugins work from this repository. Neither is in a public directory yet.

- **Anthropic (Claude Code):** `plugins/claude-directory` is the version for it. The submission form was started and not finished.
- **OpenAI (Codex):** the package is `plugins/codex`, zipped. The submission stopped at the identity check, which the owner has to do.
- **Both** may ask for a Hilait server that a reviewer can use. There is none yet. It must be a throwaway one, with a throwaway machine.
- Until a plugin is listed, the documentation must not say that it is.

## Unfinished tests

- **The whole way on separate, fresh machines:** install Hilait on one, then connect Claude Code and Codex to it from two others. Not done.
- **Plugins:** the Claude Code plugin was tried by a person with a real, signed-in Claude Code on Windows. On Linux, both plugins were tested with the real programs and a scripted model. Not tested as far as the notes show: macOS, and Codex with a real model.
- **Secrets:** tested on Linux with a real SSH server and real sudo. Not tested: macOS machines, and approving on a real phone.
- **Tailscale:** there is no recorded test of the installer with a real account.

## A test that fails now and then

`tests/test_secrets.py::test_sudo_never_takes_a_secret_for_a_password` failed in CI on Ubuntu with Python 3.12 three times, always with "SSH session not active" after "Connection reset by peer". It passed for the 1.1.0 release, and 12 times out of 12 alone on another machine.

The connection ends just before the last command of the test. The log also has a warning from the SSH server that only the tests use (`Queue.join` was never awaited), so that server may be the cause. **This is not proven.** Find out whether Hilait or the test server closes the connection before changing the test.

Six full test runs at the same time on one machine also gave one to three failures in five of them. Which tests failed was not recorded, and the load may be the reason.

## Ideas for later, not decided

- Secrets for jobs that run without the owner: approvals for a period or until revoked.
- Hilait sends a web request itself and adds the token, so that the value never reaches a machine. The service then becomes a rule: only that address.
- Typing a secret into the owner's own terminal at a hidden prompt, as with the sudo password. Secrets on Windows machines.
- Pointing out when two secrets have the same service and account. It was in the design, and is not built.
- Groups of connections decide which machines an agent sees. Today a group changes nothing for agents, and this needs a passkey check.
- OAuth, so that apps which cannot send a fixed token can connect to Hilait.

## Documentation

- `CREDENTIAL_SECURITY.md` says that it describes Hilait 1.0. It has the secrets of 1.1.0, but the whole text was not checked again for 1.1.0.
