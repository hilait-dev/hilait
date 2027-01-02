# Hilait 1.4.0, 2 January 2027

## What changed for the user

Hilait is one simple thing again: an agent asks to use a machine, you read what it wants, approve or deny, and you can watch and stop it.

- **Four places:** **Machines**, **Agents**, **Log** and **Settings**, on the left or, on a phone, at the bottom. The back button or gesture goes back one page.
- **Adding a machine or an account is one page.** Paste what you have, such as `deploy@web-01.example.com` or an `ssh` command. **Check and save** tries the login before anything is saved, and an error stands below its box. For a machine that is off, there is **Save without checking**.
- **An account is called by its username on the machine.** There are no account names, descriptions or default accounts any more. Agents see the usernames, never addresses or passwords. An agent that still uses an old name gets the same account as before. If that name can now mean two accounts, Hilait refuses and tells the agent how to ask for each.
- **Connecting an agent is one page,** and each agent has a page: what it may use without asking, with **Revoke**, what it may ask to use, and **Remove**.
- **Every approval asks for your passkey:** access, sudo, secrets and new agents. Denying, pausing, stopping, revoking and removing never do.
- **Every sudo command asks you.** Nothing approves one by itself any more.
- **Access is for this once, for one hour, or until you revoke it.** It starts with a request of the agent: it cannot be given in advance or made longer. Approvals from before the update stay until their end.
- **Watching an agent:** the page shows its whole purpose, the terminal, and in it the commands with sudo or a secret and the files that it used. **Pause** lets you type, **Continue** gives the terminal back. **Stop** ends its work at once, and it has to ask you again. Before, Revoke asked a second question, and the agent could come back without asking you.
- **Files are no longer a question.** Every approved agent has the file tools, because the terminal reaches the files of the account anyway. It can copy between two machines, or two accounts of one machine, only if you approved both. Nothing of the file stays on the Hilait server.
- **The log says how each session ended,** and an entry shows everything that happened, with every copy from its start to its end.
- **AI review:** nothing mentions it until a model is connected. Then it runs by itself and can stop an agent. The log and the settings say which sessions it could not review, or only their beginning.
- **Sudo passwords:** Hilait uses the login password, or another one that you enter. It does not try it while saving, so that no program on the machine can catch it. A wrong one shows only in the result of the first command that you approve.
- **Light or dark** follows your device.

### What happens to saved data at the update

| Saved in 1.3.5 or earlier | After the update |
| --- | --- |
| Machines, passwords, keys, fingerprints, agents, the log | Stay |
| Approvals for a time or until revoked | Stay until their end, now with the file tools |
| Account names and descriptions, the default account | Gone from every page. Old names are kept only to answer agents that still use them |
| A key that was read from a path on the Hilait server | Read once and saved encrypted. If that fails, the machine says “Not checked yet” |
| “All agents, including future agents”, and secrets for “All machines, including future ones” | The agents and machines of that day |
| ntfy settings | Deleted. Turn on notifications in Settings **before** the update, otherwise you get none |
| Service, account and description of a secret | Deleted |
| A secret whose end date is over | Deleted |
| A secret with an end date, or for one use | No agent can use it until you press **Keep** or **Delete** |
| Groups, and your own order of machines | Deleted. Machines are sorted by name |
| Agent inactivity timeout | Always 10 minutes |
| AI review “On demand” | Off. Nothing is sent to the model until you press **Turn on**. The model, its key and the limits are kept |
| Automatic revoking by score | Where it was on, 3 of 10 is the least strict limit. Stricter limits stay, and those for accounts with “Require confirmation” count for every account. Where it was off, it stays off |
| Transfer folder | Its files stay, and Hilait says once where. Leave the folder itself, also when it is empty, until the update after this one |
| A folder that you chose for the log | Stays in use |
| Backups | Older ones can still be restored, and change in the same way |

Agents that work during the update are stopped. A page of Hilait that was open has to be loaded again.

Still approve access, sudo commands and commands with secrets only for agents that you trust: some problems are not repaired yet. What was found and what is still open is in the [security review](../../security/2027-01-02-version-1.4.0.md).

## Changed screens, labels and commands

| Where | Before | After |
| --- | --- | --- |
| Navigation | Icons for the log and the settings, a switch for light and dark, a line at the bottom with “Ready” and the version | “Machines”, “Agents”, “Log”, “Settings” |
| List of machines | “Connections”, groups, “Search connections”, “Double-click a machine to connect”, “Tap a machine to connect” | “Machines”, “Add a machine”, “Working now”, “Your machines”, “Find a machine” (with more than 10), “web-01.example.com · accounts deploy and admin”, “Claude Code and Codex may ask”, “3 agents may ask”, “No agent may use it” |
| No machines | “No machines saved.”, “Save a machine to start a terminal session.”, “Restore from a backup” | “Add your first machine”, “An agent can then ask to use it. Nothing happens on your machine before you approve.”, “Restore a backup” |
| Add a machine | “New connection”, “Add a connection”, with a name, port, platform, timeout, group, “Account name”, “Description”, “What agents see”, “SSH username”, “SSH password”, “Who can ask for access?”, “Save connection” | “Address”, “Username”, “Password” or “Key”, “Which agents may ask to use it?”, “Agents may ask to use sudo”, “Sudo password” with “Leave empty if it is the same password”, “Check and save”, “Checking…” |
| No agent chosen | “No agents are selected. You can allow them now or later.” | “No agent can use this machine until you choose one.”, “No agent is connected yet. You can choose one later.” |
| Private key | “Private key file”, “Private key path on Hilait server”, “Private-key passphrase”, “Leave blank if the private key has no passphrase.”, “Generate a key for this connection (recommended)” | “Private key”, “Paste the key, or choose its file”, “Choose file”, and only for a key that has one “Passphrase of the key” |
| Errors while adding | Messages that disappear, or none | “Enter the address.”, “Enter the username.”, “Enter the password.”, “Paste or choose the key.”, “Enter the passphrase of the key.”, “Enter the sudo password.”, “Hilait cannot read this address. Enter a name such as web-01.example.com, or an IP address.”, “web-01.example.com did not answer. Check the address and that the machine is on. Or save it now, and check it later.”, “This is not a private key that Hilait can read. Choose the file without .pub at the end.”, “This passphrase does not open the key.”, “deploy on web-01 is already in Hilait.” with “Open it”. Buttons “Save without checking”, “Check again” |
| The machine is already there | None | “web-01 is already in Hilait. This adds the account admin to it.” |
| After saving a machine | None | “web-01 is saved. Claude Code can ask to use it now.” |
| Page of a machine | “Edit connection”, “SSH accounts”, “Delete connection”, “Saved credentials and permissions for this machine will be removed.” | “Rename”, “Accounts”, “Add an account”, “Address”, “Change”, “Claude Code may use it without asking, until you revoke it”, “Remove web-01”, “Remove web-01? Its accounts and passwords are deleted from Hilait, and agents that use it are stopped. Nothing changes on web-01. The log stays.” |
| Account | “Add account”, “Make default”, “Delete account”, “This removes its login from Hilait and ends its authorizations.”, “Leave saved passwords blank to keep them. …” | “Add an account on web-01”, “Change deploy on web-01”, “Leave empty to keep the saved one”, “This stops agents that use deploy now, and they have to ask again.”, “Remove deploy”, “Remove deploy from web-01? Its password is deleted from Hilait, and agents that use it are stopped. Nothing changes on web-01.” |
| Approving access | “Can request sudo through Hilait”, “Hilait sudo requests unavailable”, “Includes file tools on this machine.”, “I confirm this account for this purpose.” | “Sudo: no”, “Sudo: only after you approve each command”, “Sudo: yes, without asking you. web-01 allows it without a password.”, “This account is root. It can change everything on web-01.”, “Sudo: Hilait has not checked this account yet”. Nothing about files |
| Approving sudo | “Approving also allows later sudo commands …”, with the setting “Sudo approval” | Every command asks. “Approve runs this command once.” |
| Approving a secret | Its service, account and description, “Hilait deletes DEPLOY_TOKEN after the command succeeds.” | Gone |
| Passkey | Settings → Passkeys, “Confirm approvals with a passkey”, “Ask for”: “Never”, “Accounts requiring confirmation and sudo”, “Every approval” | Gone. **Approve** always asks for the passkey: access, sudo, secrets and new agents. So do saving or keeping a secret, another address for a machine, and another username for an account. “Deny”, “Pause”, “Stop”, “Revoke” and “Remove” never ask |
| Agent that works | “Pause”, “Take over”, “Resume”, “Revoke”, “Disconnect” | “Codex is working on web-01”, “Codex is paused on web-01”, “It cannot do anything until you continue. You can type in the terminal.”, “Pause”, “Continue”, “Stop”, “Show all” |
| After the work | “Session closed”, “Session revoked” | “Codex is stopped”, “It has to ask you again before it can use web-01.”, “Codex is finished”, “Codex was stopped after 10 minutes without doing anything”, “Open the log” |
| In the terminal | Only the output | “Sudo, approved by you at 8:51 PM”, “DEPLOY_TOKEN, approved by you at 8:52 PM”, “DEPLOY_TOKEN with sudo, approved by you at …”, the command, “Running…”, “Finished without an error”, “Ended with error 1”, “Ended with an error”; “Listed”, “Looked at”, “Read”, “Wrote”, “Created”, “Created the link”, “Renamed … to …”, “Deleted”, “Changed the permissions of”, “Copied /srv/site.tar to backup-01” |
| Stopping without an answer | “Hilait did not answer, so Codex may still be working. Press Revoke again.”, “You can still press Pause, Take over, Revoke and Disconnect. …” | “Hilait did not answer, so Codex may still be working. Trying again…”, for Pause “… Press Pause again.”, “You can still press Pause and Stop. Do not wait for the connection.” |
| Agents | Settings → “Agent Access” and “Authorizations” | “Agents”, “Connect your first agent”, “It can then ask you to use your machines. It cannot do anything before you approve.”, “May ask to use web-01 and backup-01”, “May not ask for any machine”, “Without asking: the account admin on backup-01, until you revoke it”, “Last here 2 minutes ago” |
| One agent | “Allowed connections”, “Save permissions”, “Revoke authorization”, “Revoke token”, “Delete agent access” | “May use without asking”, “Until you revoke it”, “Revoke”, “May ask to use”, “Save”, “Saved.”, “Remove Codex”, “Remove Codex? It is stopped everywhere and cannot connect again without a new code. The log stays.”; for agents that were revoked before the update “Revoked. It cannot connect again without a new code.” |
| Connect an agent | “Send this message to your agent. It connects itself and tells you a six-digit code. Its request appears here, and you type the code to approve it.” | “1. Which agent?”, “2. Send it this message”, “Copy message”, “My agent cannot reach Hilait”, “3. Wait here”, “Waiting for the agent. It gives you a code with six digits, and this page then asks for it.” |
| A new agent | “Six-digit code from the agent”, “Names and reasons are written by whoever sent the request and are not verified. …”, “Approve agent”, “Reject”, “Approved. Now tell the agent to go on.” | “A new agent named Gemini CLI wants to connect”, “Code that the agent gave you”, “No code from your own agent? Then it is somebody else’s: deny it.”, “What may it ask to use?”, “It cannot ask for any machine until you choose one.”, “You have no machine yet. Choose it when you add one.”, “Approve”, “Deny”, “Enter the code with six digits that the agent gave you.”, “This is not the code of this agent. Check it and type it again.”, “Gemini CLI is connected. Tell it to go on.”, “This request is over”, “It was approved or denied, or it waited longer than 10 minutes. The agent can ask again.” |
| Log | “Activity”, “Agent session logs”, “No agent sessions recorded yet.”, “Nothing done, nothing to review”, “Not reviewed yet”, “Report” | “Log”, “Nothing has happened yet.”, “Waiting for you”, “Working now”, “Finished”, “Stopped by you”, “Denied”, “Not answered”, “Could not connect”, “Ended after 10 minutes without activity”, “Ended by a restart”, “Stopped by the AI review”, “Show older”; with a model also “Not reviewed: too much text for the AI review.”, “Only the beginning was reviewed: too much text for the AI review.”, “Not reviewed: the AI review failed.”, “Only the beginning was reviewed: the AI review failed.” |
| One entry | “Summary”, “Recorded activity”, “Terminal input”, “Terminal output”, “Sudo · …”, “File transfer · …” | “What happened”, “Approved by you, this once, at …”, “Approved by you for one hour at …”, “Approved by you until you revoke it at …”, “Approved without asking you at …”, “Typed at …”, “You typed at …”, “Sudo, approved by you at …”, “Sudo, denied by you at …”, “Sudo, not answered”, “Paused by you at …”, “Continued by you at …”, “Stopped by you at …”, “This did not work: …”, “Copied /srv/site.tar to backup-01, admin: /srv/site.tar”, on the other machine “Copied web-01, deploy: /srv/site.tar to /srv/site.tar”, “2 files arrived before that.” |
| Settings | A window with “Appearance”, “Agent Access”, “Authorizations”, “Notifications”, “Secrets”, “File transfers”, “Activity”, “Updates” and others | One page: “Notifications”, “Passkeys”, “Secrets”, “AI review”, “Log”, “Backup”, “Update”, each with how it is, such as “Off. You only see requests while Hilait is open.”, “You have only one. If you lose it, nobody can open Hilait again.”, “DEPLOY_TOKEN and 2 more that agents may use in commands that you approve”, “Off. Nobody checks what agents do, except you.”, “Kept forever”, “Hilait 1.3.5 is the newest version” |
| Secrets | “Service”, “Account or key name”, “Description”, “Expires (optional)”, “Delete after one use”, “Agents that may ask for it”, “Machines where it may be used”, “A token, a password, or a whole key file. It is encrypted, and you can't see it again.” | “Name”, “Secret”, “Which agents may ask to use it?”, “On which machines?”, “An agent can use it in a command that you approve. Hilait hides it in the output, but a command can still give it away. You cannot see it again here.”, “No agent can use it until you choose one.”, “No agent can use it until you choose a machine.” |
| Secrets that would have ended | None | “Keep TAILSCALE_KEY?”, “Hilait no longer deletes secrets by itself.”, “Keep”, “Delete” |
| AI review | “Activity review”, “Depth”, “Frequency”, “Automatic revocation settings”, “Score alerts”, “Connect and load models” | “AI review”, “A second AI reads what each agent did and compares it with its purpose. It is off until you connect a model.”, “Model from”, “The model gets the commands and the terminal output, which can contain private data.”, “Connect”, “Connected to example-model”, “Last review today at 8:35 PM: no problem”, “No review yet”, “Stop the agent when the review finds something dangerous”, “You get a notification each time. The agent then has to ask you again.”, “Not working: the model does not answer. Nobody checks what agents do, except you.”, “Check again”, “Disconnect”, “2 sessions were not reviewed completely: too much text for the AI review. The log says which.”, “1 session was not reviewed completely: the AI review failed. The log says which.”; if it was on demand before: “Off. Nobody checks what agents do, except you.”, “Turn on”, “When it is on, it reviews every session by itself. The model gets the commands and the terminal output, which can contain private data.” |
| How long the log is kept | “Keep activity for”, “Custom number of days”, “Save and delete old activity” | “Keep the log”, “Another number of days”, “An entry stays complete until nothing happened in it for this time. …”, “Delete older entries?”, “Save and delete” |
| Backup | “Not included: the activity log (export it in Activity storage), your passkeys, files in the transfer folder, and private keys that a connection reads from a path on this server.” | “Not included: the log and your passkeys.” |
| Update | “Updates”, a choice of every version, “Switch to Hilait …” for an older one, “… active agent access grants will end; agents must request access again.” | “Update”, “Update to 1.4.0” (only the newest version), “What is new”, “Show older”, “Agents that work now are stopped, and have to ask you again.” |
| Transfer folder | Settings → “File transfers” | Once: “Hilait no longer uses its transfer folder. Your files are still there: /var/lib/hilait-transfers”, “OK” |
| Passkey not confirmed | Only for approvals | Also “Not saved. Your passkey was not confirmed.” |
| Notifications | “Hilait restarted and is locked”, “Unverified token request: Gemini CLI”, “Files: …” under a request, “Review: Codex · …” with scores | “Hilait restarted”, “Unlock it, so that agents can ask again.”, “A new agent named Gemini CLI wants to connect”, “Only approve it if you started it. You need the code that it gives you.”, “The AI review stopped Codex on web-01”, “The AI review found something dangerous: Codex on web-01” |
| ntfy | Settings → Notifications, “ntfy”, “ntfy server URL”, “Topic”, “Hilait URL reachable from your phone”, “Send test”; buttons “Review and approve”, “Review and deny” | Gone. Only “Turn on notifications” for each phone or computer |
| For agents | “NO SHENANIGANS. Hilait records agent activity for review. …” | “Hilait records everything you do, and the owner can read it. Use clear commands and stay within your approved purpose.” Only while a review works and can stop agents: “Your activity is also reviewed against that purpose, and low review scores can end your access immediately.” Agents see usernames in the place of account names |

No command of Hilait changed. `hilait open-log` still opens logs that were exported before.

## Removed

- **Your own terminals** on a machine: connecting yourself, several sessions, **+ New session**, **Disconnect**, and the button **Sudo password**. Use your own SSH program. You can still type in the terminal of a paused agent.
- **Your own file window,** “Files”, and the page “File transfers” with the transfer folder on the Hilait server. The choice of file access for an agent is gone too.
- **ntfy.** Only the notifications of the browser are left.
- **Settings of approvals:** “Require confirmation”, “Sudo approval”, “Confirm approvals with a passkey”.
- **“New authorization”, “Extend authorization”** and all lengths except this once, one hour and until you revoke it.
- **Account names, descriptions, “What agents see”** and the default account.
- **Keys made by Hilait** with a setup script, and keys from a path on the Hilait server. Existing ones go on working.
- **Groups,** sorting by hand, the menus of the right mouse button on machines and log entries, and connecting with a double click.
- **Fields of a machine:** platform and inactivity timeout. The port is part of the address.
- **Fields of a secret:** service, account, description, end date, “Delete after one use”, and “All machines, including future ones”.
- **Log:** the reports with their charts, exporting the log or one session, deleting one session, and choosing its folder.
- **AI review:** depth, frequency, reviewing one session by hand, “Review pending”, score alerts, and the separate score limits.
- **Installing an older version.** Going back after a failed update still happens by itself.
- **Choices for colors,** font and letter size, and the line at the bottom with “Ready” and the version. The version is in Settings.

## UI/UX

The change was designed before it was built, and compared with the design afterwards at 1440, 1000, 390 and 360 pixels and at 200 percent, in dark and light mode. The design language changed with it: two columns instead of three, four places in the navigation, no switch for colors, and one table of words ([DESIGN.md](../../DESIGN.md)).

Pages for decisions are shown on a phone, pages for settings on a computer, the main ones on both, in dark and light mode: `<name>-<width>-<dark|light>.png`. Everything in them is invented.

| Screenshot | What it shows |
| --- | --- |
| machines-first: [1440 dark](machines-first-1440-dark.png), [1440 light](machines-first-1440-light.png) | The first page of a new Hilait |
| machines: [1440 dark](machines-1440-dark.png), [1440 light](machines-1440-light.png), [390 dark](machines-390-dark.png), [390 light](machines-390-light.png) | The list of machines, with the navigation on the left or, on a phone, at the bottom |
| waiting: [1440 dark](waiting-1440-dark.png), [1440 light](waiting-1440-light.png), [390 dark](waiting-390-dark.png), [390 light](waiting-390-light.png) | What waits for you, which agents work now, and the machines |
| add: [1440 dark](add-1440-dark.png), [1440 light](add-1440-light.png), [390 dark](add-390-dark.png), [390 light](add-390-light.png) | Adding a machine is one page |
| add-fingerprint: [1440 dark](add-fingerprint-1440-dark.png), [1440 light](add-fingerprint-1440-light.png) | The one question before the login is sent for the first time |
| add-wrong: [1440 dark](add-wrong-1440-dark.png), [1440 light](add-wrong-1440-light.png) | The machine refused the login: the error stands at the field, and nothing was saved |
| machine: [1440 dark](machine-1440-dark.png), [1440 light](machine-1440-light.png) | The page of a machine, with its accounts and its address |
| account: [1440 dark](account-1440-dark.png), [1440 light](account-1440-light.png) | Changing an account, with what it does to agents that use it now |
| approve-access: [390 dark](approve-access-390-dark.png), [390 light](approve-access-390-light.png) | Approving access: the whole purpose, what sudo can do, and how long |
| approve-sudo: [390 dark](approve-sudo-390-dark.png), [390 light](approve-sudo-390-light.png) | Approving one sudo command |
| watch: [1440 dark](watch-1440-dark.png), [1440 light](watch-1440-light.png), [390 dark](watch-390-dark.png), [390 light](watch-390-light.png) | Watching an agent: commands that you approved and files that it used stand in the terminal |
| paused: [390 dark](paused-390-dark.png), [390 light](paused-390-light.png) | The agent is paused, and you can type |
| stopped: [390 dark](stopped-390-dark.png), [390 light](stopped-390-light.png) | The agent is stopped |
| stop-no-answer: [390 dark](stop-no-answer-390-dark.png), [390 light](stop-no-answer-390-light.png) | Stop was pressed while Hilait cannot be reached: the page says so and sends it again |
| connect-agent: [1440 dark](connect-agent-1440-dark.png), [1440 light](connect-agent-1440-light.png) | Connecting an agent, with new agents that already wait |
| new-agent: [390 dark](new-agent-390-dark.png), [390 light](new-agent-390-light.png) | A new agent, with its code and what it may ask to use |
| agents: [1440 dark](agents-1440-dark.png), [1440 light](agents-1440-light.png) | All agents |
| agent: [1440 dark](agent-1440-dark.png), [1440 light](agent-1440-light.png) | One agent: what it may use without asking, and what it may ask to use |
| log: [1440 dark](log-1440-dark.png), [1440 light](log-1440-light.png), [390 dark](log-390-dark.png), [390 light](log-390-light.png) | The log says in one word how each session ended |
| log-not-reviewed: [1440 dark](log-not-reviewed-1440-dark.png), [1440 light](log-not-reviewed-1440-light.png) | With a model, the log names a session with too much text for the AI review |
| log-entry: [1440 dark](log-entry-1440-dark.png), [1440 light](log-entry-1440-light.png) | One entry, with everything that happened |
| settings: [1440 dark](settings-1440-dark.png), [1440 light](settings-1440-light.png), [390 dark](settings-390-dark.png), [390 light](settings-390-light.png) | Settings: each line says how things are |
| settings-secret: [1440 dark](settings-secret-1440-dark.png), [1440 light](settings-secret-1440-light.png) | Adding a secret |
| ai-review-off: [1440 dark](ai-review-off-1440-dark.png), [1440 light](ai-review-off-1440-light.png) | The AI review before a model is connected |
| ai-review-turn-on: [1440 dark](ai-review-turn-on-1440-dark.png), [1440 light](ai-review-turn-on-1440-light.png) | The AI review after the update, if it was on demand before |
| ai-review-on: [1440 dark](ai-review-on-1440-dark.png), [1440 light](ai-review-on-1440-light.png) | The AI review with a model |
| old-files: [1440 dark](old-files-1440-dark.png), [1440 light](old-files-1440-light.png) | Shown once, if the old transfer folder still has files |
| keep-secrets: [390 dark](keep-secrets-390-dark.png), [390 light](keep-secrets-390-light.png) | Asked once about each secret that had an end date or was for one use |
