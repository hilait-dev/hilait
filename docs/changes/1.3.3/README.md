# Hilait 1.3.3, 1 January 2027

## What changed for the user

Tap an access, sudo or secret notification to see exactly that request. Read the purpose, command and conditions, then approve or deny. You can scroll through long requests while the buttons stay within reach. If you are signed out you still sign in first. A separate passkey check remains whenever the decision requires it.

## Changed screens, labels and commands

| Where | Before | After |
| --- | --- | --- |
| Access title | “CONNECTION REQUEST”, “videos on Studio”, “Agent”, “Frame Finch”, “Stated purpose” | “Frame Finch wants the videos account on Studio.” followed by the complete purpose |
| Implicit account | “Default · The agent didn’t name an account.” | “Frame Finch wants the default account videos on Studio.” With one account, “Frame Finch wants access to Studio.” |
| Access details | “Hilait sudo requests available”, “Hilait sudo requests unavailable”, “File tools” | “Can request sudo through Hilait” or “Hilait sudo requests unavailable”. When applicable, “Includes file tools on this machine.” or “Includes file tools and a transfer folder on the Hilait server.” |
| Time | “Approval duration”, “This request only”, “1 hour”, “Permanent until revoked” | “How long”, “This once”, “One hour”, “Until I revoke it”. Other durations remain in Settings → Authorizations. |
| Extra confirmation | “I confirm this account for the stated purpose.” | “I confirm the videos account for this purpose.” or “I confirm this account for this purpose.” |
| Sudo | “Agent requests sudo”, “Approve use of the saved sudo password.” | “Patch Owl wants to run a command as administrator on Relay.”, “Command”, “Only this command will run with sudo. Patch Owl will have to ask again next time.” For wider consent, “Approving also allows later sudo commands in this connection without another request.” or “Approving also allows later sudo commands under this access approval without another request.” |
| Secret | “Agent asks to use a secret”, “Agent asks to use secrets”, “Command · runs as root with sudo” | “Parcel Fox wants to use Archive key on Vault.” The sentence includes “as administrator” when applicable. “Command” precedes the full command. |
| Delivery and warnings | “Hilait gives the command the value …”, “Deleted from Hilait after the command has worked.” | “The command receives each secret as a variable. Parcel Fox sees the result. If this runs a script, you approve its current contents.” Also “on its input” or “in a private temporary file, deleted afterwards”. “Hilait deletes Archive key after the command succeeds.” “Other users on Vault may see Archive key in the command arguments.” |
| Secret duration | “Approve for”, “One time”, “This connection only: the same command again until it closes” | “How long”, “This once”, “Same command until disconnect”. A one-use secret has no repeat option. |
| Decisions | “Approve connection”, “Approve videos”, “Approve sudo”, “Reject”, “Deny request” | “Approve”, “Deny”, then “Approved.” or “Denied.” on the phone. “This request is no longer waiting for a decision.” when it has ended. |
| Fingerprint | “Verify server identity”, “Trust key and retry” | “Check the identity of Studio in Machines before approving.” Open the machine yourself to verify it. |
| Push | “main on Studio · Default · Frame Finch”, “Sudo approval”, “asks to use” | Same access sentence as the page, “Patch Owl wants sudo on Relay”, “Parcel Fox wants to use Archive key on Vault”. |
| Commands | None | None |

## Removed

The approval page no longer offers host trust, a workspace shortcut, a color switch or a version label. The workspace keeps color settings and build information. The long time picker moved out of the immediate decision. No agent tool or approval policy changed.

## UI/UX

| Screenshot | What it shows |
| --- | --- |
| [access-1000-dark](access-1000-dark.png) | The actual account and the three access durations |
| [access-1000-light](access-1000-light.png) | The actual account and the three access durations |
| [access-1440-dark](access-1440-dark.png) | The actual account and the three access durations |
| [access-1440-light](access-1440-light.png) | The actual account and the three access durations |
| [access-320-dark](access-320-dark.png) | The actual account and the three access durations |
| [access-320-light](access-320-light.png) | The actual account and the three access durations |
| [access-390-dark](access-390-dark.png) | The actual account and the three access durations |
| [access-390-light](access-390-light.png) | The actual account and the three access durations |
| [secret-1000-dark](secret-1000-dark.png) | Secret use and duration |
| [secret-1000-light](secret-1000-light.png) | Secret use and duration |
| [secret-1440-dark](secret-1440-dark.png) | Secret use and duration |
| [secret-1440-light](secret-1440-light.png) | Secret use and duration |
| [secret-320-dark](secret-320-dark.png) | Secret use and duration |
| [secret-320-light](secret-320-light.png) | Secret use and duration |
| [secret-390-dark](secret-390-dark.png) | Secret use and duration |
| [secret-390-light](secret-390-light.png) | Secret use and duration |
| [sudo-1000-dark](sudo-1000-dark.png) | Administrator command and scope |
| [sudo-1000-light](sudo-1000-light.png) | Administrator command and scope |
| [sudo-1440-dark](sudo-1440-dark.png) | Administrator command and scope |
| [sudo-1440-light](sudo-1440-light.png) | Administrator command and scope |
| [sudo-320-dark](sudo-320-dark.png) | Administrator command and scope |
| [sudo-320-light](sudo-320-light.png) | Administrator command and scope |
| [sudo-390-dark](sudo-390-dark.png) | Administrator command and scope |
| [sudo-390-light](sudo-390-light.png) | Administrator command and scope |
| [workspace](workspace.png) | The same decision in the workspace |
