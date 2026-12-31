# Hilait 1.3.2, 31 December 2026

## What changed for the user

After updating, accounts without a saved sudo password lose Hilait sudo requests until the owner saves one in the connection. Hilait also refuses administrator commands with secrets on those accounts. Neither request opens an approval or sends a notification. The machine can still allow root or passwordless sudo in the terminal.

An empty password field keeps an existing saved value. Choose **Remove saved sudo password** and save to remove it. This ends that account’s agent sessions, pending requests and authorizations. Other accounts are unaffected. On eligible Unix accounts, generating an SSH key can still generate and save a sudo password. With a saved password the approval and passkey policies remain the same. Windows and migrated normal accounts still cannot use Hilait sudo requests.

## Changed screens, labels and commands

| Where | Before | After |
| --- | --- | --- |
| Connection request in the workspace and on the phone | No sudo availability line | “Hilait sudo requests available” or “Hilait sudo requests unavailable” |
| Single account editor | “Managed sudo requests use this account's approval policy.” | “Without a saved password, agents can’t request sudo through Hilait. Root or passwordless sudo may still work in the terminal.” |
| Named account editor | No hint about missing sudo passwords | Same hint as for a single account |
| Sudo password field with nothing saved | “Sudo password (optional)” | “Sudo password (optional)” |
| Sudo password field with a saved value | “Sudo password (optional, saved value kept if blank)” or “Sudo password (optional)” | “Sudo password (saved value kept if blank)” |
| Both editors with a saved value | No removal control | “Remove saved sudo password” and “Removal ends this account’s agent sessions and authorizations.” |
| Generate a key, middle of the hint | “The script asks whether to use a new or an existing account and whether that account gets sudo.” | “For eligible Unix accounts, generating a key also saves a sudo password if none is set. The setup script asks whether to enable sudo.” |
| Sudo approval | “Sudo password” or “Approve use of the saved sudo password.” | “Approve use of the saved sudo password.” |
| `connections`, `request_access`, `access_status` | No account availability flag | `sudoAvailable` is true or false on each visible account and on the selected grant. The machine lists the sudo capability only when at least one visible account supports it. |
| `request_sudo` and `use_secret` with `sudo=true` and no saved password | Approval could ask for a password | “No sudo password is saved for this account. The owner can add one in the connection. Do not ask for a password in chat or send one to Hilait.” |

## Removed

No approval takes a typed password. Removed “SSH password / key passphrase if not saved” from the workspace and “SSH password or key passphrase, if not saved” from phone approval. Save any SSH password or key passphrase needed for agent login in the connection first. Removed “Sudo password” from sudo approval and “Sudo password, if this account needs one” from secret approval. The obsolete decision fields and the request flags `askPassword` and `hasSavedPassword` are no longer used.

## UI/UX

The screens show the working build before the version bump. Each row links to light and dark screenshots at phone, tablet and desktop widths.

| What it shows | 390 × 844 | 1000 × 900 | 1440 × 900 |
| --- | --- | --- | --- |
| Single login without a saved sudo password. | [light](single-390-light.png) · [dark](single-390-dark.png) | [light](single-1000-light.png) · [dark](single-1000-dark.png) | [light](single-1440-light.png) · [dark](single-1440-dark.png) |
| Named account with a saved password and a removal switch. | [light](named-390-light.png) · [dark](named-390-dark.png) | [light](named-1000-light.png) · [dark](named-1000-dark.png) | [light](named-1440-light.png) · [dark](named-1440-dark.png) |
| Generated key and sudo password explanation. | [light](key-390-light.png) · [dark](key-390-dark.png) | [light](key-1000-light.png) · [dark](key-1000-dark.png) | [light](key-1440-light.png) · [dark](key-1440-dark.png) |
| Workspace approval with Hilait sudo requests unavailable. | [light](access-390-light.png) · [dark](access-390-dark.png) | [light](access-1000-light.png) · [dark](access-1000-dark.png) | [light](access-1440-light.png) · [dark](access-1440-dark.png) |
| Workspace approval with Hilait sudo requests available. | [light](access-saved-390-light.png) · [dark](access-saved-390-dark.png) | [light](access-saved-1000-light.png) · [dark](access-saved-1000-dark.png) | [light](access-saved-1440-light.png) · [dark](access-saved-1440-dark.png) |
| Phone approval for the default account without Hilait sudo requests. | [light](phone-unavailable-390-light.png) · [dark](phone-unavailable-390-dark.png) | [light](phone-unavailable-1000-light.png) · [dark](phone-unavailable-1000-dark.png) | [light](phone-unavailable-1440-light.png) · [dark](phone-unavailable-1440-dark.png) |
| Phone approval for an account with Hilait sudo requests. | [light](phone-available-390-light.png) · [dark](phone-available-390-dark.png) | [light](phone-available-1000-light.png) · [dark](phone-available-1000-dark.png) | [light](phone-available-1440-light.png) · [dark](phone-available-1440-dark.png) |
| Approval to use a secret as administrator. | [light](secret-390-light.png) · [dark](secret-390-dark.png) | [light](secret-1000-light.png) · [dark](secret-1000-dark.png) | [light](secret-1440-light.png) · [dark](secret-1440-dark.png) |
| Approval to use the saved sudo password. | [light](sudo-390-light.png) · [dark](sudo-390-dark.png) | [light](sudo-1000-light.png) · [dark](sudo-1000-dark.png) | [light](sudo-1440-light.png) · [dark](sudo-1440-dark.png) |
