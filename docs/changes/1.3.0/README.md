# Hilait 1.3.0, 31 December 2026

## What changed for the user

A machine can have any number of named SSH accounts. First save a connection, then open Edit connection → Authentication & access → Add another account. Give the current login a name and a short description and enter the new login. Each account has its own password or private key and applicable sudo settings. The machine controls rights. Names and descriptions are visible to the agents you allow. New accounts start closed. Require confirmation adds a separate approval checkbox and uses the existing passkey policy and separate activity review score limits. It does not detect or change rights on the host.

The first login remains the default until the owner changes it. An agent may omit the name, even if the default requires confirmation. Existing matching timed and permanent approvals still apply. A forbidden default is refused with a list of available names. Changing the default never moves a pending request or an approval. An agent needs a new request for another account. Choose a different default before deleting the current one. Changing login or confirmation ends affected authorizations. Close affected sessions before changing credentials.

Existing single logins are available as `main`. Normal and Elevated retain their existing permissions and approvals. Normal remains the default with managed sudo disabled. Elevated keeps confirmation on. Old agents and older backups remain supported.

## Changed screens, labels and commands

| Where | Before | After |
| --- | --- | --- |
| Edit connection → Authentication & access | Account setup · Single SSH account · Separate normal and elevated accounts | Add another account · SSH accounts · Add account · Edit · Make default · Default · May request access |
| Add account | Elevated SSH account | Current account · default · What agents see · Account name · Short description · SSH account · Require confirmation · Who can ask for access? · Add account |
| Edit account | Agents eligible to request elevated access | Who can ask for access? · Save account · Delete account |
| Connection | Access level | Account |
| Agent Access → Allowed connections | Normal, Elevated, Single-account access | Each account name with its own switch, Default |
| Authorizations | Agent, Machine | Agent, Machine, Account · All accounts |
| New authorization | Privilege tier | Account |
| Phone request | Review access request · Tier · Approve connection | [account] on [machine] · Default · The agent didn’t name an account. · Approve [account] |
| Confirmation | I explicitly approve this elevated SSH session for the stated purpose. | I confirm this account for the stated purpose. |
| Workspace request | ELEVATED SSH access request or Connection request | [account] on [machine] · Connection request or Default · The agent didn’t name an account. |
| Notification | [agent] requests [machine] ([tier]) | [account] on [machine] · Default (when omitted) · [agent], with purpose and files |
| Revoke authorization | This also ends the agent’s active access. | Revoke access to [account] on [machine]? · Revoke access |
| Passkeys | Elevated access and sudo | Accounts requiring confirmation and sudo |
| Activity review | Elevated access revocation | Accounts requiring confirmation |
| File transfers | one per agent, machine, and access tier | one per agent, machine, and account |
| Sessions, sudo, secret requests, logs and reviews | Machine or tier | Account and machine |
| `connections` | privileges | Also accounts with name, description and default |
| `request_access` | privilege=normal or elevated | account="videos" or omit for default. Old privilege still works |

## Removed

The fixed two-account selector and separate Elevated SSH account fields. No saved login or approval is removed by upgrading.

## UI/UX

The screenshots are from the tested branch before the release number changed. The same invented machine is shown before and after changing its default to videos.

| Screenshot | What it shows |
| --- | --- |
| [single-dark-desktop](single-dark-desktop.png) | Edit a single login and add another account |
| [single-dark-phone](single-dark-phone.png) | Edit a single login and add another account |
| [single-dark-tablet](single-dark-tablet.png) | Edit a single login and add another account |
| [single-light-desktop](single-light-desktop.png) | Edit a single login and add another account |
| [single-light-phone](single-light-phone.png) | Edit a single login and add another account |
| [single-light-tablet](single-light-tablet.png) | Edit a single login and add another account |
| [add-dark-desktop](add-dark-desktop.png) | Give the new account a name, description, login, confirmation setting and agent permissions |
| [add-dark-phone](add-dark-phone.png) | Give the new account a name, description, login, confirmation setting and agent permissions |
| [add-dark-tablet](add-dark-tablet.png) | Give the new account a name, description, login, confirmation setting and agent permissions |
| [add-light-desktop](add-light-desktop.png) | Give the new account a name, description, login, confirmation setting and agent permissions |
| [add-light-phone](add-light-phone.png) | Give the new account a name, description, login, confirmation setting and agent permissions |
| [add-light-tablet](add-light-tablet.png) | Give the new account a name, description, login, confirmation setting and agent permissions |
| [accounts-dark-desktop](accounts-dark-desktop.png) | Review accounts, agents and the default |
| [accounts-dark-phone](accounts-dark-phone.png) | Review accounts, agents and the default |
| [accounts-dark-tablet](accounts-dark-tablet.png) | Review accounts, agents and the default |
| [accounts-light-desktop](accounts-light-desktop.png) | Review accounts, agents and the default |
| [accounts-light-phone](accounts-light-phone.png) | Review accounts, agents and the default |
| [accounts-light-tablet](accounts-light-tablet.png) | Review accounts, agents and the default |
| [edit-dark-desktop](edit-dark-desktop.png) | Edit an individual account |
| [edit-dark-phone](edit-dark-phone.png) | Edit an individual account |
| [edit-dark-tablet](edit-dark-tablet.png) | Edit an individual account |
| [edit-light-desktop](edit-light-desktop.png) | Edit an individual account |
| [edit-light-phone](edit-light-phone.png) | Edit an individual account |
| [edit-light-tablet](edit-light-tablet.png) | Edit an individual account |
| [default-dark-desktop](default-dark-desktop.png) | Confirm the new default |
| [default-dark-phone](default-dark-phone.png) | Confirm the new default |
| [default-dark-tablet](default-dark-tablet.png) | Confirm the new default |
| [default-light-desktop](default-light-desktop.png) | Confirm the new default |
| [default-light-phone](default-light-phone.png) | Confirm the new default |
| [default-light-tablet](default-light-tablet.png) | Confirm the new default |
| [permissions-dark-desktop](permissions-dark-desktop.png) | Choose accounts for an agent |
| [permissions-dark-phone](permissions-dark-phone.png) | Choose accounts for an agent |
| [permissions-dark-tablet](permissions-dark-tablet.png) | Choose accounts for an agent |
| [permissions-light-desktop](permissions-light-desktop.png) | Choose accounts for an agent |
| [permissions-light-phone](permissions-light-phone.png) | Choose accounts for an agent |
| [permissions-light-tablet](permissions-light-tablet.png) | Choose accounts for an agent |
| [connect-dark-desktop](connect-dark-desktop.png) | Choose an account for a personal session |
| [connect-dark-phone](connect-dark-phone.png) | Choose an account for a personal session |
| [connect-dark-tablet](connect-dark-tablet.png) | Choose an account for a personal session |
| [connect-light-desktop](connect-light-desktop.png) | Choose an account for a personal session |
| [connect-light-phone](connect-light-phone.png) | Choose an account for a personal session |
| [connect-light-tablet](connect-light-tablet.png) | Choose an account for a personal session |
| [workspace-request-dark-desktop](workspace-request-dark-desktop.png) | Review a request in the workspace |
| [workspace-request-dark-phone](workspace-request-dark-phone.png) | Review a request in the workspace |
| [workspace-request-dark-tablet](workspace-request-dark-tablet.png) | Review a request in the workspace |
| [workspace-request-light-desktop](workspace-request-light-desktop.png) | Review a request in the workspace |
| [workspace-request-light-phone](workspace-request-light-phone.png) | Review a request in the workspace |
| [workspace-request-light-tablet](workspace-request-light-tablet.png) | Review a request in the workspace |
| [request-videos-dark-desktop](request-videos-dark-desktop.png) | Request for videos |
| [request-videos-dark-phone](request-videos-dark-phone.png) | Request for videos |
| [request-videos-dark-tablet](request-videos-dark-tablet.png) | Request for videos |
| [request-videos-light-desktop](request-videos-light-desktop.png) | Request for videos |
| [request-videos-light-phone](request-videos-light-phone.png) | Request for videos |
| [request-videos-light-tablet](request-videos-light-tablet.png) | Request for videos |
| [request-default-dark-desktop](request-default-dark-desktop.png) | Request without an account name after videos became the default |
| [request-default-dark-phone](request-default-dark-phone.png) | Request without an account name after videos became the default |
| [request-default-dark-tablet](request-default-dark-tablet.png) | Request without an account name after videos became the default |
| [request-default-light-desktop](request-default-light-desktop.png) | Request without an account name after videos became the default |
| [request-default-light-phone](request-default-light-phone.png) | Request without an account name after videos became the default |
| [request-default-light-tablet](request-default-light-tablet.png) | Request without an account name after videos became the default |
| [request-admin-dark-desktop](request-admin-dark-desktop.png) | Request for admin with Require confirmation on |
| [request-admin-dark-phone](request-admin-dark-phone.png) | Request for admin with Require confirmation on |
| [request-admin-dark-tablet](request-admin-dark-tablet.png) | Request for admin with Require confirmation on |
| [request-admin-light-desktop](request-admin-light-desktop.png) | Request for admin with Require confirmation on |
| [request-admin-light-phone](request-admin-light-phone.png) | Request for admin with Require confirmation on |
| [request-admin-light-tablet](request-admin-light-tablet.png) | Request for admin with Require confirmation on |
| [new-authorization-dark-desktop](new-authorization-dark-desktop.png) | Create an authorization for one account |
| [new-authorization-dark-phone](new-authorization-dark-phone.png) | Create an authorization for one account |
| [new-authorization-dark-tablet](new-authorization-dark-tablet.png) | Create an authorization for one account |
| [new-authorization-light-desktop](new-authorization-light-desktop.png) | Create an authorization for one account |
| [new-authorization-light-phone](new-authorization-light-phone.png) | Create an authorization for one account |
| [new-authorization-light-tablet](new-authorization-light-tablet.png) | Create an authorization for one account |
| [authorizations-dark-desktop](authorizations-dark-desktop.png) | Filter and revoke standing authorizations |
| [authorizations-dark-phone](authorizations-dark-phone.png) | Filter and revoke standing authorizations |
| [authorizations-dark-tablet](authorizations-dark-tablet.png) | Filter and revoke standing authorizations |
| [authorizations-light-desktop](authorizations-light-desktop.png) | Filter and revoke standing authorizations |
| [authorizations-light-phone](authorizations-light-phone.png) | Filter and revoke standing authorizations |
| [authorizations-light-tablet](authorizations-light-tablet.png) | Filter and revoke standing authorizations |
| [revoke-dark-desktop](revoke-dark-desktop.png) | Confirm which access will end |
| [revoke-dark-phone](revoke-dark-phone.png) | Confirm which access will end |
| [revoke-dark-tablet](revoke-dark-tablet.png) | Confirm which access will end |
| [revoke-light-desktop](revoke-light-desktop.png) | Confirm which access will end |
| [revoke-light-phone](revoke-light-phone.png) | Confirm which access will end |
| [revoke-light-tablet](revoke-light-tablet.png) | Confirm which access will end |
