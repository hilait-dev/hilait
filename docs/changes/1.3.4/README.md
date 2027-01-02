# Hilait 1.3.4, 2 January 2027

## What changed for the user

Update now. In 1.3.3, and maybe in earlier versions, an agent could make a sudo command, or a command with a secret, look harmless on the approval page while something else ran. You still had to approve it, and the agent needed approved access to the machine.

- **Commands:** Hilait refuses a command for sudo, or a command with a secret, if it contains anything other than ordinary English letters, digits, signs, spaces, tabs and line breaks. Nothing runs, and you are not asked. The refused command is in the activity log. An agent can write other characters as an escape.
- **Long requests:** you can approve only after everything in the request was on the screen. **Show more** leads to the rest.
- **Names and reasons:** most characters that cannot be seen appear as codes, and a caution below the text says what that means. A purpose or reason is always one line.

Still approve sudo commands and commands with secrets only from agents that you trust: another, older problem is not repaired yet. Its repair is planned. What was found and what is still open is in the [security review](../../security/2027-01-02-version-1.3.4.md).

## Changed screens, labels and commands

| Where | Before | After |
| --- | --- | --- |
| Access, sudo and secret decision, below the purpose or reason, only when it or the agent's name contains a code | No text | “Hidden characters in the text above are shown as codes, such as [U+202E]. They can make a text look different from what it says. If you are not sure why they are there, choose Deny.” |
| Settings → Agent Access, token request, below the reason, only when the name or the reason contains a code | No text | “Hidden characters in the text above are shown as codes, such as [U+202E]. They can make a text look different from what it says. If you are not sure why they are there, choose Reject.” |
| Names, purposes, reasons, the activity log, and notifications | Hidden characters were not shown | Most of them are shown as codes, such as “[U+200B]” |
| Commands on decisions, in “Secrets approved for this connection”, and the activity log | The font joined some signs, such as “!=” and “->” | Each sign is drawn by itself. Commands read strictly from left to right |
| Access, sudo and secret decision, above Deny and Approve, only when the request is longer than the screen | No text. Approve was on at once | “There is more to read before you can approve.” with the button “Show more”. Approve is off until everything was on the screen |
| The same, for screen readers, when everything was on the screen | No text | “That was everything. You can decide now.” |
| Purpose of an access request, and reason for sudo | Line breaks and several blanks were kept | One line, with single spaces |
| Activity log, a sudo command that Hilait refused | No entry | “Refused by Hilait: sudo command”, the command, “This did not run, and you were not asked. The command contains characters that can be misread. They are shown as codes, such as [U+FF03].” and “Reason given by the agent: …” |
| Activity log, a refused command with a secret | No entry | “Refused by Hilait: use of DEPLOY_TOKEN”, with “ · sudo” if sudo was asked for too, and the same texts |
| Activity review, where it names a refused command | No text | “Refused by Hilait · ” and the beginning of the command |
| Answer to an agent whose sudo or secret command contains anything but printable ASCII, spaces, tabs and line feeds | The command was shown for a decision | “The command was not run. It contains characters that the owner could misread: [U+FF03]. Use only ordinary English letters, digits and signs (printable ASCII), spaces, tabs and line feeds, and write any other character as an escape, for example with printf.” The list names up to 10 of the characters found |
| Answer to an agent whose sudo command has more than 8000 characters | No limit | “State the command to run, with at most 8000 characters.” |
| Answer to an agent whose reason for sudo has more than 2000 characters | No limit | “State the reason for sudo with at most 2000 characters.” |
| README | No text | “Hilait refuses a command for sudo, or a command that uses a secret, if it contains anything other than ordinary English letters, digits, signs, spaces, tabs and line breaks. This keeps out special characters that are invisible, change the order of the text, or only look like ordinary letters and signs. An agent can write other characters, such as é, as an escape. Refused commands are in the activity log. In other text from agents, most characters that cannot be seen appear as their number, for example `[U+200B]`.” and “If a request is longer than your screen, you can approve it only after everything in it was on the screen. **Show more** leads to the rest.” |

One button is new: **Show more**, only on a request that is longer than the screen.

## Removed

None.

## UI/UX

Real screens with invented data: phone (390), medium (1000) and computer (1440), in dark and light mode.

| Screenshot | What it shows |
| --- | --- |
| [access-390-dark](access-390-dark.png) | An access request with codes in its purpose, and the caution below it |
| [access-390-light](access-390-light.png) | An access request with codes in its purpose, and the caution below it |
| [access-1000-dark](access-1000-dark.png) | An access request with codes in its purpose, and the caution below it |
| [access-1000-light](access-1000-light.png) | An access request with codes in its purpose, and the caution below it |
| [access-1440-dark](access-1440-dark.png) | An access request with codes in its purpose, and the caution below it |
| [access-1440-light](access-1440-light.png) | An access request with codes in its purpose, and the caution below it |
| [secret-390-dark](secret-390-dark.png) | A secret request with codes in its purpose, and the caution below it |
| [secret-390-light](secret-390-light.png) | A secret request with codes in its purpose, and the caution below it |
| [secret-1000-dark](secret-1000-dark.png) | A secret request with codes in its purpose, and the caution below it |
| [secret-1000-light](secret-1000-light.png) | A secret request with codes in its purpose, and the caution below it |
| [secret-1440-dark](secret-1440-dark.png) | A secret request with codes in its purpose, and the caution below it |
| [secret-1440-light](secret-1440-light.png) | A secret request with codes in its purpose, and the caution below it |
| [sudo-390-dark](sudo-390-dark.png) | A sudo request with a code in its reason, the caution, and a command with separate signs |
| [sudo-390-light](sudo-390-light.png) | A sudo request with a code in its reason, the caution, and a command with separate signs |
| [sudo-1000-dark](sudo-1000-dark.png) | A sudo request with a code in its reason, the caution, and a command with separate signs |
| [sudo-1000-light](sudo-1000-light.png) | A sudo request with a code in its reason, the caution, and a command with separate signs |
| [sudo-1440-dark](sudo-1440-dark.png) | A sudo request with a code in its reason, the caution, and a command with separate signs |
| [sudo-1440-light](sudo-1440-light.png) | A sudo request with a code in its reason, the caution, and a command with separate signs |
| [token-request-390-dark](token-request-390-dark.png) | A token request with codes in its name and reason, and the caution |
| [token-request-390-light](token-request-390-light.png) | A token request with codes in its name and reason, and the caution |
| [token-request-1000-dark](token-request-1000-dark.png) | A token request with codes in its name and reason, and the caution |
| [token-request-1000-light](token-request-1000-light.png) | A token request with codes in its name and reason, and the caution |
| [token-request-1440-dark](token-request-1440-dark.png) | A token request with codes in its name and reason, and the caution |
| [token-request-1440-light](token-request-1440-light.png) | A token request with codes in its name and reason, and the caution |
| [approved-secrets-390-dark](approved-secrets-390-dark.png) | An approved command, with each sign drawn by itself |
| [approved-secrets-390-light](approved-secrets-390-light.png) | An approved command, with each sign drawn by itself |
| [approved-secrets-1000-dark](approved-secrets-1000-dark.png) | An approved command, with each sign drawn by itself |
| [approved-secrets-1000-light](approved-secrets-1000-light.png) | An approved command, with each sign drawn by itself |
| [approved-secrets-1440-dark](approved-secrets-1440-dark.png) | An approved command, with each sign drawn by itself |
| [approved-secrets-1440-light](approved-secrets-1440-light.png) | An approved command, with each sign drawn by itself |
| [activity-390-dark](activity-390-dark.png) | The activity log, with hidden characters shown as codes |
| [activity-390-light](activity-390-light.png) | The activity log, with hidden characters shown as codes |
| [activity-1000-dark](activity-1000-dark.png) | The activity log, with hidden characters shown as codes |
| [activity-1000-light](activity-1000-light.png) | The activity log, with hidden characters shown as codes |
| [activity-1440-dark](activity-1440-dark.png) | The activity log, with hidden characters shown as codes |
| [activity-1440-light](activity-1440-light.png) | The activity log, with hidden characters shown as codes |
| [read-more-390-dark](read-more-390-dark.png) | A request that is longer than the screen: Approve is off, and “Show more” leads to the rest |
| [read-more-390-light](read-more-390-light.png) | A request that is longer than the screen: Approve is off, and “Show more” leads to the rest |
| [read-more-1000-dark](read-more-1000-dark.png) | A request that is longer than the screen: Approve is off, and “Show more” leads to the rest |
| [read-more-1000-light](read-more-1000-light.png) | A request that is longer than the screen: Approve is off, and “Show more” leads to the rest |
| [read-more-1440-dark](read-more-1440-dark.png) | A request that is longer than the screen: Approve is off, and “Show more” leads to the rest |
| [read-more-1440-light](read-more-1440-light.png) | A request that is longer than the screen: Approve is off, and “Show more” leads to the rest |
| [read-all-390-dark](read-all-390-dark.png) | The same request after everything was on the screen: Approve is on |
| [read-all-390-light](read-all-390-light.png) | The same request after everything was on the screen: Approve is on |
| [read-all-1000-dark](read-all-1000-dark.png) | The same request after everything was on the screen: Approve is on |
| [read-all-1000-light](read-all-1000-light.png) | The same request after everything was on the screen: Approve is on |
| [read-all-1440-dark](read-all-1440-dark.png) | The same request after everything was on the screen: Approve is on |
| [read-all-1440-light](read-all-1440-light.png) | The same request after everything was on the screen: Approve is on |
| [read-more-workspace-390-dark](read-more-workspace-390-dark.png) | The same rule for a request in the workspace |
| [read-more-workspace-390-light](read-more-workspace-390-light.png) | The same rule for a request in the workspace |
| [read-more-workspace-1000-dark](read-more-workspace-1000-dark.png) | The same rule for a request in the workspace |
| [read-more-workspace-1000-light](read-more-workspace-1000-light.png) | The same rule for a request in the workspace |
| [read-more-workspace-1440-dark](read-more-workspace-1440-dark.png) | The same rule for a request in the workspace |
| [read-more-workspace-1440-light](read-more-workspace-1440-light.png) | The same rule for a request in the workspace |
| [refused-390-dark](refused-390-dark.png) | Refused commands in the activity log |
| [refused-390-light](refused-390-light.png) | Refused commands in the activity log |
| [refused-1000-dark](refused-1000-dark.png) | Refused commands in the activity log |
| [refused-1000-light](refused-1000-light.png) | Refused commands in the activity log |
| [refused-1440-dark](refused-1440-dark.png) | Refused commands in the activity log |
| [refused-1440-light](refused-1440-light.png) | Refused commands in the activity log |
