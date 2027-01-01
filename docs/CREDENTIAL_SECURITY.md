# How Hilait protects credentials

This describes Hilait 1.0 with the service configuration in [`deploy/hilait.service`](../deploy/hilait.service).

## In short

* Everything private is encrypted with a random **data key**. The key is never stored; only sealed copies are, and
  each opens only with one of your passkeys.
* After every start Hilait is **locked** until someone signs in with a passkey.
* There is no recovery. Losing every passkey means losing the data, unless you have a backup and its passphrase.

| Someone has… | What they get |
| --- | --- |
| The disk, a snapshot or a copy of the data folder | Nothing private. They see ordinary settings, agent names, passkey names and addresses, and notification addresses. |
| The web address | The sign-in page. A passkey signature cannot be guessed, and nothing else signs in. |
| A stolen browser session | Up to 12 hours of access as you, but no saved password: moving a machine to another address, backups, activity log exports, new passkeys, updates and sudo passwords ask for the passkey again. They can use your saved machines. |
| A backup file or an encrypted activity log export | As many offline guesses at the passphrase as they can afford. |
| Root, or the `hilait` account, on a running unlocked server | Everything. |
| Root while it is locked | Nothing at first, but root can change the program and wait for you to unlock it. |

## Unlocking

1. The WebAuthn PRF extension gives each passkey a secret 32-byte value for a salt stored in `vault.json`. The
   browser sends it to the server with the sign-in, over HTTPS or localhost.
2. HKDF-SHA256 turns that value into an X25519 key pair for this passkey. Only the public half is stored.
3. The data key is sealed to that public key with ephemeral X25519, HKDF-SHA256 and AES-256-GCM.

Sealing needs only public keys, so removing a passkey can move the remaining ones to a **new data key** without asking
for each of them. Older data keys are kept, sealed, because existing files still need them. A copy of the data made
before a passkey was removed can still be opened with it.

Each passkey entry carries a proof made with the data key. An entry written into `vault.json` by someone else is refused
at sign-in.

A passkey can return a different value on another device; this has been reported for some synced passkeys. Signing in
there while Hilait is unlocked adds a second sealed copy for that value (at most eight per passkey). While Hilait is
locked such a sign-in is refused, because nothing can be decrypted.

## What is stored and how

Files are in `<data folder>/data`. "Encrypted" means Fernet (AES-128-CBC with HMAC-SHA-256) with the data key.

| Data | Protection |
| --- | --- |
| Connections, trusted host keys, standing authorizations | Encrypted as whole files |
| SSH and sudo passwords, passphrases, uploaded and generated private keys | Encrypted on their own, inside the encrypted connections file. Never returned to the browser |
| Agents (`agents.json`) | Names and token hashes in clear, so a request can be told that Hilait is locked. The token copy used to show the setup command is encrypted |
| Secrets for agents (`secrets.enc`) | Encrypted as a whole file, and each value once more inside it. No page, address or agent tool returns a value |
| Activity log, reviews, ntfy settings, token requests, approval policy | Encrypted |
| Review settings | In clear, except the API key, which is encrypted |
| `vault.json` | In clear: passkey names, addresses and public keys, the PRF salt, sealed data keys |
| `push.json` | In clear: push addresses and the notification signing key. Hilait needs them to say that it restarted |
| `lan.key` | In clear, mode 0600: HTTPS must start before anyone can sign in |
| Folder locations and retention | In clear |

The data folder must belong to the service account with mode 0700, and its files must be regular, single-link files with
mode 0600. Hilait refuses symbolic links and files that other accounts can read.

An SSH private-key **path** saved in a connection refers to a separate file that Hilait does not encrypt. Upload the key
instead if you want it encrypted. Files left in a former transfer folder remain unencrypted. The owner can move or remove them on the server. New session copies stream in memory without staging files on the Hilait server.

## Setup and new passkeys

While nothing is configured, the only thing that works is the setup link printed at startup. It is random, works once,
expires after 15 minutes, and stops working as soon as a passkey exists. Links for further passkeys behave the same and
need a passkey check to create. Hilait saves a passkey only after using it once, which proves that it can unlock the data.

## Passkey checks

Hilait verifies WebAuthn itself with `cryptography`. No attestation is requested. User verification (fingerprint, face or
PIN) is always required, the address must be the one the passkey was made for, and signature counters must increase when
the authenticator keeps one. Checks for a particular action are single-use, expire after two minutes, and are bound to the
browser session, action and target. Sign-in challenges are signed rather than stored, so flooding the public sign-in
endpoint cannot push out your own.

## New agents

Anyone who can reach Hilait can ask for an agent token and choose any name, so a request proves nothing by itself. The
agent that asks gets a six-digit code to tell its user, and approving takes that code and a passkey check. Hilait
never displays the code or puts it in notifications or the activity log. Pending requests never share a code, and a code
is useless without the owner's session and passkey. An agent connected to the hosted endpoint sees its token while it
saves it; the local bridge stores the token without showing it to the agent.

## Backups

A backup contains the saved credentials, so it is only as strong as its passphrase. The passphrase (20 characters or
more) goes through scrypt with 128 MiB of memory per guess, and the file is sealed with AES-256-GCM. Hilait builds and
opens backups in memory and never writes the unencrypted content to disk. Creating one needs a passkey check. Restoring
works only while no connection, agent or secret exists, and re-encrypts everything under the new server's data key.

## Activity log exports

Backups leave out the activity log. Exporting it needs a passkey check and is itself recorded. The log is read, encrypted
and sent one piece at a time, without a temporary file; an encrypted export uses the same passphrase protection as a
backup, and a damaged or cut-off file does not open. An **unencrypted** export has no protection once it leaves Hilait. The
download uses a random cookie that works once, for one minute, and is not readable by page scripts.

## Sudo passwords

Hilait refuses agent sudo requests and administrator commands with secrets unless the account has a saved sudo password. An agent can still use root or passwordless sudo directly in the terminal if the machine allows it.

Hilait sends a saved sudo password only when `sudo` is certain to read it; with a passwordless rule nothing is sent. It
is never sent to an agent, the browser or the activity log.

**An agent can still steal it if it sets out to.** Managed sudo runs in the account the agent controls, where the agent
can replace `sudo`. The same applies to the **Sudo password** button in an account that agents use. Give agents you do
not fully trust a separate account without sudo.

## Secrets for agents

A secret's value goes in and does not come out: it is decrypted only to run an approved command, to hide it, and to make a
backup. Adding or changing a secret and approving its use always need a passkey check, whatever the approval policy says. An
approval covers one agent, session, set of secrets and exact command, either once or until the session closes. It is kept in memory.

* **On the way.** The value goes over SSH to the input of a small script, after the script has printed a random mark. It is never in
  the command text, and `sudo` cannot take it for a password. The temporary file is mode 0600 in a folder of its own, in memory
  (`/dev/shm`) where the machine has that, and is deleted when the command ends. If the machine loses power, a file outside
  `/dev/shm` can remain.
* **Hiding.** Values are removed from terminal output before it reaches the buffer, a browser or the log, and from every answer to
  an agent and every log record. The usual encodings are recognized. Output that arrives very slowly can show the beginning of a
  value. Files you download and files that agents copy are not changed. A replaced or deleted value stays hidden until Hilait restarts.
* **A one-time secret** is deleted after a command with exit code 0, and is never in a backup. Other secrets are in the backup, under its passphrase.

**An agent can still capture a value if it sets out to**, in an account it controls: it can change the program that receives the
value, or read the file or the process while the command runs. Root on the machine can do the same. Programs may also store what they
are given. If you approve a script, its content can change before it runs.

## Exposing Hilait to the internet

Hilait can sit behind a reverse proxy on a public HTTPS name. Responses carry anti-framing, `nosniff`, `no-referrer` and
a restrictive `Permissions-Policy`, and HSTS when the request arrived over HTTPS. Request bodies are limited to 2 MiB,
except administrator uploads. Without signing in, people can reach:

* page shells, static files, `/health` and `/.well-known/hilait`;
* whether Hilait is set up and locked, and the addresses its passkeys belong to;
* passkey sign-in. The first 20 failures each hour are logged individually and the rest are counted;
* agent token requests, while Hilait is unlocked (limited per address and to 20 pending). They grant nothing until you
  approve them.

Behind a proxy, Hilait sees the proxy's address unless the proxy is on the same host and sends `X-Forwarded-For`. The
proxy sees the traffic, including the unlock value, so run it on a machine you trust.

## Runtime limits

While unlocked, the data key and any credential in use are in process memory, and Python may keep copies until garbage
collection. The service file keeps that memory out of swap and core dumps (`MemorySwapMax=0`, `LimitCORE=0`), gives the
process no Linux capabilities, and restricts where it can write. A virtual machine snapshot that includes memory also
includes the key.

Updates run as root and are not signed: they trust the commit that `releases.json` names in the GitHub repository, and
the package versions PyPI serves at that moment.

The activity log's hash chain and its encrypted head reveal edited, missing or reordered records. They do not stop
someone who controls the running service from rewriting the log.
