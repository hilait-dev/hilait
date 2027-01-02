"""Pictures of the real pages in every state of a request, for the check of the design and for the notes of a release.

    python tests/pictures.py <folder> [screen ...]

Everything in them is invented: a throwaway Hilait, and a small SSH server on this computer that answers for every
machine. The files are called <state>-<width>-<dark|light>.png.
"""
import asyncio
import socket
import sys
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import browser as chrome  # noqa: E402
import test_approve_in_browser as approve  # noqa: E402
import test_log_in_browser as log  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402
from hilait.agents import login_profile  # noqa: E402
from hilait.encoding import b64url  # noqa: E402
from hilait.storage import utc_now  # noqa: E402
from machines import allow_all, change_account, with_accounts  # noqa: E402
from soft_authenticator import SoftAuthenticator, set_up  # noqa: E402

# "zoomed" is the computer with everything at 200 percent.
SCREENS = {"computer": (1440, 900, False), "zoomed": (720, 450, False),
           "medium": (1000, 800, False), "phone": (390, 844, True), "small-phone": (360, 640, True)}
PURPOSE = ("The website shows an error page since the last deployment. I want to read the web server logs and the configuration "
           "in /srv/app, find the line that causes it, correct it, and check that the website answers again. I will not change "
           "anything else and I will not restart the database.")
LONG_AGENT = "Nightly maintenance agent of the example website for backups and certificates"
COMMAND = "systemctl reload nginx"
LONG_COMMAND = ("for site in /srv/sites/*/; do tar --create --gzip --file \"/srv/backup/$(basename \"$site\").tar.gz\" --exclude=cache "
                "--exclude=node_modules \"$site\" || exit 1; done\n") * 6
TRICK = "root on web-01 wants to connect"  # a name that imitates a sentence of Hilait
OTHER = "SHA256:Ex4mpleEx4mpleEx4mpleEx4mpleEx4mpleEx4mple0"


@asynccontextmanager
async def example_names(machine):
    """web-01.example.com and its neighbours answer on this computer. Nothing leaves it."""
    real = socket.getaddrinfo

    def local(host, port, *args, **kwargs):
        name = host.decode() if isinstance(host, bytes) else host
        return real("127.0.0.1", machine.port, *args, **kwargs) if str(name).endswith(".example.com") else real(host, port, *args, **kwargs)
    socket.getaddrinfo = local
    try:
        yield
    finally:
        socket.getaddrinfo = real


class Camera:
    def __init__(self, folder: Path, screen: str, only=None) -> None:
        self.folder, self.screen, self.only, self.taken = folder, screen, only, []
        folder.mkdir(parents=True, exist_ok=True)

    async def take(self, page, name: str) -> None:
        if self.only and name not in self.only:
            return
        for theme in ("dark", "light"):
            await page.theme(theme)
            await asyncio.sleep(0.35)
            path = self.folder / f"{name}-{SCREENS[self.screen][0]}-{theme}.png"
            await page.picture(path)
            self.taken.append(path)
        wide = await page.js("document.documentElement.scrollWidth - innerWidth")
        if wide > 0:
            print(f"{name} on {self.screen}: {wide} pixels wider than the screen")


async def machines(hilait) -> None:
    """Five machines: two ready, one never checked, one with another identity, one with two accounts."""
    store = hilait.app.state.runtime.store
    rows = [{**store.profiles()[0], "id": name, "name": name, "host": f"{name}.example.com", "port": 22} for name in ("web-01", "backup-01", "db-01", "build-01", "files-01")]
    rows[0]["accounts"] = [{**rows[0]["accounts"][0], "username": "deploy"}]
    rows[1] = with_accounts(rows[1], "deploy", "admin")
    store.save_profiles(rows)
    change_account(store, "files-01", sudo="free")
    known = next(iter(store.read("known-hosts.json", {}).values()))
    store.write("known-hosts.json", {f"[{name}.example.com]:22": known for name in ("web-01", "backup-01", "files-01")} | {"[db-01.example.com]:22": OTHER})


async def job(hilait, agent, tool, kind, **payload):
    """Start a command that waits for the owner, and return it with the address of its request."""
    task = asyncio.create_task(hilait.agent(agent, tool, **payload))
    runtime = hilait.app.state.runtime
    for _ in range(200):
        items = [item for item, future in runtime.sudo_requests.values() if not future.done()] if kind == "sudo" else runtime.secret_use.pending()
        if items:
            return task, items[-1]["id"]
        await asyncio.sleep(0.05)
    raise AssertionError(f"The request did not arrive: {task}")


async def read(page) -> None:
    """Show more, until everything in the request was on the screen."""
    await page.until("""(() => { const approve = document.querySelector('.decision-actions .primary'), more = document.querySelector('.decision-more');
      if (!more.hidden) more.querySelector('button').click(); return !approve.disabled; })()""", 30)


async def forms(hilait, page, take) -> None:
    """The form of a machine with a password, a key and an error, and the page of a machine with its forms."""
    async def write(name: str, text: str) -> None:
        await page.until(f"[...document.querySelectorAll('#page [name={name}]')].some(box => box.getClientRects().length && (box.value = '', box.focus(), true))")
        await page.send("Input.insertText", text=text)
    await page.click("Add a machine")
    await take("add")
    await write("address", "app-01.example.com")
    await write("username", "deploy")
    await write("secret", "wrong")
    await page.click("Agents may ask to use sudo", "#page")
    await page.click("Claude Code", "#page")
    await page.click("Check and save")
    await page.sees("Is this your machine?")
    await take("add-fingerprint")
    await page.click("Yes, it is my machine")
    await page.sees("refused this username and password")
    await take("add-wrong")
    await page.click("Key", "#page")
    await page.js("document.querySelector('#page form:not(.hidden) [name=private_key]').value = '-----BEGIN ENCRYPTED PRIVATE KEY-----'")
    await write("username", "deploy")
    await take("add-key")
    await page.click("Machines", "#page")
    await page.open(hilait.url)
    await page.click("backup-01", "#machine-list")
    await page.sees("Checked")
    await take("machine")
    await page.click("Change", "#machine-page .card")
    await write("secret", "another")
    await take("account")
    await page.click("backup-01", "#page")
    await page.click("Change", "#machine-page .card:last-of-type")
    await page.sees("Change the address")
    await take("address")
    await page.open(hilait.url)


async def logs(hilait, page, take) -> None:
    """The log with each way in which the work can end, one entry, and the AI review."""
    runtime = hilait.app.state.runtime
    reviewer, log_page = runtime.reviewer, "document.querySelector('#page')"
    reviewer.provider_ready = lambda: False  # there is no model: nothing is sent while the pictures are taken
    whole = log.history(runtime)
    other = next(item["grant"] for item in runtime.audit.log_summaries() if item["agent"] == "Claude Code" and item["outcome"] == "finished")
    await page.open(f"{hilait.url}/#log")
    await page.sees("Yesterday")
    await take("log")
    await page.open(f"{hilait.url}/#log={whole}")
    await page.sees("What happened")
    await take("log-entry")
    await page.js(f"{log_page}.scrollTop = 700")
    await take("log-entry-middle")
    await page.js(f"{log_page}.scrollTop = 99999")
    await take("log-entry-end")
    await page.open(hilait.url)
    await page.click("Settings")
    await page.click("Set up: AI review")
    await page.sees("It is off until you connect a model.")
    await take("ai-review-off")
    runtime.store.write("review-settings.json", {"provider": "local", "model": "example-model", "mode": "on_demand"})  # from 1.3.5
    runtime.agents._notify({"type": "review"})
    await page.sees("Turn on")
    await take("ai-review-turn-on")
    reviewer.save_settings({"model": "example-model", "off": False, "stop": True})
    runtime.store.write_secure("reviews.enc", {whole: {"safety": 9, "reviewed_utc": utc_now(), "summary": "The commands fit the purpose.", "findings": []}})
    reviewer.forget()
    runtime.agents._notify({"type": "review"})
    await page.sees("no problem")
    await take("ai-review-on")
    saved = runtime.store.read_secure("reviews.enc", {})
    runtime.store.write_secure("reviews.enc", {whole: {**saved[whole], "too_long": True}, other: {"too_long": True}})
    reviewer.forget()
    runtime.agents._notify({"type": "review"})
    await page.sees("The log says which.")
    await take("ai-review-too-long")
    await page.click("Log", ".nav")
    await page.sees("Only the beginning was reviewed")
    await take("log-not-reviewed")
    runtime.store.write_secure("reviews.enc", {whole: {**saved[whole], "failed": True}, other: {"failed": True}})
    reviewer.forget()
    await page.open(hilait.url)
    await page.click("Log", ".nav")
    await page.sees("the AI review failed")
    await take("log-review-failed")
    await page.click("Settings", ".nav")
    await page.click("Change: AI review")
    await page.sees("The log says which.")
    await take("ai-review-failed")
    runtime.store.write_secure("reviews.enc", saved)
    reviewer.forget()
    await page.click("Settings", ".nav")
    await page.click("Change: AI review")
    await page.sees("no problem")
    reviewer.record_failure("x", ValueError("Could not reach the model provider (ConnectError)."))
    runtime.agents._notify({"type": "review"})
    await page.sees("Not working")
    await take("ai-review-not-working")
    reviewer.disconnect()


async def take_all(folder: Path, screen: str, only=None) -> list[Path]:
    chrome.SCREENS[screen] = SCREENS[screen]
    camera = Camera(folder, screen, only)
    approve.PURPOSE = PURPOSE
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as data:
        async with approve.world(Path(data), screen) as (hilait, page), example_names(hilait.machine):
            runtime = hilait.app.state.runtime
            store = runtime.store
            take = lambda name: camera.take(page, name)  # noqa: E731
            rows = store.profiles(), store.agents()
            store.save_profiles([])
            store.write("agents.json", [])
            await page.open(hilait.url)
            await page.sees("Add your first machine")
            await take("machines-first")
            await page.click("Restore a backup")
            await page.sees("‹ Settings")
            await take("settings-restore")
            store.save_profiles(rows[0])
            store.write("agents.json", rows[1])
            await page.open(hilait.url)
            await machines(hilait)
            store.create_agent(LONG_AGENT)
            allow_all(store)
            for name, value in (("DEPLOY_TOKEN", "invented-value-1"), ("TAILSCALE_KEY", "invented-value-2")):
                runtime.secrets.save({"name": name, "value": value, "profile_ids": [p["id"] for p in store.profiles()],
                                      "agent_ids": [a["id"] for a in store.agents()]})

            async def ask(agent="Claude Code", machine="web-01", purpose=PURPOSE, **more):
                return (await hilait.agent(agent, "request_access", connection=machine, purpose=purpose, **more))["access"]

            async def show(access, kind=""):
                await hilait.notification(page, access, kind)
                await page.sees("Deny")

            # ---- Machines ----
            await page.open(hilait.url)
            await page.sees("build-01")
            await take("machines")
            runtime.old_files = "/var/lib/hilait-transfers"
            await page.open(hilait.url)
            await page.sees("Your files are still there")
            await take("old-files")
            await page.click("OK", "#old-files")
            if not only or only & {"add", "add-key", "add-wrong", "add-fingerprint", "machine", "account", "address"}:
                await forms(hilait, page, take)
            await page.click("build-01", "#machine-list")
            await page.sees("Check now")
            await take("machine-not-checked")
            await page.click("Check now")
            await page.sees("Is this your machine?")
            await take("fingerprint")
            await page.click("No, cancel")
            await page.open(hilait.url)
            await page.click("build-01", "#machine-list")
            good = store.profiles()
            change_account(store, "build-01", secret=store.encrypt("wrong"))
            await page.click("Check now")
            await page.click("Yes, it is my machine")
            await page.sees("refused this username and password")
            await take("check-refused")
            store.save_profiles(good)
            try:  # Hilait notices the other identity at the next sign-in
                await runtime.sessions.examine(login_profile(store.profile("db-01"), None))
            except Exception:
                pass
            await page.open(hilait.url)
            await page.sees("Identity changed.")
            await page.click("db-01", "#machine-list")
            await page.sees("If you reinstalled it, this is normal.")
            await take("machine-identity-changed")
            await page.click("Check now")
            await page.sees("The fingerprint before, which is different:")
            await take("fingerprint-changed")
            await page.click("Yes, it is my machine")
            await page.sees("Checked today at")
            await take("machine-checked")

            # ---- Waiting for you ----
            working = await ask("Codex", "backup-01", account="deploy")
            await runtime.agents.approve(working)
            other = await ask(machine="files-01")
            await runtime.agents.approve(other)
            first = await ask()
            second = await ask("Codex", "backup-01", account="admin")
            sudo, sudo_id = await job(hilait, "Codex", "request_sudo", "sudo", access=working, command=COMMAND,
                                      reason="The corrected configuration is only used after a reload.")
            secret, secret_id = await job(hilait, "Claude Code", "use_secret", "secret", access=other, secrets=["DEPLOY_TOKEN"],
                                          command="/srv/app/update.sh --token-file \"$DEPLOY_TOKEN_FILE\"",
                                          purpose="Get the corrected version of the website.")
            runtime.enrollment.create(TRICK, "I look after the certificates of the example website.", "192.0.2.8")
            runtime.enrollment.create("Gemini CLI", "I look after the backups of the example website.", "192.0.2.7")
            await page.open(hilait.url)
            await page.sees("A new agent named Gemini CLI wants to connect")
            await take("waiting")
            hilait.wire.cut()
            await page.sees("No connection to Hilait.")
            await take("machines-no-connection")
            hilait.wire.repair()
            await page.until("document.querySelector('#connection-lost').classList.contains('hidden')")
            await page.open(f"{hilait.url}/#watch={runtime.agents.grants[working].session_id}")
            await page.until("Boolean(document.querySelector('#terminal .xterm'))")
            await asyncio.sleep(1)
            session = runtime.sessions.get(runtime.agents.grants[working].session_id)
            for note in ({"type": "command", "command": COMMAND, "sudo": True, "secrets": [], "approvedUtc": "2027-01-02T20:51:00+00:00"},
                         {"type": "result", "exitCode": 0}, {"type": "file", "action": "read", "path": "/srv/app/app.conf", "destination": None},
                         {"type": "file", "action": "copy", "path": "/srv/site.tar", "destination": "the account admin on web-01"},
                         {"type": "command", "command": "/srv/app/update.sh --token-file \"$DEPLOY_TOKEN_FILE\"", "sudo": False,
                          "secrets": ["DEPLOY_TOKEN"], "approvedUtc": "2027-01-02T20:52:00+00:00"}):
                session.note(note)
            await asyncio.sleep(0.5)
            await take("watch")
            await page.click("Pause", "#watch")
            await page.sees("You can type in the terminal.")
            await take("paused")
            await page.click("Continue", "#watch")
            await page.sees("Codex is working on")
            if not only or only & {"stop-without-live-channel", "stop-no-answer", "stop-no-answer-list", "stopped"}:
                stopping = await ask("Codex", "web-01")
                await runtime.agents.approve(stopping)
                await page.open(f"{hilait.url}/#watch={runtime.agents.grants[stopping].session_id}")
                await page.sees("Codex is working on web-01")
                hilait.wire.cut_live()
                await page.sees("No connection to Hilait.")
                await take("stop-without-live-channel")
                hilait.wire.cut()
                await page.click("Stop", "#watch")
                await page.sees("Trying again…", "may still be working")
                await take("stop-no-answer")
                if screen.endswith("phone"):
                    await page.js("document.querySelector('#back-to-list').click()")
                    await page.js("document.querySelector('.working-agent:last-child').scrollIntoView()")
                    await take("stop-no-answer-list")
                    await page.click("Watch", ".working-agent:last-child")
                hilait.wire.repair()
                await page.sees("Codex is stopped")
                await page.until("document.querySelector('#connection-lost').classList.contains('hidden')")
                await take("stopped")
            await page.open(hilait.url)
            await page.sees("A new agent named Gemini CLI wants to connect")
            await page.click("A new agent named Gemini CLI wants to connect", "#waiting")
            await page.sees("I look after the backups")
            await take("new-agent")
            await page.type("#page form:not(.hidden) [name=code]", "000000")
            await page.click("backup-01 · deploy", "#page")
            await page.click("Approve", "#page")
            await page.sees("This is not the code of this agent.")
            await take("new-agent-wrong-code")
            await page.click("Agents", "#page")
            runtime.agents.create_authorization(store.agents()[1]["id"], "backup-01", None, permanent=True, privilege="admin")
            runtime.agents_seen[store.agents()[1]["id"]] = utc_now()
            runtime.agents._notify({"type": "agent_seen", "agent": store.agents()[1]["id"], "utc": utc_now()})
            await page.sees("Without asking: the account admin on backup-01, until you revoke it", "Last here just now")
            await take("agents")
            await page.click("Codex", "#page")
            await page.sees("May use without asking")
            await take("agent")
            await page.click("Agents", "#page")
            await page.click("Connect an agent")
            await page.sees("Please connect yourself to my Hilait server.")
            await take("connect-agent")
            agents, requests = store.agents(), dict(runtime.enrollment.requests)
            store.write("agents.json", [])
            runtime.enrollment.requests.clear()
            await page.open(f"{hilait.url}/#settings=agents")
            await page.sees("Connect your first agent")
            await take("agents-first")
            await page.open(f"{hilait.url}/#agent={next(iter(requests))}")
            await page.sees("This request is over")
            await take("new-agent-over")
            store.write("agents.json", agents)
            runtime.enrollment.requests.update(requests)
            await page.open(hilait.url)
            await page.click("Settings")
            await page.sees("DEPLOY_TOKEN and TAILSCALE_KEY that agents may use", "You have only one.", "newest version")
            await take("settings")
            await page.click("Change: Secrets")
            await page.sees("Read each command before you approve it.")
            await take("settings-secrets")
            await page.click("Add a secret")
            await take("settings-secret")
            for place in ("Notifications", "Passkeys", "Log", "Backup", "Update"):
                await page.open(hilait.url)
                await page.click("Settings")
                await page.sees("newest version")
                await page.js(f"[...document.querySelectorAll('#settings-page .card button')].find(button => (button.getAttribute('aria-label') || button.innerText).includes('{place}')).click()")
                await page.sees("‹ Settings")
                await asyncio.sleep(0.5)
                await take(f"settings-{place.lower()}")
            secrets = store.read_secure("secrets.enc", [])
            store.write_secure("secrets.enc", [{**row, "ask_keep": True} for row in secrets])
            await page.open(hilait.url)
            await page.sees("Keep DEPLOY_TOKEN?")
            await take("keep-secrets")
            store.write_secure("secrets.enc", secrets)
            await page.open(hilait.url)
            await page.click("Settings")
            if not only or only & {"log", "log-entry", "log-entry-middle", "log-entry-end", "log-not-reviewed", "ai-review-off", "ai-review-turn-on", "ai-review-on", "ai-review-too-long", "ai-review-not-working"}:
                await logs(hilait, page, take)
                await page.open(hilait.url)
                await page.click("Settings")
            if not only or only & {"notifications-no-answer", "turn-off-no-answer", "passkey-no-answer"}:
                key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
                for name in ("iPhone · Hilait app", "Windows · Edge"):
                    runtime.push.subscribe({"endpoint": f"https://fcm.googleapis.com/fcm/send/{len(name)}", "name": name,
                                            "keys": {"p256dh": b64url(key), "auth": b64url(bytes(16))}})
                set_up(runtime.passkeys, SoftAuthenticator(hilait.url, "localhost"), "Old laptop")
                await page.open(hilait.url)
                await page.click("Settings")
                await page.sees("2 passkeys")
                hilait.wire.cut_live()
                await page.sees("No connection to Hilait.")
                await page.click("Change: Notifications")
                await page.sees("Windows · Edge")
                await page.js(approve.FOREIGN % ("false", approve.PAGE))
                await page.click("Remove", ".push-device")
                await page.sees("Press Remove again.")
                await take("notifications-no-answer")
                await page.click("Settings", "#page")
                await page.js("""(() => { const here = {endpoint: 'https://fcm.googleapis.com/fcm/send/14', unsubscribe: async () => {}};
                  Object.defineProperty(Notification, 'permission', {configurable: true, get: () => 'granted'});
                  window.subscribed = PushManager.prototype.getSubscription; PushManager.prototype.getSubscription = async () => here; })()""")
                await page.until("navigator.serviceWorker.getRegistration('/').then(Boolean)")
                await page.click("Change: Notifications")
                await page.sees("Notifications are on.")
                await page.js(approve.FOREIGN % ("false", approve.PAGE))
                await page.click("Turn off", "#push-area")
                await page.sees("Press Turn off again.")
                await take("turn-off-no-answer")
                await page.js("PushManager.prototype.getSubscription = window.subscribed; delete Notification.permission")
                for device in runtime.push.public_settings()["devices"]:
                    runtime.push.remove(device["id"])  # later requests must not be sent to the addresses of invented devices
                await page.click("Settings", "#page")
                await page.click("Change: Passkeys")
                await page.sees("Old laptop")
                await page.js(approve.FOREIGN % ("false", approve.PAGE))
                await page.click("Remove", "#page .setting-list .setting-row:last-child")
                await page.click("Remove passkey", "#modal")
                await page.sees("Press Remove passkey again.")
                await take("passkey-no-answer")
                await page.click("Cancel", "#modal")
                await page.click("Settings", "#page")
                hilait.wire.repair()
                await page.until("document.querySelector('#connection-lost').classList.contains('hidden')")

            # ---- One request ----
            await show(first)
            await page.sees("How long")
            await take("approve-access")
            await show(second)
            await take("approve-account")
            await show(sudo_id, "sudo/")
            await take("approve-sudo")
            await read(page)
            await page.click("Approve")
            await page.sees("The command is running.", "Next request")
            await take("approved-sudo")
            await sudo
            await show(secret_id, "secret/")
            await take("approve-secret")
            await page.click("Deny")
            await page.sees("Denied", "Next request")
            await take("denied-secret")
            await asyncio.gather(secret, return_exceptions=True)
            secret, secret_id = await job(hilait, "Claude Code", "use_secret", "secret", access=other, secrets=["DEPLOY_TOKEN", "TAILSCALE_KEY"],
                                          delivery="env", command="deploy --token \"$DEPLOY_TOKEN\" --key \"$TAILSCALE_KEY\" --site example.com",
                                          purpose="Get the corrected version of the website.")
            await show(secret_id, "secret/")
            await take("approve-secret-two")
            await page.click("Deny")
            await page.sees("Denied")
            await asyncio.gather(secret, return_exceptions=True)
            await hilait.agent("Claude Code", "release_access", access=other)
            await show(first)
            hilait.wire.cut()
            await page.sees("Nothing was sent.")
            await take("approve-no-connection")
            hilait.wire.repair()
            await page.until("!document.body.innerText.includes('No connection')")
            await read(page)
            await page.click("Approve")
            await page.sees("Approved", "Next request")
            await take("approved")
            await show(second)
            await page.click("Deny")
            await page.sees("Denied")
            await asyncio.sleep(0.5)
            await take("denied")
            await page.js("localStorage.removeItem('hilait-decided')")
            await hilait.notification(page, second)
            await page.sees("Already denied", "another device")
            await take("already-denied")
            await hilait.agent("Claude Code", "release_access", access=first)
            access = await ask()
            await show(access)
            await hilait.agent("Claude Code", "release_access", access=access)
            await page.sees("took it back")
            await take("taken-back")
            access = await ask()
            await show(access)
            runtime.agents.grants[access].requested_utc = "2026-01-01T00:00:00+00:00"
            await page.sees("It waited longer")
            await take("too-late")

            long = await ask(LONG_AGENT, purpose=(PURPOSE + "\n\n") * 8)
            await show(long)
            await take("approve-long")
            await runtime.agents.approve(long)
            await page.open(f"{hilait.url}/#watch={runtime.agents.grants[long].session_id}")
            await page.sees("is working on")
            await asyncio.sleep(1)
            await take("watch-long")
            task, long_id = await job(hilait, LONG_AGENT, "request_sudo", "sudo", access=long, command=LONG_COMMAND,
                                      reason="Pack every website before the move, without the folders that can be made again.")
            await show(long_id, "sudo/")
            await take("approve-sudo-long")
            await page.click("Deny")
            await asyncio.gather(task, return_exceptions=True)

            # ---- Why it cannot be approved ----
            access = await ask("Claude Code", "files-01")
            good = store.profiles()
            change_account(store, "files-01", secret=store.encrypt("wrong"))
            await show(access)
            await read(page)
            await page.click("Approve")
            await page.sees("refused the saved login")
            await take("approve-login-refused")
            store.save_profiles(good)
            await hilait.machine.stop()
            await show(access)
            await read(page)
            await page.click("Approve")
            await page.sees("did not answer")
            await take("approve-no-answer")
            await hilait.machine.start()  # with another fingerprint
            await show(access)
            await read(page)
            await page.click("Approve")
            await page.sees("does not identify itself as before")
            await take("approve-identity-changed")
            await page.open(hilait.url)
            await page.sees("Identity changed.")
            await take("machines-identity-changed")

            # ---- After a restart ----
            await show(access)
            await hilait.restart()
            await page.sees("Hilait restarted")
            await take("restarted-approval")
            await page.open(hilait.url)
            await page.sees("Hilait restarted")
            await take("restarted")
    return camera.taken


async def main(folder: Path, screens: list[str]) -> None:
    for screen in screens or SCREENS:
        print(screen, len(await take_all(folder, screen)), "pictures")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    asyncio.run(main(Path(sys.argv[1]), sys.argv[2:]))
