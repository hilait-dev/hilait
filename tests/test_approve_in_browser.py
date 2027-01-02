"""Approve or deny, from the first click to the result, in a real browser on a phone and on a computer."""
import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import browser as chrome
from hilait.encoding import b64url
from hilait.server import create_app, run_agent_tool
from hilait.sessions import SSHConnectionError
from hilait.visible import visible
from soft_authenticator import SoftAuthenticator, set_up
from test_decisions import Machine

pytestmark = [pytest.mark.real_identity, pytest.mark.skipif(
    not (sys.platform.startswith("linux") and (chrome.chrome() or os.environ.get("CI"))),
    reason="needs Chrome on Linux; in CI it must be there")]
PURPOSE = ("The website shows an error page since the last deployment. I want to read the web server logs and the "
           "configuration in /srv/app, find the line that causes it, and correct it.")


class World:
    """Hilait, two machines, two agents, and the owner's browser."""

    async def agent(self, name: str, tool: str, **payload):
        runtime = self.app.state.runtime
        return await run_agent_tool(runtime, next(a for a in runtime.store.agents() if a["name"] == name), tool, payload)

    async def ask(self, name: str = "Claude Code", machine: str = "web", purpose: str = PURPOSE) -> str:
        return (await self.agent(name, "request_access", connection=machine, purpose=purpose))["access"]

    def grant(self, access: str):
        return self.app.state.runtime.agents.grants[access]

    async def check(self, name: str) -> None:
        await self.page.click(name, "#machine-list")
        await self.page.click("Check now")
        await self.page.sees("Is this your machine?", "Your password has not been sent yet.", "/etc/ssh/ssh_host_ed25519_key.pub")
        await self.page.click("Yes, it is my machine")
        await self.page.sees("Checked today at")
        await self.page.until("!document.querySelector('.machine-problem')")

    async def restart(self) -> None:
        await self.server.stop()
        self.app = create_app(self.data)
        self.server = chrome.Server(self.app, self.server.port)
        await self.server.start()

    async def notification(self, page, access: str, kind: str = "") -> None:
        await page.open(f"{self.url}/approve/{kind}{access}")


@asynccontextmanager
async def world(tmp_path, screen: str, check: bool = True):
    self = World()
    self.data, self.machine = tmp_path / "data", Machine(tmp_path / "remote")
    await self.machine.start()
    self.app = create_app(self.data)
    self.server = chrome.Server(self.app)
    await self.server.start()
    self.wire = chrome.Wire(self.server.port)
    self.url = f"http://localhost:{await self.wire.start()}"
    runtime = self.app.state.runtime
    try:
        async with chrome.open_browser() as browser:
            page = self.page = await browser.page(screen)
            await page.open(f"{self.url}/#setup={runtime.passkeys.invite()['token']}")
            await page.until("document.querySelector('#setup-name')?.value")  # the page is ready, not only drawn
            await page.click("Create passkey")
            await page.sees("Passkey added")
            login = {"host": "127.0.0.1", "port": self.machine.port, "username": "harbor-test", "platform": "unix",
                     "allowed_agent_ids": None, "secret": runtime.store.encrypt("loopback-fixture-only"),
                     "sudo_secret": runtime.store.encrypt("fixture-sudo-secret")}
            runtime.store.save_profiles([{**login, "id": "web", "name": "web-01"}, {**login, "id": "backup", "name": "backup-01"}])
            for name in ("Claude Code", "Codex"):
                runtime.store.create_agent(name)
            runtime.passkeys.set_policy("all")
            if check:
                await page.open(self.url)
                await self.check("web-01")
            yield self, page
            assert not page.errors, page.errors
    finally:
        self.wire.repair()
        self.wire.server.close()
        await self.server.stop()
        await self.machine.stop()


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_from_the_notification_to_the_working_agent(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        first, second = await hilait.ask(), await hilait.ask("Codex", "backup")
        await hilait.notification(page, first)
        await page.sees("Claude Code wants to use web-01", PURPOSE, "How long")
        for button in ("Deny", "Approve"):
            box = await page.js(f"(({{top, bottom}}) => [top, bottom, innerHeight])([...document.querySelectorAll('button')].find(b => b.innerText === '{button}').getBoundingClientRect())")
            assert 0 <= box[0] < box[1] <= box[2], "always visible"
        await page.click("One hour")
        await page.click("Approve")
        await page.sees("Approved", "Claude Code can use web-01 now, for one hour.", "Next request: Codex on backup-01")
        assert hilait.grant(first).state == "Approved"
        await page.click("Next request: Codex on backup-01")
        await page.sees("Codex wants to use backup-01")
        await page.click("Deny")
        await page.sees("Denied", "Codex cannot use backup-01.")
        assert hilait.grant(second).state == "Denied"
        await hilait.notification(page, second)
        await page.sees("Already denied")
        assert "another device" not in await page.text()
        await page.click("Open Hilait")
        await page.until("location.pathname === '/'")

        await hilait.agent("Claude Code", "release_access", access=first)
        once = await hilait.ask()  # an hour without asking: approved at once
        assert hilait.grant(once).state == "Approved"
        command = asyncio.create_task(hilait.agent("Claude Code", "request_sudo", access=once, command="systemctl reload nginx",
                                                   reason="The corrected configuration is only used after a reload."))
        await page.click("Claude Code wants to run a sudo command on web-01", "#waiting")
        await page.sees("The corrected configuration is only used after a reload.", "systemctl reload nginx Approve runs this command once.")
        await page.click("Approve")
        await page.sees("Approved", "The command is running.")
        assert (await command)["exitCode"] == 0
        await page.click("Watch")
        await page.until("document.querySelector('#terminal-title')?.innerText.startsWith('web-01')")


async def test_every_way_a_request_can_be_over(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        runtime = hilait.app.state.runtime

        async def shown() -> str:
            access = await hilait.ask()
            await hilait.notification(page, access)
            await page.sees("Claude Code wants to use web-01")
            return access
        access = await shown()
        hilait.grant(access).requested_utc = "2026-01-01T00:00:00+00:00"
        await page.sees("This request is over", "It waited longer than 10 minutes. Claude Code can ask again.", "Open Hilait")
        access = await shown()
        await hilait.agent("Claude Code", "release_access", access=access)
        await page.sees("This request is over", "Claude Code took it back.", "Open Hilait")
        access = await shown()
        runtime.agents.change(hilait.grant(access), "Denied", "On the computer")
        await page.sees("Already denied", "You decided this on another device.", "Open Hilait")
        access = await shown()
        await runtime.agents.approve(access)
        await page.sees("Already approved", "You decided this on another device.", "Open Hilait")


async def test_why_it_cannot_be_approved_and_the_way_out(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await hilait.ask()
        await hilait.notification(page, access)
        await page.sees("Claude Code wants to use web-01")
        await page.send("WebAuthn.setUserVerified", authenticatorId=page.passkey, isUserVerified=False)
        await page.click("Approve")
        await page.sees("Not approved. Your passkey was not confirmed.")
        assert hilait.grant(access).state == "Pending"
        # Chrome's passkey refuses everything after a failure; the rest is about the machine.
        runtime.passkeys.set_policy("off")

        saved = runtime.store.profiles()
        runtime.store.save_profiles([{**p, "secret": runtime.store.encrypt("wrong")} for p in saved])
        await page.click("Approve")
        await page.sees("You cannot approve this now. web-01 refused the saved login of harbor-test. Open web-01 to correct the login, "
                        "then come back and approve. A request waits 10 minutes at most.", "Open web-01")
        assert await page.js("![...document.querySelectorAll('button')].some(b => b.innerText === 'Approve' && b.getClientRects().length)")
        await page.click("Open web-01")
        await page.sees("Edit account · web-01")

        runtime.store.save_profiles([{**p, "auth_method": "key", "secret": None, "private_key": "/nonexistent/web-01.key"} for p in saved])
        await hilait.notification(page, access)
        await page.click("Approve")
        await page.sees("You cannot approve this now. Hilait cannot read the private key file of web-01 on its own server. Open web-01 to correct it, "
                        "then come back and approve. A request waits 10 minutes at most.", "Deny", "Open web-01")
        assert "refused" not in await page.text() and "/nonexistent" not in await page.text()
        assert await page.js("![...document.querySelectorAll('button')].some(b => b.innerText === 'Approve' && b.getClientRects().length)")
        assert hilait.grant(access).state == "Pending"
        await page.click("Open web-01")
        await page.sees("Edit account · web-01")

        runtime.store.save_profiles(saved)
        known = runtime.store.read("known-hosts.json", {})
        runtime.store.write("known-hosts.json", {key: "SHA256:Ex4mpleEx4mpleEx4mpleEx4mpleEx4mpleEx4mple0" for key in known})
        await hilait.notification(page, access)
        await page.click("Approve")
        await page.sees("You cannot approve this now. web-01 does not identify itself as before. It was reinstalled, or "
                        "something else answers at its address. Your password was not sent. If you reinstalled it, open web-01 "
                        "and check it. If not, deny.")
        await page.click("Open web-01")
        await page.sees("If you reinstalled it, this is normal. If not, somebody else may be answering at its address. "
                        "Press Check now in both cases: it compares the fingerprint first. If it is a new one, your password is not sent before you say yes.")
        await page.click("Check now")
        await page.sees("Is this your machine?", "The fingerprint before, which is different: SHA256:Ex4mple",
                        "Press Yes only if it shows the fingerprint at the top. If it shows another one, press No.")
        boxes = await page.js("""[...document.querySelectorAll('#modal .code')].slice(0, 2).map(box => {
          const style = getComputedStyle(box); return [style.font, style.color, style.borderColor, box.scrollWidth <= box.clientWidth, box.innerText.slice(0, 7)]; })""")
        assert boxes[0] == boxes[1] and boxes[0][3:] == [True, "SHA256:"], "both can be read whole, and compared"
        assert await page.js("document.querySelector('#modal').scrollWidth <= document.querySelector('#modal').clientWidth")
        await page.click("Yes, it is my machine")
        await page.sees("Checked today at")
        await page.click("Claude Code wants to use web-01", "#waiting")
        await page.click("Approve")
        await page.sees("Claude Code can use web-01 now, this once.")

        await hilait.agent("Claude Code", "release_access", access=access)
        access = await hilait.ask()
        await hilait.notification(page, access)
        await page.sees("Claude Code wants to use web-01")
        await hilait.machine.stop()
        await page.click("Approve")
        await page.sees("web-01 did not answer. Try again, or deny.")
        await page.click("Deny")
        await page.sees("Claude Code cannot use web-01.")


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_requests_wait_in_a_list_and_cover_nothing(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        working = await hilait.ask()
        await runtime.agents.approve(working)
        await page.open(f"{hilait.url}/#watch={hilait.grant(working).session_id}")
        await page.until("Boolean(document.querySelector('#terminal .xterm'))")
        await hilait.ask("Codex", "web")
        runtime.enrollment.create("Gemini CLI", "I look after the backups of the example website.", "192.0.2.7")
        runtime.agents._notify({"type": "agent_token_request"})
        await page.until("document.querySelector('#waiting-count').textContent === '2'")
        assert await page.js("document.querySelector('#modal-backdrop').classList.contains('hidden')"), "nothing opens by itself"
        if screen == "phone":
            await page.click("Machines · Waiting for you: 2")
        await page.sees("Waiting for you Open a request to read it. Then approve or deny.", "Codex wants to use web-01", "A new agent named Gemini CLI wants to connect", "Asked just now")
        await page.click("A new agent named Gemini CLI wants to connect", "#waiting")
        await page.sees("I look after the backups of the example website.")
        await page.click("Close", "#modal")
        await page.click("Codex wants to use web-01", "#waiting")
        await page.click("Close")
        await page.sees("Codex wants to use web-01", "Waiting for you")
        # News that changes nothing does not replace the rows: a tap just then would be lost.
        await page.js("window.row = document.querySelector('.machine')")
        runtime.agents._notify({"type": "profiles"})
        await asyncio.sleep(1)
        assert await page.js("window.row.isConnected")
        # The scroll bar of the terminal stays below everything that is on top of it.
        assert await page.js("getComputedStyle(document.querySelector('#terminal')).isolation") == "isolate"


async def test_a_lost_connection_says_so_and_recovers(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        lost = "No connection to Hilait. Trying again… What you see may be old."
        await page.click("New connection")
        await page.type("#profile-form [name=name]", "build-01")
        hilait.wire.cut()
        await page.sees(lost, seconds=10)
        for width in (844, 390):  # the phone is turned while there is no connection: nothing is pushed off the screen
            await page.size(width, 844, True)
            await page.until("Math.abs(document.querySelector('#workspace').getBoundingClientRect().bottom - innerHeight) < 2")
        assert await page.js("[...document.querySelectorAll('#profile-form .primary')].every(b => b.disabled)")
        hilait.wire.repair()
        access = await hilait.ask()
        await page.until("document.querySelector('#connection-lost').classList.contains('hidden')")
        assert await page.js("document.querySelector('#profile-form [name=name]').value") == "build-01"
        assert await page.js("[...document.querySelectorAll('#profile-form .primary')].every(b => !b.disabled)")
        await page.click("Close", "#modal")
        await page.sees("Claude Code wants to use web-01")

        await page.click("Claude Code wants to use web-01", "#waiting")
        await page.sees("How long")
        hilait.wire.cut()
        await page.sees("No connection to Hilait. Nothing was sent. Trying again…", seconds=10)
        assert await page.js("[...document.querySelectorAll('.decision-actions button')].every(b => b.disabled)")
        hilait.wire.repair()
        await page.until("!document.body.innerText.includes('No connection')")

        # The decision arrives, its answer does not: Hilait looks first, and never sends it twice.
        decisions, runtime = [], hilait.app.state.runtime
        change = runtime.agents.change

        def cut_and_change(grant, state, reason):
            decisions.append(state)
            hilait.wire.cut()
            change(grant, state, reason)
        runtime.agents.change = cut_and_change
        await page.click("Deny")
        await page.sees("No connection to Hilait. Trying again…", seconds=10)
        assert "Nothing was sent" not in await page.text()
        hilait.wire.repair()
        await page.sees("Denied", "Claude Code cannot use web-01.")
        assert decisions == ["Denied"] and hilait.grant(access).state == "Denied"


async def test_after_a_restart_the_sign_in_page_is_in_front(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        access = await hilait.ask()
        await page.click("New connection")
        await page.type("#profile-form [name=name]", "build-01")
        await page.click("Authentication & access")
        await page.type("#profile-form [type=password]", "invented-password")
        await hilait.restart()
        await page.sees("Hilait restarted", "Requests from before the restart are gone. Ask the agent to send them again.")
        await page.click("Unlock with passkey")
        await page.until("document.querySelector('#profile-form')?.getClientRects().length")
        assert await page.js("document.querySelector('#profile-form [name=name]').value") == "build-01"
        assert await page.js("document.querySelector('#profile-form [type=password]').value") == ""

        access = await hilait.ask()
        await hilait.notification(page, access)
        await page.sees("Claude Code wants to use web-01")
        await hilait.restart()
        await page.sees("Hilait restarted", "Ask the agent to send them again.")
        assert "wants to use" not in await page.text()
        await page.click("Unlock with passkey")
        await page.sees("This request is over", "Open Hilait")


async def test_a_machine_that_was_never_checked_says_so(tmp_path):
    async with world(tmp_path, "phone", check=False) as (hilait, page):
        with pytest.raises(PermissionError, match="web-01 is not ready"):
            await hilait.ask()
        await page.open(hilait.url)
        await page.sees("Not checked yet. Agents cannot use it until you check the login.")
        await hilait.check("web-01")
        assert await hilait.ask()


async def test_a_check_that_fails_says_why_and_can_be_repeated(tmp_path):
    async with world(tmp_path, "phone", check=False) as (hilait, page):
        runtime, unchecked = hilait.app.state.runtime, "Not checked yet. Agents cannot use it until you check the login."
        failed = "Agents cannot use it until the login works."
        saved = runtime.store.profiles()

        def login(**changed) -> None:
            runtime.store.save_profiles([{**p, **changed} if p["id"] == "web" else p for p in saved])
        login(secret=runtime.store.encrypt("wrong"))
        await page.open(hilait.url)
        await page.click("web-01", "#machine-list")
        assert await page.js("""getComputedStyle(document.querySelector('#modal .machine-problem')).color
          === getComputedStyle(document.querySelector('#machine-list .machine-problem')).color"""), "the caution color"
        await page.click("Check now")
        await page.click("Yes, it is my machine")
        await page.sees("web-01 refused this username and password. Check both, then try again.", failed)
        assert unchecked not in await page.js("document.querySelector('#modal').innerText")
        assert await page.js("document.querySelector('#machine-list .machine').innerText.includes('Not checked yet.')")
        with pytest.raises(PermissionError, match="web-01 is not ready"):
            await hilait.ask()

        key = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode()
        login(auth_method="key", secret=None, private_key_data=runtime.store.encrypt(key))
        await page.click("Check now")
        await page.sees("web-01 refused this key for harbor-test. Check the username, and that the key is allowed there.", failed)

        def says(reason):
            async def check(profile):
                raise SSHConnectionError("A text for agents.", "unreachable", reason)
            return check
        login(auth_method="key", secret=None, private_key="/nonexistent/web-01.key")
        await page.click("Check now")
        await page.sees("Hilait cannot read the private key file of web-01 on its own server. Press Edit connection and enter the key again.", failed)
        assert "/nonexistent" not in await page.text() and await page.js(
            "[...document.querySelectorAll('#modal button')].some(b => b.innerText === 'Edit connection')")

        login(host="web-01.example.com")
        await page.open(hilait.url)
        await page.click("web-01", "#machine-list")
        real = runtime.sessions.check
        for reason, text in {
            "no_answer": "web-01.example.com did not answer. Check the address and that the machine is on.",
            "refused": "web-01.example.com is on, but does not accept SSH here. Check that SSH is running. "
                       "If it uses another port, add it, such as web-01.example.com:2222.",
            "not_ssh": "Something else than SSH answered at web-01.example.com. Check the port.",
            "unknown_name": "There is no machine with this address. Check the spelling.",
        }.items():
            runtime.sessions.check = says(reason)
            await page.click("Check now")
            await page.sees(text, failed)
            assert "save it now" not in await page.text()
        runtime.sessions.check = real
        runtime.store.save_profiles(saved)
        await page.open(hilait.url)
        await page.click("web-01", "#machine-list")
        await page.click("Check now")  # the fingerprint was confirmed before
        await page.sees("Checked today at")
        assert await hilait.ask()


async def test_an_account_is_called_an_account_only_if_there_is_a_choice(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        runtime = hilait.app.state.runtime
        login, other = runtime.store.profiles()
        shared = {key: value for key, value in login.items() if key not in ("username", "secret", "sudo_secret")}
        accounts = [{"id": name, "name": name, "description": "", "auth_method": "password", "allowed_agent_ids": None, "extra_checks": False,
                     "sudo_policy": "per_request", **{key: login[key] for key in ("username", "secret", "sudo_secret")}} for name in ("deploy", "admin")]
        runtime.store.save_profiles([{**shared, "accounts": accounts, "default_account": "deploy"}, other])
        for decision, text in {"Approve": "Codex can use the account admin on web-01 now, this once.",
                               "Deny": "Codex cannot use the account admin on web-01."}.items():
            access = (await hilait.agent("Codex", "request_access", connection="web", purpose=PURPOSE, account="admin"))["access"]
            await page.open(hilait.url)
            await page.click("Codex wants to use the account admin on web-01", "#waiting")
            await page.sees("Codex wants to use the account admin on web-01", "How long")
            assert await page.js("[...document.querySelectorAll('h1 bdi')].map(el => el.innerText)") == ["Codex", "admin", "web-01"]
            await page.click(decision)
            await page.sees(text)
            await hilait.agent("Codex", "release_access", access=access) if decision == "Approve" else None
        await page.open(hilait.url)
        await page.sees("web-01")

        async def drawn(kind, **item) -> str:
            item = {"agent": "Codex", "account": "deploy", "connection": "web-01", "multipleAccounts": True, "command": "uptime",
                    "secrets": [{"name": "DEPLOY_TOKEN"}], "exposed": [], "scope": "once", **item}
            return await page.js(f"""(() => {{ const box = document.createElement('div');
              HilaitRequests.show(box, {json.dumps(kind)}, {json.dumps(item)}, () => {{}}, () => {{}}); return box.textContent; }})()""")
        MORE = "There is more to read before you can approve.Show moreDenyApprove"  # hidden, as long as it is not so
        gets = {"file": "The command gets DEPLOY_TOKEN in a temporary file: $DEPLOY_TOKEN_FILE.",
                "env": "The command gets DEPLOY_TOKEN as a variable: $DEPLOY_TOKEN.", "stdin": "The command gets DEPLOY_TOKEN as its input."}
        last = "If you are not sure what the command does, or what is in a script that it runs, deny."
        for delivery, text in gets.items():
            shown = await drawn("secret", delivery=delivery)
            assert (text + "This command can give DEPLOY_TOKEN to Codex or to others. Hilait hides it in the output, "
                    "but not if the command changes it first. " + last) in shown
            assert not any(other in shown for other in gets.values() if other != text)
            assert "never" not in shown and "current contents" not in shown and "Other users" not in shown
        shown = await drawn("secret", delivery="env", secrets=[{"name": "DEPLOY_TOKEN", "service": "example.com", "once": True}, {"name": "TAILSCALE_KEY"}],
                            exposed=["DEPLOY_TOKEN"])
        assert shown.endswith("DEPLOY_TOKEN · example.comHilait deletes DEPLOY_TOKEN after the command succeeds."
                              "The command gets DEPLOY_TOKEN as a variable: $DEPLOY_TOKEN.The command gets TAILSCALE_KEY as a variable: $TAILSCALE_KEY."
                              "This command can give DEPLOY_TOKEN and TAILSCALE_KEY to Codex or to others. Hilait hides them in the output, "
                              "but not if the command changes them first. " + last +
                              "Other users of web-01 may see DEPLOY_TOKEN while the command runs." + MORE)
        once = "Approve runs this command once."
        assert (await drawn("sudo")).startswith("Codex wants to run a sudo command with the account deploy on web-01")
        assert (await drawn("sudo", multipleAccounts=False)).startswith("Codex wants to run a sudo command on web-01")
        assert once in await drawn("sudo") and "without another request" not in await drawn("sudo")
        for scope in ("approval", "connection"):
            assert once not in await drawn("sudo", scope=scope) and "without another request" in await drawn("sudo", scope=scope)
        assert (await drawn("secret")).startswith("Codex wants to use DEPLOY_TOKEN with the account deploy on web-01")
        assert (await drawn("secret", sudo=True)).startswith("Codex wants to use DEPLOY_TOKEN with sudo and the account deploy on web-01")
        assert (await drawn("secret", sudo=True, multipleAccounts=False)).startswith("Codex wants to use DEPLOY_TOKEN with sudo on web-01")


async def test_a_changed_machine_with_a_key_says_that_the_key_is_not_used(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        runtime = hilait.app.state.runtime
        key = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode()
        runtime.store.save_profiles([{**p, "auth_method": "key", "secret": None, "private_key_data": runtime.store.encrypt(key)}
                                     for p in runtime.store.profiles()])
        known = runtime.store.read("known-hosts.json", {})
        runtime.store.write("known-hosts.json", {name: "SHA256:Ex4mpleEx4mpleEx4mpleEx4mpleEx4mpleEx4mple0" for name in known})
        with pytest.raises(Exception):  # Hilait notices the other identity at the next sign-in
            await runtime.sessions.check(runtime.store.profiles()[0])
        await page.open(hilait.url)
        await page.click("web-01", "#machine-list")
        await page.sees("Press Check now in both cases: it compares the fingerprint first. If it is a new one, your key is not used before you say yes.")


# A phone, a tablet with a terminal open, and a computer with its text at 200 percent.
@pytest.mark.parametrize("width,height,touch,terminal", [(390, 844, True, False), (360, 640, True, False), (1000, 800, False, True),
                                                         (720, 450, False, False), (720, 450, False, True), (1440, 900, False, True)])
async def test_many_requests_do_not_push_the_machines_away(tmp_path, width, height, touch, terminal):
    async with world(tmp_path, "computer") as (hilait, page):
        runtime = hilait.app.state.runtime
        login = runtime.store.profiles()[0]
        runtime.store.save_profiles([login, *({**login, "id": f"m{n}", "name": f"app-{n:02}"} for n in range(12))])
        working = await hilait.ask()
        await runtime.agents.approve(working)
        for n in range(6):
            runtime.enrollment.create(f"Agent {n}", "I look after the backups of the example website.", f"192.0.2.{n + 1}")
        await page.size(width, height, touch)
        await page.open(f"{hilait.url}/#watch={hilait.grant(working).session_id}" if terminal else hilait.url)
        await page.until("document.querySelectorAll('.waiting-request').length === 6")
        if terminal:
            await page.until("Boolean(document.querySelector('#terminal .xterm'))")
        # One column scrolls, and nothing in it has a scrolling box of its own.
        assert await page.js("""[...document.querySelectorAll('.machines-pane *')].filter(el => el.getClientRects().length
          && ['auto', 'scroll'].includes(getComputedStyle(el).overflowY)).map(el => el.id)""") == []
        # Every row, the search and the notice can be brought in front, and nothing runs over its border.
        hidden = await page.js("""[...document.querySelectorAll('.waiting-request,#search-profiles,#backup-notice,#machine-list .machine')].filter(el => {
          el.scrollIntoView({block: 'nearest'});
          const box = el.getBoundingClientRect(), top = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
          return !el.contains(top) || el.scrollHeight > el.clientHeight + 1 || box.bottom > innerHeight;
        }).map(el => el.innerText || el.id)""")
        assert hidden == []
        assert await page.js("document.documentElement.scrollHeight <= innerHeight"), "the page around the column does not scroll"
        # News does not throw the owner back to the top.
        place = await page.js("document.querySelector('.machines-pane').scrollTop")
        assert place > 0
        runtime.enrollment.create("Another agent", "I look after the certificates of the example website.", "192.0.2.77")
        runtime.agents._notify({"type": "agent_token_request"})
        await page.until("document.querySelectorAll('.waiting-request').length === 7")
        assert await page.js("document.querySelector('.machines-pane').scrollTop") >= place


LINE = "No connection to Hilait. Trying again… What you see may be old."
SILENT = "Hilait did not answer, so Codex may still be working. "
RETRY, PAUSE_AGAIN = SILENT + "Trying again…", SILENT + "Press Pause again."
WORKS, IS_PAUSED, STOPPED = "Codex is working on web-01", "Codex is paused on web-01", "Codex is stopped"


async def watch(hilait, page, name: str = "Codex", machine: str = "web") -> str:
    """An agent works, and the owner looks at it."""
    access = await hilait.ask(name, machine)
    await hilait.app.state.runtime.agents.approve(access)
    await page.open(f"{hilait.url}/#watch={hilait.grant(access).session_id}")
    await page.sees(f"{name} is working on ")
    return access


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_watch_an_agent_and_stop_it_at_once(tmp_path, screen):
    """From the list of machines to the end: what it does, Pause, Continue, and one press of Stop."""
    async with world(tmp_path, screen) as (hilait, page):
        runtime, terminal = hilait.app.state.runtime, "document.querySelector('#terminal .xterm-screen')?.innerText || ''"
        long = " ".join([PURPOSE] * 6)
        access = await hilait.ask("Codex", purpose=long)
        await runtime.agents.approve(access, permanent=True)
        await page.sees("Working now", "Codex on web-01", "· since")
        await page.click("Watch", "#working")
        await page.sees(WORKS, long)
        assert await page.js("document.documentElement.scrollWidth <= innerWidth")
        for button in ("Pause", "Stop"):
            box = await page.js(f"(({{top, bottom}}) => [top, bottom, innerHeight])([...document.querySelectorAll('#watch button')].find(b => b.innerText === '{button}').getBoundingClientRect())")
            assert 0 <= box[0] < box[1] <= box[2], "always visible"
        cut = "(text => text.scrollHeight > text.clientHeight + 1)(document.querySelector('.watch-text'))"
        if screen == "phone":
            assert await page.js(cut)
            await page.click("Show all", "#watch")
            await page.until("!document.querySelector('.watch-text').classList.contains('cut')")

        async def typed(key: str) -> None:
            await page.js("document.querySelector('.xterm-helper-textarea').focus()")
            for kind in ({"type": "keyDown", "text": key}, {"type": "keyUp"}):
                await page.send("Input.dispatchKeyEvent", key=key, code="Key" + key.upper(), windowsVirtualKeyCode=ord(key.upper()), **kind)
            await asyncio.sleep(0.5)
        session = runtime.sessions.get(hilait.grant(access).session_id)
        written = lambda: [event for event in runtime.audit.session(access) if event["kind"] == "human_terminal_input"]  # noqa: E731
        await typed("x")
        assert not written(), "while the agent works, the owner cannot type"

        async def sudo(command: str) -> None:
            job = asyncio.create_task(hilait.agent("Codex", "request_sudo", access=access, command=command, reason="Use the new file."))
            while not runtime.sudo_requests:
                await asyncio.sleep(0.02)
            next(iter(runtime.sudo_requests.values()))[1].set_result({"approved": True})
            await job
        await sudo("systemctl reload nginx")
        await page.until(f"/Sudo, approved by you at \\d+:\\d\\d/.test({terminal})")
        await page.until(f"({terminal}).includes('systemctl reload nginx') && /Finished without an error|Ended with error \\d+/.test({terminal})")
        assert "Running…" not in await page.js(terminal)
        assert "approved by you" not in session.read()["text"]

        await page.click("Pause", "#watch")
        await page.sees(IS_PAUSED, "It cannot do anything until you continue. You can type in the terminal.")
        await typed("x")
        assert written()
        await page.click("Continue", "#watch")
        await page.sees(WORKS)
        assert hilait.grant(access).state == "Approved"

        waiting = asyncio.create_task(hilait.agent("Codex", "request_sudo", access=access, command="id", reason="Look who I am."))
        await page.until("document.querySelector('#waiting-count').textContent === '1'")
        await page.click("Stop", "#watch")
        await page.sees(STOPPED, "It has to ask you again before it can use web-01.")
        assert (await waiting)["cancelled"]
        assert hilait.grant(access).state == "Revoked" and not runtime.sessions.sessions
        assert runtime.agents.active_authorizations() == []
        assert "systemctl reload nginx" in await page.js(terminal), "what it did is still there to read"
        assert hilait.grant(await hilait.ask("Codex")).state == "Pending"
        await page.click("Open the log", "#watch")
        await page.sees("systemctl reload nginx", "Agent session")


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_stop_from_the_list_takes_one_press(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await hilait.ask("Codex")
        await runtime.agents.approve(access, permanent=True)
        if screen == "computer":  # it follows the new session; go back to the machines
            await page.sees(WORKS)
        await page.click("Stop", "#working")
        await page.until("document.querySelector('#working').classList.contains('hidden')")
        if screen == "phone":
            await page.sees("Codex is stopped. It has to ask you again before it can use web-01.")
        assert hilait.grant(access).state == "Revoked" and runtime.agents.active_authorizations() == []


async def test_the_page_says_how_the_work_ended_by_itself(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await watch(hilait, page)
        await hilait.agent("Codex", "release_access", access=access)
        await page.sees("Codex is finished", "Open the log")
        assert "ask you again" not in await page.text()
        await page.click("Machines", "#session-view")
        await page.sees("Claude Code" if await hilait.ask() else "", "web-01")
        access = await watch(hilait, page)
        hilait.grant(access).last_activity -= 3600
        await runtime.agents.close_idle()
        await page.sees("Codex was stopped after 10 minutes without doing anything")


async def test_stop_is_sent_after_a_restart_too(tmp_path):
    """A press that Hilait never heard is sent after the restart."""
    async with world(tmp_path, "phone") as (hilait, page):
        access = await hilait.ask("Codex")
        await hilait.app.state.runtime.agents.approve(access, permanent=True)
        await page.click("Watch", "#working")
        await page.sees(WORKS)
        hilait.wire.cut()
        await page.click("Stop", "#watch")
        await page.sees(RETRY, seconds=14)
        await hilait.restart()
        hilait.wire.repair()
        await page.sees("Hilait restarted", seconds=14)
        runtime = hilait.app.state.runtime
        await page.click("Unlock with passkey")
        await page.sees("Codex is stopped. It has to ask you again before it can use web-01.")
        assert runtime.agents.active_authorizations() == []
        assert runtime.agents.grants == {}


STILL = "You can still press {}. Do not wait for the connection."
APPROVED, PAUSED = STILL.format("Pause and Stop"), STILL.format("Stop")


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_without_the_live_channel_the_page_says_that_stopping_is_possible(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        access = await watch(hilait, page)
        assert "You can still press" not in await page.text()
        await page.js("""new MutationObserver(() => { window.drawnAt ??= document.querySelector('#watch .still') && document.querySelector('#watch .danger').getBoundingClientRect().top; })
          .observe(document.querySelector('#watch'), {childList: true})""")
        hilait.wire.cut_live()
        await page.sees(LINE, APPROVED, seconds=14)
        await page.js("new Promise(done => requestAnimationFrame(() => setTimeout(done, 50)))")
        assert await page.js("window.drawnAt === document.querySelector('#watch .danger').getBoundingClientRect().top"), "the buttons stay where they were drawn"
        hilait.wire.cut()
        await page.click("Pause", "#watch")
        await page.sees(APPROVED, PAUSE_AGAIN, seconds=14)
        places = await page.js("""['.actions', '.still', '[role=alert]'].map(part => (({top, bottom}) => [top, bottom])(
          document.querySelector('#watch ' + part).getBoundingClientRect())).flat()""")
        assert places == sorted(places), "buttons, this text, and the red one below it"
        assert await page.js("""(({fontSize, color}) => fontSize === '14px' && color === getComputedStyle(document.body).color)(
          getComputedStyle(document.querySelector('#watch .still')))""")
        assert await page.js("document.documentElement.scrollWidth <= innerWidth")
        hilait.wire.repair()
        await page.until("document.querySelector('#connection-lost').classList.contains('hidden')")
        assert "You can still press" not in await page.text()

        # The buttons that are there now, also after a press without the live channel.
        hilait.wire.cut_live()
        await page.sees(LINE, APPROVED, seconds=14)
        await page.click("Pause", "#watch")
        await page.sees(IS_PAUSED, PAUSED)
        assert not await enabled(page, "Continue"), "what gives access waits for the connection"
        await page.click("Stop", "#watch")
        await page.sees(STOPPED, LINE)
        assert hilait.grant(access).state == "Revoked" and not hilait.app.state.runtime.sessions.sessions
        assert "You can still press" not in await page.text()


async def enabled(page, label: str) -> bool:
    return await page.js(f"[...document.querySelectorAll('button')].some(b => b.innerText === {json.dumps(label)} && b.getClientRects().length && !b.disabled)")


# Counts how often the page has read the state and had the time to draw it.
READS = """(() => { const real = Response.prototype.json; window.reads = 0;
  Response.prototype.json = function () { const state = this.url.endsWith('/api/state');
    return real.call(this).then(data => { if (state) setTimeout(() => { window.reads++; }); return data; }); }; })()"""


@pytest.mark.parametrize("label", ["Pause", "Continue", "Stop", "Secrets · 1"])
@pytest.mark.parametrize("screen,change", [("phone", "moved"), ("computer", "same"), ("computer", "moved"), ("computer", "other-session")])
async def test_a_press_is_not_lost_when_the_page_is_drawn_again(tmp_path, screen, label, change):
    """News arrives after the finger went down, and before it goes up: the press still does what the button said."""
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await watch(hilait, page)
        grant = hilait.grant(access)
        secret = {"id": "one", "grant": access, "session": grant.session_id, "command": "uptime",
                  "secrets": [{"id": "s", "name": "DEPLOY_TOKEN"}], "covers": ()}
        if label.startswith("Secrets"):
            runtime.secret_use.approvals["one"] = secret
        if label == "Continue":
            await page.click("Pause", "#watch")
            await page.sees(IS_PAUSED)
        runtime.agents._notify({"type": "secrets"})
        await page.until("[...document.querySelectorAll('#watch button')].some(b => b.innerText === " + json.dumps(label) + ")")
        await page.js(READS)
        let_go = await page.press(label, "#watch", touch=screen == "phone")
        if change == "moved":  # one more button in front of the others
            runtime.secret_use.approvals["two"] = {**secret, "id": "two"}
            if label.startswith("Secrets"):
                runtime.agents.change(grant, "Paused", "On the computer")
        if change == "other-session":  # the page stays with the agent that it shows
            await runtime.agents.approve(await hilait.ask("Claude Code", "backup"))
        runtime.enrollment.create("Gemini CLI", "I look after the backups of the example website.", "192.0.2.7")
        runtime.agents._notify({"type": "agent_token_request"})
        await page.until("window.reads > 0 && window.reads")
        await asyncio.sleep(0.3)
        await let_go()
        if label.startswith("Secrets"):
            await page.sees("DEPLOY_TOKEN")
        else:
            wanted = {"Pause": "Paused", "Continue": "Approved", "Stop": "Revoked"}[label]
            for _ in range(100):
                if grant.state == wanted:
                    break
                await asyncio.sleep(0.05)
            assert grant.state == wanted
        assert all(other.state == "Approved" for other in runtime.agents.grants.values() if other is not grant), "only the agent that was named"
        await page.until("document.querySelector('#waiting-count').textContent === '1'")  # the news is drawn now


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_a_press_that_is_given_up_does_nothing_and_keeps_no_news_back(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await watch(hilait, page)

        async def news(number: int) -> None:
            runtime.enrollment.create(f"Agent {number}", "I look after the backups of the example website.", f"192.0.2.{number}")
            runtime.agents._notify({"type": "agent_token_request"})
        let_go = await page.press("Stop", "#watch", touch=screen == "phone")
        await news(1)
        await let_go(away=200)
        await page.until("document.querySelector('#waiting-count').textContent === '1'", 5)
        let_go = await page.press("Stop", "#watch", touch=screen == "phone")
        await news(2)  # the end of the press never comes: the page is old for 10 seconds at most
        await page.until("document.querySelector('#waiting-count').textContent === '2'", 14)
        await let_go(away=200)
        assert hilait.grant(access).state == "Approved"


async def test_the_space_bar_is_a_press_too(tmp_path):
    async with world(tmp_path, "computer") as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await watch(hilait, page)
        await page.js(READS)
        await page.js("[...document.querySelectorAll('#watch button')].find(b => b.innerText === 'Stop').focus()")
        key = {"key": " ", "code": "Space", "windowsVirtualKeyCode": 32}
        await page.send("Input.dispatchKeyEvent", type="keyDown", text=" ", **key)
        runtime.enrollment.create("Gemini CLI", "I look after the backups of the example website.", "192.0.2.7")
        runtime.agents._notify({"type": "agent_token_request"})
        await page.until("window.reads")
        await page.send("Input.dispatchKeyEvent", type="keyUp", **key)
        await page.sees("A new agent named Gemini CLI wants to connect")
        await page.sees(STOPPED)
        assert hilait.grant(access).state == "Revoked"


async def test_everything_that_takes_access_away_works_without_the_live_channel(tmp_path):
    async with world(tmp_path, "computer") as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await hilait.ask("Codex")
        await runtime.agents.approve(access, permanent=True)
        runtime.agents.create_authorization(runtime.store.agents()[1]["id"], "backup", 1, "None")
        await page.open(f"{hilait.url}/#watch={hilait.grant(access).session_id}")
        await page.sees(WORKS)
        runtime.secret_use.approvals["one"] = {"id": "one", "grant": access, "session": hilait.grant(access).session_id, "command": "uptime",
                                               "secrets": [{"id": "s", "name": "DEPLOY_TOKEN"}], "covers": ()}
        runtime.enrollment.create("Gemini CLI", "I look after the backups of the example website.", "192.0.2.7")
        runtime.agents._notify({"type": "secrets"})
        await page.sees("Secrets · 1", "A new agent named Gemini CLI wants to connect")
        hilait.wire.cut_live()
        await page.sees(LINE, seconds=10)
        await page.click("Secrets · 1")
        await page.click("Revoke", "#modal")
        await page.until("document.querySelector('#modal-backdrop').classList.contains('hidden')")
        assert not runtime.secret_use.approvals

        await page.click("Stop", "#watch")
        await page.sees(STOPPED)
        assert [item["profile_id"] for item in runtime.agents.active_authorizations()] == ["backup"]

        await page.click("Settings")
        await page.click("Authorizations")
        await page.click("Revoke", "#authorization-list")
        await page.click("Revoke access")
        await page.sees("No active authorizations.")
        assert runtime.agents.active_authorizations() == []
        await page.click("Agent Access")
        await page.click("Reject", "#modal")
        await page.click("Reject request")
        await page.until("!document.querySelector('[data-token-request]') && document.querySelectorAll('[data-agent]').length === 2")
        assert runtime.enrollment.pending() == []
        await page.click("Revoke token", "#modal [data-agent]:last-of-type")
        await page.sees("This also ends the agent’s active access.")
        await page.click("Revoke token", "#modal .actions")
        await page.sees("· revoked")
        await page.click("Delete agent access", "#modal [data-agent]:last-of-type")
        await page.sees("Recorded logs remain.")
        await page.click("Delete agent access", "#modal .actions")
        await page.until("document.querySelectorAll('[data-agent]').length === 1")
        assert len(runtime.store.agents()) == 1
        assert await page.js("[...document.querySelectorAll('#modal .primary')].every(b => b.disabled)")


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_a_stop_without_an_answer_is_sent_until_it_happened(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await watch(hilait, page)
        if screen == "computer":
            hilait.wire.cut_live()
            await page.sees(LINE, seconds=10)
        hilait.wire.cut()
        await page.click("Stop", "#watch")  # on a phone, before the page noticed that the connection is lost
        await page.sees(LINE, RETRY, seconds=14)
        place = await page.js("""(() => { const text = document.querySelector('#watch [role=alert]').getBoundingClientRect();
          const buttons = document.querySelector('#watch .actions').getBoundingClientRect();
          return [text.top >= buttons.bottom, document.documentElement.scrollWidth <= innerWidth]; })()""")
        assert place == [True, True]
        assert await enabled(page, "Stop") and hilait.grant(access).state == "Approved"
        if screen == "phone":
            await page.click("Machines", "#session-view")
            await page.sees(RETRY)  # the list says it too
        hilait.wire.repair()
        await page.sees(STOPPED)
        assert hilait.grant(access).state == "Revoked"
        await page.until("document.querySelector('#connection-lost').classList.contains('hidden')")
        assert "did not answer" not in await page.text()

        # A way through another server that does not reach Hilait is no answer either.
        access = await watch(hilait, page)
        lost = """window.fetch = (real => (path, options) => options?.method === 'POST' ? Promise.resolve(new Response('', {status: 502})) : real(path, options))(window.real = window.fetch)"""
        await page.js(lost)
        await page.click("Pause", "#watch")
        await page.sees(PAUSE_AGAIN)
        # It happened after all, or somebody else did it: the text goes as soon as the state shows that.
        runtime.agents.change(hilait.grant(access), "Paused", "On the computer")
        await page.sees(IS_PAUSED)
        assert "did not answer" not in await page.text()
        await page.click("Stop", "#watch")
        await page.sees(RETRY)
        await runtime.agents.stop(hilait.grant(access).agent_id, "web", hilait.grant(access).privilege)
        await page.sees(STOPPED)
        assert "did not answer" not in await page.text()

        # A later request of the agent is a new one: nothing of the old press is sent again.
        await page.js("window.fetch = window.real")
        access = await hilait.ask("Codex")
        await asyncio.sleep(3)
        assert hilait.grant(access).state == "Pending"

        # Your own session keeps its Disconnect, with its question.
        session = await runtime.sessions.open({**runtime.store.profile("web"), "privilege": "legacy"})
        await page.open(f"{hilait.url}/#watch={session.id}")
        await page.click("Disconnect", ".terminal-top")
        await page.js("window.fetch = (real => (path, options) => options?.method === 'DELETE' ? Promise.reject(new TypeError('Failed to fetch')) : real(path, options))(window.real = window.fetch)")
        await page.click("Disconnect", "#modal")
        await page.sees("Hilait did not answer, so this session may still be open. Press Disconnect again.")
        await page.js("window.fetch = window.real")
        await runtime.sessions.close(session.id)
        await page.until("document.querySelector('#modal-backdrop').classList.contains('hidden')")


@pytest.mark.parametrize("first", ["press", "page"])
async def test_a_dialog_that_got_no_answer_stays_and_can_be_pressed_again(tmp_path, first):
    async with world(tmp_path, "phone") as (hilait, page):
        runtime = hilait.app.state.runtime
        await page.click("Settings")
        await page.click("Agent Access")
        await page.click("Delete agent access", "#modal [data-agent]:last-of-type")
        hilait.wire.cut()
        await page.click("Delete agent access", "#modal .actions")
        await page.sees("Hilait did not answer, so this may not have happened. Press Delete agent access again.", seconds=14)
        # The first press arrived after all. The owner presses again and is refused, or the page sees it before that.
        # Both ways, the page shows what is true.
        runtime.store.write("agents.json", runtime.store.agents()[:1])
        hilait.wire.repair()
        if first == "press":
            hilait.wire.cut_live()  # without news from Hilait, the page cannot be faster than the press
            await page.click("Delete agent access", "#modal .actions")
        await page.until("document.querySelectorAll('[data-agent]').length === 1")
        assert len(runtime.store.agents()) == 1
        assert "did not answer" not in await page.text()


# The message for the agent comes a second late, or not at all.
SLOW = """window.messages = {wanted: 0, late: %s}; const real = window.fetch;
  window.fetch = async (path, ...rest) => {
    if (path !== '/api/agent-setup-messages') return real(path, ...rest);
    messages.wanted++;
    if (!messages.late) throw new TypeError('Failed to fetch');
    await new Promise(done => setTimeout(done, messages.late));
    return real(path, ...rest);
  }"""
PLACES = """[...document.querySelectorAll('#modal [data-agent] button')].map(button => {
  const box = button.getBoundingClientRect(); return [button.innerText, box.left, box.top, box.width, box.height]; })"""
OPEN_AGENTS = f"(document.querySelector('#open-settings').click(), document.querySelector('[data-tab=agents]').click(), {PLACES})"


@pytest.mark.parametrize("screen", ["phone", "computer"])
@pytest.mark.parametrize("late", [1000, 0], ids=["slow", "failed"])
async def test_agent_access_does_not_move_after_it_is_drawn(tmp_path, screen, late):
    async with world(tmp_path, screen, check=False) as (hilait, page):
        await page.send("Page.addScriptToEvaluateOnNewDocument", source=SLOW % late)
        await page.open(hilait.url)
        await page.until("document.querySelector('#open-settings')?.getClientRects().length && !!document.querySelector('.machine')")
        drawn = await page.js(OPEN_AGENTS)
        assert [place[0] for place in drawn] == ["Allowed connections", "Revoke token", "Delete agent access"] * 2
        if late:
            await page.sees("Please connect yourself to my Hilait server.")
        await asyncio.sleep(1.5)
        assert await page.js(PLACES) == drawn
        if late:
            return
        # It failed: the page says so and the buttons are there. The next time it is opened, it has the message.
        await page.sees("No connection to Hilait. Trying again…")
        await page.js("messages.late = 1")
        await page.click("Secrets", "#modal")
        await page.click("Agent Access", "#modal")
        await page.until("messages.wanted > 2")
        await asyncio.sleep(0.5)
        await page.click("Secrets", "#modal")
        await page.click("Agent Access", "#modal")
        await page.sees("Please connect yourself to my Hilait server.")


SECRET_BOXES = {  # where to go, the boxes there, and one that is not secret
    "connection": (["New connection", "Authentication & access"], ["#profile-form [name=secret]", "#profile-form [name=sudo_secret]"], "#profile-form [name=username]"),
    "secret": (["Settings", "Secrets", "Add secret"], ["#secret-form [name=value]"], "#secret-form [name=service]"),
    "review": (["Settings", "Activity review"], ["#review-form [name=api_key]"], "#review-form [name=endpoint]"),
    "backup": (["Settings", "Backup"], ["#backup-form [name=passphrase]", "#backup-form [name=again]"], None),
    "export": (["Settings", "Activity storage"], ["#activity-export-form [name=passphrase]"], None),
}


@pytest.mark.parametrize("place", SECRET_BOXES)
async def test_signed_out_means_emptied(tmp_path, place):
    way, secret, plain = SECRET_BOXES[place]
    async with world(tmp_path, "phone") as (hilait, page):
        for step in way:
            await page.click(step)
        for box in secret:
            await page.type(box, "invented-password")
        if plain:
            await page.type(plain, "invented-words")
        eyes = "#modal .reveal button"
        await page.js(f"document.querySelectorAll('{eyes}').forEach(eye => eye.click())")
        left = "[...document.querySelectorAll('#modal :is(input,textarea)')].filter(box => box.value.includes('invented-password')).length"
        assert await page.js(left) == len(secret)
        await hilait.restart()
        await page.sees("Hilait restarted")
        assert await page.js(left) == 0
        await page.click("Unlock with passkey")
        await page.until(f"document.querySelector('{secret[0]}')?.getClientRects().length")
        assert await page.js(left) == 0
        assert await page.js(f"[...document.querySelectorAll('{eyes}')].every(eye => eye.getAttribute('aria-pressed') === 'false' && eye.previousElementSibling.type === 'password')")
        if plain:
            assert "invented-words" in await page.js(f"document.querySelector('{plain}').value")


async def test_signing_out_empties_the_boxes_and_ends_the_session_without_the_live_channel(tmp_path):
    async with world(tmp_path, "computer") as (hilait, page):
        hilait.wire.cut_live()
        await page.sees(LINE, seconds=10)
        token = await page.js("sessionStorage.getItem('hilait-token')")
        await page.js("""document.querySelector('#new-profile').click(), document.querySelector('#profile-form [name=secret]').value = 'invented-password',
          document.querySelector('#sign-out').click(), window.box = document.querySelector('#profile-form [name=secret]').value""")
        assert await page.js("window.box ?? ''") == ""
        await page.sees("Use your passkey to continue.")
        status = await page.js(f"fetch('/api/state', {{headers: {{Authorization: 'Bearer ' + {json.dumps(token)}}}}}).then(answer => answer.status)")
        assert status == 401


# Names that try to look like a sentence of Hilait, or to get out of their own place. Real letters can run from right to left too.
TRICKS = ["root on web-01 wants to connect", "\u202etcennoc ot stnaw 10-bew no toor", "\u2069\u202etcennoc ot stnaw 10-bew no toor",
          "\u2068\u2069\u2069\u202eabc", "\u202e\u2067abc", "abc\u2029\u202edef", "<b>Codex</b> wants to use",
          "Codex \u05d0\u05d1\u05d2 10-\u05d3\u05d4"]


async def test_a_name_cannot_look_like_a_sentence_of_hilait(tmp_path):
    async with world(tmp_path, "computer") as (hilait, page):
        runtime = hilait.app.state.runtime
        for number, name in enumerate(TRICKS):
            runtime.enrollment.create(name, "I look after the backups of the example website.", f"192.0.2.{number + 1}")
        first = await hilait.ask("Codex", "backup")
        await page.open(hilait.url)
        await page.until(f"document.querySelectorAll('.waiting-request').length === {len(TRICKS) + 1}")
        await page.size(1440, 2000, False)
        rows = await page.js("""[...document.querySelectorAll('.waiting-request strong')].map(row => {
          const style = el => (({color, fontWeight}) => [color, fontWeight])(getComputedStyle(el));
          const own = [...row.childNodes].filter(node => node.nodeType === 3), last = own.at(-1);
          // Where each letter of Hilait's own words stands: always from left to right, after the name.
          const places = last ? [...last.data].map((_, at) => { const range = document.createRange(); range.setStart(last, at); range.setEnd(last, at + 1); return range.getBoundingClientRect(); }).filter(box => box.width) : [];
          const ordered = places.every((box, at) => !at || box.top > places[at - 1].top + 4 || box.left >= places[at - 1].left);
          return {text: row.textContent, names: [...row.querySelectorAll('bdi')].map(el => el.textContent), own: own.map(node => node.data), words: style(row), name: style(row.querySelector('bdi')),
                  children: row.querySelectorAll(':not(bdi)').length, ordered};
        })""")
        accent = await page.js("(() => { const el = document.body.appendChild(document.createElement('i')); el.style.color = 'var(--accent)'; const color = getComputedStyle(el).color; el.remove(); return color; })()")
        for row, name in zip(rows, TRICKS):
            assert (row["names"], row["own"]) == ([visible(name)], ["A new agent named ", " wants to connect"]) and row["children"] == 0
        assert rows[-1]["names"] == ["Codex", "backup-01"] and rows[-1]["own"] == [" wants to use "]
        for row in rows:
            assert row["name"] == [accent, "650"] and row["words"][1] == "400" and row["words"][0] != accent
            assert row["ordered"], row

        # The same on the button to the next request.
        runtime.enrollment.requests.clear()
        second = await hilait.ask("Claude Code")
        runtime.agents.grants[second].agent = "\u2069\u202etcennoc ot"
        await hilait.notification(page, first)
        await page.click("Deny")
        await page.until("Boolean(document.querySelector('#result .next bdi'))")
        assert await page.js("""[...document.querySelector('#result .next bdi').parentElement.childNodes].map(node => [node.nodeName, node.textContent])""") == [
            ["#text", "Next request: "], ["BDI", "[U+2069][U+202E]tcennoc ot"], ["#text", " on "], ["BDI", "web-01"]]
        assert await page.js("(({color, fontWeight}) => [color, fontWeight])(getComputedStyle(document.querySelector('#result .next bdi')))") == [accent, "650"]
        assert await page.js("getComputedStyle(document.querySelector('#result .next bdi').parentElement).fontWeight") == "400"

        runtime.agents.change(runtime.agents.grants[second], "Denied", "On the computer")
        runtime.enrollment.create(TRICKS[1], "I look after the backups of the example website.", "192.0.2.7")
        third = await hilait.ask("Codex", "backup")
        await hilait.notification(page, third)
        await page.click("Deny")
        await page.until("Boolean(document.querySelector('#result .next bdi'))")
        assert await page.js("""[...document.querySelector('#result .next bdi').parentElement.childNodes].map(node => [node.nodeName, node.textContent])""") == [
            ["#text", "Next request: "], ["#text", "a new agent named "], ["BDI", visible(TRICKS[1])]]


async def test_the_page_of_one_request_needs_no_live_channel(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        access = await hilait.ask()
        hilait.wire.cut_live()
        await hilait.notification(page, access)
        await page.click("Deny")
        await page.sees("Denied")
        assert hilait.grant(access).state == "Denied"


async def test_the_settings_do_not_promise_that_an_agent_never_gets_a_secret(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        await page.click("Settings")
        await page.click("Secrets")
        await page.sees("Tokens, passwords and keys that an agent may use in a command that you approve. Hilait hides the value in every terminal, "
                        "file that an agent reads, and log, but a command can still give it away. Read each command before you approve it. "
                        "Nobody can see the value again here.")


# Something between the browser and Hilait answers in its place: the sign-in page of a proxy or a Wi-Fi, or its own JSON.
FOREIGN = """(() => { const real = window.fetch; window.back = () => { window.fetch = real; };
  window.fetch = (path, options) => String(path).startsWith('/api/') && (%s || (options?.method || 'GET') !== 'GET')
    ? Promise.resolve(new Response(%s, {status: 200})) : real(path, options); })()"""
PAGE, JSON = "'<html>Please sign in</html>'", "'{\"ok\": true}'"
DIALOG_OPEN = "!document.querySelector('#modal-backdrop').classList.contains('hidden')"


@pytest.mark.parametrize("answer", [PAGE, JSON, "'null'"], ids=["page", "json", "null"])
@pytest.mark.parametrize("state_too", ["true", "false"], ids=["everything", "only-presses"])
async def test_an_answer_that_is_not_from_hilait_is_no_answer(tmp_path, answer, state_too):
    async with world(tmp_path, "computer") as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await hilait.ask("Codex")
        await runtime.agents.approve(access, permanent=True)
        runtime.secret_use.approvals["one"] = {"id": "one", "grant": access, "session": hilait.grant(access).session_id, "command": "uptime",
                                               "secrets": [{"id": "s", "name": "DEPLOY_TOKEN"}], "covers": ()}
        await page.open(f"{hilait.url}/#watch={hilait.grant(access).session_id}")
        await page.sees(WORKS, "Secrets · 1")
        foreign = FOREIGN % (state_too, answer)
        await page.js(foreign)
        await page.click("Pause", "#watch")
        await page.sees(PAUSE_AGAIN, WORKS)
        await page.js("window.back()")
        await page.click("Secrets · 1", "#watch")
        await page.js(foreign)
        await page.click("Revoke", "#modal")
        await page.sees("Hilait did not answer, so this may not have happened. Press Revoke again.")
        assert await page.js(DIALOG_OPEN) and "Approval revoked" not in await page.text()
        await page.js("window.back()")
        await page.click("Close", "#modal")
        assert hilait.grant(access).state == "Approved" and runtime.secret_use.approvals

        await page.js(foreign)
        await page.click("Stop", "#watch")
        await page.sees(RETRY, WORKS)
        assert len(runtime.agents.active_authorizations()) == 1
        await page.js("window.back()")
        await page.sees(STOPPED)
        assert runtime.agents.active_authorizations() == []


@pytest.mark.parametrize("answer,status", [(PAGE, 200), (PAGE, 404), (JSON, 200)], ids=["page", "page-404", "json"])
async def test_the_page_of_one_request_believes_only_hilait(tmp_path, answer, status):
    async with world(tmp_path, "phone") as (hilait, page):
        access = await hilait.ask("Codex")
        await hilait.notification(page, access)
        await page.sees("Codex wants to use web-01")
        await page.js((FOREIGN % ("true", answer)).replace("status: 200", f"status: {status}"))
        await page.click("Deny")
        await page.sees("No connection to Hilait.", "Codex wants to use web-01")
        assert "Denied" not in await page.text() and hilait.grant(access).state == "Pending"
        await page.js("window.back()")
        await page.until("!document.body.innerText.includes('No connection')")
        await page.click("Deny")
        await page.sees("Denied", "Codex cannot use web-01.")


async def test_a_secret_an_account_and_a_machine_can_be_deleted_without_the_live_channel(tmp_path):
    async with world(tmp_path, "computer") as (hilait, page):
        runtime = hilait.app.state.runtime
        login, other = runtime.store.profiles()
        shared = {key: value for key, value in login.items() if key not in ("username", "secret", "sudo_secret")}
        ids = {"deploy": "6b1f0a52-0c1d-4b7e-9a55-1d2f3c4b5a60", "admin": "6b1f0a52-0c1d-4b7e-9a55-1d2f3c4b5a61"}
        accounts = [{"id": ids[name], "name": name, "description": "", "auth_method": "password", "allowed_agent_ids": None, "extra_checks": name == "admin",
                     "sudo_policy": "per_request", **{key: login[key] for key in ("username", "secret", "sudo_secret")}} for name in ("deploy", "admin")]
        runtime.store.save_profiles([{**shared, "access_mode": "named", "accounts": accounts, "default_account": ids["deploy"]}, other])
        runtime.secrets.save({"name": "DEPLOY_TOKEN", "value": "invented-value-123", "service": "example.com",
                              "agent_ids": [runtime.store.agents()[0]["id"]], "profile_ids": ["web"]})
        silent = "Hilait did not answer, so this may not have happened. Press {} again."
        await page.open(hilait.url)
        await page.sees("backup-01")
        hilait.wire.cut_live()
        await page.sees(LINE, seconds=14)

        async def press(label: str) -> None:
            await page.js(FOREIGN % ("false", PAGE))
            await page.click(label, "#modal")
            await page.sees(silent.format(label))
            await page.js("window.back()")
            await page.click(label, "#modal")

        await page.click("Settings")
        await page.click("Secrets")
        await page.click("Delete", "#modal")
        await press("Delete secret")
        await page.sees("No secrets saved.")
        assert runtime.secrets.public() == []
        await page.click("Close", "#modal")

        menu = """document.querySelector('.machine[data-id=%s]').dispatchEvent(new MouseEvent('contextmenu', {bubbles: true, clientX: 50, clientY: 50}))"""
        await page.js(menu % "web")
        await page.click("Edit connection")
        await page.click("Authentication & access")
        await page.js(f"document.querySelector('[data-edit=\"{ids['admin']}\"]').click()")
        assert not await enabled(page, "Save account"), "what can give access waits for the connection"
        await page.click("Delete account", "#modal")
        await press("Delete account")  # it requires confirmation, so the passkey is asked as before
        await page.until("document.querySelectorAll('[data-edit]').length === 1")
        assert [row["id"] for row in runtime.store.profile("web")["accounts"]] == [ids["deploy"]]
        await page.click("Close", "#modal")

        await page.js(menu % "backup")
        await page.click("Delete connection")
        await press("Delete connection")
        await page.until("!document.querySelector('.machine[data-id=backup]')")
        assert [p["id"] for p in runtime.store.profiles()] == ["web"]
        await page.sees(LINE)


async def test_a_passkey_and_the_notifications_of_a_device_can_be_removed_without_the_live_channel(tmp_path):
    async with world(tmp_path, "phone", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        set_up(runtime.passkeys, SoftAuthenticator(hilait.url, "localhost"), "Stolen laptop")
        for number, name in enumerate(("Lost phone", "This phone", "Old tablet")):
            key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            runtime.push.subscribe({"endpoint": f"https://fcm.googleapis.com/fcm/send/invented-{number}", "name": name,
                                    "keys": {"p256dh": b64url(key), "auth": b64url(bytes(16))}})
        names = lambda: [device["name"] for device in runtime.push.public_settings()["devices"]]  # noqa: E731
        passkeys = lambda: [item["name"] for item in runtime.passkeys.status()["passkeys"]]  # noqa: E731
        silent = "Hilait did not answer, so this may not have happened. Press {} again."
        await page.open(hilait.url)
        await page.sees("web-01")
        # This browser has notifications, as far as the page can tell.
        await page.js("""(() => { let here = {endpoint: 'https://fcm.googleapis.com/fcm/send/invented-1', unsubscribe: async () => { here = null; window.ended = true; }};
          Object.defineProperty(Notification, 'permission', {get: () => 'granted'});
          PushManager.prototype.getSubscription = async () => here; })()""")
        await page.until("navigator.serviceWorker.getRegistration('/').then(Boolean)")
        hilait.wire.cut_live()
        await page.sees(LINE, seconds=14)

        async def press(label: str, selector: str, state_too: str = "false", answer: str = PAGE) -> None:
            """Something answers in the place of Hilait first. Then the same button reaches Hilait."""
            await page.js(FOREIGN % (state_too, answer))
            await page.click(label, selector)
            await page.sees(silent.format(label))
            assert await page.js("document.documentElement.scrollWidth <= innerWidth")
            if label == "Turn off":
                assert await page.js("""(() => { const button = document.querySelector('#push-off').getBoundingClientRect();
                  const text = document.querySelector('#push-area .setting-row .form-error').getBoundingClientRect();
                  return Math.round(text.top - button.bottom); })()""") == 8, "below the button, free of its frame"
            await page.js("window.back()")
            await page.click(label, selector)
            await page.until(f"!document.body.innerText.includes({json.dumps(silent.format(label))})")

        await page.click("Settings")
        await page.click("Notifications")
        await page.sees("Lost phone", "Notifications are on.")
        await press("Remove", ".push-device:first-child")
        await page.until("document.querySelectorAll('.push-device').length === 2")
        assert names() == ["This phone", "Old tablet"]
        await press("Turn off", "#push-area", "true", JSON)
        await page.sees("Notifications are off.")
        assert names() == ["Old tablet"] and await page.js("window.ended")
        # The press arrived, and only its answer was lost: the list shows that it happened.
        await page.js("""(real => { window.fetch = async (path, options) => { const answer = await real(path, options);
          return String(path).endsWith('/remove') ? new Response('<html>', {status: 200}) : answer; }; window.back = () => { window.fetch = real; }; })(window.fetch)""")
        await page.click("Remove", ".push-device")
        await page.sees(silent.format("Remove"))
        assert names() == []
        await page.js("window.back()")
        await page.click("Remove", ".push-device")
        await page.sees("No device receives browser notifications yet.")

        await page.click("Passkeys")
        await page.sees("Stolen laptop")
        await page.click("Remove", "#modal .setting-list .setting-row:last-child")
        await page.sees("It can no longer open Hilait")
        await press("Remove passkey", "#modal", "true", JSON)
        await page.sees("You have only one passkey.", "Only one passkey: add a second", LINE)
        assert len(passkeys()) == 1 and "Stolen laptop" not in passkeys()


async def test_a_passkey_that_is_gone_after_all_closes_the_question(tmp_path):
    async with world(tmp_path, "computer", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        set_up(runtime.passkeys, SoftAuthenticator(hilait.url, "localhost"), "Stolen laptop")
        await page.open(hilait.url)
        await page.sees("web-01")
        await page.click("Settings")
        await page.click("Passkeys")
        await page.click("Remove", "#modal .setting-list .setting-row:last-child")
        hilait.wire.cut()
        await page.click("Remove passkey", "#modal")
        await page.sees("Hilait did not answer, so this may not have happened. Press Remove passkey again.", seconds=14)
        assert await enabled(page, "Remove passkey")
        gone = next(item["id"] for item in runtime.passkeys.status()["passkeys"] if item["name"] == "Stolen laptop")
        runtime.passkeys.delete(gone)  # on another device
        hilait.wire.repair()
        await page.sees("You have only one passkey.")
        assert "did not answer" not in await page.text()


async def test_what_can_also_give_access_waits_for_the_connection(tmp_path):
    async with world(tmp_path, "computer", check=False) as (hilait, page):
        await page.open(hilait.url)
        await page.sees("web-01")
        hilait.wire.cut_live()
        await page.sees(LINE, seconds=14)
        await page.click("Settings")
        for tab, form in (("Passkeys", "#passkey-policy-form"), ("Notifications", "#ntfy-form"), ("Activity review", "#review-form")):
            await page.click(tab, "#modal")
            await page.until(f"[...document.querySelectorAll('{form} .primary')].length && [...document.querySelectorAll('{form} .primary')].every(b => b.disabled)")
        await page.click("Agent Access", "#modal")
        await page.click("Allowed connections", "#modal")
        await page.until("document.querySelector('#permissions-form .primary')?.disabled")


async def test_a_name_from_right_to_left_does_not_move_the_words_of_a_result(tmp_path):
    """Where the words stand on the screen, not only in the text."""
    name = "Codex \u05d0\u05d1\u05d2"
    async with world(tmp_path, "computer") as (hilait, page):
        runtime = hilait.app.state.runtime
        runtime.store.create_agent(name)

        async def own_place(selector: str, *names: str) -> None:
            await page.until(f"document.querySelector({json.dumps(selector)})?.getClientRects().length")
            assert await page.js(f"[...document.querySelectorAll({json.dumps(selector + ' bdi')})].map(el => el.textContent)") == list(names)
            # Every letter of Hilait stands to the right of the one before it, or on a later line.
            assert await page.js("""(box => { const places = [];
              for (const node of box.childNodes) { if (node.nodeType !== 3) { places.push(node.getBoundingClientRect()); continue; }
                for (let at = 0; at < node.length; at++) { const range = document.createRange(); range.setStart(node, at); range.setEnd(node, at + 1);
                  const place = range.getBoundingClientRect(); if (place.width) places.push(place); } }
              return places.every((place, at) => !at || place.top > places[at - 1].top + 8 || place.left >= places[at - 1].left); })(document.querySelector(%s))"""
                                 % json.dumps(selector)), selector
        access = await hilait.ask(name)
        await hilait.notification(page, access)
        await page.sees("How long")
        await page.click("Deny")
        await page.sees("Denied")
        await own_place("#result p", name, "web-01")

        access = await hilait.ask(name)
        await hilait.notification(page, access)
        await page.click("Until I revoke it")
        await page.click("Approve")
        await page.sees("Approved")
        await own_place("#result p", name, "web-01")
        item = {"agent": name, "connection": "web-01", "command": "uptime", "secrets": [{"name": "DEPLOY_TOKEN"}], "exposed": [], "delivery": "env"}
        await page.js(f"""HilaitRequests.show(document.querySelector('#request'), 'secret', {json.dumps(item)}, () => {{}}, () => {{}}),
          document.querySelector('#request').classList.remove('hidden')""")
        await own_place(".decision fieldset label:last-child span", name)

        await page.open(f"{hilait.url}/#watch={hilait.grant(access).session_id}")
        await own_place("#watch h1", name, "web-01")
        await own_place("#working-list strong", name, "web-01")
        await page.click("Stop", "#watch")
        await page.sees("It has to ask you again")
        await own_place("#watch .watch-text", "web-01")

        # A press without an answer, after the owner went on to another page: the message that disappears.
        access = await hilait.ask(name)
        await runtime.agents.approve(access)
        await page.click("Watch", "#working")
        await page.sees("is working on")
        await page.js(FOREIGN % ("false", PAGE))
        await page.js("[...document.querySelectorAll('#watch button')].find(b => b.innerText === 'Pause').click(), document.querySelector('#back-to-list').click()")
        await own_place("#toast", name)
