"""Approve or deny, from the first click to the result, in a real browser on a phone and on a computer."""
import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import browser as chrome
from hilait.server import create_app, run_agent_tool
from hilait.sessions import SSHConnectionError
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
            await page.click("Back to connections · Waiting for you: 2")
        await page.sees("Waiting for you Open a request to read it. Then approve or deny.", "Codex wants to use web-01", "Gemini CLI wants to connect", "Asked just now")
        await page.click("Gemini CLI wants to connect", "#waiting")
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
