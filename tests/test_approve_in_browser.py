"""Approve or deny, from the first click to the result, in a real browser on a phone and on a computer."""
import asyncio
import os
import sys
from contextlib import asynccontextmanager

import pytest

import browser as chrome
from hilait.server import create_app, run_agent_tool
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
        await page.sees("The corrected configuration is only used after a reload.", "systemctl reload nginx")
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
        await page.sees("You cannot approve this now. web-01 refused the saved login of harbor-test.", "Open web-01")
        assert await page.js("![...document.querySelectorAll('button')].some(b => b.innerText === 'Approve' && b.getClientRects().length)")
        await page.click("Open web-01")
        await page.sees("Edit account · web-01")

        runtime.store.save_profiles(saved)
        known = runtime.store.read("known-hosts.json", {})
        runtime.store.write("known-hosts.json", {key: "SHA256:Ex4mpleEx4mpleEx4mpleEx4mpleEx4mpleEx4mple0" for key in known})
        await hilait.notification(page, access)
        await page.click("Approve")
        await page.sees("You cannot approve this now. web-01 does not identify itself as before. It was reinstalled, or "
                        "something else answers at its address. Your password was not sent.")
        await page.click("Open web-01")
        await page.sees("If you reinstalled it, this is normal.")
        await page.click("Check now")
        await page.sees("Is this your machine?", "Previously trusted: SHA256:Ex4mple")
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
        await page.sees("Waiting for you", "Codex wants to use web-01", "Gemini CLI wants to connect", "Asked just now")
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
