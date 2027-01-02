"""The owner can approve only after everything in the request was on the screen. In a real browser."""
import asyncio
import os
import sys
import uuid
from contextlib import asynccontextmanager

import pytest

import browser as chrome
from hilait.agents import Grant
from hilait.server import create_app

pytestmark = pytest.mark.skipif(
    not (sys.platform.startswith("linux") and (chrome.chrome() or os.environ.get("CI"))),
    reason="needs Chrome on Linux; in CI it must be there")
MORE = "There is more to read before you can approve."
LONG = "id" + "\n" * 90 + "touch /srv/app/off"
STATE = """(() => {
  const find = selector => document.querySelector(selector), body = find('.decision-body'), strip = find('.decision-more');
  const [deny, approve] = document.querySelectorAll('.decision-actions button'), place = el => {
    const box = el.getBoundingClientRect(); return [box.left, box.top, box.right, box.bottom].map(Math.round); };
  return {strip: !strip.hidden && strip.getClientRects().length > 0, text: strip.innerText, approve: !approve.disabled, deny: !deny.disabled,
          top: body.scrollTop, view: body.clientHeight, whole: body.scrollHeight, places: [place(deny), place(approve)],
          described: document.getElementById(approve.getAttribute('aria-describedby'))?.innerText || null,
          status: find('.decision-status').textContent, focus: document.activeElement.className || document.activeElement.innerText,
          wide: document.documentElement.scrollWidth - innerWidth, inside: body.scrollWidth - body.clientWidth,
          screen: [innerWidth, innerHeight]};
})()"""


class Owner:
    def __init__(self, runtime, page, url):
        self.runtime, self.page, self.url, self.decided = runtime, page, url, None

    def sudo(self, command: str, reason: str = "Shows the account that is used.") -> str:
        item = {"id": str(uuid.uuid4()), "grant": "g", "session": "s", "agent": "Claude Code", "connection": "web-01", "account": "main",
                "command": command, "reason": reason, "multipleAccounts": False, "scope": "once"}
        self.decided = asyncio.get_running_loop().create_future()
        self.runtime.sudo_requests = {item["id"]: (item, self.decided)}
        return "sudo/" + item["id"]

    async def open(self, path: str) -> dict:
        await self.page.open(f"{self.url}/approve/{path}")
        return await self.settled()

    async def settled(self) -> dict:
        """The state, once it is known whether everything fits."""
        await self.page.until("(el => el && (!el.disabled || !document.querySelector('.decision-more').hidden || "
                              "document.querySelector('input[type=checkbox]')))(document.querySelector('.decision-actions .primary'))")
        return await self.rest()

    async def rest(self) -> dict:
        """The state after the page has stopped moving, and had the time to notice."""
        before = None
        while (now := await self.page.js(STATE)) != before:
            before = now
            await asyncio.sleep(0.35)
        return now

    async def key(self, key: str, code: int) -> None:
        for kind in ("rawKeyDown", "keyUp"):
            await self.page.send("Input.dispatchKeyEvent", type=kind, key=key, code=key, windowsVirtualKeyCode=code)


@asynccontextmanager
async def owner(tmp_path, unlock, screen: str):
    app = create_app(tmp_path / "data")
    runtime = app.state.runtime
    token = unlock(runtime)
    server = chrome.Server(app)
    await server.start()
    try:
        async with chrome.open_browser() as browser:
            page = await browser.page(screen)
            url = f"http://localhost:{server.port}"
            await page.open(url)
            await page.js(f"sessionStorage.setItem('hilait-token', '{token}')")
            yield Owner(runtime, page, url)
            assert not page.errors, page.errors
    finally:
        await server.stop()


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_an_ordinary_request_can_be_approved_at_once(tmp_path, unlock, screen):
    async with owner(tmp_path, unlock, screen) as app:
        state = await app.open(app.sudo("systemctl reload nginx"))
        assert state["approve"] and not state["strip"] and state["status"] == "" and state["described"] is None
        await app.page.click("Approve")
        assert (await asyncio.wait_for(app.decided, 5))["approved"] is True


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_a_long_request_has_to_be_read_to_the_end(tmp_path, unlock, screen):
    async with owner(tmp_path, unlock, screen) as app:
        first = state = await app.open(app.sudo(LONG))
        assert state["strip"] and not state["approve"] and state["deny"] and state["top"] == 0
        assert MORE in state["text"].replace("\n", " ") and state["described"] == MORE
        await app.page.js("document.querySelector('.decision-actions .primary').click()")
        assert not app.decided.done()
        presses = 0
        while state["strip"]:
            before = state
            await app.page.click("Show more")
            await app.page.click("Show more")  # a second tap, before the page has moved, leads to the same place
            state, presses = await app.rest(), presses + 1
            kept = before["top"] + before["view"] - state["top"]
            assert state["places"] == first["places"] and presses < 15
            assert abs(kept - min(48, before["view"] / 3)) <= 1 or not state["strip"]  # the last step can be shorter
        assert presses >= 2 and state["approve"] and state["described"] is None and state["focus"] == "decision-body"
        assert state["status"] == "That was everything. You can decide now."
        await app.page.js("document.querySelector('.decision-body').scrollTop = 0")
        state = await app.rest()
        assert state["approve"] and not state["strip"] and state["top"] == 0
        await app.page.click("Approve")
        assert (await asyncio.wait_for(app.decided, 5))["approved"] is True


@pytest.mark.parametrize("how", ["End key", "scroll bar"])
@pytest.mark.parametrize("screens", [2.3, 6])
async def test_a_part_that_was_jumped_over_was_not_read(tmp_path, unlock, how, screens):
    async with owner(tmp_path, unlock, "computer") as app:
        first = await app.open(app.sudo("id" + "\n" * int(first_lines(screens)) + "touch /srv/app/off"))
        if how == "End key":
            await app.page.js("document.querySelector('.decision-body').focus()")
            await app.key("End", 35)
        else:
            await app.page.js("(body => body.scrollTop = body.scrollHeight)(document.querySelector('.decision-body'))")
        state = await app.rest()
        assert state["top"] + state["view"] >= state["whole"] - 1, "at the end"
        assert state["strip"] and not state["approve"]
        await app.page.click("Show more")
        state = await app.rest()
        assert abs(state["top"] - (first["view"] - 48)) <= 1, "back to the first part that was not on the screen"
        presses = 1
        while state["strip"]:
            await app.page.click("Show more")
            state, presses = await app.rest(), presses + 1
        assert state["approve"] and presses == -(-(state["whole"] - 2 * first["view"]) // (first["view"] - 48))


def first_lines(screens: float) -> float:
    return screens * 720 / 20.8


async def test_scrolling_by_hand_counts_the_same(tmp_path, unlock):
    async with owner(tmp_path, unlock, "computer") as app:
        state = await app.open(app.sudo(LONG))
        while state["strip"]:
            await app.page.send("Input.dispatchMouseEvent", type="mouseWheel", x=720, y=400, deltaX=0, deltaY=240)
            await app.page.until(f"document.querySelector('.decision-body').scrollTop > {state['top']}")  # also on a slow computer
            state = await app.page.js(STATE)
        assert state["approve"] and not state["strip"]


async def test_a_turned_phone_begins_again_from_the_top(tmp_path, unlock):
    async with owner(tmp_path, unlock, "phone") as app:
        await app.open(app.sudo(LONG))
        await app.page.click("Show more")
        assert (await app.rest())["top"] > 0
        await app.page.size(640, 360, True)
        state = await app.rest()
        assert state["top"] == 0 and state["strip"] and not state["approve"]
        await app.page.click("Show more")
        assert abs((state := await app.rest())["top"] + min(48, state["view"] / 3) - state["view"]) <= 1
        presses = 0
        while (await app.rest())["strip"] and presses < 30:
            await app.page.click("Show more")
            presses += 1
        assert (await app.rest())["approve"]
        await app.page.size(360, 640, True)  # everything was read: it stays so
        state = await app.rest()
        assert state["approve"] and not state["strip"]


async def test_an_error_leaves_the_decision_as_it_was(tmp_path, unlock):
    async with owner(tmp_path, unlock, "phone") as app:
        state = await app.open(app.sudo(LONG))
        cut = "window.real = window.fetch; window.fetch = () => Promise.reject(new Error('No connection'))"
        back = "window.fetch = window.real; window.dispatchEvent(new Event('online'))"
        buttons = "[...document.querySelectorAll('.decision-actions button')].filter(b => !b.hidden && !b.disabled).length"
        await app.page.js(cut)
        await app.page.click("Deny")
        await app.page.sees("No connection")
        await app.page.until(f"{buttons} === 0")
        await app.page.js(back)
        await app.page.until("!document.body.innerText.includes('No connection')")
        state = await app.rest()
        assert state["strip"] and not state["approve"] and state["deny"]
        for _ in range(12):
            if not (await app.rest())["strip"]:
                break
            await app.page.click("Show more")
        await app.page.js(cut)
        await app.page.click("Approve")
        await app.page.sees("No connection")
        await app.page.until(f"{buttons} === 0")
        await app.page.js(back)
        await app.page.until("!document.body.innerText.includes('No connection')")
        state = await app.rest()
        assert state["approve"] and state["deny"] and not state["strip"] and not app.decided.done()


async def test_the_confirmation_is_still_needed_after_reading(tmp_path, unlock):
    async with owner(tmp_path, unlock, "phone") as app:
        purpose = "Read the web server logs and find the line that causes the error. " * 40
        grant = Grant(str(uuid.uuid4()), "a", "Claude Code", "one", "web-01", purpose, "None", "legacy", account="main", extra_checks=True)
        app.runtime.agents.grants[grant.id] = grant
        app.runtime.store.save_profiles([{"id": "one", "name": "web-01", "host": "web-01.example.com", "username": "deploy"}])
        state = await app.open(grant.id)
        tick = "(box => { box.click(); return box.checked; })(document.querySelector('.decision input[type=checkbox]'))"
        assert state["strip"] and await app.page.js(tick)
        assert not (await app.rest())["approve"], "ticked, but not read"
        await app.page.js(tick)
        for _ in range(12):
            if not (await app.rest())["strip"]:
                break
            await app.page.click("Show more")
        assert not (await app.rest())["approve"], "read, but not ticked"
        await app.page.js(tick)
        assert (await app.rest())["approve"]


async def test_a_request_from_the_list_has_the_same_rule(tmp_path, unlock):
    async with owner(tmp_path, unlock, "computer") as app:
        app.sudo(LONG)
        await app.page.open(app.url)
        await app.page.click("Claude Code wants to run a sudo command on web-01", "#waiting")
        await app.page.sees("Deny")
        state = await app.settled()
        assert state["strip"] and not state["approve"]
        await app.page.js("document.querySelector('.decision-body').focus()")
        order = []
        for _ in range(3):
            await app.key("Tab", 9)
            order.append(await app.page.js("document.activeElement.getAttribute('aria-label') || document.activeElement.innerText"))
        assert order == ["Close", "Show more", "Deny"]


async def test_nothing_is_judged_before_the_fonts_are_there(tmp_path, unlock):
    async with owner(tmp_path, unlock, "phone") as app:
        await app.page.send("Page.addScriptToEvaluateOnNewDocument", source=(
            "Object.defineProperty(document.fonts, 'ready', {value: new Promise(done => { window.fontsAreThere = done; })});"))
        await app.page.open(f"{app.url}/approve/{app.sudo('id')}")
        await app.page.sees("Deny")
        assert not (await app.rest())["approve"]
        await app.page.js("window.fontsAreThere()")
        assert (await app.settled())["approve"]
        # Somebody who scrolls through it before that has to see it again in the right font.
        await app.page.open(f"{app.url}/approve/{app.sudo(LONG)}")
        await app.page.sees("Deny")
        for top in range(0, 2500, 250):
            await app.page.js(f"document.querySelector('.decision-body').scrollTop = {top}, new Promise(done => setTimeout(done, 40))")
        assert not (await app.rest())["approve"]
        await app.page.js("window.fontsAreThere()")
        state = await app.settled()
        assert state["strip"] and state["top"] == 0 and not state["approve"]


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_marks_on_a_letter_do_not_widen_the_decision(tmp_path, unlock, screen):
    async with owner(tmp_path, unlock, screen) as app:
        state = await app.open(app.sudo("id", "Shows the account a" + "\u0336" * 900 + " that is used."))
        assert state["wide"] <= 0 and state["inside"] <= 0 and state["approve"]
        left, top, right, bottom = state["places"][1]
        assert right <= state["screen"][0] and bottom <= state["screen"][1]


async def test_what_was_hidden_while_it_could_not_be_approved_has_to_be_read(tmp_path, unlock):
    """While the machine is not ready, the choices are not shown. That does not count as read."""
    async with owner(tmp_path, unlock, "phone") as app:
        grant = Grant(str(uuid.uuid4()), "a", "Claude Code", "one", "web-01", "Read the web server logs. " * 16, "None", "legacy", account="main")
        app.runtime.agents.grants[grant.id] = grant
        app.runtime.store.save_profiles([{"id": "one", "name": "web-01", "host": "web-01.example.com", "username": "deploy"}])
        app.runtime.sessions.readiness = lambda *_, **__: "unchecked"
        await app.page.size(360, 500, True)
        await app.page.open(f"{app.url}/approve/{grant.id}")
        await app.page.sees("Open web-01", "Not checked yet.")
        state = await app.rest()
        assert not state["strip"] and not state["approve"]
        app.runtime.sessions.readiness = lambda *_, **__: "ready"
        await app.page.until("document.querySelector('.decision-actions .primary').getClientRects().length")
        state = await app.rest()
        assert state["strip"] and not state["approve"] and state["top"] == 0
        for _ in range(12):
            if not (await app.rest())["strip"]:
                break
            await app.page.click("Show more")
        assert (await app.rest())["approve"]
