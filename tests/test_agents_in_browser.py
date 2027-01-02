"""Connect an agent, from the first click to the result, and the page of each agent: in a real browser."""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from machines import with_accounts
from test_approve_in_browser import pytestmark as needs_chrome, world

pytestmark = needs_chrome
REASON = "I look after the backups of the example website."
ASKS = "A new agent named Gemini CLI wants to connect"


def two_accounts(store) -> None:
    web, backup = store.profiles()
    store.save_profiles([with_accounts(web, "deploy", "admin", allowed_agent_ids=[]), {**backup, "accounts": [{**backup["accounts"][0], "allowed_agent_ids": []}]}])


def ask(runtime, name="Gemini CLI", reason=REASON) -> dict:
    item = runtime.enrollment.create(name, reason, "192.0.2.7")
    runtime.agents._notify({"type": "agent_token_request"})
    return item


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_connect_an_agent(tmp_path, screen):
    async with world(tmp_path, screen, check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        runtime.store.write("agents.json", [])
        two_accounts(runtime.store)
        await page.open(hilait.url)
        await page.click("Agents")
        await page.sees("Connect your first agent", "It cannot do anything before you approve.")
        await page.click("Connect an agent")
        await page.sees("1. Which agent?", "2. Send it this message", "Please connect yourself to my Hilait server.", "Waiting for the agent.")
        await page.js("(box => { box.value = 'gemini'; box.dispatchEvent(new Event('change', {bubbles: true})); })(document.querySelector('#page [name=client]'))")
        await page.sees("gemini mcp add")
        await page.click("My agent cannot reach Hilait")
        await page.js("document.querySelector('#page [name=address]').value = ''")
        await page.type("#page [name=address]", "https://agents.example.com/mcp")
        await page.until("document.querySelector('#agent-message').innerText.includes('at https://agents.example.com/mcp')")
        await page.js("navigator.clipboard.writeText = async text => { window.copied = text; }")
        await page.click("Copy message")
        await page.until("window.copied?.includes('gemini mcp add')")

        item = ask(runtime)
        await page.sees(ASKS, f"“{REASON}”", "No code from your own agent? Then it is somebody else’s: deny it.",
                        "It cannot ask for any machine until you choose one.")
        await page.click("web-01 · admin")
        await page.until("document.querySelectorAll('#page form:not(.hidden) input:checked').length === 1")
        assert "until you choose one" not in await page.text()
        wrong = f"{(int(item['code']) + 1) % 10 ** 6:06d}"
        await page.type("#page [name=code]", wrong)
        await page.click("Approve")
        await page.sees("This is not the code of this agent. Check it and type it again.")
        assert await page.js("document.activeElement.name === 'code' && document.activeElement.getAttribute('aria-invalid') === 'true'")
        # Another agent asks meanwhile. Nothing that was typed or chosen is lost.
        ask(runtime, "Another agent")
        await asyncio.sleep(0.5)
        assert await page.js("document.querySelector('#page form:not(.hidden) [name=code]').value") == wrong
        await page.js("document.querySelector('#page [name=code]').select()")
        await page.type("#page [name=code]", f"{item['code'][:3]} {item['code'][3:]}")
        await page.click("Approve")
        await page.sees("Gemini CLI is connected. Tell it to go on.", "May ask to use")
        agent = next(agent for agent in runtime.store.agents() if agent["name"] == "Gemini CLI")
        assert {row["username"]: row["allowed_agent_ids"] for row in runtime.store.profile("web")["accounts"]} == {"deploy": [], "admin": [agent["id"]]}
        assert len(runtime.enrollment.status(item["id"], item["claim"])["token"]) == 64
        await page.click("Agents", "#page")
        await page.sees("May ask to use web-01", "Not connected since Hilait last started")
        runtime.agents_seen[agent["id"]] = datetime.now(timezone.utc).isoformat()
        runtime.agents._notify({"type": "agent_seen", "agent": agent["id"], "utc": runtime.agents_seen[agent["id"]]})
        await page.sees("Last here just now")
        assert await page.js("document.documentElement.scrollWidth <= innerWidth")


async def test_a_notification_opens_its_request_and_deny_ends_it(tmp_path):
    async with world(tmp_path, "phone", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        first, second = ask(runtime), ask(runtime, "Nice\u202e agent")
        await page.open(f"{hilait.url}/#agent={second['id']}")
        await page.sees("A new agent named Nice[U+202E] agent wants to connect", "Hidden characters")
        await page.click("Deny", "#page")
        await page.sees("May ask to use backup-01 and web-01")
        assert [item["id"] for item in runtime.enrollment.pending()] == [first["id"]]

        # Who waits already when the page opens could be anybody: it is listed, and the page does not turn into it.
        await page.click("Connect an agent")
        await page.sees("3. Wait here", ASKS)
        await page.click(ASKS, "#page")
        await page.sees("Code that the agent gave you")
        # Somebody decides it elsewhere. A message that came late says the same.
        runtime.enrollment.decide(first["id"], False)
        runtime.agents._notify({"type": "agent_token_denied"})
        await page.sees("This request is over")
        await page.open(f"{hilait.url}/#agent={second['id']}")
        await page.sees("This request is over", "It was approved or denied, or it waited longer than 10 minutes. The agent can ask again.")
        await page.click("Agents", "#page")
        await page.sees("Connect an agent")


async def test_the_page_of_an_agent_replaces_the_authorizations(tmp_path):
    async with world(tmp_path, "computer", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        two_accounts(runtime.store)
        claude, codex = (agent["id"] for agent in runtime.store.agents())
        profiles = runtime.store.profiles()
        for row in (*profiles[0]["accounts"], *profiles[1]["accounts"]):
            row["allowed_agent_ids"] = [claude]
        runtime.store.save_profiles(profiles)
        runtime.agents.create_authorization(claude, "web", None, permanent=True, privilege="admin")
        runtime.agents.create_authorization(claude, "backup", 24 * 30)
        last = (datetime.now(timezone.utc) + timedelta(hours=24 * 30)).astimezone().year
        await page.open(f"{hilait.url}/#settings=agents")  # a link of an earlier version
        await page.sees("May ask to use backup-01 and web-01", "Without asking: the account admin on web-01, until you revoke it", "May not ask for any machine")
        await page.click("Claude Code", "#agents-page")
        await page.sees("May use without asking", "The account admin on web-01", "Until you revoke it", "Revoke")
        assert str(last) in await page.js("document.querySelector('#page form .card:last-child small').innerText"), "a month needs a date"
        await page.click("Revoke", "#page form .card")
        await page.until("document.querySelectorAll('#page form .card').length === 1")
        assert [item["profile_id"] for item in runtime.agents.active_authorizations()] == ["backup"]
        await asyncio.sleep(0.5)  # the press also asks for the state; an answer on its way must not overtake the change below

        await page.click("web-01 · admin")
        # Another device changes the other account meanwhile: what was not pressed follows.
        profiles = runtime.store.profiles()
        profiles[0]["accounts"][0]["allowed_agent_ids"] = []
        runtime.store.save_profiles(profiles)
        runtime.agents._notify({"type": "profiles"})
        await page.until("[...document.querySelectorAll('#page form input')].map(box => box.checked).join() === 'true,false,false'")
        await page.click("backup-01", "#page form")
        await page.sees("It cannot ask for any machine until you choose one.")
        await page.click("web-01 · deploy")
        await page.click("Save", "#page")
        await page.sees("Saved.")
        assert [[row["allowed_agent_ids"] for row in p["accounts"]] for p in runtime.store.profiles()] == [[[claude], []], [[]]]
        assert runtime.agents.active_authorizations() == [], "it may not ask any more, so it may not use it without asking either"

        # What was pressed and not saved is not shown later as if it were so.
        await page.click("web-01 · deploy")
        await page.click("Agents", "#page")
        await page.click("Claude Code", "#agents-page")
        assert await page.js("document.querySelectorAll('#page form input')[1].checked")
        await page.click("Remove Claude Code")
        await page.click("Remove Claude Code", "#modal")
        await page.until("document.querySelectorAll('#agents-page .card').length === 1")
        assert [agent["id"] for agent in runtime.store.agents()] == [codex]


async def test_without_machines_and_with_an_agent_that_was_revoked_before_the_update(tmp_path):
    async with world(tmp_path, "phone", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        runtime.store.save_profiles([])
        agents = runtime.store.agents()
        agents[1]["active"] = False
        runtime.store.write("agents.json", agents)
        await page.open(f"{hilait.url}/#settings=agents")
        await page.sees("May not ask for any machine", "Revoked. It cannot connect again without a new code.")
        await page.click("Codex", "#agents-page")
        await page.sees("Remove Codex")
        assert await page.js("!document.querySelector('#page form .primary')")
        await page.click("Agents", "#page")
        await page.click("Claude Code", "#agents-page")
        await page.sees("You have no machine yet. Choose it when you add one.")


async def test_the_message_for_the_agent_can_come_late(tmp_path):
    async with world(tmp_path, "phone", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        await page.open(hilait.url)
        await page.js("window.fetch = (real => (path, ...rest) => path === '/api/agent-setup-messages' ? Promise.reject(new TypeError('Failed to fetch')) : real(path, ...rest))(window.real = window.fetch)")
        await page.click("Agents")
        await page.click("Connect an agent")
        await page.sees("No connection to Hilait. Trying again…")
        assert await page.js("document.querySelector('[data-copy]').disabled")
        await page.js("window.fetch = window.real")
        runtime.agents._notify({"type": "profiles"})
        await page.click("Agents", "#page")
        await page.click("Connect an agent")
        await page.sees("Please connect yourself to my Hilait server.")
        # A lost answer to Approve: nothing is lost, and a second press shows what is true.
        item = ask(runtime)
        await page.sees(ASKS)
        await page.type("#page [name=code]", item["code"])
        await page.js("window.fetch = (real => async (path, ...rest) => { const answer = await real(path, ...rest); if (path.endsWith('/approve')) throw new TypeError('Failed to fetch'); return answer; })(window.real)")
        await page.click("Approve")
        await page.sees("This request is over")
        assert [agent["name"] for agent in runtime.store.agents()][-1] == "Gemini CLI"
