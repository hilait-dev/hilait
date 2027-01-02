"""The first page, the navigation, the back gesture, and the settings, as a person uses them."""
import pytest

from test_approve_in_browser import pytestmark as needs_chrome, world

pytestmark = needs_chrome

FITS = "document.documentElement.scrollWidth <= innerWidth"
CURRENT = "document.querySelector('.nav [aria-current=page]').innerText.trim().split('\\n')[0]"
SHOWN = "document.querySelector('#page > :not(.hidden) :is(h1, section:not(.hidden) h1)')?.innerText"


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_four_places_and_the_back_gesture(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        access = await hilait.ask("Codex")
        await runtime.agents.approve(access)
        await page.open(hilait.url)
        await page.sees("Working now Codex on web-01", "Your machines")
        names = await page.js("[...document.querySelectorAll('.machine strong')].map(el => el.innerText)")
        assert names == sorted(names, key=str.casefold) and len(names) == 2
        box = await page.js("(({top, bottom, left, right}) => ({top, bottom, left, right}))(document.querySelector('.nav').getBoundingClientRect())")
        height = await page.js("innerHeight")
        assert (box["top"] > height - 90 and box["bottom"] <= height) if screen == "phone" else (box["left"] == 0 and box["right"] < 300)
        for place, title in (("Agents", "Agents"), ("Log", "Log"), ("Settings", "Settings")):
            await page.click(place, ".nav")
            await page.until(f"{SHOWN} === '{title}' && {CURRENT} === '{place}'")
            assert await page.js(f"{FITS} && !document.querySelector('#page > :not(.hidden) > .page-back')?.getClientRects().length")
        # Back goes through the places on the page, and what was typed stays.
        await page.click("Machines", ".nav")
        await page.click("Add a machine")
        await page.type("#page [name=address]", "app-01.example.com")
        await page.click("Machines", ".nav")
        await page.click("Watch", "#working")
        await page.sees("Codex is working on web-01")
        assert await page.js(CURRENT) == "Machines"
        await page.js("history.back()")
        await page.sees("Your machines")
        await page.js("history.back()")
        await page.until("document.querySelector('#page form:not(.hidden) [name=address]')?.value === 'app-01.example.com'")
        for title in ("Machines", "Settings", "Log", "Agents", "Machines"):
            await page.js("history.back()")
            await page.until(f"{SHOWN} === '{title}'")
        await page.js("history.go(4)")
        await page.until(f"{SHOWN} === 'Machines'")
        # After a reload nothing of it is known any more, and back is the first page.
        await page.js("window.left = true, location.reload()")
        await page.until("!window.left && !!document.querySelector('.machine')")
        await page.js("history.back()")
        await page.sees("Your machines")
        assert page.errors == []


async def test_the_first_time(tmp_path):
    async with world(tmp_path, "phone", check=False) as (hilait, page):
        store = hilait.app.state.runtime.store
        store.save_profiles([])
        store.write("agents.json", [])
        await page.open(hilait.url)
        await page.sees("Add your first machine An agent can then ask to use it. Nothing happens on your machine before you approve.")
        assert await page.js(FITS) and "Your machines" not in await page.text()
        await page.click("Restore a backup")
        await page.sees("Brings back the machines", "Passphrase of the backup")
        await page.click("Settings", "#page")
        await page.sees("None", "Off. You only see requests while Hilait is open.", "You have only one. If you lose it, nobody can open Hilait again.",
                        "Off. Nobody checks what agents do, except you.", "Kept forever", "Saves machines, agents and settings in one encrypted file")
        await page.click("Machines", ".nav")
        await page.click("Add a machine", "#first-machine")
        await page.sees("Username")


async def test_more_than_ten_machines_can_be_searched(tmp_path):
    async with world(tmp_path, "computer", check=False) as (hilait, page):
        store = hilait.app.state.runtime.store
        login = store.profiles()[0]
        assert await page.js("!document.querySelector('#search-profiles').getClientRects().length")
        store.save_profiles([{**login, "id": f"m{n}", "name": f"app-{n:02}"} for n in range(11)])
        await page.open(hilait.url)
        await page.sees("app-10")
        await page.type("#search-profiles", "APP-07")
        await page.until("document.querySelectorAll('.machine').length === 1")
        await page.click("app-07", "#machine-list")
        await page.sees("Accounts")


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_a_secret_is_added_changed_and_deleted(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        secrets, form = hilait.app.state.runtime.secrets, "#page form:not(.hidden) "
        await page.click("Settings", ".nav")
        await page.click("Add: Secrets")
        await page.sees("No agent can use it until you choose one.")
        await page.type(form + "[name=name]", "deploy token")
        assert await page.js(f"document.querySelector('{form}[name=name]').value") == "DEPLOY_TOKEN"
        await page.click("Save", "#page")
        await page.sees("Enter the secret.")
        assert await page.js("document.activeElement.name") == "value" and secrets.public() == []
        await page.type(form + "[name=value]", "invented-value-1")
        await page.click("Secrets", "#page")  # nothing is lost
        await page.click("Add a secret")
        assert await page.js(f"document.querySelector('{form}[name=value]').value") == "invented-value-1"
        await page.click("Codex", form.strip())
        await page.click("web-01", form.strip())
        assert await page.js(FITS)
        await page.click("Save", "#page")
        await page.sees("DEPLOY_TOKEN is saved.", "Codex may ask", "On web-01", "never used")
        item = secrets.public()[0]
        assert secrets.payload([item["id"]]) == ["invented-value-1"] and len(item["agent_ids"]) == len(item["profile_ids"]) == 1
        assert await page.js("!document.documentElement.innerHTML.includes('invented-value')")

        await page.click("Settings", "#page")
        await page.sees("DEPLOY_TOKEN, which agents may use in commands that you approve")
        await page.click("Change: Secrets")
        await page.click("Change", "#settings-page")
        await page.sees("Change DEPLOY_TOKEN")
        assert await page.js(f"document.querySelector('{form}[name=value]').placeholder") == "Leave empty to keep the saved one"
        await page.click("Codex", form.strip())
        await page.click("Save", "#page")
        await page.sees("No agent may use it")
        assert secrets.payload([item["id"]]) == ["invented-value-1"] and secrets.public()[0]["agent_ids"] == []
        await page.click("Change", "#settings-page")
        await page.click("Delete DEPLOY_TOKEN", "#page")
        await page.sees("Delete DEPLOY_TOKEN?")
        await page.click("Delete DEPLOY_TOKEN", "#modal")
        await page.sees("No secrets saved.")
        assert secrets.public() == [] and page.errors == []


async def test_hilait_asks_about_secrets_that_would_have_ended(tmp_path):
    async with world(tmp_path, "phone") as (hilait, page):
        runtime = hilait.app.state.runtime
        for name in ("TAILSCALE_KEY", "DEPLOY_TOKEN"):
            runtime.secrets.save({"name": name, "value": "invented-value-1", "agent_ids": [], "profile_ids": []})
        runtime.store.write_secure("secrets.enc", [{**row, "ask_keep": True} for row in runtime.store.read_secure("secrets.enc", [])])
        await page.open(hilait.url)
        await page.sees("Keep TAILSCALE_KEY? Hilait no longer deletes secrets by itself.", "Keep DEPLOY_TOKEN?")
        assert await page.js(FITS)
        await page.click("Keep", "#machines-page .keep-secrets .card:last-child")
        await page.until("document.querySelectorAll('#machines-page .keep-secrets .card').length === 1")
        assert {row["name"]: row["ask_keep"] for row in runtime.secrets.public()} == {"TAILSCALE_KEY": False, "DEPLOY_TOKEN": True}
        await page.open(f"{hilait.url}/#settings=secrets")
        await page.click("Delete", "#settings-page")
        await page.until("!document.querySelector('#settings-page .keep-secrets .card')")
        assert [row["name"] for row in runtime.secrets.public()] == ["TAILSCALE_KEY"]


async def test_how_long_the_log_is_kept(tmp_path):
    async with world(tmp_path, "computer", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        choose = "(value => { const box = document.querySelector('[name=retention]'); box.value = value; box.dispatchEvent(new Event('change')); })"
        await page.click("Settings", ".nav")
        await page.click("Change: Log")
        await page.js(f"{choose}('custom')")
        await page.type("#page [name=days]", "0")
        await page.click("Save", "#page")
        await page.sees("Enter a number from 1 to 3650.")
        await page.js(f"{choose}('90')")
        await page.click("Save", "#page")
        await page.sees("Delete older entries?")
        assert runtime.audit.retention_days is None
        await page.click("Save and delete", "#modal")
        await page.sees("Kept for 90 days")
        assert runtime.audit.retention_days == 90


async def test_an_update_installs_only_the_newest_version(tmp_path):
    notes = [{"version": f"9.{n}.0", "date": "2027-01-02", "notes": [f"Note {n}"], "commit": "9" * 40} for n in range(9, -1, -1)]
    async with world(tmp_path, "phone", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime

        async def releases(refresh=False):
            return notes + [{"version": "0.1.40", "date": "2026-10-11", "notes": ["Old"], "commit": "4" * 40}]
        runtime.updates.releases = releases
        await page.click("Settings", ".nav")
        await page.sees("Version 9.9.0 is ready")
        await page.click("Update: Update")
        await page.sees("Update to 9.9.0", "Note 9", "Note 0")
        assert "Old" not in (await page.text()).replace("Show older", "") and not await page.js("document.querySelector('#page select')")
        await page.click("Show older")
        await page.sees("0.1.40")
        assert await page.js(FITS)
