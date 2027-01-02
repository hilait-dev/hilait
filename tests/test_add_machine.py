"""Add a machine and change its accounts, from the first click to the result, in a real browser on a phone and on a computer."""
import asyncio
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, PrivateFormat, PublicFormat

from machines import change_account, with_accounts
from pictures import example_names
from test_approve_in_browser import pytestmark as needs_chrome, world

pytestmark = needs_chrome
PASSWORD, SUDO = "loopback-fixture-only", "fixture-sudo-secret"
NOT_CHECKED = "Not checked yet. Agents cannot use it until you check the login."


async def write(page, name: str, text: str) -> None:
    """Type into a box of the page that is open, instead of what is there."""
    await page.until(f"[...document.querySelectorAll('#page [name={name}]')].some(box => box.getClientRects().length && (box.focus(), box.select(), true))")
    await page.js("document.execCommand('delete')")
    await page.send("Input.insertText", text=text)


async def value(page, name: str) -> str:
    return await page.js(f"[...document.querySelectorAll('#page [name={name}]')].find(box => box.closest('form:not(.hidden)')).value")


async def problem(page, field: str, text: str) -> None:
    """The text stands under its box, the box is marked and has the focus."""
    await page.until(f"""(() => {{ const box = document.activeElement, text = document.getElementById(box.getAttribute('aria-describedby'));
      return box.name === {json.dumps(field)} && box.getAttribute('aria-invalid') === 'true' && text?.innerText === {json.dumps(text)}
        && text.getBoundingClientRect().top >= box.getBoundingClientRect().bottom; }})()""")


def machine(hilait, name="web-01"):
    return next((p for p in hilait.app.state.runtime.store.profiles() if p["name"] == name), None)


@pytest.fixture
async def owner(tmp_path, request):
    async with world(tmp_path, getattr(request, "param", "computer"), check=False) as (hilait, page), example_names(hilait.machine):
        runtime = hilait.app.state.runtime
        runtime.store.save_profiles([])
        await page.open(hilait.url)
        yield hilait, page


async def save_first(hilait, page) -> None:
    """web-01 with the account deploy, which Codex may ask for."""
    await page.click("Add a machine")
    await write(page, "address", "web-01.example.com")
    await write(page, "username", "deploy")
    await write(page, "secret", PASSWORD)
    await page.click("Codex", "#page")
    await page.click("Check and save")
    await page.click("Yes, it is my machine")
    await page.sees("web-01 is saved.")


@pytest.mark.parametrize("owner", ["phone", "computer"], indirect=True)
async def test_from_nothing_to_an_agent_that_works(owner):
    hilait, page = owner
    await page.sees("Add your first machine", "An agent can then ask to use it. Nothing happens on your machine before you approve.")
    await page.click("Add a machine", "#first-machine")
    await page.sees("No agent can use this machine until you choose one.")
    assert await page.js("document.activeElement.tagName") == "H1"

    await page.click("Check and save")
    await problem(page, "address", "Enter the address.")
    await write(page, "address", "ssh -p 22 deploy@web-01.example.com")
    await page.js("document.activeElement.blur()")
    await page.until("document.querySelector('#page [name=username]').value === 'deploy'")
    assert await value(page, "address") == "web-01.example.com", "nothing that was pasted stays hidden"
    await page.click("Check and save")
    await problem(page, "secret", "Enter the password.")
    await write(page, "secret", "wrong")
    for name in ("Codex", "Claude Code"):
        await page.click(name, "#page")
    await page.click("Claude Code", "#page")  # not this one after all
    assert "Sudo password" not in await page.text()
    await page.click("Agents may ask to use sudo")
    await page.sees("Sudo password")
    assert await page.js("document.querySelector('#page [name=sudo_secret]').placeholder") == "Leave empty if it is the same password"

    await page.click("Check and save")
    await page.sees("Is this your machine?", "web-01.example.com answered with this fingerprint.", "Your password has not been sent yet.",
                    "To compare, run this on the machine itself: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
    await page.click("No, cancel")
    assert await value(page, "secret") == "wrong" and machine(hilait) is None and not hilait.app.state.runtime.store.read("known-hosts.json", {})
    await page.click("Check and save")
    await page.click("Yes, it is my machine")
    await problem(page, "secret", "web-01 refused this username and password. Check both, then try again.")
    assert machine(hilait) is None, "nothing is saved before the login works"
    await write(page, "secret", PASSWORD)
    await write(page, "sudo_secret", SUDO)
    await page.click("Check and save")  # the fingerprint was confirmed a moment ago
    await page.sees("web-01 is saved. Codex can ask to use it now.", "Sudo: only after you approve each command", "Checked today at")
    assert await page.js("document.documentElement.scrollWidth <= innerWidth")

    saved, store = machine(hilait), hilait.app.state.runtime.store
    row = saved["accounts"][0]
    assert (saved["host"], saved["port"], row["username"], store.decrypt(row["secret"]), store.decrypt(row["sudo_secret"])) == (
        "web-01.example.com", 22, "deploy", PASSWORD, SUDO)
    with pytest.raises(PermissionError):
        await hilait.ask("Claude Code", saved["id"])
    access = await hilait.ask("Codex", saved["id"])
    await page.click("Machines", "#page")
    await page.click("Codex wants to use web-01", "#waiting")
    await page.sees("Sudo: only after you approve each command")
    await page.click("Approve")
    await page.sees("Codex can use web-01 now, this once.")
    assert hilait.grant(access).state == "Approved"


async def test_a_press_before_the_page_has_loaded_everything_counts(owner):
    hilait, page = owner
    await page.send("Page.addScriptToEvaluateOnNewDocument", source="""const now = window.fetch;
      window.fetch = async (...all) => { if (String(all[0]).includes('/api/state')) await new Promise(go => setTimeout(go, 1500)); return now(...all); };""")
    await page.open(hilait.url)
    await page.click("Add a machine", "#machines-page")
    assert "Add your first machine" not in await page.text(), "the machines are not loaded yet"
    await page.sees("No agent can use this machine until you choose one.")


@pytest.mark.parametrize("owner", ["phone", "computer"], indirect=True)
async def test_more_accounts_and_the_last_one_goes_with_the_machine(owner):
    hilait, page = owner
    store = hilait.app.state.runtime.store
    await save_first(hilait, page)
    await page.click("Add an account")
    await page.sees("Add an account on web-01")
    await write(page, "username", "deploy")
    await write(page, "secret", PASSWORD)
    await page.click("Check and save")
    await page.until("document.querySelector('#page form:not(.hidden) .form-error:not(:empty)')?.innerText === 'deploy on web-01 is already in Hilait. Open it'")
    await write(page, "username", "admin")
    await page.click("Check and save")
    await page.sees("The account admin on web-01 is saved.", "No agent may use it")
    assert [row["username"] for row in machine(hilait)["accounts"]] == ["deploy", "admin"]

    # Also from the other way in: the address of a machine that is there already.
    await page.click("Machines", "#page")
    await page.click("Add a machine")
    await write(page, "address", "admin@web-01.example.com")
    await page.js("document.activeElement.blur()")
    await page.until("document.querySelector('#page [name=username]').value === 'admin'")
    await write(page, "username", "harbor-test")
    await page.sees("web-01 is already in Hilait. This adds the account harbor-test to it.")
    await write(page, "secret", PASSWORD)
    await page.click("Check and save")
    await page.sees("The account harbor-test on web-01 is saved.")
    assert len(store.profiles()) == 1 and len(machine(hilait)["accounts"]) == 3

    # What an agent uses ends when its login changes, and the page says so before.
    access = await hilait.ask("Codex", machine(hilait)["id"])
    await hilait.app.state.runtime.agents.approve(access)
    await page.sees("Working now")
    change = "[...document.querySelectorAll('#machine-page .card')].find(card => card.querySelector('strong').innerText === '%s').querySelector('button').click()"
    await page.js(change % "deploy")
    await page.sees("Change deploy on web-01")
    stops = "This stops agents that use deploy now, and they have to ask again."
    assert stops not in await page.text() and await value(page, "secret") == ""
    await page.click("Claude Code", "#page")
    assert stops not in await page.text(), "another agent may ask: nobody is stopped"
    await write(page, "secret", "other")
    await page.sees(stops)
    await page.click("Check and save")
    await problem(page, "secret", "web-01 refused this username and password. Check both, then try again.")
    assert hilait.grant(access).state == "Approved", "nothing changed yet"
    await write(page, "secret", "")
    await page.click("Check and save")
    await page.sees("Claude Code and Codex can ask to use it now.")
    assert hilait.grant(access).state == "Approved" and store.decrypt(machine(hilait)["accounts"][0]["secret"]) == PASSWORD

    for name in ("deploy", "harbor-test"):
        await page.js(change % name)
        await page.click(f"Remove {name}", "#page")
        await page.click(f"Remove {name}", "#modal")
        await page.until(f"!document.querySelector('#machine-page').innerText.includes('{name}')")
    assert hilait.grant(access).state == "Revoked"
    await page.js(change % "admin")
    await page.sees("Change admin on web-01")
    assert "Remove admin" not in await page.text()
    await page.click("web-01", "#page")
    await page.click("Remove web-01")
    await page.click("Remove web-01", "#modal")
    await page.sees("Add your first machine")
    assert store.profiles() == []


async def test_another_username_asks_for_the_passkey(owner):
    """Without it nothing is saved, and what was typed stays."""
    hilait, page = owner
    await save_first(hilait, page)
    for before, after in (("deploy", "admin"), ("admin", "root")):
        await page.click("Change", "#machine-page")
        await page.sees(f"Change {before} on web-01")
        await write(page, "username", after)
        if after == "root":  # last: Chrome's passkey refuses everything after its first failure
            await page.send("WebAuthn.setUserVerified", authenticatorId=page.passkey, isUserVerified=False)
        await page.click("Check and save")
        await page.sees("web-01 is saved." if after == "admin" else "The fingerprint check was cancelled or timed out.")
        assert machine(hilait)["accounts"][0]["username"] == "admin"
    assert await value(page, "username") == "root"


async def test_a_machine_that_is_off_can_be_saved_and_checked_later(owner):
    hilait, page = owner
    await hilait.machine.stop()
    await page.click("Add a machine", "#first-machine")
    await write(page, "address", "web-01.example.com")
    await write(page, "username", "deploy")
    await write(page, "secret", PASSWORD)
    await page.click("Codex", "#page")
    await page.click("Check and save")
    await problem(page, "address", "web-01.example.com is on, but does not accept SSH here. Check that SSH is running. "
                                   "If it uses another port, add it, such as web-01.example.com:2222.")
    await page.sees("Check again")
    await page.click("Save without checking")
    await page.sees("web-01 is saved.", NOT_CHECKED)
    assert "can ask to use it now" not in await page.text()
    with pytest.raises(PermissionError, match="web-01 is not ready"):
        await hilait.ask("Codex", machine(hilait)["id"])
    await hilait.machine.start()
    await page.click("Check now")
    await page.click("Yes, it is my machine")
    await page.sees("Checked today at", "Sudo: no")
    assert await hilait.ask("Codex", machine(hilait)["id"])


async def test_a_key_with_a_passphrase(owner, tmp_path):
    hilait, page = owner
    key = Ed25519PrivateKey.generate()
    authorized = tmp_path / "authorized_keys"
    authorized.write_text(key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode() + "\n")
    await hilait.machine.stop()
    await hilait.machine.start(str(authorized))
    await page.click("Add a machine", "#first-machine")
    await write(page, "address", "web-01.example.com")
    await write(page, "username", "deploy")
    await page.click("Key", "#page")
    await write(page, "private_key", "ssh-ed25519 AAAA web")
    assert "Passphrase of the key" not in await page.text()
    await page.click("Check and save")
    await problem(page, "private_key", "This is not a private key that Hilait can read. Choose the file without .pub at the end.")
    text = key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, BestAvailableEncryption(b"invented words")).decode()
    await write(page, "private_key", text)
    await page.sees("Passphrase of the key")
    await page.click("Agents may ask to use sudo")
    await page.sees("Sudo password")
    await write(page, "passphrase", "wrong")
    await write(page, "sudo_secret", SUDO)
    await page.click("Check and save")
    await problem(page, "passphrase", "This passphrase does not open the key.")
    await write(page, "passphrase", "invented words")
    await page.click("Check and save")
    await page.sees("Your key has not been used yet.")
    await page.click("Yes, it is my machine")
    await page.sees("web-01 is saved.", "Sudo: only after you approve each command")
    assert hilait.app.state.runtime.store.decrypt(machine(hilait)["accounts"][0]["secret"]) == "invented words"


async def test_going_away_loses_nothing_and_cancel_saves_nothing(owner):
    hilait, page = owner
    await page.click("Add a machine", "#first-machine")
    await write(page, "address", "web-01.example.com")
    await write(page, "username", "deploy")
    await write(page, "secret", PASSWORD)
    await page.click("Codex", "#page")
    await page.js("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}))")
    await page.sees("Add your first machine")
    hilait.app.state.runtime.store.create_agent("Gemini CLI")  # connects in between
    await page.click("Add a machine", "#first-machine")
    assert [await value(page, name) for name in ("address", "username", "secret")] == ["web-01.example.com", "deploy", PASSWORD]
    assert await page.js("[...document.querySelectorAll('#page .agents input:checked')].map(box => box.parentElement.innerText)") == ["Codex"]

    hilait.wire.cut()
    await page.click("Check and save")
    await page.sees("Checking…")
    await page.click("Cancel", "#page")
    await page.sees("Check and save")
    hilait.wire.repair()
    await asyncio.sleep(1)
    assert machine(hilait) is None and await value(page, "secret") == PASSWORD
    await page.until("document.querySelector('#connection-lost').classList.contains('hidden')")
    await page.click("Check and save")
    await page.click("Yes, it is my machine")
    await page.sees("web-01 is saved.")
    await page.click("Machines", "#page")
    await page.click("Add a machine")
    assert await value(page, "address") == "" and await value(page, "secret") == "", "the next one starts empty"


async def test_an_answer_that_is_lost_saves_nothing_twice(owner):
    hilait, page = owner
    await page.click("Add a machine", "#first-machine")
    await write(page, "address", "web-01.example.com")
    await write(page, "username", "deploy")
    await write(page, "secret", PASSWORD)
    await page.click("Check and save")
    await page.sees("Is this your machine?")
    await page.js("""window.real = fetch, window.fetch = async (...request) => { const answer = await real(...request);
      if (!String(request[0]).endsWith('/api/profiles')) return answer; throw new TypeError('Failed to fetch'); }""")
    await page.click("Yes, it is my machine")  # it arrives, but its answer does not
    await page.sees("Hilait did not answer, so this may not have happened. Press Check and save again.")
    await page.js("window.fetch = window.real")
    assert machine(hilait) and await value(page, "secret") == PASSWORD
    await page.click("Check and save")
    await page.sees("deploy on web-01 is already in Hilait.")
    await page.click("Open it", "#page")
    await page.sees("Checked today at")
    assert len(hilait.app.state.runtime.store.profiles()) == 1


async def test_a_new_address_and_a_new_name(owner):
    hilait, page = owner
    store = hilait.app.state.runtime.store
    await save_first(hilait, page)
    access = await hilait.ask("Codex", machine(hilait)["id"])
    await page.click("Change", "#machine-page .card:last-of-type")
    await page.sees("Change the address of web-01", "This stops agents that use web-01 now, and they have to ask again.")
    await write(page, "address", "web..example.com")
    await page.click("Check and save")
    await problem(page, "address", "Hilait cannot read this address. Enter a name such as web-01.example.com, or an IP address.")
    await write(page, "address", "db-01.example.com")
    await page.click("Check and save")  # the passkey first: the saved password goes to another address
    await page.sees("Is this your machine?", "db-01.example.com answered")
    assert machine(hilait)["host"] == "web-01.example.com" and hilait.grant(access).state == "Pending"
    await page.click("Yes, it is my machine")
    await page.sees("web-01 is saved.", "db-01.example.com")
    assert machine(hilait)["host"] == "db-01.example.com" and hilait.grant(access).state == "Revoked"

    await page.click("Rename")
    await page.type("#modal [name=name]", "")
    await page.js("document.querySelector('#modal [name=name]').value = 'db-01'")
    await page.click("Save", "#modal")
    await page.until("document.querySelector('#machine-page h1').innerText === 'db-01'")
    assert store.profiles()[0]["name"] == "db-01"


async def test_a_permission_that_another_window_takes_away_stays_away(owner):
    hilait, page = owner
    runtime = hilait.app.state.runtime
    await save_first(hilait, page)
    await page.click("Change", "#machine-page .card")
    await page.click("Claude Code", "#page")
    await write(page, "secret", PASSWORD)
    chosen = "[...document.querySelectorAll('#page .agents input:checked')].map(box => box.parentElement.innerText)"
    assert sorted(await page.js(chosen)) == ["Claude Code", "Codex"]
    change_account(runtime.store, allowed_agent_ids=[])
    runtime.agents._notify({"type": "profiles"})
    await page.until(f"{chosen}.join() === 'Claude Code'")
    assert await value(page, "secret") == PASSWORD, "and nothing that was typed is lost"
    await page.click("Check and save")
    await page.sees("web-01 is saved. Claude Code can ask to use it now.")


async def test_sudo_that_another_window_switches_off_stays_off(owner):
    hilait, page = owner
    store, agents = hilait.app.state.runtime.store, hilait.app.state.runtime.agents
    switch = "document.querySelector('#page [name=sudo]').checked"
    await save_first(hilait, page)
    change_account(store, sudo_secret=machine(hilait)["accounts"][0]["secret"])
    agents._notify({"type": "profiles"})
    await page.click("Change", "#machine-page .card")
    await page.until(switch)
    await write(page, "secret", PASSWORD)
    change_account(store, sudo_secret=None)
    agents._notify({"type": "profiles"})
    await page.until(f"!{switch}")
    assert await value(page, "secret") == PASSWORD, "and nothing that was typed is lost"
    await page.click("Check and save")
    await page.sees("web-01 is saved.")
    assert machine(hilait)["accounts"][0]["sudo_secret"] is None
    # What was pressed in this window counts.
    await page.click("Change", "#machine-page .card")
    await page.click("Agents may ask to use sudo", "#page")
    agents._notify({"type": "profiles"})
    await page.click("Check and save")
    await page.sees("web-01 is saved.")
    assert machine(hilait)["accounts"][0]["sudo_secret"]


async def test_what_sudo_can_do_is_said_where_it_counts(owner):
    hilait, page = owner
    store = hilait.app.state.runtime.store
    await save_first(hilait, page)
    profile = machine(hilait)
    store.save_profiles([with_accounts(profile, "deploy", "root", "admin")])
    change_account(store, sudo="free", allowed_agent_ids=profile["accounts"][0]["allowed_agent_ids"])
    await page.open(hilait.url)
    await page.click("web-01", "#machine-list")
    await page.sees("Sudo: yes, without asking you. web-01 allows it without a password.", "This account is root. It can change everything on web-01.", "Sudo: no")
    access = (await hilait.agent("Codex", "request_access", connection=profile["id"], account="root",
                                 purpose="Read the web server logs and find the line that causes the error of the website."))["access"]
    await hilait.notification(page, access)
    await page.sees("Codex wants to use the account root on web-01", "This account is root. It can change everything on web-01.")
