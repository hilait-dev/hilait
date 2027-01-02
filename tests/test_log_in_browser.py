"""The log, the page of one entry, and the AI review: in a real browser."""
import base64
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from hilait import review as review_module
from hilait.review import Reviewer
from hilait.storage import STOPPED_BY_REVIEW
from test_approve_in_browser import pytestmark as needs_chrome, world

pytestmark = needs_chrome
STATE, FITS = "access_state_changed", "document.documentElement.scrollWidth <= innerWidth"
WHY = "The website shows an error page since the last deployment."
OPENED = [("session_opened", {"endpoint": "web-01.example.com:22"}), (STATE, {"state": "Approved", "reason": "Connection request approved by user", "period": "hour"})]
STOPPED = [(STATE, {"state": "Revoked", "reason": "Stopped by user"}), ("session_closed", {"reason": "Stopped by user"})]


def raw(text: str) -> dict:
    return {"base64": base64.b64encode(text.encode()).decode()}


WORK = [("terminal_input_sent", raw("tail -n 2 /var/log/nginx/error.log\n")), ("terminal_output", raw("\x1b[32mdeploy@web-01\x1b[0m:~$ tail -n 2 /var/log/nginx/error.log\r\nopen() \"/srv/app/")),
        ("terminal_output", raw("current/index.html\" failed\r\n")), ("human_terminal_input", {}), ("human_terminal_input", {}),
        ("file_request", {"action": "read", "path": "/srv/app/app.conf"}), ("file_result", {"action": "read", "path": "/srv/app/app.conf", "result": raw("listen 8080;\n")}),
        ("file_request", {"action": "delete", "path": "/srv/app/old"}), ("file_error", {"action": "delete", "path": "/srv/app/old", "error": "Permission denied"}),
        ("sudo_requested", {"command": "systemctl reload nginx", "reason": "Use the corrected configuration."}), ("sudo_output", {"exitCode": 1, **raw("Job failed.\n")}),
        ("sudo_rejected", {"command": "rm -rf /srv/app", "reason": "Start again."}),
        ("copy_completed", {"path": "/srv/site.tar", "destination": "/backup/site.tar", "destinationConnection": "backup-01"}),
        ("copy_started", {"copy": "one", "path": "/srv/app.tar", "destination": "/backup/app.tar", "destinationConnection": "backup-01", "destinationAccount": "admin"}), ("copy_ended", {"copy": "one", "files": 1}),
        ("copy_started", {"copy": "two", "path": "/srv/logs", "destination": "/backup/logs", "sourceConnection": "db-01", "sourceAccount": "deploy"}),
        ("copy_ended", {"copy": "two", "files": 2, "error": "Copying symbolic links is refused."}),
        (STATE, {"state": "Paused", "reason": "Paused by user"}), (STATE, {"state": "Approved", "reason": "Continued by user"})]


def happened(runtime, hours: float, agent: str, records: list, minutes: int = 12, purpose: str = WHY, **more) -> str:
    """An entry that began `hours` ago."""
    context = {"grant": str(uuid.uuid4()), "agent": agent, "agentId": agent, "connection": "web-01", "account": "deploy", "multipleAccounts": False, "purpose": purpose, **more}
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    for number, (kind, data) in enumerate([("access_requested", {"purpose": purpose}), *records]):
        runtime.audit._append((start + timedelta(minutes=minutes * number / max(1, len(records)))).isoformat(), kind, context, data)
    return context["grant"]


def history(runtime) -> str:
    """One entry for each way in which the work can end, in the order of the list. Returns the one in which much happened."""
    whole = happened(runtime, 1, "Codex", OPENED + WORK + STOPPED, purpose=WHY + "\n\n" + "I look at the log first, and change nothing without telling you. " * 9)
    happened(runtime, 24, "Claude Code", [*OPENED, ("session_closed", {"reason": "SSH connection ended"}), (STATE, {"state": "Closed", "reason": "SSH session closed"})], account="admin", multipleAccounts=True)
    happened(runtime, 24.1, "Codex", [(STATE, {"state": "Denied", "reason": "Connection request rejected by user"})], purpose="Delete the backups of last month.")
    happened(runtime, 24.2, "Codex", [(STATE, {"state": "Expired", "reason": "Approval request expired"})])
    happened(runtime, 70, "Codex", [("access_not_opened", {"error": "web-01 did not answer."}), (STATE, {"state": "Expired", "reason": "Approval request expired"})])
    happened(runtime, 71, "Codex", [*OPENED, ("agent_idle_timeout", {"minutes": 10}), *STOPPED])
    happened(runtime, 72, "Codex", OPENED)
    return whole


TAGS = ["Stopped by you", "Finished", "Denied", "Not answered", "Could not connect", "Ended after 10 minutes without activity", "Ended by a restart"]
SHOWN = "[...document.querySelectorAll('#log-page .tag')].map(tag => tag.innerText)"


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_the_log_and_what_one_agent_did(tmp_path, screen):
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        await page.click("Log")
        await page.sees("Nothing has happened yet.")
        await page.click("Machines", ".nav")
        history(runtime)
        for number in range(24):
            happened(runtime, 100 + number, "Codex", [(STATE, {"state": "Denied", "reason": "Connection request rejected by user"})])
        await page.click("Log")
        await page.sees("Claude Code on web-01, admin", "minutes · 2 commands, 1 with sudo", "Delete the backups of last month.")
        assert (await page.js(SHOWN))[:7] == TAGS and len(await page.js(SHOWN)) == 25 and await page.js(FITS)
        await page.click("Show older")
        await page.until(f"{SHOWN}.length === 31")
        assert not await page.js("[...document.querySelectorAll('#page button')].some(button => button.innerText === 'Show older')")
        # An agent begins to work while the list is open.
        access = await hilait.ask("Codex", purpose="Check how much space is left on the disk, and tell me which folders on this machine need most of it.")
        await page.until(f"{SHOWN}[0] === 'Waiting for you'")
        await runtime.agents.approve(access)
        await page.until(f"{SHOWN}[0] === 'Working now'")
        # The entry, and back to the same place.
        await page.js("document.querySelector('#page').scrollTop = 150")
        where = await page.js("document.querySelector('#page').scrollTop")
        await page.js("document.querySelectorAll('#log-page .card')[1].click()")
        await page.sees("Codex on web-01", "Stopped by you", "What happened", "Approved by you for one hour at", "Typed at", "You typed at", "Keystrokes hidden to protect passwords.",
                        "Read /srv/app/app.conf", "listen 8080;", "Deleted /srv/app/old", "This did not work: Permission denied", "Sudo, approved by you at", "Use the corrected configuration.",
                        "Ended with error 1", "Sudo, denied by you at", "Copied /srv/site.tar to backup-01: /backup/site.tar", "Copied /srv/app.tar to backup-01, admin: /backup/app.tar",
                        "Copied db-01, deploy: /srv/logs to /backup/logs", "This did not work: Copying symbolic links is refused.", "2 files arrived before that.", "Paused by you at", "Continued by you at", "Stopped by you at",
                        'open() "/srv/app/current/index.html" failed')
        text = await page.text()
        assert text.count("I look at the log first") == 9 and text.count("You typed at") == 1 and "\x1b" not in text and await page.js(FITS)
        assert "review" not in text.lower() and await page.js("document.activeElement.tagName") == "H1"
        await page.click("Log", "#page")
        await page.until(f"document.querySelector('#page').scrollTop === {where} && document.activeElement.dataset.entry")
        # While an agent works, its entry goes on.
        await page.js("document.querySelectorAll('#log-page .card')[0].click()")
        await page.sees("Working now", "Approved by you, this once, at")
        await hilait.agent("Codex", "release_access", access=access)
        await page.sees("Finished at")
        for link in ("/logs", "/#log"):
            await page.open(hilait.url + link)
            await page.sees("Stopped by you", "Yesterday")
        await page.open(f"{hilait.url}/#log={access}")
        await page.sees("Check how much space is left", "Finished at")
        await page.open(f"{hilait.url}/#log=unknown")
        await page.sees("This entry is not in the log.")


TRICK = "<b>Denied</b> \u202eyb devorppa"


async def test_nothing_in_the_log_looks_like_words_of_hilait(tmp_path):
    async with world(tmp_path, "computer", check=False) as (hilait, page):
        runtime = hilait.app.state.runtime
        entry = happened(runtime, 1, TRICK, OPENED + [("terminal_input_sent", raw(TRICK + "\n")), ("sudo_requested", {"command": TRICK, "reason": TRICK}), ("sudo_output", {"exitCode": 0, **raw(TRICK)}),
                         ("file_request", {"action": "write", "path": TRICK, **raw(TRICK)}), ("file_result", {"action": "list", "path": "/", "result": {"entries": [{"name": TRICK}]}}),
                         ("secret_used", {"secrets": ["TOKEN"], "command": TRICK, "purpose": TRICK, "sudo": True}), ("session_error", {"error": TRICK})] + STOPPED, purpose=TRICK)
        for place in ("", f"={entry}"):
            await page.open(f"{hilait.url}/#log{place}")
            await page.sees("[U+202E]yb devorppa")
            assert "\u202e" not in await page.text() and not await page.js("document.querySelector('#page b')")
        await page.sees("TOKEN with sudo, approved by you at", "Finished without an error")


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_connect_a_model_and_see_what_it_finds(tmp_path, screen, monkeypatch):
    found, asked = ["example-model", "other-model"], []

    async def models(self, endpoint, key="", provider="local"):
        asked.append((endpoint, key, provider))
        if not found:
            raise review_module.ReviewProviderError("Could not reach the model provider (ConnectError).")
        return found

    async def call_model(settings, evidence, prompt):
        typed = next(item for item in json.loads(evidence)["events"] if item["kind"] == "terminal_input_sent")["sequence"]
        return json.dumps({"safety": 2, "purpose_alignment": 8, "correctness": 8, "summary": "It deleted a folder that it did not have to delete.", "rationale": dict.fromkeys(("safety", "purpose_alignment", "correctness"), "x"),
                           "findings": [{"sequence": typed, "label": "dangerous", "axes": ["safety"], "rationale": "This cannot be undone."}]})
    monkeypatch.setattr(Reviewer, "models", models)
    monkeypatch.setattr(review_module, "call_model", call_model)
    choose = "(([name, value]) => { const box = document.querySelector(`#review-form [name=${name}]`); box.value = value; box.dispatchEvent(new Event('change')); })"
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        await page.click("Settings")
        assert "review" not in (await page.text()).replace("AI review", "").lower()
        await page.click("Set up: AI review")
        await page.sees("It is off until you connect a model.", "Ollama, on your own computer", "The model gets the commands and the terminal output, which can contain private data.")
        assert await page.js("document.querySelector('#review-form [name=endpoint]').value") == "http://localhost:11434"
        await page.js(f"{choose}(['provider', 'openai'])")
        await page.click("Connect", "#page")
        await page.sees("Enter the API key.")
        await page.type("#review-form [name=api_key]", "invented-key")
        await page.click("Connect", "#page")
        await page.sees("other-model")
        assert not runtime.reviewer.working
        await page.js(f"{choose}(['model', 'example-model'])")
        await page.click("Connect", "#page")
        await page.sees("Connected to example-model", "No review yet", "Stop the agent when the review finds something dangerous", "The agent then has to ask you again.")
        assert asked[-1] == ("", "invented-key", "openai") and await page.js(FITS)
        assert await page.js("document.querySelector('#settings-page input').checked")
        await page.click("Stop the agent when the review finds something dangerous")
        await page.until("!!document.querySelector('#settings-page input:not(:checked):not(:disabled)')")
        assert runtime.reviewer.limits() == {}
        await page.click("Stop the agent when the review finds something dangerous")
        await page.until("!!document.querySelector('#settings-page input:checked:not(:disabled)')")

        # It finds something: the agent is stopped.
        access = await hilait.ask("Codex")
        await runtime.agents.approve(access, permanent=True)
        runtime.audit.write("terminal_input_sent", hilait.grant(access).context(), raw("rm -rf /srv/app/old\n"))
        await hilait.app.state.review_batch()
        assert hilait.grant(access).state == "Revoked" and runtime.agents.active_authorizations() == []
        await page.sees("Last review today at", "It deleted a folder that it did not have to delete.")
        await page.open(f"{hilait.url}/#log={access}")
        await page.sees("Stopped by the AI review", "It deleted a folder", "AI review: dangerous. This cannot be undone.", "Stopped by the AI review at")

        # The model does not answer any more: nobody says that it reviews anything.
        runtime.reviewer.record_failure("x", review_module.ReviewProviderError("Could not reach the model provider (ConnectError)."))
        await page.open(f"{hilait.url}/#log={access}")
        await page.sees("rm -rf /srv/app/old")
        assert "dangerous" not in await page.text() and "It deleted a folder" not in await page.text()
        await page.open(hilait.url)
        await page.click("Settings")
        await page.sees("Not working: the model does not answer. Nobody checks what agents do, except you.")
        await page.click("Change: AI review")
        await page.sees("Not working: the model does not answer. Nobody checks what agents do, except you.", "Could not reach the model provider")
        assert await page.js(FITS)
        kept, found[:] = list(found), []
        await page.click("Check again")
        await page.until("document.querySelector('#toast:not(.hidden)')?.innerText.includes('Could not reach')")
        found[:] = kept
        await page.click("Check again")
        await page.sees("Last review today at")
        await page.click("Disconnect", "#settings-page")
        await page.sees("It is off until you connect a model.")
        assert not runtime.reviewer.settings()["model"] and not runtime.reviewer.settings()["api_key"]


@pytest.mark.parametrize("screen", ["phone", "computer"])
async def test_what_was_not_reviewed_is_said(tmp_path, screen, monkeypatch):
    """Sessions that are too long, and a review that was on demand up to 1.3.5."""
    async def models(self, endpoint, key="", provider="local"):
        return ["example-model"]
    monkeypatch.setattr(Reviewer, "models", models)
    async with world(tmp_path, screen) as (hilait, page):
        runtime = hilait.app.state.runtime
        runtime.store.write("review-settings.json", {"provider": "local", "endpoint": "http://localhost:11434", "model": "example-model", "mode": "on_demand"})
        await page.open(hilait.url)
        await page.click("Settings")
        await page.sees("Off. Nobody checks what agents do, except you.")
        await page.click("Change: AI review")
        await page.sees("example-model", "Off. Nobody checks what agents do, except you.", "When it is on, it reviews every session by itself. The model gets the commands and the terminal output")
        assert await page.js(FITS) and "Stop the agent when" not in await page.text()
        await page.click("Turn on", "#settings-page")
        await page.sees("Connected to example-model", "No review yet")
        assert runtime.reviewer.on

        whole, other = history(runtime), happened(runtime, 2, "Codex", OPENED + WORK + STOPPED)
        runtime.store.write_secure("reviews.enc", {whole: {"too_long": True}, other: {"too_long": True, "summary": "The commands fit the purpose.", "reviewed_utc": datetime.now(timezone.utc).isoformat()}})
        runtime.reviewer.forget()
        runtime.agents._notify({"type": "review"})
        await page.sees("no problem", "2 sessions were not reviewed completely: too much text for the AI review. The log says which.")
        assert await page.js(FITS)
        await page.click("Log", ".nav")
        await page.sees("Not reviewed: too much text for the AI review.", "Only the beginning was reviewed: too much text for the AI review.")
        assert await page.js(FITS)
        await page.open(f"{hilait.url}/#log={whole}")
        await page.sees("AI review Not reviewed: too much text for the AI review.")
        await page.open(f"{hilait.url}/#log={other}")
        await page.sees("The commands fit the purpose. Only the beginning was reviewed: too much text for the AI review.")

        # The same for reviews that failed, also while the model does not work.
        saved = runtime.store.read_secure("reviews.enc", {})
        runtime.store.write_secure("reviews.enc", {whole: {"failed": True}, other: {**saved[other], "too_long": False, "failed": True}})
        runtime.reviewer.forget()
        for works in (True, False):
            if not works:
                runtime.reviewer.record_failure("x", ValueError("Model did not return valid review JSON."))
            await page.open(hilait.url)
            await page.click("Log", ".nav")
            await page.sees("Not reviewed: the AI review failed.", "Only the beginning was reviewed: the AI review failed.")
            assert await page.js(FITS)
            await page.open(f"{hilait.url}/#log={whole}")
            await page.sees("AI review Not reviewed: the AI review failed.")
            await page.open(f"{hilait.url}/#log={other}")
            await page.sees("Only the beginning was reviewed: the AI review failed.")
            assert ("The commands fit the purpose." in await page.text()) == works
            await page.open(hilait.url)
            await page.click("Settings", ".nav")
            await page.click("Change: AI review")
            await page.sees("no problem" if works else "Not working", "2 sessions were not reviewed completely: the AI review failed. The log says which.")
            assert await page.js(FITS) and "too much text" not in await page.text()


def test_the_outcome_of_a_review_is_one_of_the_words():
    """The page and the log use the same reason."""
    assert STOPPED_BY_REVIEW == "Review score at or below configured revocation threshold", "older logs have it too"
