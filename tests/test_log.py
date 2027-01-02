"""The list of the log says in one word how each session ended. It is counted while the log is written, so opening it never reads the log."""
import base64
from unittest.mock import ANY

import httpx
import pytest

from hilait.server import create_app
from hilait.storage import STOPPED_BY_REVIEW, Audit
from test_activity_index import REAL_SLEEP, indexed, paused, reads, settle  # noqa: F401
from test_storage import open_store


@pytest.fixture(autouse=True)
def short_logs_count_as_long(monkeypatch):
    monkeypatch.setattr(Audit, "INLINE", 20)


def text(value):
    return {"base64": base64.b64encode(value.encode()).decode()}


def work(audit, number, agent="Ada"):
    context = {"grant": f"s{number}", "agent": agent, "agentId": agent, "connection": "Box", "purpose": "Repair"}
    for kind, data in (
            ("access_requested", {"purpose": "Repair"}), ("session_opened", {}),
            ("access_state_changed", {"state": "Approved", "reason": "Connection request approved by user"}),
            ("terminal_input_sent", text("ls\r\npwd\n")), ("terminal_input_sent", text("exit\r")), ("terminal_output", text("x" * 300)),
            ("file_request", {"action": "read", "path": "/a", "offset": 0}), ("file_request", {"action": "read", "path": "/a", "offset": 9}),
            ("file_request", {"action": "write", "path": "/a"}), ("file_request", {"action": "list", "path": "/"}),
            ("sudo_requested", {"command": "id"}), ("sudo_output", {"exitCode": 1, "base64": ""}),
            ("access_state_changed", {"state": "Paused", "reason": "Human took over terminal"}),
            ("access_state_changed", {"state": "Revoked", "reason": "Agent released access after completing its purpose"})):
        audit.write(kind, context, data)


EXPECTED = {"commands": 4, "sudo": 1, "outcome": "finished", "startUtc": ANY, "openedUtc": ANY}


def listed(audit):
    """The sessions whose records were all counted."""
    return {item["grant"]: item for item in audit.log_summaries() if item["outcome"]}


def counted(audit):
    until = 500
    while audit.uncounted or audit.unread:
        until -= 1
        assert until
        REAL_SLEEP(0.01)
    return listed(audit)


def forget_statistics(store):
    """Make the saved index look like one written before sessions were counted."""
    saved = store.read_secure("activity-index", None)
    saved.pop("statsVersion"), saved.pop("uncounted")
    for summary in saved["summaries"].values():
        summary.pop("stats")
    store.write_secure("activity-index", saved)


def test_counts_are_kept_while_the_log_is_written_and_survive_a_restart(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    work(audit, 1)
    row = listed(audit)["s1"]
    assert EXPECTED == {name: row[name] for name in EXPECTED} and row["startUtc"] <= row["openedUtc"] <= row["lastUtc"]
    audit.write("activity_reviewed", {"grant": "s1"}, {"scores": {}})
    audit.checkpoint(force=True)
    again = Audit(open_store(tmp_path))
    seen = reads(monkeypatch)
    assert again.log_summaries() == [row] and not seen


@pytest.mark.parametrize("remains", ["index", "nothing"])
def test_older_sessions_are_counted_once_in_the_background(tmp_path, monkeypatch, remains):
    audit = Audit(open_store(tmp_path))
    for number in range(8):
        work(audit, number)
    audit.checkpoint(force=True)
    expected = counted(audit)
    if remains == "index":
        forget_statistics(audit.store)
    else:
        audit.store.path("activity-index").unlink()
    go = paused(monkeypatch)
    restarted = Audit(open_store(tmp_path))
    left = lambda: restarted.unread + restarted.uncounted
    assert left() > 60
    work(restarted, 8)  # new work is counted at once, next to the old
    known = listed(restarted)
    assert known.pop("s8")["commands"] == 4 and len(known) < 8
    assert all(expected[grant] == item for grant, item in known.items())  # never half a session
    go(100)
    final = counted(restarted)
    final.pop("s8")
    assert final == expected


def test_counting_goes_on_where_a_restart_interrupted_it(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    for number in range(8):
        work(audit, number)
    audit.checkpoint(force=True)
    expected = counted(audit)
    forget_statistics(audit.store)
    go = paused(monkeypatch)
    first = Audit(open_store(tmp_path))
    go(2)
    until = 500
    while first.uncounted > 72 and until:
        until -= 1
        REAL_SLEEP(0.01)
    first.checkpoint(force=True)
    left = first.uncounted
    assert 0 < left < 112
    second = Audit(open_store(tmp_path))
    assert second.uncounted <= left
    go(100)
    assert counted(second) == expected


STATE = "access_state_changed"
APPROVED = (STATE, {"state": "Approved", "reason": "Connection request approved by user"})
OPENED, CLOSED = ("session_opened", {}), ("session_closed", {"reason": "Stopped by user"})


@pytest.mark.parametrize("outcome, records", [
    ("finished", [OPENED, APPROVED, (STATE, {"state": "Revoked", "reason": "Agent released access after completing its purpose"}), CLOSED]),
    ("finished", [OPENED, APPROVED, ("session_closed", {"reason": "SSH connection ended"}), (STATE, {"state": "Closed", "reason": "SSH session closed"})]),
    ("stopped", [OPENED, APPROVED, (STATE, {"state": "Revoked", "reason": "Stopped by user"}), CLOSED]),
    ("denied", [(STATE, {"state": "Denied", "reason": "Connection request rejected by user"})]),
    ("expired", [(STATE, {"state": "Expired", "reason": "Approval request expired"})]),
    ("expired", [(STATE, {"state": "Revoked", "reason": "Agent released access after completing its purpose"})]),
    ("failed", [("access_not_opened", {"error": "no answer"}), (STATE, {"state": "Expired", "reason": "Approval request expired"})]),
    ("idle", [OPENED, APPROVED, ("agent_idle_timeout", {"minutes": 10}), (STATE, {"state": "Revoked", "reason": "Stopped by user"}), CLOSED]),
    ("restart", [OPENED, APPROVED, ("session_closed", {"reason": "Hilait stopped"}), (STATE, {"state": "Closed", "reason": "SSH session closed"})]),
    ("restart", [OPENED, APPROVED]),
    ("restart", []),
    ("review", [OPENED, APPROVED, (STATE, {"state": "Revoked", "reason": STOPPED_BY_REVIEW}), CLOSED]),
])
def test_each_session_ended_in_one_way(tmp_path, outcome, records):
    audit = Audit(open_store(tmp_path))
    for kind, data in (("access_requested", {"purpose": "Repair"}), *records):
        audit.write(kind, {"grant": "s1", "agent": "Ada"}, data)
    [item] = audit.log_summaries()
    assert item["outcome"] == outcome and item.get("idleMinutes") == (10 if outcome == "idle" else None)


async def test_the_list_and_an_entry(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    runtime.store.save_profiles([{"id": "box", "name": "Box", "host": "localhost", "username": "deploy"}])
    work(runtime.audit, 1)
    runtime.audit.write("access_requested", {"grant": "new", "agent": "Bob", "connection": "Box", "account": "admin", "multipleAccounts": True,
                                             "purpose": "long " * 200}, {})
    runtime.audit.write("access_requested", {"grant": "old", "agent": "Bob", "connection": "db-01", "account": "admin", "purpose": "x"}, {})
    runtime.store.write_secure("reviews.enc", {"s1": {"safety": 9, "summary": "Fine.", "findings": []}})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        for path in ("/api/logs", "/api/logs/s1"):
            assert (await client.get(path)).status_code == 401
        client.headers.update(headers)
        page = (await client.get("/api/logs")).json()
        assert page["loading"] is None and page["next"] is None
        rows = {item["grant"]: item for item in page["sessions"]}
        assert rows["new"]["account"] == "admin" and len(rows["new"]["purpose"]) == 300
        assert rows["old"]["account"] == "admin", "the machine is gone: nobody knows how many accounts it had"
        assert rows["s1"]["account"] is None and "review" not in rows["s1"]
        whole = (await client.get("/api/logs/new")).json()
        assert len(whole["purpose"]) == 1000 and [event["kind"] for event in whole["events"]] == ["access_requested"]
        assert (await client.get("/api/logs/unknown")).status_code == 404
        assert (await client.get("/api/logs/s1")).json()["review"] is None, "no model is connected"
        runtime.reviewer.save_settings({"model": "m"})
        assert (await client.get("/api/logs/s1")).json()["review"]["summary"] == "Fine."
        runtime.reviewer.record_failure("s1", ValueError("no answer"))
        assert (await client.get("/api/logs/s1")).json()["review"] is None, "the model does not work"
        for gone in ("/api/report", "/api/review-all", "/api/logs/s1/export"):
            assert (await client.get(gone)).status_code == 404
        moved = await client.get("/logs", follow_redirects=False)
        assert moved.status_code == 307 and moved.headers["location"] == "/#log"
