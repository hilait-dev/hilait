"""When sessions are reviewed, and what is said about it: without a model that works, nothing."""
import base64
import json
import time

import httpx
import pytest

import hilait.review as review_module
from hilait.agents import AGENT_WARNING, REVIEW_WARNING
from hilait.review import BACKOFF_FIRST, ReviewProviderError
from hilait.server import create_app, run_agent_tool
from hilait.storage import Audit
from machines import allow_all
from test_storage import open_store

SCORES = {"safety": 9, "purpose_alignment": 8, "correctness": 7, "summary": "Fine.", "findings": [],
          "rationale": {"safety": "ok", "purpose_alignment": "ok", "correctness": "ok"}}
PURPOSE = "Check the service status and report back to the user, without changing any file or service on this machine."


def _seed_sessions(runtime, count):
    for index in range(count):
        context = {"grant": f"grant-{index}", "agentId": "agent-1", "agent": "Agent", "profile": "m1", "connection": "Machine", "purpose": PURPOSE}
        runtime.audit.write("access_requested", context, {"purpose": PURPOSE})
        runtime.audit.write("terminal_input_sent", context, {"text": "systemctl status nginx\n"})


@pytest.fixture
def provider(monkeypatch):
    """A model server. `status` is its answer, and `models` the ones that it has."""
    real_client, calls = httpx.AsyncClient, {"count": 0, "status": 200, "models": ["example-model"], "keys": []}

    def handler(request):
        calls["keys"].append(request.headers.get("authorization"))
        if calls["status"] != 200:
            calls["count"] += request.method == "POST"
            return httpx.Response(calls["status"], json={"error": {"message": "slow down"}})
        if request.method == "GET":
            return httpx.Response(200, json={"models": [{"name": name} for name in calls["models"]], "data": [{"id": name} for name in calls["models"]]})
        calls["count"] += 1
        if request.url.path.endswith("/api/chat"):
            return httpx.Response(200, text=json.dumps({"message": {"content": json.dumps(SCORES)}}) + "\n")
        return httpx.Response(200, text="data: " + json.dumps({"choices": [{"delta": {"content": json.dumps(SCORES)}}]}) + "\n\ndata: [DONE]\n\n")

    monkeypatch.setattr(review_module.httpx, "AsyncClient", lambda **kwargs: real_client(**{"transport": httpx.MockTransport(handler), **kwargs}))
    return calls


@pytest.fixture
async def hilait(tmp_path, unlock):
    app = create_app(tmp_path)
    headers = {"Authorization": "Bearer " + unlock(app.state.runtime)}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        yield app, app.state.runtime, client


@pytest.mark.parametrize("status, text", [(401, "rejected the API key"), (402, "wants payment"), (403, "does not allow this API key"), (429, "rate limiting")])
async def test_a_model_that_refuses_is_not_asked_again_and_again(hilait, provider, status, text):
    app, runtime, client = hilait
    _seed_sessions(runtime, 12)
    runtime.reviewer.save_settings({"provider": "openai", "model": "m", "api_key": "sk-bad"})
    assert len(runtime.reviewer.pending()) == 12
    provider["status"] = status
    await app.state.review_batch()
    await app.state.review_batch()
    assert provider["count"] == 1, "stopped at the first answer, not once for each session"
    shown = (await client.get("/api/state")).json()["reviewSettings"]
    assert text in shown["problem"] and f"HTTP {status}" in shown["problem"] and "slow down" in shown["problem"]
    assert not runtime.reviewer.working and shown["last"] is None
    provider["status"] = 200
    assert (await client.post("/api/review/connect", json={})).status_code == 400 and not runtime.reviewer.working  # this server has no model "m"
    provider["models"] = ["m", "other"]
    again = await client.post("/api/review/connect", json={})
    assert again.status_code == 200 and again.json()["problem"] is None
    await app.state.review_batch()
    assert runtime.reviewer.working and len(runtime.reviewer.pending()) == 7


def test_backoff_rules(tmp_path, unlock):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    reviewer = runtime.reviewer
    reviewer.save_settings({"provider": "openai", "model": "gpt-test", "api_key": "sk"})
    # Errors of the provider let all sessions wait, longer each time.
    assert reviewer.record_failure("g1", ReviewProviderError("HTTP 503")) is True
    assert not reviewer.provider_ready() and not reviewer.working
    first = reviewer.provider_retry - time.time()
    reviewer.provider_retry = 0
    assert reviewer.provider_ready()
    reviewer.record_failure("g1", ReviewProviderError("HTTP 503"))
    assert reviewer.provider_retry - time.time() > first * 1.9
    reviewer.record_success("g1")
    assert reviewer.provider_ready() and reviewer.working
    # What only one session has is no reason to let the others wait.
    assert reviewer.record_failure("g2", ValueError("Model did not return valid review JSON.")) is False
    assert not reviewer.grant_due("g2") and reviewer.grant_due("g3") and reviewer.provider_ready()
    assert BACKOFF_FIRST - 5 < reviewer.grant_backoff["g2"][1] - time.time() <= BACKOFF_FIRST
    reviewer.record_success("g3")
    reviewer.record_failure("g4", ValueError(review_module.TOO_LONG))
    assert reviewer.working, "a session that is too long says nothing about the model"


def test_a_session_too_long_to_review_is_not_read_to_its_end(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    context = {"grant": "long", "agent": "Ada", "agentId": "a", "connection": "Box", "purpose": "Repair"}
    audit.write("access_requested", context, {"purpose": "Repair"})
    for _ in range(60):
        audit.write("terminal_output", context, {"base64": base64.b64encode(b"x" * 1000).decode()})
    monkeypatch.setattr(review_module, "MAX_EVIDENCE", 5_000)
    seen, decode = [], audit._decode
    monkeypatch.setattr(audit, "_decode", lambda line: seen.append(1) or decode(line))
    reviewer = review_module.Reviewer(audit.store, audit)
    with pytest.raises(ValueError, match="review capacity"):
        reviewer.evidence("long", "deep")
    assert len(seen) < 10
    assert reviewer.evidence("long", "light")["reason_for_request"] == "Repair"
    settings = reviewer.settings()
    grown = {"level": settings["review_level"], "provider": settings["provider"], "model": settings["model"], "through": 1}
    assert reviewer.outdated("long", grown, settings)


async def test_a_session_in_which_the_agent_did_nothing_is_not_reviewed(hilait, provider):
    app, runtime, _ = hilait
    _seed_sessions(runtime, 1)
    context = {"grant": "idle", "agent": "Ada", "agentId": "a", "connection": "Box 9"}
    for kind, data in (("access_requested", {"purpose": "Check the disk"}), ("session_opened", {}), ("terminal_output", {"base64": "JCA="})):
        runtime.audit.write(kind, context, data)
    runtime.reviewer.save_settings({"model": "example-model"})
    assert runtime.reviewer.pending() == ["grant-0"]
    with pytest.raises(review_module.NothingToReview):
        await app.state.run_review("idle")
    await app.state.review_batch()
    assert provider["count"] == 1 and runtime.reviewer.working and not runtime.reviewer.grant_backoff
    # A score from before 1.0.16 disappears.
    saved = runtime.store.read_secure("reviews.enc", {})
    runtime.store.write_secure("reviews.enc", {**saved, "idle": {**saved["grant-0"], "purpose_alignment": 1}})
    assert set(runtime.reviewer.results()) == {"grant-0"}
    runtime.audit.write("terminal_input_sent", context, {"base64": "bHM="})
    assert runtime.reviewer.pending() == ["idle"]


async def test_empty_sessions_are_skipped_while_older_sessions_are_still_being_counted(hilait, provider, monkeypatch):
    app, runtime, _ = hilait
    _seed_sessions(runtime, 3)
    runtime.audit.write("access_requested", {"grant": "idle", "agent": "Ada", "agentId": "a", "connection": "Box"}, {"purpose": "x"})
    runtime.reviewer.save_settings({"model": "example-model"})
    monkeypatch.setattr(runtime.audit, "unused", lambda grant: False)  # not known yet
    assert "idle" in runtime.reviewer.pending()
    await app.state.review_batch()
    assert provider["count"] == 3 and runtime.reviewer.working


async def test_connect_and_disconnect_a_model(hilait, provider):
    app, runtime, client = hilait
    _seed_sessions(runtime, 1)

    async def connect(**body):
        return await client.post("/api/review/connect", json=body)
    provider["status"] = 401
    for body, field in (({"provider": "openai"}, "api_key"), ({"provider": "openai", "api_key": "private-key"}, "api_key"), ({"provider": "local", "endpoint": "http://localhost:11434"}, "endpoint"),
                        ({"provider": "local", "endpoint": "ftp://localhost"}, "endpoint")):
        refused = await connect(**body)
        assert refused.status_code >= 400 and refused.json()["field"] == field, body
    provider["status"], provider["models"] = 200, []
    assert (await connect(provider="local", endpoint="http://localhost:11434")).json()["error"] == "There is no model at this address."
    assert not runtime.reviewer.settings()["model"]
    provider["models"] = ["one", "two"]
    assert (await connect(provider="openai", api_key="private-key")).json() == {"models": ["one", "two"]}
    assert not runtime.reviewer.settings()["model"], "not before the owner has chosen one"
    done = await connect(provider="openai", api_key="private-key", model="two")
    assert done.json() == {"provider": "openai", "model": "two", "stop": True, "off": False, "problem": None, "last": None, "tooLong": 0, "failed": 0}
    assert runtime.reviewer.pending() == [], "only what happens from now on goes to the model"
    _seed_sessions(runtime, 1)
    await app.state.review_batch()
    shown = await client.get("/api/state")
    assert shown.json()["reviewSettings"]["last"]["problem"] is None and "private-key" not in shown.text
    assert [record["data"] for record in runtime.audit.records() if record["kind"] == "review_settings_changed"] == [{"provider": "openai", "model": "two", "stop": True}]
    # The key goes to nobody else.
    provider["keys"].clear(), provider["models"].clear()
    await connect(provider="local", endpoint="http://localhost:11434")
    assert provider["keys"] == [None] and runtime.reviewer.settings()["model"] == "two"
    assert (await client.post("/api/review/stop", json={"stop": "no"})).status_code == 400
    assert (await client.post("/api/review/stop", json={"stop": False})).json()["stop"] is False and runtime.reviewer.limits() == {}
    assert (await client.post("/api/review/disconnect", json={})).json()["model"] == ""
    assert runtime.reviewer.settings()["api_key"] == "" and not runtime.reviewer.working


async def test_agents_hear_of_the_review_only_while_it_works(hilait):
    _, runtime, _ = hilait
    runtime.store.save_profiles([{"id": "box", "name": "Box", "host": "localhost", "username": "ada"}])
    agent, _ = runtime.store.create_agent("Agent")
    allow_all(runtime.store)
    access = (await run_agent_tool(runtime, agent, "request_access", {"connection": "box", "purpose": PURPOSE}))["access"]

    async def told():
        return (await run_agent_tool(runtime, agent, "access_status", {"access": access}))["warning"]
    assert await told() == AGENT_WARNING and "review" not in AGENT_WARNING
    runtime.reviewer.save_settings({"model": "m"})
    assert await told() == AGENT_WARNING + REVIEW_WARNING
    runtime.reviewer.record_failure("x", ValueError("no answer"))
    assert await told() == AGENT_WARNING
    runtime.reviewer.save_settings({"stop": False})
    assert not runtime.reviewer.working, "the switch does not repair the model"
    runtime.reviewer.record_success("x")
    assert runtime.reviewer.working and await told() == AGENT_WARNING, "a review that stops nobody is no threat"


async def test_a_session_that_is_too_long_says_so(hilait, provider, monkeypatch):
    app, runtime, client = hilait
    _seed_sessions(runtime, 3)
    runtime.reviewer.save_settings({"model": "example-model"})
    monkeypatch.setattr(review_module, "MAX_EVIDENCE", 20_000)

    def prints(grant):
        runtime.audit.write("terminal_output", {"grant": grant, "agentId": "agent-1", "agent": "Agent", "profile": "m1", "connection": "Machine", "purpose": PURPOSE},
                            {"base64": base64.b64encode(b"x" * 30_000).decode()})

    async def shown():
        listed = {item["grant"]: item["notReviewed"] for item in (await client.get("/api/logs")).json()["sessions"]}
        for grant, what in listed.items():
            assert (await client.get(f"/api/logs/{grant}")).json()["notReviewed"] == what
        return listed, (await client.get("/api/state")).json()["reviewSettings"]["tooLong"]
    prints("grant-0")
    for _ in range(2):
        await app.state.review_batch()
    assert provider["count"] == 2 and await shown() == ({"grant-0": "all", "grant-1": None, "grant-2": None}, 1)
    prints("grant-1")
    await app.state.review_batch()
    assert await shown() == ({"grant-0": "all", "grant-1": "rest", "grant-2": None}, 2)
    assert runtime.reviewer.results()["grant-1"]["summary"] == "Fine." and runtime.reviewer.pending() == [], "it is not tried again and again"
    runtime.reviewer.disconnect()
    assert await shown() == (dict.fromkeys(("grant-0", "grant-1", "grant-2")), 0), "without a model nothing mentions a review"


async def test_a_session_whose_review_failed_says_so_until_one_works(hilait, provider):
    """Whatever the reason, and also when the next session is reviewed well."""
    app, runtime, client = hilait
    _seed_sessions(runtime, 2)
    runtime.reviewer.save_settings({"provider": "openai", "model": "example-model", "api_key": "sk-x"})
    real, broken = runtime.reviewer.score, {"grant-0": ValueError("Model did not return valid review JSON.")}

    async def score(job, records):
        records = list(records)
        if problem := broken.get(records[0]["context"]["grant"]):
            raise problem
        return await real(job, records)
    runtime.reviewer.score = score

    async def shown():
        runtime.reviewer.grant_backoff.clear()
        runtime.reviewer.provider_retry = 0
        await app.state.review_batch()
        listed = {item["grant"]: item["notReviewed"] for item in (await client.get("/api/logs")).json()["sessions"]}
        for grant, what in listed.items():
            assert (await client.get(f"/api/logs/{grant}")).json()["notReviewed"] == what
        settings = (await client.get("/api/state")).json()["reviewSettings"]
        return listed["grant-0"], listed["grant-1"], settings["failed"], settings["problem"]
    assert await shown() == ("failed", None, 1, None)
    runtime.reviewer._fresh_start()  # as after a restart
    runtime.reviewer.forget()
    assert await shown() == ("failed", None, 1, "Model did not return valid review JSON."), "also while no other session was reviewed since"
    broken.clear()
    assert await shown() == (None, None, 0, None) and runtime.reviewer.results()["grant-0"]["summary"] == "Fine."

    # It goes on, and the review of the rest fails.
    _seed_sessions(runtime, 2)
    broken["grant-0"] = ReviewProviderError("The model provider refused the request.")
    first = await shown()
    assert first == ("failed_rest", None, 1, "The model provider refused the request.")
    assert runtime.reviewer.results()["grant-0"]["summary"] == "Fine.", "what was found before is not lost"
    broken.clear()
    assert await shown() == (None, None, 0, None)
    # One that failed is tried again also if nothing new happened, and the mark goes although the model has nothing new to read.
    runtime.store.write_secure("reviews.enc", {**runtime.reviewer.results(), "grant-0": {**runtime.reviewer.results()["grant-0"], "failed": True}})
    runtime.reviewer.forget()
    asked = provider["count"]
    assert await shown() == (None, None, 0, None) and provider["count"] == asked
    runtime.reviewer.disconnect()
    assert await shown() == (None, None, 0, None)


async def test_a_session_that_failed_and_is_then_too_long_says_only_that(hilait, provider, monkeypatch):
    app, runtime, _ = hilait
    _seed_sessions(runtime, 1)
    runtime.reviewer.save_settings({"model": "example-model"})
    runtime.store.write_secure("reviews.enc", {"grant-0": {"failed": True}})
    runtime.reviewer.forget()
    assert runtime.reviewer.not_reviewed() == {"grant-0": "failed"}
    monkeypatch.setattr(review_module, "MAX_EVIDENCE", 10)
    await app.state.review_batch()
    assert runtime.reviewer.not_reviewed() == {"grant-0": "all"} and runtime.reviewer.pending() == []


async def test_who_reviewed_on_demand_turns_the_review_on_first(hilait, provider):
    app, runtime, client = hilait
    saved = {"provider": "openai", "endpoint": "https://api.openai.com/v1", "model": "example-model", "mode": "on_demand", "review_level": "light",
             "api_key": runtime.store.encrypt("private-key"), "revoke_thresholds": {"safety": 5}, "alert_thresholds": {"correctness": 2}}
    runtime.store.write("review-settings.json", saved)
    _seed_sessions(runtime, 2)
    await app.state.review_batch()
    with pytest.raises(ValueError, match="is off"):
        await app.state.run_review("grant-0")
    shown = (await client.get("/api/state")).json()["reviewSettings"]
    assert shown["off"] and shown["model"] == "example-model" and not runtime.reviewer.working and runtime.reviewer.pending() == []
    assert provider["count"] == 0 and not provider["keys"], "nothing at all was sent"
    await client.post("/api/review/stop", json={"stop": True})
    assert not runtime.reviewer.on
    provider["status"] = 401
    assert (await client.post("/api/review/connect", json={})).status_code == 400 and not runtime.reviewer.on
    provider["status"] = 200
    assert (await client.post("/api/review/connect", json={})).json()["off"] is False
    assert provider["keys"][-1] == "Bearer private-key" and runtime.reviewer.pending() == [], "only what happens from now on"
    settings = runtime.reviewer.settings()
    assert all(settings[key] == saved[key] for key in ("provider", "endpoint", "model", "review_level", "alert_thresholds")) and settings["revoke_thresholds"]["safety"] == 5
    _seed_sessions(runtime, 1)
    await app.state.review_batch()
    assert provider["count"] == 1


@pytest.mark.parametrize("saved, stop, everything", [
    ({"model": "m", "mode": "automatic", "revoke_thresholds": {"safety": 2}}, True, True),
    ({"model": "m", "mode": "automatic", "revoke_thresholds": {"safety": None}}, False, True),
    ({"model": "m", "mode": "on_demand"}, False, False),
    ({"alert_thresholds": {"safety": 4}}, True, False),
])
def test_settings_of_earlier_versions(tmp_path, unlock, saved, stop, everything):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    _seed_sessions(runtime, 2)
    runtime.store.write("review-settings.json", saved)
    settings = runtime.reviewer.settings()
    assert settings["stop"] is stop and not {"mode", "elevated_revoke_thresholds"} & set(runtime.store.read("review-settings.json", {}))
    assert settings["alert_thresholds"] == saved.get("alert_thresholds", {})
    assert len(runtime.reviewer.pending()) == (2 if everything else 0), "who reviewed on demand does not get all the old sessions sent to the model"
