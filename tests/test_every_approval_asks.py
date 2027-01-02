"""Every approval asks for the passkey, and every sudo command asks the owner, whatever earlier versions had saved."""
import pytest

from hilait.review import Reviewer
from soft_authenticator import approve, confirmed
from test_hardening import decide, machine, pending_sudo, sudo  # noqa: F401
from test_review import recorded_session

PURPOSE = "Inspect the fixture machine and report its state without changing any files or services."


async def ask(m):
    return await m.runtime.agents.request(m.agent, m.profile["id"], PURPOSE)


async def test_approving_access_always_needs_the_passkey(machine):  # noqa: F811
    m = machine
    m.runtime.store.write_secure("passkey-settings.enc", {"policy": "off"})  # the setting of versions up to 1.3.5
    first, second = await ask(m), await ask(m)
    path = f"/api/grants/{first.id}/approve"
    assert (await m.client.post(path, headers=m.headers, json={})).status_code == 403
    other = await confirmed(m.client, m.headers, m.runtime.authenticator, "grant_approve", second.id)
    assert (await m.client.post(path, headers=m.headers, json=other)).status_code == 403, "it counts for one request"
    assert first.state == second.state == "Pending"
    assert (await m.client.put("/api/passkeys/policy", headers=m.headers, json={"policy": "off"})).status_code in (404, 405)
    assert (await approve(m.client, m.headers, m.runtime.authenticator, first.id)).json()["state"] == "Approved"

    async def press(path, **body):
        assert (await m.client.post(path, headers=m.headers, json=body)).status_code == 200
    await press(f"/api/grants/{second.id}/reject")
    await press(f"/api/grants/{first.id}/pause")
    await press(f"/api/agents/{m.agent['id']}/stop", profile=m.profile["id"], privilege=first.privilege)
    assert (first.state, second.state) == ("Revoked", "Denied")


@pytest.mark.parametrize("how, expected", [({}, None), ({"duration_hours": 1}, "hour"), ({"permanent": True}, "permanent"),
                                           ({"duration_hours": 24}, "refused"), ({"duration_hours": 1, "permanent": True}, "refused")])
async def test_an_approval_has_one_of_three_lengths(machine, how, expected):  # noqa: F811
    m = machine
    grant = await ask(m)
    answer = await approve(m.client, m.headers, m.runtime.authenticator, grant.id, **how)
    standing = m.runtime.agents.active_authorizations()
    assert answer.status_code == (400 if expected == "refused" else 200), answer.text
    assert grant.state == ("Pending" if expected == "refused" else "Approved")
    assert [item["permanent"] for item in standing] == {"hour": [False], "permanent": [True]}.get(expected, [])


@pytest.mark.parametrize("saved", ["never", "per_connection", "per_authorization"])
async def test_every_sudo_command_asks(machine, saved):  # noqa: F811
    m = machine
    profiles = m.runtime.store.profiles()
    for row in profiles[0]["accounts"]:
        row.update(name="main", sudo_policy=saved, extra_checks=False)  # as 1.3.5 saved it
    m.runtime.store.save_profiles(profiles)
    assert not {"sudo_policy", "extra_checks"} & set(m.runtime.store.profiles()[0]["accounts"][0])
    for _ in range(2):
        job = sudo(m, "ordinary")
        request = await pending_sudo(m)
        assert "scope" not in m.runtime.sudo_requests[request][0]
        plain = await m.client.post(f"/api/sudo/{request}/decide", headers=m.headers, json={"approved": True})
        assert plain.status_code == 403 and not job.done()
        assert (await decide(m, request, True)).status_code == 200
        assert "managed sudo succeeded" in (await job)["output"]
        assert not m.runtime.sudo_requests


def test_the_stricter_of_two_saved_limits_counts_for_every_account(tmp_path):
    store, audit = recorded_session(tmp_path)
    saved = {"revoke_thresholds": {"safety": 2, "purpose_alignment": 5, "correctness": None},
             "elevated_revoke_thresholds": {"safety": 4, "purpose_alignment": None, "correctness": 1}}
    store.write("review-settings.json", saved)
    reviewer = Reviewer(store, audit)
    assert reviewer.limits() == {"safety": 4, "purpose_alignment": 5, "correctness": 1}
    assert "elevated_revoke_thresholds" not in reviewer.public_settings()
    store.write("review-settings.json", {"model": "m", "revoke_thresholds": {"safety": 1}})
    assert reviewer.limits() == {"safety": 3, "purpose_alignment": 3}, "a limit that is less strict than the usual one does not count"
    store.write("review-settings.json", {"model": "m", "revoke_thresholds": {"safety": None}})
    assert reviewer.limits() == {} and reviewer.settings()["stop"] is False, "off stays off"
