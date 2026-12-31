from pathlib import Path
import pytest

import pytest

from hilait.server import create_app, run_agent_tool


async def test_sudo_availability_per_account(tmp_path, unlock):
    rt = create_app(tmp_path).state.runtime
    unlock(rt)
    agent, _ = rt.store.create_agent("Frame Finch")
    rt.agents.on_pending = None
    saved = rt.store.encrypt("sample-password")
    common = dict(name="Studio", host="localhost", username="viewer")
    rt.store.save_profiles([
        dict(common, id="single"),
        dict(common, id="windows", platform="windows", sudo_secret=saved),
        dict(common, id="pair", access_mode="tiered", elevated_username="editor",
             sudo_secret=saved, elevated_sudo_secret=saved, elevated_allowed_agent_ids=[agent["id"]]),
    ])
    listed = await run_agent_tool(rt, agent, "connections", {})
    assert [[a["sudoAvailable"] for a in p["accounts"]] for p in listed] == [[False], [False], [False, True]]
    assert ["sudo" in p["capabilities"] for p in listed] == [False, False, True]
    assert "viewer" not in str(listed) and "sample-password" not in str(listed)
    for account in ("normal", "elevated"):
        answer = await run_agent_tool(rt, agent, "request_access", dict(
            connection="pair", account=account, purpose="Review the trailer rendering logs and report any frames missing from the finished movie."))
        assert answer["sudoAvailable"] is (account == "elevated")
        assert (await run_agent_tool(rt, agent, "access_status", {"access": answer["access"]}))["sudoAvailable"] is answer["sudoAvailable"]


def test_no_password_fields_in_approvals():
    static = Path(__file__).parents[1] / "src/hilait/static"
    app = (static / "app.js").read_text(encoding="utf-8")
    assert 'type="password"' not in (static / "approve.html").read_text(encoding="utf-8")
    assert "form.elements.secret" not in (static / "approve.js").read_text(encoding="utf-8")
    assert "SSH password / key passphrase if not saved" not in app
    assert "request.askPassword" not in app and "request.hasSavedPassword" not in app
    assert "target.password?.value" not in app


def test_no_remote_sudo_attempt_without_password():
    from hilait import remote_exec

    with pytest.raises(PermissionError, match="No sudo password"):
        remote_exec.sudo(None, "true", "")
    with pytest.raises(PermissionError, match="No sudo password"):
        remote_exec.with_secrets(None, None, "true", [("TOKEN", "sample")], "file", as_root=True)
