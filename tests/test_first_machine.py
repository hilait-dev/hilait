import asyncio
import uuid

import httpx
import pytest

from hilait.server import create_app
from test_integration import fixture_server


@pytest.fixture
async def owner(tmp_path, unlock):
    app = create_app(tmp_path / "owner")
    rt = app.state.runtime
    token = unlock(rt)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver",
                                 headers={"Authorization": "Bearer " + token}) as client:
        yield client, rt


def form(port=22):
    return dict(name="Loopback", host="127.0.0.1", port=port, username="harbor-test",
                secret="loopback-fixture-only", draft=str(uuid.uuid4()), allowed_agent_ids=[])


async def test_check_then_save_exactly_once(owner, fixture_server):
    client, rt = owner
    data = form(fixture_server)
    first = await client.post("/api/profiles", json=dict(data, check_only=True))
    assert first.status_code == 409 and first.json()["fingerprint"].startswith("SHA256:")
    assert not rt.store.profiles() and not rt.sessions.sessions
    data.update(fingerprint=first.json()["fingerprint"])
    bad = await client.post("/api/profiles", json=dict(data, check_only=True, secret="wrong"))
    assert bad.status_code == 422 and bad.json()["field"] == "secret"
    assert not rt.store.profiles() and "wrong" not in bad.text
    checked = await client.post("/api/profiles", json=dict(data, check_only=True))
    assert checked.json()["verified"] and not rt.sessions.sessions and not rt.store.profiles()
    data["verification"] = checked.json()["verification"]
    changed = await client.post("/api/profiles", json=dict(data, username="another"))
    assert changed.status_code == 400 and not rt.store.profiles()
    a,b = await asyncio.gather(*(client.post("/api/profiles", json=data) for _ in range(2)))
    assert a.status_code == b.status_code == 200 and a.json()["id"] == b.json()["id"]
    assert len(rt.store.profiles()) == 1 and not rt.sessions.sessions
    assert rt.store.read("known-hosts.json", {})[first.json()["host"]] == data["fingerprint"]
    assert data["secret"] not in a.text
    again = await client.post("/api/profiles", json=dict(form(fixture_server), check_only=True))
    assert again.status_code == 422 and again.json()["field"] == "host"


async def test_draft_private_and_discardable(owner):
    client, rt = owner
    data = form()
    route = "/api/machine-drafts/" + data["draft"]
    assert (await client.put(route, headers={"Authorization":""}, json=data)).status_code == 401
    response = await client.put(route, json=data)
    assert response.status_code == 200 and data["secret"] not in response.text
    details = await client.get("/api/machine-drafts")
    assert details.json()[0]["values"]["username"] == data["username"]
    assert data["secret"] not in details.text and not rt.store.profiles()
    assert (await client.delete(route)).status_code == 200
    assert (await client.get("/api/machine-drafts")).json() == []


async def test_offline_save_blocks_agents(owner):
    client, rt = owner
    agent,_ = rt.store.create_agent("Frame Finch")
    offline = await client.post("/api/profiles", json=dict(form(), offline=True, allowed_agent_ids=[agent["id"]]))
    assert offline.json()["unverified"]
    with pytest.raises(PermissionError, match="verify"):
        await rt.agents.request(agent,offline.json()["id"],"Read only the latest events and report the number of outstanding jobs without making any changes.")


async def test_quiet_permission_requests_are_deduplicated(owner):
    client,rt = owner
    agent,_ = rt.store.create_agent("Frame Finch")
    profile = (await client.post("/api/profiles",json=dict(form(),offline=True))).json()
    for _ in range(20):
        with pytest.raises(PermissionError):
            await rt.agents.request(agent,profile["id"],"Read only the latest events and report the number of outstanding jobs without making any changes.")
    notices = (await client.get('/api/state')).json()["blockedRequests"]
    assert len(notices)==1 and notices[0]["agent"]==agent["name"]
    assert not rt.agents.grants


async def test_address_parser_does_not_execute_paste_or_guess(owner):
    client, _ = owner
    for raw,host,user,port in [("  mira@studio.example.com  ","studio.example.com","mira",None),
                               ("studio.example.com:22","studio.example.com",None,22),
                               (" ssh -p 2222 mira@studio.example.com ","studio.example.com","mira",2222),
                               ("ssh -l mira [::1]","::1","mira",None)]:
        result = await client.post("/api/machine-address",json={"address":raw})
        assert result.json()==dict(host=host,username=user,port=port)
    for raw in ("ssh host whoami", "ssh -i file host", "host:70000", "host:zero", "user@bad host", "ssh -p 90 host:22"):
        result = await client.post("/api/machine-address",json={"address":raw})
        assert result.status_code==400


async def test_saved_draft_cannot_move_credentials(owner):
    client,rt=owner
    data=form()
    assert (await client.put("/api/machine-drafts/"+data['draft'],json=data)).status_code==200
    data.pop("secret")
    response=await client.post('/api/profiles',json=dict(data,reuse=['secret'],offline=True,host="example.org"))
    assert response.status_code==400 and not rt.store.profiles()
    assert (await client.post('/api/profiles',json=dict(data,reuse=['secret'],offline=True))).status_code==200
    assert rt.store.profiles()[0]['secret'] and (await client.get('/api/machine-drafts')).json()==[]


async def test_stopping_check_leaves_no_machine(owner):
    client,rt=owner
    accepted=asyncio.Event()
    async def slow(reader, writer):
        accepted.set()
        await reader.read()
        writer.close()
    async with await asyncio.start_server(slow,'127.0.0.1',0) as server:
        data=form(server.sockets[0].getsockname()[1])
        task=asyncio.create_task(client.post('/api/profiles',json=dict(data,check_only=True)))
        await asyncio.wait_for(accepted.wait(),5)
        await asyncio.sleep(.2)
        stop=await client.post('/api/machine-drafts/'+data['draft']+'/stop')
        assert stop.status_code==200
        assert (await asyncio.wait_for(task,5)).status_code>=400
        assert not rt.store.profiles() and not rt.setup.receipts


async def test_stop_before_saved_login_does_not_accept_host(owner,fixture_server):
    client,rt=owner
    data=form(fixture_server)
    data.update(fingerprint='SHA256:wrong', check_only=True)
    answer=await client.post('/api/profiles',json=data)
    assert answer.status_code==409 and not rt.store.read('known-hosts.json',{})
    assert not rt.store.profiles()


async def test_unverified_login_remains_closed_after_legacy_edit(owner):
    client,rt=owner
    data=form()
    first=(await client.post('/api/profiles',json=dict(data,offline=True))).json()
    changed=await client.post('/api/profiles',json=dict(name="Box",host="localhost",username="ada",id=first["id"]))
    assert changed.status_code==403
    changed=await client.post("/api/profiles",json=dict(name="Box",host=data["host"],port=data["port"],username="ada",id=first["id"]))
    assert changed.json()["unverified"]


async def test_nondefault_ssh_port_and_rejected_key(owner,fixture_server):
    from hilait.keys import generate_keypair
    client,rt=owner
    data=dict(form(fixture_server),auth_method='key',key_source='upload',private_key_upload=generate_keypair("Box")[0],
              secret="",check_only=True)
    first=await client.post('/api/profiles',json=data)
    response=await client.post('/api/profiles',json=dict(data,fingerprint=first.json()['fingerprint']))
    assert response.status_code==422 and response.json()['field']=='private_key'
    assert not rt.store.profiles() and 'PRIVATE KEY' not in response.text


async def test_wrong_port_and_address(owner):
    import socket
    client,rt=owner
    with socket.socket() as blocked:
        blocked.bind(('127.0.0.1',0))
        refused=await client.post('/api/profiles',json=dict(form(blocked.getsockname()[1]),check_only=True))
    assert refused.status_code==422 and refused.json()['field']=='port'
    wrong=await client.post('/api/profiles',json=dict(form(),host='invalid address',check_only=True))
    assert wrong.status_code==422 and wrong.json()['field']=='host'
    assert not rt.store.profiles()


async def test_expired_draft_purged_from_disk(owner):
    from hilait.machine_setup import DRAFTS
    client,rt=owner
    data=form()
    await client.put('/api/machine-drafts/'+data['draft'],json=data)
    rows=rt.store.read_secure(DRAFTS,{})
    rows[data['draft']]['expires']=0
    rt.store.write_secure(DRAFTS,rows)
    assert (await client.get('/api/machine-drafts')).json()==[]
    assert not rt.store.read_secure(DRAFTS,{})


async def test_saved_offline_machine_can_be_verified_from_its_terminal(owner,fixture_server):
    client,rt=owner
    data=form(fixture_server)
    profile=(await client.post("/api/profiles",json=dict(data,offline=True))).json()
    payload={"profile":profile["id"]}
    response=await client.post("/api/sessions",json=payload)
    assert response.status_code==409
    await client.post("/api/hosts/trust",json=response.json())
    session=await client.post("/api/sessions",json=payload)
    assert session.status_code==200
    await client.delete("/api/sessions/"+session.json()["session"])
    assert not rt.store.profile(profile["id"]).get("unverified")


def test_edit_after_failed_check_allows_retry():
    from pathlib import Path
    js=(Path(__file__).parents[1]/'src/hilait/static/machine.js').read_text(encoding='utf-8')
    edit=js.split("function edit() {",1)[1].split("function error",1)[0]
    assert "delete form.dataset.checking" in edit


async def test_repeated_save_after_restoring_draft(owner):
    client, rt = owner
    data = form()
    await client.put("/api/machine-drafts/" + data["draft"], json=data)
    data.pop("secret")
    body = dict(data, offline=True, reuse=["secret"])
    first = await client.post("/api/profiles", json=body)
    again = await client.post("/api/profiles", json=body)
    assert again.status_code == first.status_code == 200
    assert again.json()["id"] == first.json()["id"]
    assert len(rt.store.profiles()) == 1


@pytest.mark.parametrize("port,field", [(22, "host"), (2222, "port")])
async def test_no_reply_is_not_proof_the_machine_is_off(owner, monkeypatch, port, field):
    import paramiko
    client, rt = owner

    def timeout(*args, **kwargs):
        raise TimeoutError()

    monkeypatch.setattr(paramiko.SSHClient, "connect", timeout)
    result = await client.post("/api/profiles", json=dict(form(port), check_only=True))
    assert result.status_code == 422 and result.json()["field"] == field
    assert str(port) in result.json()["error"] and "power" in result.json()["error"]
    assert not rt.store.profiles()


async def test_key_hint_never_returns_key_material(owner):
    from hilait.keys import generate_keypair
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption, Encoding, PrivateFormat, load_ssh_private_key,
    )
    client, rt = owner
    key, _ = generate_keypair("Studio")
    private = load_ssh_private_key(key.encode(), password=None)
    protected = private.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, BestAvailableEncryption(b"example"))
    for value, needs_password in [(key, False), (protected.decode(), True)]:
        reply = await client.post("/api/machine-key", json={"key": value})
        assert reply.json() == {"encrypted": needs_password}
    assert (await client.post("/api/machine-key", json={"key": "x" * 32769})).status_code == 400
    assert not rt.store.profiles()


def test_address_error_cannot_move_focus_while_typing_login():
    """An address check finishing on blur must not redirect the next keystrokes."""
    import subprocess
    from pathlib import Path
    js = (Path(__file__).parents[1] / 'src/hilait/static/machine.js').read_text(encoding='utf-8')
    handler = js[js.index("f.host.onchange="):js.index("function stop()")]
    runner = """
    const f = {host:{value:'wrong address'}};
    let focus = 'password';
    function error() {focus='host';}
    async function address() {throw new Error('Invalid address');}
    """ + handler + """
    f.host.onchange();
    setImmediate(() => require('node:assert').strictEqual(focus,'password'));
    """
    subprocess.run(['node', '-e', runner], check=True)
