"""Text from agents: unseen characters are shown as codes, and a command for approval is printable ASCII."""
import asyncio
import json
import re
import shutil
import subprocess
import unicodedata
from pathlib import Path

import httpx
import pytest

from hilait.hiding import Hiding
from hilait.server import create_app, run_agent_tool
from hilait.visible import check_command, mark_command, visible
from hilait.review import gather
from test_secrets import VALUE, unix, world  # noqa: F401 (world is a fixture)

STATIC = Path(__file__).parents[1] / "src/hilait/static"
# Order, no width, control characters, line ends that are not one, blanks that are not a space, and fillers that look empty.
ORDER = "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
UNSEEN = "\u00ad\u034f\u200b\u2060\ufeff\u180e\u3164\u115f\uffa0\u2065\U000e0041\U000e01ef"
CONTROL = "\x00\x07\x08\x0b\x0c\r\x1b\x7f\x85\u2028\u2029"
JOINERS = "\u200c\u200d\ufe0e\ufe0f"
BLANKS = "\u00a0\u2003\u202f\u3000\u1680"
EMPTY = "\u2800\U0001d159\U00016fe4"
PLAIN = "a\tb\n  c # \u00e9 \u05d0\u0628 \u4e2d \U0001f600 ~"
OTHERS = "\uff03\u2d4c\u266f\uff1b\ufffc\u3095\uf9ea\U0001d9ff\u0301\u0336\u00e9\u4e2d\u2019\u2013"


def mark(char: str) -> str:
    return f"[U+{ord(char):04X}]"


@pytest.mark.parametrize("char", ORDER + UNSEEN + CONTROL + JOINERS + BLANKS + EMPTY + OTHERS + "\ud800", ids=ascii)
def test_a_command_with_something_that_can_be_misread_is_refused(char):
    with pytest.raises(ValueError) as refused:
        check_command(f"true {char}# note")
    assert str(refused.value) == (
        f"The command was not run. It contains characters that the owner could misread: {mark(char)}. Use only ordinary English "
        "letters, digits and signs (printable ASCII), spaces, tabs and line feeds, and write any other character as an escape, "
        "for example with printf.")
    assert mark_command(f"true {char}# note") == f"true {mark(char)}# note"


def test_a_refusal_names_at_most_ten_kinds():
    with pytest.raises(ValueError) as refused:
        check_command("".join(map(chr, range(0x100, 0x120))) * 2)
    assert str(refused.value).count("[U+") == 10


def test_ordinary_commands_and_texts_stay_as_they_are():
    every = "\t\n" + "".join(map(chr, range(0x20, 0x7f)))
    check_command(every)
    assert mark_command(every) == every == visible(every) and visible(PLAIN) == PLAIN
    # Some languages and emoji need these. They cannot change the order of a sentence, and a sentence does not run.
    assert visible(JOINERS + BLANKS) == JOINERS + BLANKS
    assert visible("one\r\ntwo") == "one\ntwo"


@pytest.mark.parametrize("char", ORDER + UNSEEN + CONTROL + EMPTY, ids=ascii)
def test_a_text_shows_what_cannot_be_seen(char):
    assert visible(f"a{char}b") == f"a{mark(char)}b" == visible(visible(f"a{char}b"))


def run_page_code(run: str, given) -> list:
    """Runs the pages' own code in Node.js, with `given` as its input."""
    node = shutil.which("node")
    if not node:
        pytest.skip("needs Node.js")
    run = ("const fs = require('node:fs'); globalThis.window = globalThis;"
           "const load = name => (0, eval)(fs.readFileSync(process.argv[1] + '/' + name, 'utf8')); load('visible.js');"
           "const given = JSON.parse(fs.readFileSync(0, 'utf8'));" + run)
    done = subprocess.run([node, "-e", run, str(STATIC)], input=json.dumps(given), capture_output=True,
                          encoding="utf-8", check=True)
    return json.loads(done.stdout)


def browser_answers(texts: list[str]) -> list[list[str]]:
    return run_page_code("console.log(JSON.stringify(given.map(text => [visibleText(text), visibleText(text, true)])))", texts)


CAUTION = ("Hidden characters in the text above are shown as codes, such as [U+202E]. They can make a text look different "
           "from what it says. If you are not sure why they are there, choose {}.")
# Just enough of a page for decision.js: what it puts on the screen, in order.
SMALL_PAGE = """
class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.dataset = {}; this.className = ''; this.textContent = '';
    this.classList = {toggle() {}, contains() { return false; }}; }
  append(...items) { this.children.push(...items); }
  replaceChildren() { this.children = []; }
  setAttribute() {}
  removeAttribute() {}
  addEventListener() {}
}
globalThis.ResizeObserver = class { observe() {} };
globalThis.document = {createElement: tag => new Element(tag), fonts: {ready: new Promise(() => {})}};
load('decision.js');
console.log(JSON.stringify(given.map(([kind, item]) => {
  const page = new Element('main');
  HilaitRequests.show(page, kind, item, null, null);
  return page.children[0].children[0].children.map(el => [el.tag, el.className, el.textContent]);
})));
"""


def decision(kind: str, why: str, agent: str = "Tester") -> list:
    return [kind, dict(id="r", access="r", agent=agent, connection="Studio", account="demo", purpose=why, reason=why,
                       command="id", scope="once", delivery="file", exposed=[], secrets=[{"name": "TOKEN"}])]


@pytest.mark.parametrize("kind", ["access", "sudo", "secret"])
def test_a_decision_explains_the_codes_directly_below_the_reason(kind):
    plain, *marked = run_page_code(SMALL_PAGE, [
        decision(kind, "Reads the logs [U+20] [U+XYZW]."), decision(kind, "Reads [U+202E]the logs."),
        decision(kind, "Reads \u202ethe logs."), decision(kind, "Reads [U+E0041]the logs."),
        decision(kind, "Reads the logs.", "Nice[U+202E] agent")])
    assert "Hidden characters" not in json.dumps(plain)
    for parts in marked:
        at = [cls for _, cls, _ in parts].index("reason")
        assert parts[at + 1] == ["p", "caution", CAUTION.format("Deny")]
        assert json.dumps(parts).count("Hidden characters") == 1
        # Nothing else is different: the same parts in the same order.
        assert [part[:2] for part in parts[:at + 1] + parts[at + 2:]] == [part[:2] for part in plain]


def test_a_decision_draws_the_reason_as_one_line():
    for kind in ("access", "sudo", "secret"):
        [parts] = run_page_code(SMALL_PAGE, [decision(kind, " Shows it.\n\nCommand\r\n\tid  now ")])
        assert ["p", "reason", "Shows it. Command id now"] in parts


def test_the_activity_log_shows_a_refused_command():
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    code = app[app.index("  function reviewReferences("):app.index("  function logDetails(")]
    helpers = "".join(re.search(rf"^  const {name} = .*\n", app, re.M)[0] for name in ("escaped", "agentText"))
    sudo = {"command": "id ; : [U+FF03] <b>note", "reason": "Shows the account."}
    event = {"kind": "command_refused", "utc": "2027-01-01T00:00:00Z"}
    events = [{**event, "sequence": 1, "data": sudo}, {**event, "sequence": 2, "data": {**sudo, "secrets": ["A", "<i>"], "sudo": True}},
              {**event, "sequence": 3, "data": {**sudo, "secrets": ["A"], "sudo": False, "reason": ""}}]
    html, label = run_page_code(helpers + "const logTime = () => 'now';" + code
                                + "console.log(JSON.stringify([logActivity(given, null), logEventLabel(given[0])]));", events)
    entries = html.split("<section ")[1:]
    for entry, title in zip(entries, ("sudo command", "use of A, &lt;i&gt; · sudo", "use of A"), strict=True):
        assert entry.startswith('class="log-entry operation failed"') and f"<span>Refused by Hilait: {title} · <time" in entry
        assert ("<pre>id ; : [U+FF03] &lt;b&gt;note</pre><p>This did not run, and you were not asked. The command contains characters "
                "that can be misread. They are shown as codes, such as [U+FF03].</p>") in entry
    assert "<p>Reason given by the agent: Shows the account.</p></section>" in entries[0] and "Reason given" not in entries[2]
    assert label == "Refused by Hilait · id ; : [U+FF03] <b>note"


def test_a_token_request_explains_the_codes_directly_below_the_reason():
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    row = re.search(r"requests\.map\((request=>`<div class=\"setting-row token-request\".*?)\)\.join\(''\)\}`:''\}\n", app)[1]
    helpers = "".join(re.search(rf"^  const {name} = .*\n", app, re.M)[0] for name in ("escaped", "agentText", "cautionBelow"))
    both = {"id": "r", "created_utc": "2027-01-01T00:00:00Z"}
    plain, *marked = run_page_code(
        helpers + "const state = {profiles: []}; const row = " + row + "; console.log(JSON.stringify(given.map(row)));",
        [{**both, "name": "Nice agent", "reason": "Reads the logs."}, {**both, "name": "Nice[U+202E] agent", "reason": "Reads the logs."},
         {**both, "name": "Nice agent", "reason": "Reads [U+2066]the logs."}])
    assert "Hidden characters" not in plain
    for text in marked:
        assert f'logs.</p><p class="caution">{CAUTION.format("Reject")}</p><div class="token-machine-choices">' in text
        assert text.count("Hidden characters") == 1


def test_the_font_does_not_join_the_signs_of_a_command():
    """JetBrains Mono draws != and -> as one sign. `font` resets this, so it is set on the text itself."""
    alone = "font-variant-ligatures: none;"
    app = (STATIC / "app.css").read_text(encoding="utf-8")
    assert f"[data-approval] .code, #logs-list *, #log-detail * {{ {alone} }}" in app
    code = re.search(r"\.decision code \{(.*?)\}", (STATIC / "decision.css").read_text(encoding="utf-8"), re.S)[1]
    assert code.index("font:") < code.index("font-variant-ligatures:none")


def test_the_pages_mark_the_same_characters_as_the_server():
    every = [chr(n) for n in (*range(0x3200), *range(0xD7B0, 0xD800), *range(0xE000, 0x11000), *range(0x16F00, 0x17000),
                              *range(0x1BC00, 0x1BD00), *range(0x1D100, 0x1D200), *range(0xE0000, 0xE1001))]
    for char, (text, command) in zip(every, browser_answers(every), strict=True):
        assert text == visible(char), ascii(char)
        # What was typed into a terminal may have any letter. Blanks and joiners are marked there too, but not in a sentence.
        blank = char != " " and unicodedata.category(char) == "Zs"
        assert command == (mark(char) if blank or char in JOINERS else text), ascii(char)


def test_the_pages_use_it_wherever_an_agent_wrote_something():
    for shell in ("index.html", "approve.html"):
        page = (STATIC / shell).read_text(encoding="utf-8")
        assert 0 < page.index("/static/visible.js") < page.index("/static/decision.js")
    decision = (STATIC / "decision.js").read_text(encoding="utf-8")
    assert "visibleText(text)" in decision and "visibleText(item.command, true)" in decision
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    for raw in ("escaped(item.command", "escaped(data.command", "escaped(data.reason", "escaped(data.purpose", "escaped(log.purpose",
                "escaped(request.reason", "escaped(request.name", "escaped(session.purpose", "escaped(logEventLabel", "escaped(input)",
                "escaped(output)", "escaped(data.path", "escaped(request.purpose", "escaped(logTerminalText"):
        assert raw not in app, raw
    assert "unicode-bidi:bidi-override" in (STATIC / "decision.css").read_text(encoding="utf-8")


def refusals(runtime) -> list[dict]:
    return [r["data"] for r in runtime.audit.records() if r["kind"] == "command_refused"]


@unix
@pytest.mark.parametrize("as_root", [False, True])
async def test_a_secret_command_that_reads_differently_never_reaches_the_owner(world, tmp_path, as_root):  # noqa: F811
    await world.save()
    access, ran = await world.connect(), tmp_path / "ran"
    command = f"true ; : \u202e\u2066; touch {ran} ; : \u2069\u2066# note: \u2069"
    with pytest.raises(ValueError, match=r"U\+202E"):
        await world.use(access, command, delivery="env", sudo=as_root)
    assert world.runtime.secret_use.requests == {} and not ran.exists()
    assert not [r for r in world.runtime.audit.records() if r["kind"] == "secret_requested"]
    assert refusals(world.runtime) == [{"command": mark_command(command), "secrets": ["TOKEN"], "sudo": as_root,
                                        "reason": "Checks that a command can use a secret without showing it."}]
    # The same command in the open still works.
    result = await world.use(access, f"true ; touch {ran}", delivery="env")
    assert result["exitCode"] == 0 and ran.exists()


@unix
@pytest.mark.parametrize("policy", ["per_request", "per_connection", "never"])
async def test_a_sudo_command_that_reads_differently_never_reaches_the_owner(world, monkeypatch, policy):  # noqa: F811
    access, runtime = await world.connect(), world.runtime
    profile = {**runtime.store.profile(world.profile), "sudo_policy": policy}
    monkeypatch.setattr(runtime.agents, "sudo_login", lambda grant: profile)
    monkeypatch.setattr("hilait.remote_exec.sudo", lambda *_: pytest.fail("the command ran"))
    with pytest.raises(ValueError, match=r"U\+00A0"):
        await run_agent_tool(runtime, world.agent, "request_sudo",
                             {"access": access, "command": "echo x\u00a0# ; id", "reason": "Look at\n\nthe  account"})
    assert runtime.sudo_requests == {}
    assert refusals(runtime) == [{"command": "echo x[U+00A0]# ; id", "reason": "Look at the account"}]


@unix
async def test_a_refused_command_is_something_that_the_agent_did(world, monkeypatch):  # noqa: F811
    """Without it, the session would say that there is nothing to review."""
    access, runtime = await world.connect(), world.runtime
    monkeypatch.setattr(runtime.agents, "sudo_login", lambda grant: runtime.store.profile(world.profile))
    assert runtime.audit.unused(access)
    with pytest.raises(ValueError, match="was not run"):
        await run_agent_tool(runtime, world.agent, "request_sudo", {"access": access, "command": "id \uff03", "reason": "Account"})
    assert not runtime.audit.unused(access)
    for level, part in (("light", "instructions"), ("deep", "events")):
        seen = [item for item in gather(runtime.audit.iter_session(access), level)[part] if item["kind"] == "command_refused"]
        assert [item["instruction"] for item in seen] == [{"command": "id [U+FF03]", "reason": "Account"}]
        assert "did not run" in seen[0]["note"]


@unix
async def test_a_refusal_keeps_no_saved_value_and_marks_everything_from_the_agent(world):  # noqa: F811
    await world.save()
    access = await world.connect()
    with pytest.raises(ValueError, match="was not run"):
        await world.tool("use_secret", access=access, command=f"echo {VALUE} \uff03", purpose="Shows \u202e" + "a" * 3000,
                         secrets=["TO\u202eKEN", f"x{VALUE}"])
    [data] = refusals(world.runtime)
    assert data["command"] == "echo [secret TOKEN] [U+FF03]" and data["secrets"] == ["TO[U+202E]KEN", "x[secret TOKEN]"]
    assert data["reason"].startswith("Shows [U+202E]aaa") and len(data["reason"]) <= 2001


@unix
@pytest.mark.parametrize("tool", ["request_sudo", "use_secret"])
async def test_a_command_or_reason_that_is_too_long_is_refused_without_a_record(world, monkeypatch, tool):  # noqa: F811
    await world.save()
    access, runtime = await world.connect(), world.runtime
    monkeypatch.setattr(runtime.agents, "sudo_login", lambda grant: runtime.store.profile(world.profile))
    more = {"reason": "Look at the account"} if tool == "request_sudo" else {"purpose": "Look at the account now", "secrets": ["TOKEN"]}
    with pytest.raises(ValueError) as refused:
        await run_agent_tool(runtime, world.agent, tool, {"access": access, "command": "\uff03" * 8001, **more})
    assert str(refused.value) == "State the command to run, with at most 8000 characters."
    if tool == "request_sudo":
        for reason in ("a" * 2001, "\u202e" * 251):  # counted as shown, with the codes
            with pytest.raises(ValueError) as refused:
                await run_agent_tool(runtime, world.agent, tool, {"access": access, "command": "id", "reason": reason})
            assert str(refused.value) == "State the reason for sudo with at most 2000 characters."
    assert refusals(runtime) == [] and runtime.sudo_requests == {} and runtime.secret_use.requests == {}


@unix
@pytest.mark.parametrize("tool", ["request_sudo", "use_secret"])
async def test_the_reason_for_a_command_is_marked(world, monkeypatch, tool):  # noqa: F811
    await world.save()
    access, runtime = await world.connect(), world.runtime
    monkeypatch.setattr(runtime.agents, "sudo_login", lambda grant: runtime.store.profile(world.profile))
    why = "  Shows the account \u202ethat\n\nCommand\r\n\u2028\tid \u00a0 is used.\n\n"
    more = {"reason": why} if tool == "request_sudo" else {"purpose": why, "secrets": ["TOKEN"]}
    requests = runtime.sudo_requests if tool == "request_sudo" else runtime.secret_use.requests
    job = asyncio.create_task(run_agent_tool(runtime, world.agent, tool, {"access": access, "command": "id", **more}))
    while not requests and not job.done():
        await asyncio.sleep(0.01)
    item, future = next(iter(requests.values()))
    assert item.get("reason", item.get("purpose")) == "Shows the account [U+202E]that Command id is used."
    future.set_result({"approved": False})
    await job


async def test_texts_of_agents_are_marked_before_anybody_reads_them(tmp_path, unlock):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    runtime.agents.on_pending = None
    agent, _ = runtime.store.create_agent("Tester")
    runtime.store.save_profiles([dict(id="one", host="localhost", name="Studio", username="demo")])
    answer = await run_agent_tool(runtime, agent, "request_access", {"connection": "one", "purpose": "Look at the \u202elogs.\n\n " * 8})
    assert answer["purpose"] == " ".join(["Look at the [U+202E]logs."] * 8)
    assert "\u202e" not in answer["purpose"] and "[U+202E]" in answer["purpose"]
    asked = runtime.enrollment.create("Nice\u202e agent", "Reads the logs \u2066of the web server.", "127.0.0.1")
    assert asked["name"] == "Nice[U+202E] agent" and "[U+2066]" in asked["reason"]
    recorded = json.dumps(list(runtime.audit.records()), ensure_ascii=False)
    assert "\u202e" not in recorded and "\u2066" not in recorded


async def test_notifications_show_the_marks(tmp_path, unlock, monkeypatch):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    sent = []
    monkeypatch.setattr(runtime.push, "_data", lambda: {"subscriptions": [{"id": "phone"}]})
    monkeypatch.setattr(runtime.push, "_key", lambda data: None)
    monkeypatch.setattr(runtime.store, "write", lambda *_: None)

    async def send(client, key, item, message, urgency, ttl):
        sent.append(message["title"] + message["body"])
        return "ok"

    monkeypatch.setattr(runtime.push, "_send", send)
    await runtime.push.notify("test", {}, title="Old\u202e name", body="b\u2066c", url="/", tag="t")

    def answer(request):
        sent.append(json.loads(request.content)["title"] + json.loads(request.content)["message"])
        return httpx.Response(200)

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **_: client(transport=httpx.MockTransport(answer)))
    await runtime.ntfy._post({"server_url": "https://ntfy.example"}, {"topic": "t", "title": "Old\u202e name", "message": "b\u2066c"})
    assert sent == ["Old[U+202E] nameb[U+2066]c"] * 2


def test_hiding_comes_before_marking():
    """A mark inside a saved value must not keep Hilait from finding it."""
    hiding = Hiding()
    hiding.add("TOKEN", "abc\u200bdefghij")
    assert visible(hiding.text("x abc\u200bdefghij y")) == "x [secret TOKEN] y"
