"""The installer's questions and file contents. CI also runs the real installers on each system."""

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("hilait_install", ROOT / "deploy" / "install.py")
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)


@pytest.fixture
def answers(monkeypatch):
    """Answer the questions in order, and fail if there are too many or too few."""
    monkeypatch.setattr(install, "port_free", lambda port: port != 8765)
    for name in ("SSH_CONNECTION", "DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)

    def give(argv, *replies):
        left = list(replies)
        monkeypatch.setattr("builtins.input", lambda prompt="": left.pop(0))
        plan = install.parse(argv)
        install.questions(plan, install.Ask(plan.yes))
        assert not left
        return plan
    return give


def test_own_domain(answers, monkeypatch):
    monkeypatch.setattr(install, "has_systemd", lambda: True)
    plan = answers([], "3", "2", "192.168.1.5", "https://Hilait.Example.com/", "n", "8765", "80", "", "y")
    assert (plan.service, plan.address, plan.lan, plan.port, plan.updates) == (True, "https://hilait.example.com", True, 8766, True)


@pytest.fixture
def tailnet(monkeypatch):
    """A Tailscale that is signed in as pc.tail1234.ts.net. ``shares`` are the ports it already serves."""
    monkeypatch.setattr(install, "has_systemd", lambda: True)
    monkeypatch.setattr(install, "tailscale", lambda: "/usr/bin/tailscale")
    state = {"shares": {}, "public": set(), "BackendState": "Running", "https": True}
    ran = []

    def answer(*arguments):
        if arguments == ("status",):
            return {"BackendState": state["BackendState"], "Self": {"DNSName": "PC.tail1234.ts.net."}}
        return {"TCP": {str(port): {"HTTPS": True} for port in state["shares"]},
                "Web": {f"pc.tail1234.ts.net:{port}": {"Handlers": {"/mcp" if target.endswith("/mcp") else "/": {"Proxy": target}}} for port, target in state["shares"].items()},
                "AllowFunnel": {f"pc.tail1234.ts.net:{port}": True for port in state["public"]}}

    def change(*arguments):
        ran.append(arguments)
        if arguments[1] == "--bg" and state["https"]:
            port = int(arguments[2].split("=")[1])
            state["shares"][port] = arguments[-1]
            (state["public"].add if arguments[0] == "funnel" else state["public"].discard)(port)
        if arguments[-1] == "off":
            port = int(arguments[1].split("=")[1])
            state["shares"].pop(port)
            state["public"].discard(port)
        state["https"] = True  # the user accepts HTTPS after the first try
        return 0
    monkeypatch.setattr(install, "tailscale_json", answer)
    monkeypatch.setattr(install, "tailscale_run", change)
    return state, ran


def test_tailscale_is_the_first_choice(answers, tailnet):
    plan = answers([], "", "", "y")
    assert (plan.service, plan.where, plan.address, plan.lan, plan.port) == (True, "tailscale", "https://pc.tail1234.ts.net", False, 8766)
    assert plan.access == "private"  # the internet only when the owner chooses it


def test_any_device_can_open_it_when_chosen(answers, tailnet, monkeypatch, capsys):
    state, ran = tailnet
    monkeypatch.setattr(install.urllib.request.OpenerDirector, "open", lambda *a, **k: open(os.devnull))
    plan = answers([], "1", "3", "y")
    assert (plan.access, plan.address) == ("public", "https://pc.tail1234.ts.net")
    assert "Its sign-in page is on the internet" in capsys.readouterr().out
    install.share_with_tailscale(install.Ask(True), 8766, 443, plan.address, plan.access)
    assert ran == [("funnel", "--bg", "--https=443", "http://127.0.0.1:8766")] and state["public"] == {443}
    install.show_link(lambda: "#setup=abc", plan.address, "tailscale", 8766, False, "public")
    assert "Tailscale app" not in capsys.readouterr().out
    # Changing it later keeps the address, so the passkeys keep working, and --yes alone changes nothing.
    assert install.add_tailscale(install.Ask(True), 8766, None) == (plan.address, "public") and len(ran) == 1
    assert install.add_tailscale(install.Ask(True), 8766, "private") == (plan.address, "private") and not state["public"]
    assert "Add from another device" not in capsys.readouterr().out


def test_only_the_address_for_agents_can_be_public(answers, tailnet, monkeypatch, capsys):
    state, ran = tailnet
    monkeypatch.setattr(install.urllib.request.OpenerDirector, "open", lambda *a, **k: open(os.devnull))
    plan, ask, page, door = answers([], "1", "2", "y"), install.Ask(True), "http://127.0.0.1:8766", "http://127.0.0.1:8766/mcp"
    assert (plan.access, plan.address) == ("agents", "https://pc.tail1234.ts.net")
    install.share_with_tailscale(ask, 8766, 443, plan.address, plan.access)
    assert ran == [("serve", "--bg", "--https=443", page), ("funnel", "--bg", "--https=8443", "--set-path=/mcp", door)]
    assert state["public"] == {8443}  # never the port with the sign-in page
    capsys.readouterr()
    install.show_link(lambda: "#setup=abc", plan.address, "tailscale", 8766, False, plan.access)
    shown = capsys.readouterr().out
    assert "https://pc.tail1234.ts.net:8443/mcp" in shown and "Tailscale app" in shown
    assert install.add_tailscale(ask, 8766, None) == (plan.address, "agents") and len(ran) == 2
    # With all of Hilait public, agents that already use the address for agents keep it. Private closes both.
    install.add_tailscale(ask, 8766, "public")
    assert state["public"] == {443, 8443} and install.current_access(8766, 443) == "public"
    install.add_tailscale(ask, 8766, "private")
    assert state["public"] == set() and state["shares"] == {443: page}
    install.add_tailscale(ask, 8766, "agents")
    install.unshare(8766)
    assert not state["shares"] and not state["public"]


def test_the_address_for_agents_takes_a_free_port_or_none(tailnet, monkeypatch, capsys):
    state, ran = tailnet
    state["shares"] = {443: "http://127.0.0.1:3000", 8443: "http://127.0.0.1:8766"}
    install.open_agents(install.Ask(True), 8766, 8443)
    assert ran[-1][2] == "--https=10000"
    state.update(shares={443: "", 8443: "http://127.0.0.1:8766", 10000: ""}, public=set())
    install.open_agents(install.Ask(True), 8766, 8443)
    assert len(ran) == 1 and "already uses all three" in capsys.readouterr().out
    state.update(shares={443: "http://127.0.0.1:8766"}, https=False)  # Funnel not allowed yet: Hilait still works
    install.open_agents(install.Ask(True), 8766, 443)
    assert "To finish later, run this" in capsys.readouterr().out


def test_public_uses_only_the_ports_that_tailscale_allows(answers, tailnet):
    state, _ = tailnet
    state["shares"] = {443: "http://127.0.0.1:3000", 8443: "", 8444: "http://127.0.0.1:8766"}
    assert answers(["--yes", "--tailscale", "--internet", "everything"]).address == "https://pc.tail1234.ts.net:10000"
    state["shares"][10000] = ""
    with pytest.raises(install.Stop, match="all three"):
        answers(["--yes", "--tailscale", "--internet", "everything"])
    assert (install.parse(["--public"]).access, install.parse(["--no-public"]).access) == ("public", "private")  # options of 1.0.19
    with pytest.raises(install.Stop, match="only for --tailscale"):
        answers(["--yes", "--domain", "hilait.example.com", "--public"])


def test_tailscale_replaces_nothing_that_is_already_shared(answers, tailnet):
    state, ran = tailnet
    state["shares"] = {443: "http://127.0.0.1:3000", 8443: ""}
    plan = answers(["--yes", "--tailscale"])
    assert (plan.tailscale_port, plan.address) == (8444, "https://pc.tail1234.ts.net:8444")
    state["shares"][8444] = "http://127.0.0.1:8766"
    assert install.choose_tailscale_port(8766) == 8444  # running it again keeps the address
    assert install.shared_with_tailscale(8766) == (8444, "https://pc.tail1234.ts.net:8444")
    install.unshare(8766)
    assert ran == [("serve", "--https=8444", "off")]


def test_tailscale_waits_until_https_is_on(tailnet, monkeypatch, capsys):
    state, ran = tailnet
    monkeypatch.setattr(install.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(install.urllib.request.OpenerDirector, "open", lambda *a, **k: open(os.devnull))
    state["https"] = False
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    install.share_with_tailscale(install.Ask(False), 8766, 443, "https://pc.tail1234.ts.net")
    assert ran == [("serve", "--bg", "--https=443", "http://127.0.0.1:8766")] * 2
    assert "Tailscale has not turned it on yet" in capsys.readouterr().out
    state.update(https=False, shares={})
    with pytest.raises(install.Stop, match="To finish, run this"):
        install.share_with_tailscale(install.Ask(True), 8766, 443, "https://pc.tail1234.ts.net")


def test_tailscale_must_be_signed_in(answers, tailnet):
    tailnet[0]["BackendState"] = "NeedsLogin"
    with pytest.raises(install.Stop, match="tailscale up"):
        answers(["--yes", "--tailscale"])


def test_options_replace_the_questions(answers, monkeypatch):
    monkeypatch.setattr(install, "has_systemd", lambda: True)
    plan = answers(["--yes", "--domain", "hilait.example.com", "--port", "9001"])
    assert (plan.address, plan.port, plan.lan, plan.updates) == ("https://hilait.example.com", 9001, False, True)
    plan = answers(["--yes", "--localhost"])
    assert (plan.where, plan.address, plan.service) == ("local", "http://localhost:8766", True)
    plan = answers(["--yes", "--no-service"])
    assert (plan.where, plan.address, plan.service) == ("local", "http://localhost:8766", False)
    with pytest.raises(ValueError):
        answers(["--yes", "--no-service", "--port", "8765"])  # in use
    for options in ([], ["--no-service", "--tailscale"], ["--tailscale", "--domain", "hilait.example.com"], ["--localhost", "--lan"]):
        with pytest.raises(install.Stop):
            answers(["--yes", *options])


def test_no_service_without_systemd(answers, monkeypatch):
    for name, value in (("has_systemd", lambda: False), ("LINUX", True), ("MACOS", False), ("WINDOWS", False)):
        monkeypatch.setattr(install, name, value)
    with pytest.raises(install.Stop, match="--no-service"):
        answers([])


def test_no_terminal_explains_the_options(monkeypatch):
    def closed(prompt=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", closed)
    with pytest.raises(install.Stop, match="--yes"):
        install.Ask(False).confirm("Install?")


@pytest.mark.parametrize("name", ["localhost", "10.0.0.1", "hilait", "http://hilait.example.com", "a b.com", "hilait.example.com/x", ""])
def test_refuses_addresses_where_passkeys_do_not_work(name):
    with pytest.raises(ValueError):
        install.check_domain(name)


def test_a_port_in_use_is_noticed():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        assert install.port_free(busy.getsockname()[1]) is False


def test_unit_is_closed_to_the_network_unless_asked():
    template = (ROOT / "deploy" / "hilait.service").read_text(encoding="utf-8")
    assert "--lan --port" not in template
    unit = install.unit_text(template, 9000, False)
    assert "ExecStart=/opt/hilait-venv/bin/hilait serve --port 9000\n" in unit and "NoNewPrivileges=yes" in unit
    assert "ExecStart=/opt/hilait-venv/bin/hilait serve --lan --port 9000\n" in install.unit_text(template, 9000, True)


def test_newest_release_is_installed_by_commit(monkeypatch):
    monkeypatch.setattr(install, "fetch", lambda path: json.dumps({"releases": [
        {"version": "2.0.0", "commit": ""}, {"version": "1.9.0", "commit": "a" * 40}, {"version": "1.8.0", "commit": "b" * 40}]}))
    assert install.latest() == ("1.9.0", f"https://github.com/hilait-dev/hilait/archive/{'a' * 40}.zip")
    assert install.newer_or_same("1.10.0", "1.9.0") and not install.newer_or_same("1.9.0", "1.10.0")
    assert not install.newer_or_same("", "1.9.0")


@pytest.mark.skipif(os.name == "nt", reason="a shell script")
def test_the_hilait_command(tmp_path, monkeypatch):
    app, command = tmp_path / "the app", tmp_path / "bin" / "hilait"
    monkeypatch.setattr(install, "APP_DIR", app)
    monkeypatch.setattr(install, "COMMAND", command)
    program = app / "venv" / "bin" / "hilait"
    program.parent.mkdir(parents=True)
    program.write_text('#!/bin/sh\necho "$@"\n')
    program.chmod(0o755)
    install.write_command(9000, False)
    output = lambda *options: subprocess.run([command, *options], capture_output=True, text=True).stdout.strip()
    assert output() == "serve --open --port 9000"
    assert output("mcp", "--server", "https://x") == "mcp --server https://x"
    command.write_text("something else")  # another program with this name is left alone
    install.write_command(9001, False)
    assert command.read_text() == "something else"


@pytest.mark.skipif(os.name == "nt", reason="needs sh")
def test_shell_script_finds_no_old_python(tmp_path):
    old = tmp_path / "python3"
    old.write_text('#!/bin/sh\necho 3.9\nexit 1\n')
    old.chmod(0o755)
    result = subprocess.run(["sh", str(ROOT / "install.sh")], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                            start_new_session=True, env={**os.environ, "HILAIT_PYTHON": str(old)})
    assert result.returncode == 1 and "This computer has 3.9" in result.stdout


@pytest.mark.skipif(os.name == "nt", reason="needs sh")
def test_shell_script_installs_a_newer_python_next_to_an_old_one(tmp_path):
    """Ubuntu 22.04: python3 is 3.10, and only python3.11 is available next to it."""
    tools, log = tmp_path / "bin", tmp_path / "apt.log"
    tools.mkdir()
    for name in ("dirname", "env", "cat", "chmod"):
        (tools / name).symlink_to(shutil.which(name))
    scripts = {
        "id": "echo 0",
        "uname": "echo Linux",
        "python3": 'echo 3.10; exit 1',
        "apt-get": f"""echo "$*" >>'{log}'
case "$*" in *python3.11*) printf '#!/bin/sh\nexec "{sys.executable}" "$@"\n' >'{tools}/python3.11'; chmod +x '{tools}/python3.11';; *python3.1*) exit 100;; esac""",
    }
    for name, body in scripts.items():
        (tools / name).write_text(f"#!/bin/sh\n{body}\n")
        (tools / name).chmod(0o755)
    result = subprocess.run([shutil.which("sh"), str(ROOT / "install.sh"), "--yes", "--help"], capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, start_new_session=True, env={"PATH": str(tools), "HOME": str(tmp_path)})
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"({tools}/python3.11)" in result.stdout and "python3.11 python3.11-venv" in log.read_text()


def test_downloads_are_tried_again(monkeypatch):
    calls = []

    def busy(url, timeout):
        calls.append(url)
        raise OSError("HTTP Error 503")
    monkeypatch.setenv("HILAIT_BASE", "https://example.com")
    monkeypatch.setattr(install.urllib.request, "urlopen", busy)
    monkeypatch.setattr(install.shutil, "which", lambda name: None)
    monkeypatch.setattr(install.time, "sleep", lambda seconds: None)
    with pytest.raises(install.Stop, match="503"):
        install.fetch("releases.json")
    assert len(calls) == 4


def test_settings_of_1_0_19_are_understood():
    old = ({"public": True}, {"public": False}, {}, {"access": "agents"})
    assert [install.saved_access(settings) for settings in old] == ["public", "private", "private", "agents"]


@pytest.fixture
def installed_for_user(monkeypatch, tmp_path):
    """Hilait 1.0.0 in the background, for this user. ``state`` holds its version; an empty one means its Python is gone."""
    state, did = {"version": "1.0.0"}, []
    (tmp_path / "install.json").write_text(json.dumps({"port": 8765, "background": True, "address": "https://h.example.com", "where": "domain", "lan": True}))
    monkeypatch.setattr(install, "APP_DIR", tmp_path)
    monkeypatch.setattr(install, "installed", lambda python: state["version"])
    monkeypatch.setattr(install, "stop_background", lambda: did.append("stop"))
    monkeypatch.setattr(install, "start_background", lambda port, lan=False: did.append(("start", port, lan)))
    monkeypatch.setattr(install, "create_venv", lambda *args, clear=False, **kwargs: did.append(("venv", clear)))
    monkeypatch.setattr(install, "pip_install", lambda *args, **kwargs: did.append("pip"))
    return state, did


def test_a_failed_update_starts_the_old_version_again(installed_for_user, monkeypatch):
    def no_internet(*args, **kwargs):
        raise install.Stop("no internet")
    monkeypatch.setattr(install, "pip_install", no_internet)
    with pytest.raises(install.Stop, match="no internet"):
        install.update_user(install.Ask(True), "source", "1.0.1", False, None)
    assert installed_for_user[1] == ["stop", ("start", 8765, True)]


def test_an_update_keeps_the_environment_and_a_repair_builds_a_new_one(installed_for_user, capsys):
    state, did = installed_for_user
    install.update_user(install.Ask(True), "source", "1.0.1", False, None)
    assert did == ["stop", "pip", ("start", 8765, True)]
    did.clear()
    state["version"] = ""
    install.update_user(install.Ask(True), "source", "1.0.1", False, None)
    assert did == ["stop", ("venv", True), "pip", ("start", 8765, True)]
    assert "cannot start" in capsys.readouterr().out


@pytest.mark.parametrize("folder, rebuilt", [("/opt/hilait-venv", True), ("/srv/shared", False)])
def test_service_repair_only_rebuilds_its_own_folder(monkeypatch, tmp_path, folder, rebuilt):
    did = []
    unit = tmp_path / "hilait.service"
    unit.write_text(f"[Service]\nExecStart={folder}/bin/hilait serve --port 8765\n")
    monkeypatch.setattr(install, "UNIT", unit)
    monkeypatch.setattr(install, "installed", lambda python: "")
    monkeypatch.setattr(install, "shared_with_tailscale", lambda port: None)
    monkeypatch.setattr(install, "service_python", lambda: "/usr/bin/python3")
    monkeypatch.setattr(install, "create_venv", lambda python, venv, *args, clear=False, **kwargs: did.append((venv, clear)))
    monkeypatch.setattr(install, "pip_install", lambda *args, **kwargs: did.append("pip"))
    monkeypatch.setattr(install, "run", lambda *args, **kwargs: "")
    monkeypatch.setattr(install, "wait_until_up", lambda *args: None)
    install.update_service(install.Ask(True), "source", "1.0.1", False, None)
    assert did == ([(install.VENV, True)] if rebuilt else []) + ["pip"]


@pytest.mark.skipif(os.name == "nt", reason="writes a property list")
@pytest.mark.parametrize("lan", [True, False])
def test_background_start_on_a_mac_passes_lan_on(monkeypatch, tmp_path, lan):
    monkeypatch.setattr(install, "MACOS", True)
    monkeypatch.setattr(install, "PLIST", tmp_path / "hilait.plist")
    monkeypatch.setattr(install, "LOG", tmp_path / "hilait.log")
    monkeypatch.setattr(install, "wait_until_up", lambda *args: None)
    monkeypatch.setattr(install.subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "", ""))
    install.start_background(8765, lan)
    arguments = install.plistlib.loads((tmp_path / "hilait.plist").read_bytes())["ProgramArguments"]
    assert arguments[1:] == ["serve", *(["--lan"] if lan else []), "--port", "8765"]
