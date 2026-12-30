"""The Claude Code plugin in plugins/claude-code agrees with its marketplace file and with the server's tools."""

import json
from pathlib import Path

ROOT = Path(__file__).parent.parent
PLUGIN = ROOT / "plugins" / "claude-code"


def test_plugin_files_agree():
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    plugin = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    entry, = market["plugins"]
    assert (ROOT / entry["source"]).resolve() == PLUGIN.resolve() and entry["name"] == plugin["name"]
    assert plugin["userConfig"]["token"]["sensitive"] is True
    server = plugin["mcpServers"]["hilait"]
    assert server["url"] == "${user_config.address}" and server["headers"] == {"Authorization": "Bearer ${user_config.token}"}
    skill = (PLUGIN / "skills" / "connect" / "SKILL.md").read_text(encoding="utf-8")
    assert f"configure {plugin['name']}@{market['name']} --values-stdin" in skill
    assert all(tool in skill for tool in ("request_agent_token", "agent_token_status", "`connections`"))


async def test_only_tools_that_change_nothing_are_marked_read_only():
    from mcp.server.mcpserver import MCPServer
    from hilait.mcp_server import register_agent_tools
    mcp = MCPServer("test")
    register_agent_tools(mcp, None)
    tools = {tool.name: tool.annotations for tool in await mcp.list_tools()}
    assert len(tools) == 12 and all(kind.title for kind in tools.values())
    assert {name for name, kind in tools.items() if kind.read_only_hint} == {
        "connections", "secrets", "access_status", "terminal_read", "terminal_screen"}
    assert {name for name, kind in tools.items() if kind.destructive_hint} == {"terminal_write", "files", "request_sudo", "use_secret"}


def test_the_directory_version_brings_no_server():
    folder = ROOT / "plugins" / "claude-directory"
    plugin = json.loads((folder / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert plugin["name"] == "hilait" and not {"mcpServers", "hooks", "userConfig"} & set(plugin)
    assert sorted(str(path.relative_to(folder).as_posix()) for path in folder.rglob("*") if path.is_file()) == [
        ".claude-plugin/icon.png", ".claude-plugin/plugin.json", "README.md", "skills/connect/SKILL.md"]


def test_the_codex_plugin_brings_only_the_skill():
    market = json.loads((ROOT / ".agents" / "plugins" / "marketplace.json").read_text(encoding="utf-8"))
    entry, = market["plugins"]
    folder = ROOT / entry["source"]["path"]
    plugin = json.loads((folder / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert market["name"] == entry["name"] == plugin["name"] == "hilait"
    assert not {"mcpServers", "apps", "hooks"} & set(plugin)
    shown = plugin["interface"]
    # OpenAI's limits for a listing.
    assert len(shown["displayName"]) <= 30 and len(shown["shortDescription"]) <= 30 and len(shown["longDescription"]) <= 4000
    assert all((folder / shown[icon]).is_file() for icon in ("logo", "composerIcon", "composerIconDark"))
    assert len(shown["defaultPrompt"]) <= 3 and all(len(text) <= 128 for text in shown["defaultPrompt"])
    assert len(shown["capabilities"]) <= 20 and all(len(text) <= 120 for text in shown["capabilities"])
    skill = (folder / plugin["skills"] / "connect" / "SKILL.md").read_text(encoding="utf-8")
    assert all(tool in skill for tool in ("request_agent_token", "agent_token_status", "`connections`"))
