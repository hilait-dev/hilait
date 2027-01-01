"""Personal stdio MCP bridge. The web server retains every SSH credential."""

from __future__ import annotations

import asyncio
import os
import hashlib
import json
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from platformdirs import user_data_path
from pydantic.json_schema import SkipJsonSchema

from .agents import AGENT_WARNING
from .storage import atomic_json


CODE_INSTRUCTION = (
    "Tell your user this six-digit code now, in your reply, before calling anything else: they must type it in "
    "Hilait under Settings → Agents to approve you. Give it only to your user. Then call agent_token_status; "
    "if it is still Pending, let your user know you are waiting. The request expires after 10 minutes.")


def build_mcp(server_url: str | None = None, ca_cert: str | None = None) -> MCPServer:
    base = (server_url or os.environ.get("HILAIT_SERVER_URL") or "http://127.0.0.1:8765").rstrip("/")
    parsed = urlsplit(base)
    if (parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"})) or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Use a full HTTPS Hilait URL (HTTP is allowed only on loopback).")
    verify = ca_cert or os.environ.get("HILAIT_CA_CERT") or True
    credential_file = Path(user_data_path("Hilait", "Hilait")) / "agent-clients" / (hashlib.sha256(base.encode()).hexdigest() + ".json")
    saved = json.loads(credential_file.read_text(encoding="utf-8")) if credential_file.exists() else {}
    token = os.environ.get("HILAIT_AGENT_TOKEN") or saved.get("token", "")
    mcp = MCPServer("Hilait", instructions=AGENT_WARNING)

    def post(path: str, payload: dict, *, authenticated: bool = False) -> dict:
        nonlocal token
        headers = {"Authorization": "Bearer " + token} if authenticated and token else {}
        if authenticated and not token:
            raise ToolError("No agent token yet. Request one and wait for administrator approval.")
        with httpx.Client(timeout=650, verify=verify) as client:
            response = client.post(base + path, json=payload, headers=headers)
            if response.is_error:
                try:
                    message = response.json().get("error") or response.json().get("detail") or response.text
                except ValueError:
                    message = response.text
                if (authenticated and response.status_code == 403 and
                        message == "Agent token is invalid or revoked." and
                        not os.environ.get("HILAIT_AGENT_TOKEN")):
                    token = ""
                    saved.pop("token", None)
                    atomic_json(credential_file, saved)
                raise ToolError(str(message))
            return response.json()

    def tell_user(code: str | None) -> dict:
        return {"code": code, "instruction": CODE_INSTRUCTION} if code else {
            "instruction": "Call agent_token_status to check the decision."}

    @mcp.tool(description="Ask the Hilait administrator to create an agent identity for this server. Use this before other tools when no token has been configured. State who you are and why you need access (20–1000 characters). It returns a six-digit code: tell it to your user, who types it into Hilait to approve you. No machine access is granted automatically.",
              annotations=tool_kind("Ask for an agent token", read_only=False, destructive=False, idempotent=False))
    def request_agent_token(name: str, reason: str) -> dict:
        if token:
            return {"state": "Already enrolled", "ready": True, "warning": AGENT_WARNING}
        if saved.get("pending"):
            return {"id": saved["pending"]["id"], "state": "Pending", **tell_user(saved["pending"].get("code"))}
        result = post("/api/agent-enrollment", {"name": name, "reason": reason})
        saved["pending"] = {"id": result["id"], "claim": result.pop("claim"), "code": result.get("code")}
        atomic_json(credential_file, saved)
        return {**result, **tell_user(result.get("code"))}

    @mcp.tool(description="Check the pending agent-token request; waits up to 20 seconds for a decision. Once the administrator approves it, the token is saved privately on this computer and the other Hilait tools become available.",
              annotations=tool_kind("Check the token request", read_only=False, destructive=False, idempotent=True))
    def agent_token_status() -> dict:
        nonlocal token
        pending = saved.get("pending")
        if not pending:
            return {"state": "Ready" if token else "No request", "ready": bool(token),
                    **({"warning": AGENT_WARNING} if token else {})}
        result = post(f"/api/agent-enrollment/{pending['id']}/status", {"claim": pending["claim"], "wait": True})
        state = result["state"]
        if state == "Approved":
            token = result["token"]
            saved["token"] = token
            saved.pop("pending", None)
            atomic_json(credential_file, saved)
            return {"state": state, "ready": True, "instruction": "Token stored locally. You can now list permitted connections.",
                    "warning": AGENT_WARNING}
        if state in {"Denied", "Expired"}:
            saved.pop("pending", None)
            atomic_json(credential_file, saved)
        return {"state": state, "ready": False}

    async def call(tool: str, payload: dict):
        return await asyncio.to_thread(post, f"/agent/{tool}", payload, authenticated=True)

    register_agent_tools(mcp, call)
    return mcp


def tool_kind(title: str, *, read_only: bool, destructive: bool, idempotent: bool) -> ToolAnnotations:
    """Hints for the agent's program. A tool that can change anything on a machine is never marked read-only."""
    return ToolAnnotations(title=title, read_only_hint=read_only, destructive_hint=destructive,
                           idempotent_hint=idempotent, open_world_hint=True)


def register_agent_tools(mcp: MCPServer, call: Callable[[str, dict], Awaitable[Any]]) -> None:
    """Register the operational agent tools. `call(tool, payload)` performs one agent tool call.

    The local stdio bridge forwards calls to the server over HTTPS; the server's
    own /mcp endpoint runs them in-process for the authenticated agent.
    Expected refusals become ToolError so the agent sees the reason; the MCP
    SDK would otherwise replace the message with a generic "Error executing tool".
    """
    raw_call = call

    async def call(tool: str, payload: dict) -> Any:
        # Tools pass locals(); inside this closure that also holds `call` itself.
        payload = {key: value for key, value in payload.items() if key != "call"}
        try:
            return await raw_call(tool, payload)
        except ToolError:
            raise
        except (KeyError, LookupError) as exc:
            raise ToolError(str(exc.args[0]) if exc.args else "Not found.") from exc
        except (ValueError, PermissionError, FileExistsError, FileNotFoundError, TimeoutError) as exc:
            raise ToolError(str(exc) or type(exc).__name__) from exc
    @mcp.tool(description="List only the saved machines this registered agent may request. Each permitted account includes sudoAvailable for Hilait sudo requests. No usernames, hosts, or secrets. Each request still needs human approval. NO SHENANIGANS: activity is logged for review, and obfuscation or suspicious behavior may revoke access.",
              annotations=tool_kind("List machines", read_only=True, destructive=False, idempotent=True))
    async def connections() -> list[dict]:
        return await call("connections", {})

    @mcp.tool(description="Request a fresh SSH session for a detailed stated purpose (80–8000 characters). Every approved session includes remote file tools. Choose account by name from connections. The result includes sudoAvailable for this account. Omit account to request the default only. The old privilege parameter still accepts normal or elevated. NO SHENANIGANS: activity is logged and reviewed; obfuscation or suspicious behavior may revoke access. Hilait first checks that the machine's SSH service answers; if it does not, the call fails at once with the reason and no request is created. The session closes after idleTimeoutMinutes (in the result; 0 = never) without any tool call from this agent, so poll terminal_read while a long command runs. When done, call release_access.",
              annotations=tool_kind("Request access to a machine", read_only=False, destructive=False, idempotent=False))
    async def request_access(connection: str, purpose: str, fileAccess: SkipJsonSchema[str] = "None", privilege: str | None = None, account: str | None = None) -> dict:
        payload = locals()
        if account is None:
            payload.pop("account")
        return await call("request_access", payload)

    @mcp.tool(description="Check Pending, Approved, Paused, Denied, Revoked, Expired, or Closed state. Only Approved permits operations.",
              annotations=tool_kind("Check an access request", read_only=True, destructive=False, idempotent=True))
    async def access_status(access: str) -> dict:
        return await call("access_status", locals())

    @mcp.tool(description="Release this agent's access after completing the purpose. The dedicated SSH session is closed.",
              annotations=tool_kind("Release access", read_only=False, destructive=False, idempotent=True))
    async def release_access(access: str) -> dict:
        return await call("release_access", locals())

    @mcp.tool(description="Write exactly one of text or base64 bytes to the same visible interactive PTY the user sees. No newline is appended; end a command with \\r (Enter). Windows shells treat \\n as a continuation line. Read output from the returned cursor. For long commands keep polling terminal_read: the session closes after idleTimeoutMinutes without tool calls.",
              annotations=tool_kind("Type in the terminal", read_only=False, destructive=True, idempotent=False))
    async def terminal_write(access: str, text: str | None = None, base64: str | None = None) -> dict:
        return await call("terminal_write", locals())

    @mcp.tool(description="Read raw PTY output from a cursor. Returns exact base64, UTF-8 preview, next cursor, and a replay-gap flag.",
              annotations=tool_kind("Read terminal output", read_only=True, destructive=False, idempotent=True))
    async def terminal_read(access: str, cursor: int = 0) -> dict:
        return await call("terminal_read", locals())

    @mcp.tool(description="Read the browser-rendered terminal screen when open; otherwise get a bounded plain-text fallback.",
              annotations=tool_kind("Read the terminal screen", read_only=True, destructive=False, idempotent=True))
    async def terminal_screen(access: str) -> dict:
        return await call("terminal_screen", locals())

    @mcp.tool(description="Perform an approved remote SFTP operation. Actions: list, stat, read, write, mkdir, rename, delete, chmod, symlink. Read/write chunks are at most 256 KiB. Write with text (UTF-8) or base64. Reads return base64 and text for valid UTF-8 without NUL. Use byte offsets. Do not write masked values back. write: without overwrite it only creates a new file; with overwrite=true and offset 0 it creates the file or replaces its whole content; later chunks use overwrite=true with their offset.",
              annotations=tool_kind("Work with files on the machine", read_only=False, destructive=True, idempotent=False))
    async def files(access: str, action: str, path: str, destination: str | None = None,
              base64: str | None = None, offset: int = 0, count: int = 65536,
              overwrite: bool = False, recursive: bool = False, mode: str | None = None, text: str | None = None) -> dict:
        return await call("files", locals())

    @mcp.tool(description="Copy a file or folder without overwriting or following symlinks. Use paths on two approved live sessions of this agent. Give destinationAccess for a different session, including another account on this machine. Without it the copy stays on this session. Data streams through Hilait in memory.",
              annotations=tool_kind("Copy files", read_only=False, destructive=False, idempotent=False))
    async def copy(access: str, path: str, destination: str, direction: SkipJsonSchema[str] = "remote",
             destinationAccess: str | None = None) -> dict:
        return await call("copy", locals())

    @mcp.tool(description="Ask the human to approve a Unix sudo command on the approved account. Requires sudoAvailable=true and a saved sudo password. Never ask for a password or send one in chat or via MCP. The command runs on a separate SSH exec channel and does not inherit the visible shell's cwd.",
              annotations=tool_kind("Ask to run a sudo command", read_only=False, destructive=True, idempotent=False))
    async def request_sudo(access: str, command: str, reason: str) -> dict:
        return await call("request_sudo", locals())

    @mcp.tool(description="List the saved secrets (tokens, passwords, keys) that this agent may ask to use, with their service, account and machines. Names and descriptions only: nobody can read a value, not even the owner. Use use_secret to run a command with one. Never ask the user to paste a secret into the chat; if one is missing, ask them to add it in Hilait under Settings, Secrets, and to allow this agent.",
              annotations=tool_kind("List secrets", read_only=True, destructive=False, idempotent=True))
    async def secrets() -> list[dict]:
        return await call("secrets", {})

    @mcp.tool(description="Ask the user to approve one exact command that uses saved secrets, and run it in an approved session. You never get the value; Hilait replaces it with [secret NAME] wherever it would appear. delivery=file (default): the value is in a private temporary file whose path is in $NAME_FILE, deleted afterwards. delivery=stdin: the value is the command's standard input (one secret). delivery=env: the value is in $NAME. Prefer file or stdin, and do not put a value into the command's arguments: other users of the machine could see it. Example: command 'tailscale up --auth-key=file:$TAILSCALE_KEY_FILE', secrets ['TAILSCALE_KEY'], sudo true. Say in purpose (20-2000 characters) what the command does and why. The user approves it once, or for this connection only: then exactly the same call works again until the session closes. The command runs beside the visible shell, and starts in the home folder. If approved is null, the user has not decided yet: tell them, and make exactly the same call again. sudo=true runs it as root only with sudoAvailable=true. Never ask for a password or send one in chat or via MCP.",
              annotations=tool_kind("Run a command with a secret", read_only=False, destructive=True, idempotent=False))
    async def use_secret(access: str, command: str, secrets: list[str], purpose: str,
                         delivery: str = "file", sudo: bool = False) -> dict:
        return await call("use_secret", locals())


def run() -> None:
    build_mcp().run(transport="stdio")
