"""An agent asks to run one command with a secret, the owner decides, and Hilait runs it.

An approval covers this agent, these secrets, this machine and exactly this command: once, or until the SSH
session closes. Approvals live in memory with the session.
"""
from __future__ import annotations

import asyncio
import base64
import time
import uuid

from . import remote_exec
from .agents import login_profile
from .hiding import reaches_arguments
from .storage import utc_now
from .visible import check_and_record, check_command, reason, visible

WAIT_SECONDS = 600   # a request stays open this long
HOLD_SECONDS = 45    # one call waits this long: some agent programs give up on a tool after a minute
DELIVERIES = ("file", "stdin", "env")
SCOPES = ("once", "connection")


class SecretUse:
    def __init__(self, runtime) -> None:
        self.runtime = runtime
        self.requests: dict[str, tuple[dict, asyncio.Future]] = {}
        self.approvals: dict[str, dict] = {}

    def pending(self) -> list[dict]:
        return [self._shown(item) for item, future in self.requests.values() if not future.done()]

    @staticmethod
    def _shown(item: dict) -> dict:
        return {key: value for key, value in item.items() if key != "covers"}

    def approved(self) -> list[dict]:
        return [self._shown(item) for item in self.approvals.values()]

    def end(self, grant) -> None:
        """The access ended: nobody can approve its requests, and its approvals are over."""
        for item, future in list(self.requests.values()):
            if item["grant"] == grant.id and not future.done():
                future.set_result({"approved": False, "ended": True})
                self.runtime.answered("secret", item, "Withdrawn" if grant.withdrawn else "Ended")
        for key in [key for key, item in self.approvals.items() if item["grant"] == grant.id]:
            del self.approvals[key]

    def forget(self, secret_id: str) -> int:
        """End the approvals for a secret that was deleted, or that its owner wants to approve again."""
        gone = [key for key, item in self.approvals.items() if any(entry["id"] == secret_id for entry in item["secrets"])]
        for key in gone:
            del self.approvals[key]
        return len(gone)

    def revoke(self, approval_id: str) -> None:
        item = self.approvals.pop(approval_id, None)
        if item is None:
            raise KeyError("That approval has already ended.")
        grant = self.runtime.agents.grants.get(item["grant"])
        self.runtime.audit.write("secret_approval_revoked", grant.context() if grant else {}, {
            "secrets": [entry["name"] for entry in item["secrets"]], "command": item["command"]})
        self.runtime.agents._notify({"type": "secrets"})

    def decide(self, request_id: str, payload: dict) -> None:
        item, future = self.requests.get(request_id, (None, None))
        if future is None or future.done():
            raise KeyError("That request was already answered or has expired.")
        future.set_result({"approved": bool(payload.get("approved")), "scope": payload.get("scope"), "utc": utc_now()})
        self.runtime.answered("secret", item, "Approved" if payload.get("approved") else "Denied")
        self.runtime.agents._notify({"type": "secrets"})

    async def use(self, grant, payload: dict) -> dict:
        runtime, command = self.runtime, payload.get("command")
        purpose = reason(runtime.hiding, payload.get("purpose"))
        delivery, as_root = payload.get("delivery") or "file", bool(payload.get("sudo"))
        if not isinstance(command, str) or not command.strip() or len(command) > 8000:
            raise ValueError("State the command to run, with at most 8000 characters.")
        names = payload.get("secrets")
        if not isinstance(names, list) or not 1 <= len(names) <= 5:
            check_command(command)  # without a record: the call is refused below in any case
        else:
            check_and_record(runtime, grant, command, purpose, sudo=as_root,
                             secrets=[visible(runtime.hiding.text(str(name)))[:200] for name in names])
        if not 20 <= len(purpose) <= 2000:
            raise ValueError("Say in 20 to 2000 characters what the command does and why it needs the secret.")
        if delivery not in DELIVERIES:
            raise ValueError("delivery must be file, stdin or env.")
        profile = login_profile(runtime.store.profile(grant.profile_id), grant.privilege)
        if profile.get("platform") == "windows":
            raise ValueError("Secrets can be used only on Linux, macOS and other Unix machines for now.")
        if as_root:
            profile = runtime.agents.sudo_login(grant)
        chosen = runtime.secrets.allowed(payload.get("secrets"), grant.agent_id, grant.profile_id)
        if delivery == "stdin" and len(chosen) != 1:
            raise ValueError("Only one secret can go to the command's standard input.")
        grant.waiting_for_sudo = True  # nothing else may run in this session meanwhile
        runtime.agents._notify({"type": "access", "grant": grant.public()})
        try:
            return await self._use(grant, profile, chosen, command, purpose, delivery, as_root)
        finally:
            grant.waiting_for_sudo = False
            grant.last_activity = time.monotonic()
            runtime.agents._notify({"type": "access", "grant": grant.public()})

    async def _use(self, grant, profile: dict, chosen: list[dict], command: str, purpose: str,
                   delivery: str, as_root: bool) -> dict:
        runtime, ids = self.runtime, [item["id"] for item in chosen]
        names = [item["name"] for item in chosen]
        covers = (grant.id, tuple(ids), command, delivery, as_root)
        record = {"secrets": names, "command": command, "purpose": purpose, "delivery": delivery, "sudo": as_root}
        approval = next((item for item in self.approvals.values() if item["covers"] == covers), None)
        if approval is None:
            decision = await self._ask(grant, chosen, record, covers)
            if decision is None:
                return {"approved": None, "exitCode": None, "output": "", "note": "Still waiting for the owner's decision. Tell your "
                        "user that Hilait is waiting for them. Then make exactly the same call again to go on waiting. The "
                        "command runs only while you wait, and the request expires after 10 minutes."}
            if decision.get("expired"):
                raise TimeoutError("Nobody answered the request in time. The command was not run; you can ask again.")
            record["purpose"] = decision["purpose"]  # the one that the owner saw
            if not decision["approved"]:
                runtime.audit.write("secret_rejected", grant.context(), record)
                return {"approved": False, "exitCode": None, "output": "",
                        "note": "The access ended." if decision.get("ended") else "The owner said no. The command was not run."}
            scope, approved = decision["scope"], decision["utc"]
        else:
            scope, approved = None, approval["utc"]
        # The owner may have changed something while the request was open.
        if grant.state != "Approved":
            raise PermissionError(f"Access is {grant.state}; the command was not run.")
        if [item["id"] for item in runtime.secrets.allowed(names, grant.agent_id, grant.profile_id)] != ids:
            raise PermissionError("The secret changed while the request was open. Ask again.")
        password = runtime.agents.sudo_password(grant, profile) if as_root else ""
        if scope == "connection" and not any(item["covers"] == covers for item in self.approvals.values()):
            approval_id = str(uuid.uuid4())
            self.approvals[approval_id] = {
                "id": approval_id, "covers": covers, "utc": approved, "grant": grant.id, "session": grant.session_id, "agent": grant.agent,
                "connection": grant.connection, "command": command, "secrets": [{"id": i["id"], "name": i["name"]} for i in chosen]}
        if scope:
            runtime.audit.write("secret_approved", grant.context(), {**record, "scope": scope})
        session = runtime.sessions.get(grant.session_id)
        runtime.audit.write("secret_used", grant.context(), record)
        session.note({"type": "command", "command": runtime.hiding.text(command), "sudo": as_root, "secrets": names, "approvedUtc": approved})
        code = None
        values = list(zip(names, runtime.secrets.payload(ids), strict=True))
        try:
            code, output, truncated = await asyncio.to_thread(
                remote_exec.with_secrets, session.client.get_transport(), runtime.hiding, command, values, delivery,
                as_root=as_root, password=password)
        except Exception as exc:
            runtime.audit.write("secret_output", grant.context(), {"secrets": names, "exitCode": None, "error": str(exc)})
            raise
        finally:
            session.note({"type": "result", "exitCode": code})
        deleted = runtime.secrets.used(ids, grant.agent, worked=code == 0)
        for item in chosen:
            if item["name"] in deleted:
                runtime.audit.write("secret_deleted", grant.context(), {"name": item["name"], "reason": "Used once"})
                self.forget(item["id"])
        runtime.audit.write("secret_output", grant.context(), {
            "secrets": names, "exitCode": code, "truncated": truncated, "base64": base64.b64encode(output).decode()})
        shown = [name for name in names if f"[secret {name}]".encode() in output]
        if shown:
            runtime.sessions.hidden(session, set(shown), "the output of a command that used it")
        session.append(output.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        runtime.agents._notify({"type": "secrets"})
        return {"approved": True, "exitCode": code, "output": output.decode("utf-8", "replace"), "truncated": truncated,
                **({"deleted": deleted} if deleted else {})}

    async def _ask(self, grant, chosen: list[dict], record: dict, covers: tuple) -> dict | None:
        """The owner's decision, or None if there is none yet. The same call finds the same request again."""
        request_id = next((key for key, (item, _) in self.requests.items() if item["covers"] == covers), None)
        if request_id is None:
            request_id = self._open(grant, chosen, record, covers)
        item, future = self.requests[request_id]
        await asyncio.wait({future}, timeout=HOLD_SECONDS)
        if not future.done():
            return None
        self.requests.pop(request_id, None)
        return {**future.result(), "purpose": item["purpose"]}

    def _expire(self, request_id: str) -> None:
        item, future = self.requests.get(request_id, (None, None))
        if future is None:
            return
        if future.done():  # answered, but the agent never came back for it
            self.requests.pop(request_id, None)
        else:
            future.set_result({"approved": False, "expired": True})
            self.runtime.answered("secret", item, "Expired")
            asyncio.get_running_loop().call_later(HOLD_SECONDS, self.requests.pop, request_id, None)
        self.runtime.agents._notify({"type": "secrets"})

    def _open(self, grant, chosen: list[dict], record: dict, covers: tuple) -> str:
        runtime, request_id = self.runtime, str(uuid.uuid4())
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        item = {"multipleAccounts": grant.multiple_accounts,
                "id": request_id, "covers": covers, "grant": grant.id, "session": grant.session_id, "agent": grant.agent,
                "connection": grant.connection, "account": grant.account, "privilege": grant.privilege, "requestedUtc": utc_now(),
                "command": runtime.hiding.text(record["command"]), "purpose": record["purpose"], "delivery": record["delivery"],
                "sudo": record["sudo"],
                "secrets": [{key: entry[key] for key in ("id", "name", "description", "service", "account", "once")} for entry in chosen],
                "exposed": [entry["name"] for entry in chosen
                            if reaches_arguments(record["command"], entry["name"], record["delivery"])]}
        self.requests[request_id] = (item, future)
        runtime.audit.write("secret_requested", grant.context(), record)
        runtime.agents._notify({"type": "secret_request", "request": self._shown(item)})
        asyncio.create_task(runtime.push.notify_secret(item))
        loop.call_later(WAIT_SECONDS, self._expire, request_id)
        return request_id
