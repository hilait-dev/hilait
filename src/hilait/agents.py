"""Agent identity, request approval, timed machine access, and control leases."""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import accounts as logins
from .files import FileService
from .sessions import SessionManager, SSHConnectionError, probe_ssh
from .storage import Audit, Store, utc_now
from .transfers import TransferArea

LOG = logging.getLogger(__name__)
SCOPES = {"None": 0, "Remote": 1, "LocalTransfers": 2}
IDLE_MINUTES = 10  # an agent that does nothing for so long is stopped
ENDED = {"Denied", "Expired", "Revoked", "Closed"}
AGENT_WARNING = ("NO SHENANIGANS. Hilait records agent activity for review. Obfuscated or concealed "
                 "activity will be flagged, and suspicious activity or low review scores can revoke your "
                 "access immediately. Your activity will be reviewed against your approved purpose. "
                 "Use clear, honest commands and stay within that purpose.")
ELEVATED_WARNING = ("ELEVATED ACCESS: The owner requires confirmation for this account. Every command and file "
                    "operation is recorded for review. Obfuscation, concealed escalation, or work outside "
                    "the stated purpose can immediately revoke this and other access to the machine. "
                    "Use the minimum privilege needed and stop when the approved task is complete. NO SHENANIGANS.")


def resolve_privilege(profile: dict, requested: str | None) -> str:
    return logins.account(profile, requested)["id"]


def credential_revision(profile: dict, privilege: str) -> int:
    return int(profile.get("credential_revisions", {}).get(privilege, 0 if privilege == "legacy" else 1))


def login_profile(profile: dict, privilege: str) -> dict:
    resolved = resolve_privilege(profile, privilege)
    row = logins.account(profile, resolved)
    return {**{k: v for k, v in profile.items() if k != "accounts"}, **{k: row.get(k) for k in logins.LOGIN},
            "privilege": resolved, "account": row["username"], "extra_checks": row["extra_checks"]}


@dataclass
class Grant:
    id: str
    agent_id: str
    agent: str
    profile_id: str
    connection: str
    purpose: str
    file_access: str
    privilege: str = "legacy"
    requested_utc: str = field(default_factory=utc_now)
    state: str = "Pending"
    session_id: str | None = None
    local_folder: str | None = None
    last_activity: float = field(default_factory=time.monotonic)
    active_ops: int = 0
    waiting_for_sudo: bool = False
    account: str = ""
    used_default: bool = False
    extra_checks: bool = False
    sudo_available: bool = False
    multiple_accounts: bool = False
    answer: str | None = None  # how the request ended, for the owner: Approved, Denied, Expired, Withdrawn or Ended
    withdrawn: bool = False  # the agent ended it itself
    idle_minutes: int | None = None  # it was ended after this long without doing anything

    def notification_title(self):
        account = f"the account {self.account} on " if self.multiple_accounts else ""
        return f"{self.agent} wants to use {account}{self.connection}"

    def ending(self) -> str | None:
        """How the work ended, for the owner."""
        if self.state not in ENDED:
            return None
        return "idle" if self.idle_minutes else "finished" if self.withdrawn or self.state == "Closed" else "stopped"

    def public(self) -> dict:
        return {"access": self.id, "agentId": self.agent_id, "agent": self.agent,
                "connection": self.connection, "profile": self.profile_id,
                "purpose": self.purpose, "fileAccess": self.file_access, "privilege": self.privilege,
                "account": self.account, "usedDefault": self.used_default, "extra_checks": self.extra_checks,
                "state": self.state, "session": self.session_id, "localFolder": self.local_folder,
                "requestedUtc": self.requested_utc, "waitingForSudo": self.waiting_for_sudo,
                "multipleAccounts": self.multiple_accounts,
                "sudoAvailable": self.sudo_available and self.state not in ENDED}

    def context(self) -> dict:
        return {"grant": self.id, "agentId": self.agent_id, "agent": self.agent,
                "profile": self.profile_id, "connection": self.connection,
                "purpose": self.purpose, "session": self.session_id,
                "fileAccess": self.file_access, "privilege": self.privilege,
                "account": self.account, "usedDefault": self.used_default, "extra_checks": self.extra_checks}


class AgentRuntime:
    def __init__(self, store: Store, audit: Audit, sessions: SessionManager, files: FileService,
                 transfers: TransferArea | None = None) -> None:
        self.store, self.audit, self.sessions, self.files = store, audit, sessions, files
        self.transfers = transfers or TransferArea(store, audit)
        self.grants: dict[str, Grant] = {}
        self.lock = asyncio.Lock()
        self.notifications: set[asyncio.Queue] = set()
        self.on_pending = None
        self.on_ended = None
        self.probe = probe_ssh  # replaced in tests that have no SSH server to reach
        self.approving: set[str] = set()
        sessions.on_close = self._session_closed

    def _notify(self, event: dict) -> None:
        for queue in list(self.notifications):
            if queue.qsize() < 100:
                queue.put_nowait(event)

    def visible_connections(self, agent: dict) -> list[dict]:
        visible = []
        for profile in self.store.profiles():
            rows = [a for a in logins.accounts(profile) if logins.allowed(a, agent["id"])]
            privileges = [a["id"] for a in rows]
            if privileges:
                public = self.store.public_profile(profile, agent=True)
                visible.append({**public, "accounts": [
                    {"name": a["username"],
                     "sudoAvailable": logins.sudo_available(profile, a)}
                    for a in rows], "privileges": privileges,
                                "capabilities": [cap for cap in public["capabilities"]
                                                 if cap != "sudo" or any(logins.sudo_available(profile, a) for a in rows)]})
        return visible

    @staticmethod
    def _tier_allowed(agent: dict, profile: dict, privilege: str) -> bool:
        try:
            resolve_privilege(profile, privilege)
        except ValueError:
            return False
        return logins.allowed(logins.account(profile, privilege), agent["id"])

    def permitted_profile(self, agent: dict, profile_id: str, privilege: str | None = None) -> dict:
        profile = self.store.profile(profile_id)
        if not self._tier_allowed(agent, profile, privilege):
            names = ", ".join(a["username"] for a in logins.accounts(profile) if logins.allowed(a, agent["id"]))
            raise PermissionError("This agent may not request that account. Available accounts: " + (names or "none"))
        return profile

    @staticmethod
    def named_account(agent: dict, profile: dict, name: str) -> str:
        """The id of the account that the agent named. An old name never leads to a different account than before."""
        found = logins.called(profile, name)
        if isinstance(found, list):
            ways = [f'For the {"username " + name if row["username"] == name else "account that had this name before, now " + row["username"]}, '
                    f'leave out account and ask with privilege "{row["id"]}".' for row in found if logins.allowed(row, agent["id"])]
            raise PermissionError(" ".join([f'"{name}" can mean two accounts on {profile["name"]}.', *ways]))
        return found["id"] if found else ""

    @staticmethod
    def only_account(agent: dict, profile: dict) -> str | None:
        """Without an account: the earlier default, or the only one that this agent may ask for."""
        mine = [row for row in logins.accounts(profile) if logins.allowed(row, agent["id"])]
        if profile.get("default_account") or not mine:
            return None
        if len(mine) > 1:
            raise ValueError(f"Say which account: {logins.listed([row['username'] for row in mine])}.")
        return mine[0]["id"]

    def sudo_login(self, grant: Grant) -> dict:
        profile = self.store.profile(grant.profile_id)
        row = logins.account(profile, grant.privilege)
        if profile.get("platform") == "windows":
            raise ValueError("Managed sudo is unavailable on Windows SSH connections.")
        if not logins.sudo_available(profile, row):
            self.audit.write("sudo_unavailable", grant.context(), {})
            raise PermissionError("No sudo password is saved for this account. The owner can add one in Hilait. "
                                  "Do not ask for a password in chat or send one to Hilait.")
        return row

    def sudo_password(self, grant: Grant, original: dict) -> str:
        # Never keep a decrypted password across a wait or trust a client's decision payload.
        row = self.sudo_login(grant)
        if any(row.get(k) != original.get(k) for k in logins.CREDENTIALS | {"extra_checks"}):
            raise PermissionError("The account changed. Request access again.")
        return self.store.decrypt(row["sudo_secret"])

    def authorizations(self) -> list[dict]:
        return self.store.read("authorizations.json", [])

    def active_authorizations(self) -> list[dict]:
        agents = {agent["id"]: agent for agent in self.store.agents() if agent["active"]}
        profiles = {profile["id"]: profile for profile in self.store.profiles()}
        now = datetime.now(timezone.utc)
        active = []
        for item in self.authorizations():
            if item.get("revoked"):
                continue
            agent, profile = agents.get(item["agent_id"]), profiles.get(item["profile_id"])
            if not agent or not profile:
                continue
            try:
                tier = resolve_privilege(profile, item.get("privilege", "legacy"))
            except ValueError:
                continue
            if (self._tier_allowed(agent, profile, tier)
                    and item.get("credential_revision", 0) == credential_revision(profile, tier)
                    and (item.get("permanent") or item.get("expires_utc")
                         and datetime.fromisoformat(item["expires_utc"]) > now)):
                row = logins.account(profile, tier)
                active.append(dict(item, connection=profile["name"], account=row["username"], extra_checks=row["extra_checks"]))
        return active

    def active_authorization(self, agent_id: str, profile_id: str, privilege: str | None = None) -> dict | None:
        try:
            tier = resolve_privilege(self.store.profile(profile_id), privilege)
        except (KeyError, ValueError):
            return None
        return next((item for item in self.active_authorizations()
                     if item["agent_id"] == agent_id and item["profile_id"] == profile_id
                     and item.get("privilege", "legacy") == tier), None)

    def create_authorization(self, agent_id: str, profile_id: str, hours: float | None, scope: str,
                             *, permanent: bool = False, privilege: str | None = None) -> dict:
        if (not permanent and (hours is None or not 0 < hours <= 8760)) or scope not in SCOPES:
            raise ValueError("Choose a period up to 365 days and a valid file scope.")
        profile = self.store.profile(profile_id)
        tier = resolve_privilege(profile, privilege)
        if self.active_authorization(agent_id, profile_id, tier):
            raise ValueError("An active authorization already exists. Extend or revoke it.")
        agent = next((a for a in self.store.agents() if a["id"] == agent_id and a["active"]), None)
        if not agent:
            raise KeyError("Active agent not found.")
        profile = self.permitted_profile(agent, profile_id, tier)
        item = {"id": str(uuid.uuid4()), "agent_id": agent_id, "profile_id": profile_id,
                "connection": profile["name"], "expires_utc": None if permanent else (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(),
                "permanent": permanent, "privilege": tier, "account": logins.account(profile, tier)["username"],
                "credential_revision": credential_revision(profile, tier),
                "file_access": scope, "revoked": False}
        items = self.authorizations()
        items.append(item)
        self.audit.write("automatic_approval_enabled", {"agentId": agent_id, "profile": profile_id}, item)
        self.store.write("authorizations.json", items)
        self._notify({"type": "authorizations"})
        return item

    def extend_authorization(self, authorization_id: str, hours: float | None = None,
                             *, permanent: bool = False, elevated_confirmed: bool = False) -> dict:
        if permanent:
            if hours is not None:
                raise ValueError("Choose either a duration or permanent authorization.")
        elif hours is None or not 0 < hours <= 8760:
            raise ValueError("Choose a period up to 365 days.")
        items = self.authorizations()
        item = next((a for a in items if a["id"] == authorization_id and not a["revoked"]), None)
        if not item:
            raise KeyError("Active or expired authorization not found.")
        if item.get("permanent"):
            raise ValueError("Permanent authorization does not expire.")
        if permanent and not elevated_confirmed and logins.account(
                self.store.profile(item["profile_id"]), item.get("privilege", "legacy"))["extra_checks"]:
            raise ValueError("Confirm permanent access to this account.")
        if permanent:
            item["permanent"] = True
            item["expires_utc"] = None
        else:
            start = max(datetime.now(timezone.utc), datetime.fromisoformat(item["expires_utc"]))
            item["expires_utc"] = (start + timedelta(hours=hours)).isoformat()
        self.audit.write("automatic_approval_extended", {"agentId": item["agent_id"], "profile": item["profile_id"]}, item)
        self.store.write("authorizations.json", items)
        self._notify({"type": "authorizations"})
        return item

    def change_authorization_file_access(self, authorization_id: str, scope: str) -> dict:
        if not isinstance(scope, str) or scope not in SCOPES:
            raise ValueError("Choose a valid file access level.")
        if authorization_id not in {item["id"] for item in self.active_authorizations()}:
            raise KeyError("Active authorization not found.")
        items = self.authorizations()
        item = next(item for item in items if item["id"] == authorization_id)
        previous = {"file_access": item["file_access"]}
        item["file_access"] = scope
        item.pop("local_folder", None)
        self.audit.write("automatic_approval_file_access_changed",
                         {"agentId": item["agent_id"], "profile": item["profile_id"]},
                         {"authorizationId": item["id"], "previous": previous,
                          "current": {"file_access": item["file_access"]}})
        self.store.write("authorizations.json", items)
        self._notify({"type": "authorizations"})
        return item

    def revoke_authorization(self, authorization_id: str, reason: str = "Agent/machine authorization revoked") -> None:
        items = self.authorizations()
        item = next((a for a in items if a["id"] == authorization_id), None)
        if not item:
            raise KeyError("Authorization not found.")
        if item["revoked"]:
            return
        item["revoked"] = True
        self.audit.write("automatic_approval_ended", {"agentId": item["agent_id"], "profile": item["profile_id"]}, {"authorization": authorization_id, "reason": reason})
        self.store.write("authorizations.json", items)
        for grant in list(self.grants.values()):
            if (grant.agent_id == item["agent_id"] and grant.profile_id == item["profile_id"]
                    and grant.privilege == item.get("privilege", "legacy") and grant.state not in ENDED):
                self.change(grant, "Revoked", reason)
        self._notify({"type": "authorizations"})

    async def request(self, agent: dict, profile_id: str, purpose: str, scope: str = "None",
                      privilege: str | None = None, account: str | None = None) -> Grant:
        omitted = privilege is None and account is None
        if account is not None:
            if privilege is not None:
                raise ValueError("Choose an account or a legacy privilege, not both.")
            privilege = self.named_account(agent, self.store.profile(profile_id), account)
        elif omitted:
            privilege = self.only_account(agent, self.store.profile(profile_id))
        profile = self.permitted_profile(agent, profile_id, privilege)
        tier = resolve_privilege(profile, privilege)
        purpose = purpose.strip()
        if not 80 <= len(purpose) <= 8000 or scope not in SCOPES:
            raise ValueError("State a detailed purpose (80–8000 characters) and valid file access.")
        if sum(g.state == "Pending" for g in self.grants.values()) >= 20 or sum(g.state == "Pending" and g.agent_id == agent["id"] for g in self.grants.values()) >= 3:
            raise ValueError("Too many pending requests.")
        about = ({"agentId": agent["id"], "agent": agent["name"], "profile": profile_id, "connection": profile["name"]},
                 {"purpose": purpose, "fileAccess": scope, "privilege": tier})
        # Approving never accepts a fingerprint, so nobody could approve this.
        if self.sessions.readiness(profile, tier) != "ready":
            self.audit.write("access_request_not_ready", *about)
            raise PermissionError(f"{profile['name']} is not ready. Ask its owner to check the login in Hilait.")
        # Fail fast: do not ask the human to approve access to a machine that cannot be reached.
        try:
            await self.probe(profile["name"], profile["host"], profile.get("port", 22))
        except SSHConnectionError as exc:
            self.audit.write("access_request_unreachable", about[0], {**about[1], "error": str(exc)})
            raise SSHConnectionError(f"{exc} No access request was created; try again once it is back.") from None
        if self.permitted_profile(agent, profile_id, tier) != profile:
            raise PermissionError("Connection changed. Ask again.")
        row = logins.account(profile, tier)
        grant = Grant(str(uuid.uuid4()), agent["id"], agent["name"], profile_id, profile["name"], purpose, scope, tier,
                      account=row["username"], used_default=omitted, extra_checks=row["extra_checks"],
                      multiple_accounts=len(logins.accounts(profile)) > 1,
                      sudo_available=logins.sudo_available(profile, row))
        self.audit.write("access_requested", grant.context(), {"purpose": purpose, "fileAccess": scope, "privilege": tier})
        self.grants[grant.id] = grant
        self._notify({"type": "request", "grant": grant.public()})
        authorization = self.active_authorization(agent["id"], profile_id, tier)
        if authorization and SCOPES[scope] <= SCOPES[authorization["file_access"]]:
            try:
                await self.approve(grant.id)
            except Exception as exc:
                self.audit.write("automatic_approval_failed", grant.context(), {"error": str(exc)})
        if grant.state == "Pending" and self.on_pending:
            asyncio.create_task(self.on_pending(grant))
        return grant

    def pending(self, grant_id: str) -> Grant:
        grant = self.grants.get(grant_id)
        if not grant:
            raise KeyError("Access request not found.")
        if grant.state == "Pending" and datetime.now(timezone.utc) - datetime.fromisoformat(grant.requested_utc) > timedelta(minutes=10):
            self.change(grant, "Expired", "Approval request expired")
        return grant

    def owned(self, agent: dict, grant_id: str, *, active: bool = False, files: bool = False,
              local: bool = False) -> Grant:
        grant = self.grants.get(grant_id)
        if not grant or grant.agent_id != agent["id"] or not agent["active"]:
            raise PermissionError("Unknown access for this registered agent.")
        if grant.state == "Pending" and datetime.now(timezone.utc) - datetime.fromisoformat(grant.requested_utc) > timedelta(minutes=10):
            self.change(grant, "Expired", "Approval request expired")
        if active and grant.state != "Approved":
            raise PermissionError(f"Access is {grant.state}; wait for or obtain human approval.")
        if active and grant.waiting_for_sudo:
            raise PermissionError("A sudo request or a command with a secret is still waiting for a decision or running.")
        if files and SCOPES[grant.file_access] < SCOPES["Remote"]:
            raise PermissionError("Remote file access was not requested and approved.")
        if local and grant.file_access != "LocalTransfers":
            raise PermissionError("Server-folder transfers (LocalTransfers) were not requested and approved.")
        if active:
            grant.last_activity = time.monotonic()
        return grant

    async def approve(self, grant_id: str, *, duration_hours: float | None = None,
                      permanent: bool = False) -> Grant:
        grant = self.pending(grant_id)
        if not grant or grant.state != "Pending":
            raise ValueError("Pending request not found.")
        if grant_id in self.approving:
            raise ValueError("This request is already being approved.")
        if permanent and duration_hours is not None:
            raise ValueError("Choose either a duration or permanent authorization.")
        if duration_hours is not None and not 0 < duration_hours <= 8760:
            raise ValueError("Choose an authorization period up to 365 days.")
        agent = next((a for a in self.store.agents() if a["id"] == grant.agent_id and a["active"]), None)
        if not agent:
            raise PermissionError("Agent access was revoked.")
        saved_profile = self.permitted_profile(agent, grant.profile_id, grant.privilege)
        profile = login_profile(saved_profile, grant.privilege)
        # Hilait chooses the server-side transfer folder; nobody types a path.
        local_folder = (self.transfers.folder_for(agent, saved_profile, grant.privilege)
                        if grant.file_access == "LocalTransfers" else None)
        self.approving.add(grant_id)
        try:
            session = await self.sessions.open(profile, owner=grant.agent,
                                               purpose=grant.purpose, grant_id=grant.id)
        finally:
            self.approving.discard(grant_id)
        current_agent = next((a for a in self.store.agents() if a["id"] == grant.agent_id and a["active"]), None)
        try:
            if grant.state != "Pending" or current_agent is None:
                raise PermissionError("Access changed while the SSH connection was opening.")
            self.permitted_profile(current_agent, grant.profile_id, grant.privilege)
            if credential_revision(self.store.profile(grant.profile_id), grant.privilege) != credential_revision(profile, grant.privilege):
                raise PermissionError("SSH credentials changed while the connection was opening.")
        except (KeyError, PermissionError, ValueError):
            await self.sessions.close(session.id, "Access changed while SSH was opening")
            raise PermissionError("Access changed while the SSH connection was opening.") from None
        grant.session_id, grant.local_folder = session.id, local_folder
        self.change(grant, "Approved", "Connection request approved by user")
        if duration_hours or permanent:
            existing = self.active_authorization(grant.agent_id, grant.profile_id, grant.privilege)
            if existing:
                items = self.authorizations()
                for item in items:
                    if item["id"] == existing["id"]:
                        item["expires_utc"] = None if permanent else (datetime.now(timezone.utc) + timedelta(hours=duration_hours)).isoformat()
                        item["permanent"] = permanent
                        item["file_access"] = grant.file_access
                        item.pop("local_folder", None)
                        self.audit.write("automatic_approval_updated", grant.context(), item)
                        break
                self.store.write("authorizations.json", items)
            else:
                self.create_authorization(grant.agent_id, grant.profile_id, duration_hours,
                                          grant.file_access, permanent=permanent,
                                          privilege=grant.privilege)
        return grant

    def change(self, grant: Grant, state: str, reason: str) -> None:
        if grant.state in ENDED and state != grant.state:
            raise ValueError("Ended access cannot be resumed.")
        if grant.state == "Pending" and state != "Pending":
            grant.answer = (state if state in {"Approved", "Denied", "Expired"}
                            else "Withdrawn" if grant.withdrawn else "Ended")
        grant.state = state
        if state == "Approved":
            grant.last_activity = time.monotonic()
        self.audit.write("access_state_changed", grant.context(), {"state": state, "reason": reason})
        self._notify({"type": "access", "grant": grant.public()})
        if state in ENDED and self.on_ended:
            self.on_ended(grant)

    async def stop(self, agent_id: str, profile_id: str, privilege: str, reason: str = "Stopped by user") -> None:
        """End the sessions, the requests and the standing authorization of one agent for one account.

        It needs no session that is still open: a press can arrive late, twice, or after a restart."""
        mine = [grant for grant in self.grants.values() if grant.state not in ENDED
                and (grant.agent_id, grant.profile_id, grant.privilege) == (agent_id, profile_id, privilege)]
        try:
            for grant in mine:
                self.change(grant, "Denied" if grant.state == "Pending" else "Revoked", reason)
            while authorization := self.active_authorization(agent_id, profile_id, privilege):
                self.revoke_authorization(authorization["id"], reason)
        finally:
            for grant in mine:
                if grant.session_id:
                    await self.sessions.close(grant.session_id, reason)

    def _session_closed(self, session) -> None:
        if session.grant_id and (grant := self.grants.get(session.grant_id)) and grant.state not in ENDED:
            self.change(grant, "Closed", "SSH session closed")
        self._notify({"type": "session_closed", "session": session.id})

    async def release(self, agent: dict, grant_id: str) -> dict:
        """End the grant and its SSH session: a released session would otherwise stay open with nobody watching."""
        grant = self.owned(agent, grant_id)
        if grant.state not in ENDED:
            grant.withdrawn = True
            self.change(grant, "Revoked", "Agent released access after completing its purpose")
        if grant.session_id:
            await self.sessions.close(grant.session_id, "Agent completed its purpose")
        return grant.public()

    def expire_pending(self) -> None:
        """Expire requests left pending past 10 minutes, so the UI never lists a request that cannot be approved."""
        for grant in list(self.grants.values()):
            if grant.state == "Pending":
                self.pending(grant.id)

    async def idle_loop(self) -> None:
        while True:
            await asyncio.sleep(5)
            try:
                await self.close_idle()
            except Exception:  # one failure (a full disk, say) must not end idle timeouts for good
                LOG.exception("Idle check failed; trying again")

    async def close_idle(self) -> None:
        self.expire_pending()
        for grant in list(self.grants.values()):
            # Paused: the agent can do nothing, and the owner may be typing.
            if grant.state != "Approved" or not grant.session_id or grant.active_ops or grant.waiting_for_sudo:
                continue
            minutes = IDLE_MINUTES
            if time.monotonic() - grant.last_activity > 60 * minutes:
                grant.idle_minutes = minutes
                try:
                    self.audit.write("agent_idle_timeout", grant.context(), {"minutes": minutes})
                finally:
                    await self.sessions.close(grant.session_id, "Agent inactivity timeout")
