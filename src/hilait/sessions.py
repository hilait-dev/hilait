"""Independent visible SSH PTYs and SFTP channels for humans and agents."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable

import paramiko
from paramiko.ssh_exception import NoValidConnectionsError

from .keys import KeyPassphraseNeeded, load_private_key
from . import remote_exec
from .accounts import account, accounts, endpoint
from .hiding import Hiding
from .storage import Audit, Store, utc_now


class HostKeyApprovalNeeded(Exception):
    def __init__(self, host: str, fingerprint: str, previous: str | None, key_type: str = "") -> None:
        super().__init__(f"Verify server key for {host}: {fingerprint}")
        self.host, self.fingerprint, self.previous, self.key_type = host, fingerprint, previous, key_type


class SSHConnectionError(Exception):
    """The machine could not be reached or refused the login (reported as HTTP 502).

    `code` tells the page which of the two it was: "unreachable" or "login". It is empty for anything else.
    `reason` is more exact, for the text that only the owner sees: "login", "no_answer", "refused", "not_ssh"
    or "unknown_name".
    """

    def __init__(self, message: str, code: str = "", reason: str = "") -> None:
        super().__init__(message)
        self.code, self.reason = code, reason


class SavedLoginUnusable(ValueError):
    """The saved key cannot be used as it is, for example because its passphrase is not saved."""

    code = "login"


BANNER_TIMEOUT = 20


def _can_be_a_name(host: str) -> bool:
    """False for an address such as "web..example.com", which is not even looked up."""
    try:
        host.encode("idna")
    except UnicodeError:
        return False
    return True


def _reason(exc: BaseException, host: str, seconds: float) -> str:
    """Why there is no SSH session. `seconds`: how long it took to find out."""
    if isinstance(exc, paramiko.AuthenticationException) or "No authentication methods" in str(exc):
        return "login"
    # The words of a UnicodeError differ between versions of Python, so the address itself is tried.
    if isinstance(exc, socket.gaierror) or isinstance(exc, UnicodeError) and not _can_be_a_name(host):
        return "unknown_name"
    # Paramiko reports an address without a route in the same way as one that refuses.
    tried = exc.errors.values() if isinstance(exc, NoValidConnectionsError) else (exc,)
    if any(isinstance(problem, ConnectionRefusedError) for problem in tried):
        return "refused"
    # Silence uses up the whole time. Anything earlier is an answer that is not SSH.
    if "protocol version" in str(exc) or "protocol banner" in str(exc) and seconds < BANNER_TIMEOUT:
        return "not_ssh"
    return "no_answer" if isinstance(exc, (OSError, EOFError)) or "protocol banner" in str(exc) else ""


def _connection_problem(name: str, host: str, exc: BaseException, seconds: float) -> SSHConnectionError:
    # Names only: hostnames and usernames never appear in messages agents might relay.
    reason = _reason(exc, host, seconds)
    if isinstance(exc, paramiko.AuthenticationException):
        return SSHConnectionError(f"{name} rejected the SSH login. Check the saved credentials.", "login", reason)
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return SSHConnectionError(f"{name} did not answer within 20 seconds. It may be off, rebooting or unreachable.", "unreachable", reason)
    if isinstance(exc, ConnectionRefusedError) or "Unable to connect" in str(exc):
        return SSHConnectionError(f"{name} refused the SSH connection. Its SSH service may not be running.", "unreachable", reason)
    code = {"": "", "login": "login"}.get(reason, "unreachable")
    return SSHConnectionError(f"Could not open an SSH session on {name}: {type(exc).__name__}: {exc}".rstrip(": "), code, reason)


PROBE_TIMEOUT = 5.0


async def probe_ssh(name: str, host: str, port: int, timeout: float = PROBE_TIMEOUT) -> None:
    """Check that the machine's SSH service answers (TCP connect plus the server's "SSH-" banner).

    No credentials are sent and no session is opened. Raises SSHConnectionError worded with the
    machine name only, so agents learn that the connection is impossible without learning the host.
    """
    writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout)
        banner = b""
        for _ in range(5):  # RFC 4253 lets a server send a few text lines before its version line
            banner = await asyncio.wait_for(reader.readline(), timeout)
            if banner.startswith(b"SSH-") or not banner:
                break
    except (asyncio.TimeoutError, TimeoutError):
        raise SSHConnectionError(f"{name} is not reachable right now: its SSH service did not answer within "
                                 f"{timeout:g} seconds. It may be off, rebooting or unreachable.") from None
    except ConnectionRefusedError:
        raise SSHConnectionError(f"{name} is not reachable right now: it refused the SSH connection. "
                                 "Its SSH service may not be running.") from None
    except socket.gaierror:
        raise SSHConnectionError(f"{name} is not reachable right now: its address could not be resolved.") from None
    except OSError as exc:
        raise SSHConnectionError(f"{name} is not reachable right now: {exc.strerror or type(exc).__name__}.") from None
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except Exception:
                pass
    if not banner.startswith(b"SSH-"):
        raise SSHConnectionError(f"{name} is not reachable right now: something answered on its SSH port, "
                                 "but it is not an SSH service.")


class _TrustPolicy(paramiko.MissingHostKeyPolicy):
    """Nothing is sent to a machine before it showed the expected fingerprint."""

    def __init__(self, place: str, expected: str | None, known: str | None) -> None:
        self.place, self.expected, self.known = place, expected, known

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        if self.expected != fingerprint:
            kind = key.get_name().removeprefix("ssh-").split("-")[0]  # as in the name of the file on the machine
            raise HostKeyApprovalNeeded(self.place, fingerprint, self.known if self.known != fingerprint else None, kind)


@dataclass
class Session:
    id: str
    profile: dict
    owner: str
    purpose: str
    client: paramiko.SSHClient
    channel: paramiko.Channel
    created_utc: str = field(default_factory=utc_now)
    grant_id: str | None = None
    state: str = "Connected"
    output: bytearray = field(default_factory=bytearray)
    base_cursor: int = 0
    listeners: set[asyncio.Queue] = field(default_factory=set)
    file_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    screen_waiters: dict[str, asyncio.Future] = field(default_factory=dict)
    output_lock: threading.Lock = field(default_factory=threading.Lock)
    notes: list[tuple[int, dict]] = field(default_factory=list)  # (cursor, note): see `note`

    def context(self) -> dict:
        return {"session": self.id, "grant": self.grant_id, "profile": self.profile["id"],
                "connection": self.profile["name"], "agent": self.owner, "purpose": self.purpose,
                "account": self.profile.get("account"), "privilege": self.profile.get("privilege", "legacy")}

    def read(self, cursor: int = 0) -> dict:
        with self.output_lock:
            gap = cursor < self.base_cursor
            start = max(cursor, self.base_cursor) - self.base_cursor
            data = bytes(self.output[start:])
            next_cursor = self.base_cursor + len(self.output)
        return {"cursor": next_cursor, "gap": gap, "base64": base64.b64encode(data).decode(),
                "text": data.decode("utf-8", "replace")}

    def append(self, data: bytes) -> None:
        with self.output_lock:
            self.output.extend(data)
            if len(self.output) > 2 * 1024 * 1024:
                extra = len(self.output) - 2 * 1024 * 1024
                del self.output[:extra]
                self.base_cursor += extra
                self.notes = [item for item in self.notes if item[0] >= self.base_cursor]
        self._send(data)

    def note(self, item: dict) -> None:
        """Show the owner what Hilait did for the agent beside the terminal, at this place in it. Agents do not read it."""
        with self.output_lock:
            entry = (self.base_cursor + len(self.output), item)
            if self.notes[-1:] == [entry]:  # a long file is read and written in several pieces
                return
            self.notes = [*self.notes[-999:], entry]
        self._send(item)

    def replay(self) -> list[dict]:
        """Everything that a browser has to draw, in order."""
        with self.output_lock:
            found, start, end = [], 0, len(self.output)
            for cursor, item in [*self.notes, (self.base_cursor + end, None)]:
                place = cursor - self.base_cursor
                if place > start:
                    found.append({"type": "output", "base64": base64.b64encode(self.output[start:place]).decode()})
                    start = place
                if item:
                    found.append(item)
        return found

    def _send(self, data: bytes | dict) -> None:
        for queue in list(self.listeners):
            if queue.qsize() < 100:
                queue.put_nowait(data)
            else:
                # A browser that cannot keep up gets the whole buffer again instead of silently losing output.
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait({"type": "resync"})


class SessionManager:
    def __init__(self, store: Store, audit: Audit, hiding: Hiding | None = None) -> None:
        self.store, self.audit = store, audit
        self.hiding = hiding or Hiding()
        self._noticed: set[tuple[str, str, str]] = set()
        self.sessions: dict[str, Session] = {}
        self.changed: dict[str, str] = {}  # machines that showed another fingerprint -> the one that was saved then
        self.on_close: Callable[[Session], None] | None = None

    def readiness(self, profile: dict, key: str | None = None, hosts: dict | None = None) -> str:
        """Whether agents may ask for this account (or for any, without `key`): "ready", "unchecked" (its login has never
        worked), or "changed" (the machine showed another fingerprint than the confirmed one, and the owner has not
        checked it since)."""
        place = endpoint(profile)
        known = (self.store.read("known-hosts.json", {}) if hosts is None else hosts).get(place)
        if known and self.changed.get(place) == known:
            return "changed"
        rows = accounts(profile) if key is None else [account(profile, key)]
        return "ready" if known and not all(row.get("unchecked") for row in rows) else "unchecked"

    def confirm(self, place: str, fingerprint: str) -> str | None:
        """Save the fingerprint that the owner confirmed and with which a login has worked. Returns the one before, if it was another."""
        hosts = self.store.read("known-hosts.json", {})
        previous = hosts.get(place)
        if previous != fingerprint:
            self.store.write("known-hosts.json", {**hosts, place: fingerprint})
        self.changed.pop(place, None)
        return previous if previous != fingerprint else None

    async def _connect(self, profile: dict, shell: bool, fingerprint: str | None = None):
        """Sign in, and open a terminal if `shell`. The login is sent only after the machine showed `fingerprint`, which the
        owner has just confirmed, or else the saved one. Returns that fingerprint too."""
        credential = self.store.decrypt(profile.get("secret"))
        key_data, auth_method = profile.get("private_key_data"), profile["auth_method"]
        if auth_method == "key" and not key_data:
            raise SavedLoginUnusable("The private key of this account is not saved in Hilait. Enter it again.")
        pkey = None
        if auth_method == "key":
            # Decrypted and parsed in memory only, never written to disk.
            try:
                pkey = await asyncio.to_thread(load_private_key, self.store.decrypt(key_data), credential or None)
            except KeyPassphraseNeeded as exc:
                raise SavedLoginUnusable("The private key of this account needs a passphrase. Enter the key again, with its passphrase.") from exc
            except ValueError as exc:
                raise SavedLoginUnusable(str(exc)) from exc

        place = endpoint(profile)
        known = self.store.read("known-hosts.json", {}).get(place)
        expected = fingerprint or known

        def connect() -> tuple[paramiko.SSHClient, paramiko.Channel | None]:
            client, started = paramiko.SSHClient(), time.monotonic()
            client.set_missing_host_key_policy(_TrustPolicy(place, expected, known))
            try:
                client.connect(profile["host"], port=int(profile.get("port", 22)), username=profile["username"],
                               password=(credential or None) if auth_method == "password" else None,
                               pkey=pkey,
                               allow_agent=False, look_for_keys=False, timeout=20, auth_timeout=20, banner_timeout=BANNER_TIMEOUT)
                if not shell:
                    return client, None
                # The session uses the account's own login shell, exactly as `ssh` would.
                channel = client.invoke_shell(term="xterm-256color", width=100, height=30)
                channel.settimeout(1)
                return client, channel
            except HostKeyApprovalNeeded:
                client.close()
                raise
            except (paramiko.SSHException, OSError, EOFError, UnicodeError) as exc:
                client.close()
                raise _connection_problem(profile.get("name") or "The machine", profile["host"], exc, time.monotonic() - started) from exc
            except Exception:
                client.close()
                raise

        try:
            client, channel = await asyncio.to_thread(connect)
        except HostKeyApprovalNeeded as exc:
            if exc.previous:
                self.changed[place] = exc.previous
            raise
        return client, channel, expected

    async def examine(self, profile: dict, fingerprint: str | None = None, sudo_passwords: list[str] = (), name: bool = False) -> dict:
        """Sign in and find out what Hilait has to know (see `remote_exec.examine`). Nothing is saved or changed."""
        client, _, shown = await self._connect(profile, shell=False, fingerprint=fingerprint)
        try:
            return {"fingerprint": shown, **await asyncio.to_thread(
                remote_exec.examine, client.get_transport(), profile["username"], sudo_passwords, name)}
        finally:
            await asyncio.to_thread(client.close)

    async def _look_at_sudo(self, session: Session) -> None:
        """What the owner reads about sudo before an approval has to stay true: ask again at the start of each session."""
        try:
            found = await asyncio.to_thread(remote_exec.sudo_state, session.client.get_transport())
            profiles = self.store.profiles()
            row = account(next(p for p in profiles if p["id"] == session.profile["id"]), session.profile.get("privilege"))
        except Exception:  # the session goes on without it
            return
        if found and row["username"] == session.profile["username"] and row.get("sudo") != found:
            row["sudo"] = found
            self.store.save_profiles(profiles)

    async def open(self, profile: dict, *, owner: str = "You",
                   purpose: str = "Manual session", grant_id: str | None = None) -> Session:
        client, channel, shown = await self._connect(profile, shell=True)
        self.confirm(endpoint(profile), shown)
        session = Session(str(uuid.uuid4()), profile.copy(), owner, purpose, client, channel, grant_id=grant_id)
        self.sessions[session.id] = session
        self.audit.write("session_opened", session.context(), {"endpoint": f"{profile['host']}:{profile.get('port', 22)}"})
        asyncio.create_task(self._reader(session))
        if profile.get("platform") != "windows" and profile["username"] != "root":
            asyncio.create_task(self._look_at_sudo(session))
        return session

    def hidden(self, session: Session, names: set[str], where: str) -> None:
        """Record that a secret's value was kept out of something: once per session, secret and place."""
        new = {name for name in names if (session.id, name, where) not in self._noticed}
        if new:
            self._noticed.update((session.id, name, where) for name in new)
            self.audit.write("secret_hidden", session.context(), {"secrets": sorted(new), "where": where})

    @staticmethod
    def _receive(channel, holding: bool) -> bytes | None:
        """The next output. None: nothing came shortly after what looked like the beginning of a secret."""
        if holding:
            until = time.monotonic() + 0.3
            while not channel.recv_ready() and not channel.closed and not channel.eof_received:
                if time.monotonic() > until:
                    return None
                time.sleep(0.01)
        return channel.recv(65536)

    async def _reader(self, session: Session) -> None:
        # Secrets are taken out here, before the output reaches the buffer, a browser, an agent or the log.
        stream = self.hiding.stream()

        async def show(data: bytes, last: bool = False) -> None:
            data = await asyncio.to_thread(stream.feed, data, last=last)
            if stream.found:
                self.hidden(session, stream.found, "terminal output")
                stream.found = set()
            if data:
                session.append(data)
                await asyncio.to_thread(self.audit.write, "terminal_output", session.context(),
                                        {"base64": base64.b64encode(data).decode()})
        try:
            while session.state == "Connected":
                try:
                    data = await asyncio.to_thread(self._receive, session.channel, stream.holding)
                except TimeoutError:
                    continue
                if data == b"":
                    await show(b"", last=True)
                    break
                await show(data or b"", last=data is None)
        except Exception as exc:
            self.audit.write("session_error", session.context(), {"error": str(exc)})
        finally:
            await self.close(session.id, "SSH connection closed")

    def get(self, session_id: str) -> Session:
        session = self.sessions.get(session_id)
        if not session or session.state != "Connected":
            raise KeyError("Active SSH session not found.")
        return session

    async def write(self, session_id: str, data: bytes, *, human: bool = False) -> dict:
        session = self.get(session_id)
        # Human keystrokes may contain a password and are never recorded verbatim.
        await asyncio.to_thread(self.audit.write,
                                "human_terminal_input" if human else "terminal_input_sent", session.context(),
                                {"redacted": True, "length": len(data)} if human else {"base64": base64.b64encode(data).decode()})
        await asyncio.to_thread(session.channel.sendall, data)
        if human:
            # The browser receives shell output on its independent stream. Waiting
            # and encoding the full scrollback here delayed every keystroke.
            return {"sent": len(data)}
        await asyncio.sleep(0.05)
        return session.read()

    async def resize(self, session_id: str, columns: int, rows: int) -> None:
        session = self.get(session_id)
        await asyncio.to_thread(session.channel.resize_pty, max(20, min(500, columns)), max(5, min(300, rows)))

    async def screen(self, session_id: str) -> dict:
        session = self.get(session_id)
        if session.listeners:
            request_id = str(uuid.uuid4())
            waiter = asyncio.get_running_loop().create_future()
            session.screen_waiters[request_id] = waiter
            for queue in list(session.listeners):
                queue.put_nowait({"type": "screen_request", "id": request_id})
            try:
                return await asyncio.wait_for(waiter, timeout=2)
            except asyncio.TimeoutError:
                pass
            finally:
                session.screen_waiters.pop(request_id, None)
        # No browser is rendering this PTY. Report only a bounded text preview.
        raw = session.read(max(session.base_cursor, session.base_cursor + len(session.output) - 32768))["text"]
        text = re.sub(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))", "", raw)
        return {"columns": None, "rows": None, "lines": text.splitlines()[-80:], "buffer": "unrendered",
                "note": "Open this session in the web terminal for an exact rendered screen snapshot."}

    def waiting_for_password(self, session_id: str) -> bool:
        """True when the session's last output line is a password prompt such as "[sudo] password for ada: ".

        Used before Hilait types a saved password for the human, so it is never typed (and echoed)
        anywhere other than a prompt that hides it.
        """
        session = self.get(session_id)
        raw = session.read(max(session.base_cursor, session.base_cursor + len(session.output) - 2048))["text"]
        text = re.sub(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))", "", raw).replace("\r", "\n")
        last = next((line for line in reversed(text.split("\n")) if line.strip()), "")
        return bool(re.search(r"(?i)\bpassword\b[^:\n]{0,80}:\s*$", last))

    async def close(self, session_id: str, reason: str = "Closed by user") -> None:
        session = self.sessions.pop(session_id, None)
        if not session:
            return
        session.state = "Closed"
        self.audit.write("session_closed", session.context(), {"reason": reason})
        for queue in list(session.listeners):
            queue.put_nowait({"type": "closed", "reason": reason})
        if self.on_close:
            self.on_close(session)
        await asyncio.to_thread(session.client.close)
