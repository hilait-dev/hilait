"""Commands that Hilait runs on a machine beside the visible terminal: managed sudo, and commands with secrets."""
from __future__ import annotations

import base64
import secrets
import shlex
import time

import paramiko

from .hiding import Hiding

MAX_OUTPUT = 262144
PASSWORD_WAIT = 30    # seconds for sudo to accept the password
REFUSED_WAIT = 4      # seconds after sudo complained without starting the command

EXAMINE_WAIT = 20     # seconds for one question after a login

# Reads the values from its input, one base64 line each, and runs "$1" with them. The command text holds no value.
# `read` and `printf` are part of the shell, so no value appears in the list of processes either.
_DECODE = 'hilait_d() { base64 -d 2>/dev/null || base64 -D; }\n'
_ENV = "IFS= read -r hilait_v || exit 97\n{name}=$(printf %s \"$hilait_v\" | hilait_d) || exit 97\nexport {name}\n"
_FILE = ("IFS= read -r hilait_v || exit 97\nprintf %s \"$hilait_v\" | hilait_d > \"$hilait_t/{name}\" || exit 97\n"
         "{name}_FILE=$hilait_t/{name}\nexport {name}_FILE\n")
_FOLDER = """umask 077
hilait_t=
for hilait_b in /dev/shm "$XDG_RUNTIME_DIR" "$TMPDIR" /tmp; do
  [ -d "$hilait_b" ] && [ -w "$hilait_b" ] && hilait_t=$(mktemp -d "$hilait_b/.hilait-XXXXXXXXXX" 2>/dev/null) && break
done
[ -n "$hilait_t" ] || { echo "No private temporary folder is available on this machine." >&2; exit 97; }
trap 'rm -rf "$hilait_t"' EXIT
trap 'exit 129' HUP INT TERM
"""


def script(names: list[str], delivery: str, mark: str) -> str:
    start = f"printf %s {mark}\n" + _DECODE
    if delivery == "stdin":
        return start + "IFS= read -r hilait_v || exit 97\nprintf %s \"$hilait_v\" | hilait_d | /bin/sh -lc \"$1\"\n"
    steps = "".join((_ENV if delivery == "env" else _FILE).format(name=name) for name in names)
    return start + (_FOLDER if delivery == "file" else "") + steps + "unset hilait_v\n/bin/sh -lc \"$1\" </dev/null\nexit $?\n"


def run(transport, command: str, stdin: bytes | None = b"", seconds: float | None = None) -> tuple[int, bytes, bool]:
    """Run one command on its own channel, keeping at most MAX_OUTPUT bytes of what it prints.

    None as input is for a command that reads nothing. The end of the input is not sent then: if it arrives
    after such a short command has ended, an SSH server may close the whole connection.
    """
    until = time.monotonic() + seconds if seconds else None
    channel = transport.open_session()
    try:
        channel.exec_command(command)
        if stdin:
            channel.sendall(stdin)
        if stdin is not None:
            channel.shutdown_write()
        output = _Output()
        while not output.finished(channel):
            if until and time.monotonic() > until:
                raise TimeoutError("The machine did not answer in time.")
        return channel.recv_exit_status(), bytes(output.data), output.truncated
    finally:
        channel.close()


class _Output:
    def __init__(self) -> None:
        self.data, self.truncated, self.complained = bytearray(), False, False

    def finished(self, channel) -> bool:
        """Collect what has arrived; True once the command has ended and nothing is left."""
        ended = channel.exit_status_ready()  # read before draining, so late output is not missed
        got = False
        for ready, receive, is_error in ((channel.recv_ready, channel.recv, False),
                                         (channel.recv_stderr_ready, channel.recv_stderr, True)):
            while ready():
                data = receive(65536)
                got, self.complained = True, self.complained or is_error
                room = MAX_OUTPUT - len(self.data)
                self.data.extend(data[:room])
                self.truncated = self.truncated or len(data) > room
        if not got and not ended:
            time.sleep(0.02)
        return ended and not got


def sudo_state(transport) -> str:
    """"free" if this account can use sudo without a password, otherwise "no". It lists what sudo allows and runs nothing."""
    code, output, _ = run(transport, "/usr/bin/sudo -k -n -l", None, EXAMINE_WAIT)
    return "free" if code == 0 and (b"NOPASSWD" in output or b"!authenticate" in output) else "no"


def examine(transport, username: str, passwords: list[str], name: bool) -> dict:
    """After a login that worked: the system, its own name if `name`, and what sudo does here.

    `sudo_password` is the first of `passwords` that sudo accepts. `sudo -v` checks it and runs nothing.
    """
    found = {"platform": "windows" if "windows" in transport.remote_version.lower() else "unix", "name": "", "sudo": None,
             "sudo_password": None}

    def ask(command: str, stdin: bytes | None = None) -> tuple[int, bytes]:
        try:
            return run(transport, command, stdin, EXAMINE_WAIT)[:2]
        except (OSError, EOFError, paramiko.SSHException):  # some machines only allow a terminal
            return -1, b""
    if name:
        code, output = ask("hostname")
        found["name"] = output.decode("utf-8", "replace").strip().partition("\n")[0] if code == 0 else ""
    if found["platform"] == "windows" or username == "root":
        return found
    try:
        found["sudo"] = sudo_state(transport)
    except (OSError, EOFError, paramiko.SSHException):
        pass
    found["sudo_password"] = next((password for password in passwords if password and ask(
        "/usr/bin/sudo -k -S -p '' -v", (password + "\n").encode())[0] == 0), None)
    return found


def sudo(transport, command: str, password: str) -> tuple[int, bytes, bool]:
    """Run a command with sudo, sending the password only when sudo is certain to consume it.

    With a NOPASSWD rule (or as root) sudo never reads the password, and it would reach the command's own
    input. So the command is first started with -n, which refuses to run when a password is needed. A
    random mark printed before the command shows whether it ran.
    """
    mark = "hilait-" + secrets.token_hex(16)
    if not password:
        raise PermissionError("No sudo password is saved for this account.")
    marked = f"printf %s {mark}\n{command}"
    code, output, truncated = run(transport, "/usr/bin/sudo -k -n /bin/sh -lc " + shlex.quote(marked))
    if mark.encode() in output:
        return code, output.replace(mark.encode(), b"", 1), truncated
    return run(transport, "/usr/bin/sudo -k -S -p '' /bin/sh -lc " + shlex.quote(command), (password + "\n").encode())


def with_secrets(transport, hiding: Hiding, command: str, values: list[tuple[str, str]], delivery: str,
                 *, as_root: bool = False, password: str = "") -> tuple[int, bytes, bool]:
    """Run a command that gets these (name, value) pairs. The output comes back without the values.

    The values are sent only after the script has printed a random mark. Until then sudo might be reading,
    and would take a value for a password.
    """
    mark = "hilait-" + secrets.token_hex(16)
    shell = "/bin/sh -c " + shlex.quote(script([name for name, _ in values], delivery, mark)) + " hilait " + shlex.quote(command)
    lines = b"".join(base64.b64encode(value.encode()) + b"\n" for _, value in values)
    if not as_root:
        started, *result = _handshake(transport, shell, mark.encode(), lines)
        if not started:
            raise ValueError("The machine did not start the command, so the secret was not sent: " + _tail(result[1]))
        return _clean(hiding, *result)
    if not password:
        raise PermissionError("No sudo password is saved for this account.")
    started, *result = _handshake(transport, "/usr/bin/sudo -k -n " + shell, mark.encode(), lines)
    if not started:
        started, *result = _handshake(transport, "/usr/bin/sudo -k -S -p '' " + shell, mark.encode(), lines, password)
        if not started:
            raise ValueError("Sudo did not accept the password, so the command was not run and the secret was not sent.")
    return _clean(hiding, *result)


def _tail(output: bytes) -> str:
    return output.decode("utf-8", "replace").strip()[-300:] or "it gave no reason."


def _clean(hiding: Hiding, code: int, output: bytes, truncated: bool) -> tuple[int, bytes, bool]:
    # Where the output was cut off, the beginning of a value may stand alone: leave that piece out.
    return code, hiding.stream().feed(output, last=not truncated), truncated


def _handshake(transport, command: str, mark: bytes, lines: bytes, password: str = "") -> tuple[bool, int, bytes, bool]:
    channel = transport.open_session()
    try:
        channel.exec_command(command)
        if password:
            channel.sendall(password.encode() + b"\n")
        output, began, complained, started, ended = _Output(), time.monotonic(), None, False, False
        while not ended:
            ended = output.finished(channel)
            if started:
                continue
            now = time.monotonic()
            if mark in output.data:
                started = True
                channel.sendall(lines)
                channel.shutdown_write()
                del output.data[:output.data.index(mark) + len(mark)]  # and whatever a login script printed before
                continue
            if output.complained and complained is None:
                complained = now
            if now - began > PASSWORD_WAIT or complained and now - complained > REFUSED_WAIT:
                channel.shutdown_write()  # sudo waits for another password; end of input makes it give up
                complained, began = None, now + 3600
                output.complained = False
        return started, channel.recv_exit_status(), bytes(output.data), output.truncated
    finally:
        channel.close()
