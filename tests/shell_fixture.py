"""Loopback SSH server that runs commands in a real shell, with a stand-in for sudo. For tests on Unix only.

/usr/bin/sudo in a command is replaced by a script that behaves like sudo for -k -n, -k -n -l, -k -S and -k -S -v.
"""
import asyncio
import os
import pathlib
import pty
import sys

import asyncssh

root = pathlib.Path(sys.argv[1]).resolve()
SUDO = root / "sudo"
SUDO.write_text("""#!/bin/sh
echo "$*" >> "$(dirname "$0")/sudo-arguments"
if [ "$2" = -n ] && [ -e "$(dirname "$0")/sudo-is-free" ]; then
  [ "$3" = -l ] && { echo "    (ALL : ALL) NOPASSWD: ALL"; exit 0; }
  shift 2; AS_ROOT=yes exec "$@"
fi
if [ "$2" = -n ]; then echo "sudo: a password is required" >&2; exit 1; fi
shift 4
while IFS= read -r typed; do
  echo "$typed" >> "$(dirname "$0")/sudo-typed"
  if [ "$typed" = right-password ]; then [ "$1" = -v ] && exit 0; AS_ROOT=yes exec "$@"; fi
  echo "Sorry, try again." >&2
done
echo "sudo: no password was provided" >&2
exit 1
""")
SUDO.chmod(0o755)


class Server(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return password == "loopback"


async def forward_input(source, target):
    while data := await source.read(65536):
        target.write(data)
        await target.drain()
    target.close()


async def forward_output(source, target):
    while data := await source.read(65536):
        target.write(data)
        await target.drain()


async def session(process):
    environment = {**os.environ, "HOME": str(root), "PS1": "$ ", "TERM": "dumb"}
    if process.command:
        child = await asyncio.create_subprocess_exec(
            "/bin/sh", "-c", process.command.replace("/usr/bin/sudo", str(SUDO)), cwd=root, env=environment,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        incoming = asyncio.create_task(forward_input(process.stdin, child.stdin))
        outgoing = asyncio.create_task(forward_output(child.stdout, process.stdout))
        errors = asyncio.create_task(forward_output(child.stderr, process.stderr))
        code = await child.wait()
        incoming.cancel()
        await asyncio.gather(incoming, return_exceptions=True)
        await asyncio.gather(outgoing, errors)
        process.exit(code)
        return
    main, side = pty.openpty()
    child = await asyncio.create_subprocess_exec("/bin/sh", "-i", cwd=root, env=environment, stdin=side, stdout=side, stderr=side,
                                                 start_new_session=True)
    os.close(side)
    await process.redirect(stdin=os.dup(main), stdout=main)
    await child.wait()
    process.exit(0)


async def main():
    key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.create_server(Server, "127.0.0.1", 0, server_host_keys=[key], process_factory=session,
                                          sftp_factory=True, encoding=None)
    print(server.sockets[0].getsockname()[1], flush=True)
    print(key.get_fingerprint(), flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
