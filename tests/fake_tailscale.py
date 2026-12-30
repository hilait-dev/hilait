"""Stands in for the Tailscale command in CI, where no account is signed in: `tailscale serve` and `tailscale funnel` only record what they were told."""

import json
import re
import sys
import tempfile
from pathlib import Path

STATE = Path(tempfile.gettempdir()) / "fake-tailscale.json"
shares, public = json.loads(STATE.read_text()) if STATE.exists() else ({}, [])
arguments = sys.argv[1:]
if arguments == ["status", "--json"]:
    print(json.dumps({"BackendState": "Running", "Self": {"DNSName": "pc.tail1234.ts.net."}}))
elif arguments == ["serve", "status", "--json"]:
    print(json.dumps({"TCP": {port: {"HTTPS": True} for port in shares},
                      "AllowFunnel": {f"pc.tail1234.ts.net:{port}": True for port in shares if port in public},
                      "Web": {f"pc.tail1234.ts.net:{port}": {"Handlers": {path: {"Proxy": to}}} for port, (path, to) in shares.items()}}))
elif arguments[0] in ("serve", "funnel"):
    port = re.search(r"--https=(\d+)", " ".join(arguments))[1]
    path = (re.search(r"--set-path=(\S+)", " ".join(arguments)) or "//")[1]
    if arguments[-1] == "off":
        del shares[port]
    else:
        shares[port] = [path, arguments[-1]]
    public = [other for other in public if other != port] + [port] * (arguments[0] == "funnel" and port in shares)
    STATE.write_text(json.dumps([shares, public]))
    STATE.chmod(0o666)
else:
    raise SystemExit(f"unexpected: {arguments}")
