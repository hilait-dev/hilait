"""Every request of the workspace that changes something, and whether it can only take access away.

What can only take access away must work while the live channel fails, and must not claim success before Hilait shows it.
Such a button was forgotten more than once. So each place that sends something is decided here, and a new one fails this
test until somebody decided it too.

"Access" is: who can open Hilait, use a machine, an account or a secret, or get the notifications about them.
"""
import re
from collections import Counter
from pathlib import Path

STATIC = Path(__file__).parents[1] / "src/hilait/static"
AWAY = "only takes access away"

# Request -> how many places send it, and AWAY or the reason why it waits for the connection.
DECIDED = {
    # Who can use a machine, an account or a secret
    "POST /api/agents/{}/stop": (1, AWAY),
    "POST /api/grants/{}/pause": (1, AWAY),
    "DELETE /api/sessions/{}": (1, AWAY),
    "POST /api/authorizations/{}/revoke": (1, AWAY),
    "POST /api/secret-approvals/{}/revoke": (1, AWAY),
    "POST /api/agents/{}/revoke": (1, AWAY),
    "DELETE /api/agents/{}": (1, AWAY),
    "POST /api/agent-enrollment/{}/reject": (1, AWAY),
    "DELETE /api/secrets/{}": (1, AWAY),
    "DELETE /api/profiles/{}": (1, AWAY),
    "POST /api/profiles/{}/accounts/{}/remove": (1, AWAY),
    "POST /api/grants/{}/continue": (1, "gives access"),
    "POST /api/agent-enrollment/{}/approve": (1, "gives access"),
    "POST /api/authorizations": (1, "gives access"),
    "POST /api/authorizations/{}/extend": (1, "gives access"),
    "POST /api/authorizations/{}/file-access": (1, "the same button can also give access"),
    "POST /api/agents/{}/permissions": (1, "the same button can also give access"),
    "POST /api/profiles/{}/accounts": (1, "the same button can also give access"),
    "POST /api/profiles": (1, "the same button can also give access"),
    "POST /api/secrets": (1, "the same button can also give access"),
    "POST /api/profiles/{}/check": (1, "gives access: agents may ask afterwards"),
    "POST /api/profiles/{}/address": (1, "the same button can also give access"),
    "POST /api/profiles/{}/name": (1, "a name"),
    "POST /api/address": (1, "only reads an address"),
    "POST /api/sessions": (1, "gives access"),
    "POST /api/sessions/{}/sudo-password": (1, "gives access"),
    # Who can open Hilait
    "POST /api/auth/logout": (1, AWAY),
    "POST /api/passkeys/{}/delete": (1, AWAY),
    "POST /api/passkeys/invite": (1, "gives access"),
    "PUT /api/passkeys/policy": (1, "the same button can also make it less strict"),
    "POST /api/passkeys/challenge": (1, "belongs to another request, and goes the way of that one"),
    "POST /api/auth/passkey/options": (1, "signs in"),
    "POST /api/auth/passkey/verify": (1, "signs in"),
    "POST /api/auth/register/options": (1, "gives access"),
    "POST /api/auth/register": (1, "gives access"),
    "POST /api/auth/register/finish": (1, "gives access"),
    # Who gets the notifications
    "POST /api/push/devices/remove": (1, AWAY),
    "POST /api/push/devices": (1, "gives access"),
    "POST /api/push/devices/{}/test": (1, "sends a test"),
    "PUT /api/notifications/ntfy": (1, "the same button can also turn it on"),
    "POST /api/notifications/ntfy/test": (1, "sends a test"),
    # Files, logs and settings: nobody's access changes
    "POST /api/sessions/{}/files": (10, "works with files"),
    "POST /api/sessions/{}/copy": (1, "works with files"),
    "POST /api/transfers/file": (1, "works with files"),
    "DELETE /api/transfers/file": (1, "works with files"),
    "PUT /api/transfers/settings": (1, "a setting"),
    "DELETE /api/logs/{}": (1, "deletes a log"),
    "POST /api/activity/export": (1, "gives the log"),
    "PUT /api/activity/settings": (1, "a setting"),
    "POST /api/backup": (2, "gives a backup"),
    "POST /api/backup/restore": (1, "gives access"),
    "POST /api/groups": (1, "order of the list"),
    "POST /api/groups/order": (1, "order of the list"),
    "DELETE /api/groups/{}": (1, "order of the list"),
    "POST /api/profiles/order": (2, "order of the list"),
    "POST /api/update": (1, "an update"),
    "POST /api/review/settings": (1, "the same button can also turn it on"),
    "POST /api/review/models": (1, "asks for the models"),
    "POST /api/review/{}": (2, "a review"),
    "POST /api/review-all": (1, "a review"),
    "POST /api/review-all/stop": (1, "ends a review, and nobody's access"),
}
METHOD = r"""['"](POST|PUT|PATCH|DELETE)['"]"""


def requests(source: str) -> tuple[list[tuple[str, bool]], int]:
    """(request, whether it is sent as one that takes access away) for each place, and how many methods were understood."""
    found, understood = [], 0
    for match in re.finditer(r"""(['"`])(/api/(?:\$\{[^}]*\}|(?!\1).)*)\1""", source):
        before, after = source[max(0, match.start() - 40):match.start()], source[match.end():match.end() + 400]
        stops = bool(re.search(r"(?:\bstop\(|\bpath:\s*)$", before))
        method = re.match(r"(?:\s*\+[^,]*)?,\s*(?:method:\s*|\{\s*method:\s*)?" + METHOD, after)
        understood += bool(method)
        if not method and not stops:
            continue  # only read, or only compared
        name = re.sub(r"\$\{[^}]*\}", "{}", match[2].split("?")[0])
        name = f"{method[1] if method else 'POST'} {name}"
        found.append((name, stops or after.startswith(",'POST',{},true)")))
    return found, understood


def test_every_request_that_changes_something_is_decided():
    places, understood, methods = [], 0, 0
    for name in ("app.js", "passkey.js"):
        source = (STATIC / name).read_text(encoding="utf-8")
        found, known = requests(source)
        places, understood = places + found, understood + known
        # The methods in the functions that send, not in a place that uses them.
        own = re.sub(r"method (?:=|===|!==) '\w+'(?: \? \{\} : undefined)?", "", source)
        methods += len(re.findall(METHOD, own))
    assert understood == methods, "a request is written in a way that this test does not understand"
    assert Counter(name for name, _ in places) == {name: count for name, (count, _) in DECIDED.items()}, \
        "decide here whether the new request can only take access away"
    for name, stops in places:
        assert stops == (DECIDED[name][1] == AWAY), \
            f"{name}: what only takes access away is sent with stop(), stopButton() or stopDialog(), and nothing else is"


def test_no_other_way_to_send_something():
    for file in STATIC.glob("*.*"):
        if file.suffix not in (".js", ".html"):
            continue
        source = file.read_text(encoding="utf-8")
        assert not re.search(r"XMLHttpRequest|sendBeacon|<form[^>]*\b(?:action|method)=", source), file.name
        if file.name not in ("app.js", "passkey.js", "approve.js"):  # approve.js: Deny needs only ordinary requests
            assert not re.search(METHOD, source), f"{file.name} sends something: read it in the test above too"


def test_a_new_button_is_noticed():
    found = requests("""api(`/api/agents/${agent.id}/mute`,'POST',{}); stopButton(b,{path:`/api/locks/${id}`,method:'DELETE',gone});
                        stop('/api/all/revoke'); api('/api/state'); fetch('/api/x?path='+encodeURIComponent(p),{method:'POST'})""")[0]
    assert found == [("POST /api/agents/{}/mute", False), ("DELETE /api/locks/{}", True), ("POST /api/all/revoke", True), ("POST /api/x", False)]
