"""Text from agents, as the owner reads it: what cannot be seen is shown as its number, such as [U+202E].

`static/visible.js` marks the same characters for records that are older than this. Keep the two alike.
"""
from __future__ import annotations

import re
import unicodedata

CATEGORIES = {"Cc", "Cf", "Cs", "Zl", "Zp"}  # control, format and direction, half characters, line and paragraph separators
# Characters of other categories that are invisible or look like a blank.
UNSEEN = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u2800\u3164\ufe00-\ufe0f\uffa0\ufff0-\ufff8"
                    "\U00016fe4\U0001d159\U000e0000-\U000e0fff]")
ORDINARY = " \n\t"
# Anything else is refused in a command that the owner decides about. A list of what is allowed cannot miss something.
NOT_IN_COMMANDS = re.compile("[^\n\t -~]")
# Needed to write some languages and emoji. They cannot change the order of a sentence.
IN_SENTENCES = "\u200c\u200d\ufe0e\ufe0f"


def _unseen(char: str) -> bool:
    return char not in ORDINARY and (unicodedata.category(char) in CATEGORIES or UNSEEN.match(char) is not None)


def _mark(char: str) -> str:
    return f"[U+{ord(char):04X}]"


def visible(text: str) -> str:
    """A sentence, such as a purpose, a reason or a name."""
    return "".join(_mark(char) if _unseen(char) and char not in IN_SENTENCES else char for char in text.replace("\r\n", "\n"))


def reason(hiding, text) -> str:
    """Why an agent asks, as one line: it cannot imitate what Hilait writes below it, or push that away."""
    # Values are hidden before the blanks change and before the marks, because both could keep one from being found.
    return visible(hiding.text(" ".join(hiding.text(str(text or "")).split())))


def mark_command(command: str) -> str:
    """A refused command for the record: every character that is not allowed is a code, also a visible one."""
    return NOT_IN_COMMANDS.sub(lambda match: _mark(match[0]), command)


def check_command(command: str) -> None:
    """Refuse a command with anything but printable ASCII, spaces, tabs and line feeds."""
    if found := sorted(set(NOT_IN_COMMANDS.findall(command))):
        raise ValueError("The command was not run. It contains characters that the owner could misread: "
                         + ", ".join(map(_mark, found[:10])) + ". Use only ordinary English letters, digits and signs (printable "
                         "ASCII), spaces, tabs and line feeds, and write any other character as an escape, for example with printf.")


def check_and_record(runtime, grant, command: str, why: str, **more) -> None:
    """`check_command`, and a record in the activity log for a command that is refused. `why` comes from `reason`."""
    try:
        check_command(command)
    except ValueError:
        runtime.audit.write("command_refused", grant.context(), {
            "command": mark_command(runtime.hiding.text(command)), "reason": why if len(why) <= 2000 else why[:2000] + "…", **more})
        raise
