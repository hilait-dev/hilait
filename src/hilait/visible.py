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
# Needed to write some languages and emoji. They cannot change the order of a sentence.
IN_SENTENCES = "\u200c\u200d\ufe0e\ufe0f"


def _unseen(char: str) -> bool:
    return char not in ORDINARY and (unicodedata.category(char) in CATEGORIES or UNSEEN.match(char) is not None)


def _mark(char: str) -> str:
    return f"[U+{ord(char):04X}]"


def visible(text: str) -> str:
    """A sentence, such as a purpose, a reason or a name."""
    return "".join(_mark(char) if _unseen(char) and char not in IN_SENTENCES else char for char in text.replace("\r\n", "\n"))


def check_command(command: str) -> None:
    """Refuse a command that the owner could not read exactly as it runs."""
    # A blank that is not a space belongs to the word beside it: what follows may look like a comment and is none.
    found = sorted({char for char in command if _unseen(char) or (char != " " and unicodedata.category(char) == "Zs")})
    if found:
        raise ValueError("The command was not run. It contains characters that its owner could not see or that are not ordinary spaces: "
                         + ", ".join(map(_mark, found[:10])) + ". Use only visible characters, spaces, tabs and line feeds, and "
                         "write any other character as an escape, for example with printf.")
