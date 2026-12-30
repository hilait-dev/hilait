"""Keeps the values of saved secrets out of logs, screens and answers to agents.

This is a net against accidents. It finds a value as it is and in the usual encodings, not one that was
changed on purpose; what protects a secret is the approval of the exact command.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any
from urllib.parse import quote, quote_plus

SHORTEST = 8    # shorter pieces would be hidden all over ordinary text
HOLD = 4        # an unfinished match this long waits for the rest of the output


def _label(name: str) -> bytes:
    return f"[secret {name}]".encode()


def _forms(value: bytes) -> set[bytes]:
    """The value and the ways in which programs usually print it."""
    core = value.strip(b"\r\n")
    forms = {core, core.replace(b"\n", b"\r\n")}
    # A key or certificate: its lines on their own, but not "-----BEGIN ...", which is in every key.
    lines = [line.strip() for line in core.split(b"\n")]
    if len(lines) > 1:
        forms.update(line for line in lines if len(line) >= 16 and not line.startswith(b"-----"))
    for text in (core, value):
        forms.update((binascii.hexlify(text), binascii.hexlify(text).upper()))
        for shift in range(3):
            # Base64 depends on what stands before the value: leave out the characters that mix with neighbours.
            encoded = base64.b64encode(b"\0" * shift + text)
            encoded = encoded[(0, 2, 3)[shift]:].rstrip(b"=")
            if (len(text) + shift) % 3:
                encoded = encoded[:-1]
            for coded in (encoded, encoded.translate(bytes.maketrans(b"+/", b"-_"))):
                forms.add(coded)
        wrapped = base64.b64encode(text)  # `base64` breaks its lines after 76 characters
        if len(wrapped) > 76:
            forms.update(wrapped[at:at + 76] for at in range(0, len(wrapped), 76))
    try:
        text = core.decode()
        forms.update((quote(text, safe="").encode(), quote(text).encode(), quote_plus(text).encode(),
                      json.dumps(text)[1:-1].encode(), json.dumps(text, ensure_ascii=False)[1:-1].encode()))
    except UnicodeDecodeError:
        pass
    return {form for form in forms if len(form) >= SHORTEST}


class Hiding:
    """The one list of values that nothing may show. A replaced or deleted value stays until Hilait restarts."""

    def __init__(self) -> None:
        self._patterns: list[tuple[bytes, bytes]] = []
        self._values: set[tuple[str, bytes]] = set()
        self.longest = 0

    def add(self, name: str, value: str) -> None:
        self._values.add((name, value.encode()))
        found: dict[bytes, bytes] = {}
        for label, data in sorted(self._values):
            for form in _forms(data):
                found.setdefault(form, _label(label))
        patterns = sorted(found.items(), key=lambda item: (-len(item[0]), item[0]))
        self.longest = len(patterns[0][0]) if patterns else 0
        self._patterns = patterns  # replaced whole, so that readers in other threads see one list or the other

    def spans(self, data: bytes) -> list[tuple[int, int, bytes]]:
        """Where values stand in the data: (start, end, label), in order and not overlapping."""
        found = []
        for pattern, label in self._patterns:
            at = data.find(pattern)
            while at >= 0:
                found.append((at, at + len(pattern), label))
                at = data.find(pattern, at + 1)
        merged: list[tuple[int, int, bytes]] = []
        for start, end, label in sorted(found, key=lambda item: (item[0], -item[1])):
            if merged and start < merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]), merged[-1][2])
            else:
                merged.append((start, end, label))
        return merged

    def names(self, data: bytes) -> set[str]:
        return {label[8:-1].decode() for _, _, label in self.spans(data)} if self._patterns else set()

    def cut(self, data: bytes, start: int = 0, end: int | None = None) -> bytes:
        """data[start:end] without values, also those that reach into it from outside."""
        end = len(data) if end is None else end
        out, at = bytearray(), start
        for first, last, label in self.spans(data):
            if last <= start or first >= end:
                continue
            out += data[at:max(first, at)] + label
            at = last
        return bytes(out + data[at:end]) if at < end else bytes(out)

    def bytes(self, data: bytes) -> bytes:
        return self.cut(data) if any(pattern in data for pattern, _ in self._patterns) else data

    def text(self, text: str) -> str:
        if not self._patterns or len(text) < SHORTEST:
            return text
        data = text.encode("utf-8", "surrogatepass")
        clean = self.bytes(data)
        return text if clean is data else clean.decode("utf-8", "replace")

    def everything(self, value: Any) -> Any:
        """The same structure without values. Content under "base64" is decoded first."""
        if not self._patterns:
            return value
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {(self.text(key) if isinstance(key, str) else key):
                    (self._base64(item) if key == "base64" and isinstance(item, str) else self.everything(item))
                    for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.everything(item) for item in value]
        return value

    def _base64(self, value: str) -> str:
        try:
            data = base64.b64decode(value)
        except ValueError:
            return self.text(value)
        clean = self.bytes(data)
        return value if clean is data else base64.b64encode(clean).decode()

    def _unfinished(self, data: bytes, start: int) -> int:
        """Where a value may have begun at the end of the data without being complete yet."""
        first = len(data)
        for pattern, _ in self._patterns:
            head = pattern[:HOLD]
            at = data.find(head, max(start, len(data) - len(pattern) + 1))
            while 0 <= at < first:
                if pattern.startswith(data[at:]):
                    first = at
                    break
                at = data.find(head, at + 1)
        return first

    def stream(self) -> "Stream":
        return Stream(self)


class Stream:
    """Hides values in output that arrives in pieces."""

    def __init__(self, hiding: Hiding) -> None:
        self.hiding = hiding
        self._shown = b""  # the end of what was already passed on
        self._held = b""   # looks like the beginning of a value
        self.found: set[str] = set()

    @property
    def holding(self) -> bool:
        return bool(self._held)

    def feed(self, data: bytes, *, last: bool = False) -> bytes:
        """What can be shown now. `last` also gives up waiting for the rest of a possible value."""
        hiding = self.hiding
        if not hiding.longest:
            self._shown, self._held, out = b"", b"", self._held + data
            return out
        everything, start = self._shown + self._held + data, len(self._shown)
        spans = [span for span in hiding.spans(everything) if span[1] > start]
        done = max([start] + [span[1] for span in spans])
        # A value may have begun in what was already shown: then the rest of it waits.
        since = done if spans else 0
        end = len(everything) if last else max(done, hiding._unfinished(everything, since))
        out, at = bytearray(), start
        for first, stop, label in spans:
            self.found.add(label[8:-1].decode())
            out += everything[at:max(first, at)] + label
            at = stop
        out += everything[at:end]
        self._held = everything[end:]
        keep = max(done if spans else 0, end - hiding.longest)
        self._shown = everything[keep:end]
        return bytes(out)


# `$NAME`, `${NAME}`: the shell puts the value into the command line of the program that it starts.
def reaches_arguments(command: str, name: str, delivery: str) -> bool:
    """Whether the value itself probably becomes an argument, which other users of the machine can list."""
    if delivery == "env":
        return bool(re.search(r"\$\{?" + re.escape(name) + r"(?![A-Za-z0-9_])", command))
    return delivery == "file" and bool(re.search(r"(\$\(|`)[^)`]*" + re.escape(name) + "_FILE", command))
