"""Reading activity logs that versions up to 1.3.5 exported with a passphrase (`hilait open-log`).

The file: MAGIC, 16-byte salt, then frames of `4-byte length + AES-256-GCM ciphertext` holding a gzip stream.
The key comes from scrypt over the salt, and the frame number serves as the nonce. The associated data marks the
last frame, which makes a cut-off file fail to open.
"""

from __future__ import annotations

import zlib
from typing import BinaryIO, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .backup import _key

MAGIC = b"HILAIT-LOG-1\n"
FRAME = 1024 * 1024


def unseal(source: BinaryIO, passphrase: str) -> Iterator[bytes]:
    """Decrypt such a stream. Raises ValueError if it is damaged or cut off."""
    header = source.read(len(MAGIC) + 16)
    if not header.startswith(MAGIC) or len(header) != len(MAGIC) + 16:
        raise ValueError("That is not an encrypted Hilait activity log.")
    cipher, unpacker = AESGCM(_key(passphrase, header[len(MAGIC):])), zlib.decompressobj(31)
    number, size = 0, source.read(4)
    while True:
        length = int.from_bytes(size, "big")
        if len(size) != 4 or not 16 <= length <= FRAME + 16:
            raise ValueError("The file is damaged or incomplete.")
        sealed, size = source.read(length), source.read(4)
        last = not size
        try:
            content = cipher.decrypt(number.to_bytes(12, "big"), sealed, header + bytes([last]))
        except InvalidTag:
            raise ValueError("The file is damaged or incomplete." if number else
                             "The passphrase is wrong, or the file is damaged.") from None
        number += 1
        while content:
            yield unpacker.decompress(content, FRAME)
            content = unpacker.unconsumed_tail
        if last:
            yield unpacker.flush()
            return
