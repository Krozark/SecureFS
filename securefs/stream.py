"""
Chunked AES-256-GCM, so a file is written and read without holding it in memory.

A stored file is a sequence of chunks of :data:`CHUNK_SIZE` bytes of plaintext (the
last one may be shorter, or empty for an empty file), each followed by its GCM tag.
The key is used for one version of one file only, so the nonce of a chunk is its
index. Whether a chunk is the last one is authenticated with it, so a file cut at a
chunk boundary does not authenticate.
"""

import io
import os
from collections.abc import Iterator
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .exceptions import FileCorruptionError


CHUNK_SIZE = 64 * 1024
TAG_LEN = 16
_SEALED_CHUNK_SIZE = CHUNK_SIZE + TAG_LEN


def _chunk_nonce(index: int) -> bytes:
    return index.to_bytes(12, "big")


def _chunk_aad(is_last: bool) -> bytes:
    return b"\x01" if is_last else b"\x00"


def read_chunks(source: BinaryIO) -> Iterator[bytes]:
    """Yield ``source`` in pieces of :data:`CHUNK_SIZE` bytes, the last one possibly shorter.

    Unlike ``source.read(CHUNK_SIZE)`` alone, a short read does not end a chunk. An
    empty source yields one empty chunk.
    """
    buffer = bytearray()
    first = True
    while piece := source.read(CHUNK_SIZE - len(buffer)):
        buffer += piece
        if len(buffer) == CHUNK_SIZE:
            yield bytes(buffer)
            buffer.clear()
            first = False
    if buffer or first:
        yield bytes(buffer)


def seal_chunks(key: bytes, chunks: Iterator[bytes]) -> Iterator[bytes]:
    """Encrypt the chunks of one file, in order, marking the last one."""
    cipher = AESGCM(key)
    index = 0
    current = next(chunks)
    for following in chunks:
        yield cipher.encrypt(_chunk_nonce(index), current, _chunk_aad(False))
        current = following
        index += 1
    yield cipher.encrypt(_chunk_nonce(index), current, _chunk_aad(True))


class ChunkReader(io.RawIOBase):
    """Seekable read-only view of the plaintext of a chunked file.

    Each chunk is authenticated before any of its bytes is returned. The last one is
    checked on opening, which proves the size of the file.
    """

    def __init__(self, sealed: BinaryIO, key: bytes, description: str):
        super().__init__()
        self._sealed = sealed
        self._cipher = AESGCM(key)
        self._description = description

        stored = sealed.seek(0, os.SEEK_END)
        self._chunk_count = -(-stored // _SEALED_CHUNK_SIZE)
        self._size = stored - self._chunk_count * TAG_LEN
        self._position = 0
        self._chunk_index = -1
        self._chunk = b""
        self._load_chunk(max(self._chunk_count - 1, 0))

    def _load_chunk(self, index: int) -> None:
        if index == self._chunk_index:
            return
        self._sealed.seek(index * _SEALED_CHUNK_SIZE)
        try:
            self._chunk = self._cipher.decrypt(
                _chunk_nonce(index),
                self._sealed.read(_SEALED_CHUNK_SIZE),
                _chunk_aad(index == self._chunk_count - 1),
            )
        except (InvalidTag, ValueError) as e:  # ValueError: not even a whole tag
            raise FileCorruptionError(
                f"Failed to authenticate {self._description}: wrong key or tampering"
            ) from e
        self._chunk_index = index

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        start = {os.SEEK_SET: 0, os.SEEK_CUR: self._position, os.SEEK_END: self._size}[whence]
        if start + offset < 0:
            raise ValueError("negative seek position")
        self._position = start + offset
        return self._position

    def readinto(self, buffer) -> int:
        if self._position >= self._size:
            return 0
        index, offset = divmod(self._position, CHUNK_SIZE)
        self._load_chunk(index)
        data = self._chunk[offset : offset + len(buffer)]
        buffer[: len(data)] = data
        self._position += len(data)
        return len(data)

    def close(self) -> None:
        self._sealed.close()
        self._chunk = b""
        super().close()
