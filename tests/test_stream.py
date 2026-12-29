"""Chunked storage: writing from a stream and reading without loading the file."""

import io
import os
import unittest

from securefs import FileCorruptionError
from securefs.stream import CHUNK_SIZE, TAG_LEN
from tests._helpers import SecureFSTestCase


class _ShortReads(io.BytesIO):
    """A source returning less than asked, as pipes and sockets do."""

    def read(self, size=-1):
        return super().read(min(size, 1000))


class TestStream(SecureFSTestCase):
    def setUp(self):
        super().setUp()
        self.fs = self.make_fs()

    def _dat(self):
        return next(self.storage_root.glob("*.dat"))

    def test_sizes_around_chunk_boundaries(self):
        for size in (0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE):
            with self.subTest(size=size):
                content = os.urandom(size)
                self.fs.write_stream("/f", _ShortReads(content))
                self.assertEqual(self.fs.read("/f"), content)
                self.assertEqual(self.fs.get_info("/f")["size"], size)
                with self.fs.open_read("/f") as stream:
                    self.assertEqual(stream.read(), content)

    def test_seek_and_partial_reads(self):
        content = os.urandom(3 * CHUNK_SIZE + 10)
        self.fs.write("/f", content)
        with self.fs.open_read("/f") as stream:
            stream.seek(CHUNK_SIZE - 5)
            self.assertEqual(stream.read(10), content[CHUNK_SIZE - 5 : CHUNK_SIZE + 5])
            stream.seek(-10, os.SEEK_END)
            self.assertEqual(stream.read(), content[-10:])
            stream.seek(0)
            self.assertEqual(stream.read(4), content[:4])
            with self.assertRaises((ValueError, OSError)):
                stream.seek(-1)

    def test_truncation_at_a_chunk_boundary_is_detected(self):
        self.fs.write("/f", os.urandom(2 * CHUNK_SIZE))
        os.truncate(self._dat(), CHUNK_SIZE + TAG_LEN)
        with self.assertRaises(FileCorruptionError):
            self.fs.open_read("/f")

    def test_emptied_file_is_detected(self):
        self.fs.write("/f", b"content")
        os.truncate(self._dat(), 0)
        with self.assertRaises(FileCorruptionError):
            self.fs.read("/f")

    def test_tampered_chunk_fails_when_reached(self):
        content = os.urandom(3 * CHUNK_SIZE)
        self.fs.write("/f", content)
        data = bytearray(self._dat().read_bytes())
        data[CHUNK_SIZE + TAG_LEN + 1] ^= 0xFF
        self._dat().write_bytes(data)
        with self.fs.open_read("/f") as stream:
            self.assertEqual(stream.read(CHUNK_SIZE), content[:CHUNK_SIZE])
            with self.assertRaises(FileCorruptionError):
                stream.read(1)

    def test_write_stream_discards_the_cached_version(self):
        fs = self.make_fs(cache_enabled=True)
        fs.write("/f", b"old")
        fs.write_stream("/f", io.BytesIO(b"new"))
        self.assertEqual(fs.read("/f"), b"new")

    def test_unencrypted_stream_is_verified_on_open(self):
        fs = self.make_fs(encryption_enabled=False)
        fs.write("/f", b"content")
        with fs.open_read("/f") as stream:
            self.assertEqual(stream.read(), b"content")
        self._dat().write_bytes(b"forged!")
        with self.assertRaises(FileCorruptionError):
            fs.open_read("/f")


if __name__ == "__main__":
    unittest.main()
