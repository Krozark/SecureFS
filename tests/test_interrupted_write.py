"""A write that is killed must leave the previous version, or the new one, never neither."""

import unittest
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from tests._helpers import SecureFSTestCase


class Killed(BaseException):
    """Stands for the death of the process: no ``except Exception`` cleans up after it."""


class TestInterruptedWrite(SecureFSTestCase):
    PATH = "/file.txt"

    def _write_killed_at_commit(self, fs, content: bytes, *, committed: bool) -> None:
        """Write, dying just before the index is committed, or just after."""
        real_connection = fs._get_connection

        @contextmanager
        def connection():
            with real_connection() as conn:

                def commit():
                    if committed:
                        conn.commit()
                    raise Killed

                proxy = MagicMock(wraps=conn)
                proxy.commit = commit
                yield proxy

        with patch.object(fs, "_get_connection", connection), self.assertRaises(Killed):
            fs.write(self.PATH, content)

    def _check_store(self, expected: bytes | None) -> None:
        """What another process finds, before and after it cleans up the leftovers."""
        fs = self.make_fs()
        for _ in range(2):
            if expected is None:
                self.assertFalse(fs.exists(self.PATH))
            else:
                self.assertEqual(fs.read(self.PATH), expected)
                self.assertEqual(fs.verify_all_files(), {self.PATH: True})
            fs.cleanup_orphaned_files(include_orphaned_data=True)
        self.assertEqual(len(list(self.storage_root.iterdir())), 0 if expected is None else 1)

    def test_killed_before_the_commit_of_a_replacement(self):
        for options in ({}, {"encryption_enabled": False}):
            with self.subTest(**options):
                fs = self.make_fs(**options)
                fs.write(self.PATH, b"old")
                self._write_killed_at_commit(fs, b"new", committed=False)
                self.assertEqual(fs.read(self.PATH), b"old")
                fs.delete(self.PATH)

    def test_the_previous_version_survives_and_the_leftovers_are_removable(self):
        fs = self.make_fs()
        fs.write(self.PATH, b"old")
        self._write_killed_at_commit(fs, b"new", committed=False)
        self._check_store(b"old")

    def test_killed_after_the_commit_of_a_replacement(self):
        fs = self.make_fs()
        fs.write(self.PATH, b"old")
        self._write_killed_at_commit(fs, b"new", committed=True)
        self._check_store(b"new")

    def test_killed_while_writing_the_content(self):
        fs = self.make_fs()
        fs.write(self.PATH, b"old")
        with self.assertRaises(Killed):
            fs.write_stream(self.PATH, MagicMock(read=MagicMock(side_effect=[b"half", Killed])))
        self._check_store(b"old")

    def test_killed_during_a_first_write(self):
        self._write_killed_at_commit(self.make_fs(), b"new", committed=False)
        self._check_store(None)

    def test_a_replacement_or_a_deletion_leaves_nothing_behind(self):
        fs = self.make_fs()
        for content in (b"one", b"two", b"three"):
            fs.write(self.PATH, content)
            self.assertEqual(len(list(self.storage_root.iterdir())), 1)
        fs.delete(self.PATH)
        self.assertEqual(list(self.storage_root.iterdir()), [])

    def test_a_failed_write_leaves_nothing_behind(self):
        fs = self.make_fs()
        fs.write(self.PATH, b"old")
        with self.assertRaisesRegex(Exception, "Failed to write"):
            fs.write_stream(self.PATH, MagicMock(read=MagicMock(side_effect=[b"half", OSError])))
        self.assertEqual(fs.read(self.PATH), b"old")
        self.assertEqual(len(list(self.storage_root.iterdir())), 1)

    def test_an_open_stream_keeps_its_version(self):
        """On Windows the file cannot be removed then: the write must succeed all the same."""
        fs = self.make_fs()
        fs.write(self.PATH, b"old")
        with fs.open_read(self.PATH) as stream:
            fs.write(self.PATH, b"new")
            self.assertEqual(stream.read(), b"old")
        self.assertEqual(fs.read(self.PATH), b"new")

    def test_failing_to_remove_the_previous_version_fails_nothing(self):
        fs = self.make_fs()
        fs.write(self.PATH, b"old")
        with patch("pathlib.Path.unlink", side_effect=PermissionError):
            fs.write(self.PATH, b"new")
        self.assertEqual(fs.read(self.PATH), b"new")
        self.assertEqual(fs.cleanup_orphaned_files(include_orphaned_data=True)["dat"], 1)


if __name__ == "__main__":
    unittest.main()
