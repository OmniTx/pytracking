# SPDX-License-Identifier: Apache-2.0
"""Debug-log tail: seek-from-end must match the old whole-file read."""

import builtins
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tracker.admin import _DEBUG_LOG_TAIL_BLOCK, _tail_lines


def _reference(data, max_lines):
    return data.decode("utf-8", "replace").splitlines()[-max_lines:]


class TailLinesTests(unittest.TestCase):
    def tail(self, data, max_lines=40):
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(data)
            path = handle.name
        self.addCleanup(os.unlink, path)
        return _tail_lines(path, max_lines)

    def assert_matches_reference(self, data, max_lines=40):
        self.assertEqual(self.tail(data, max_lines),
                         _reference(data, max_lines))

    def test_missing_file_raises_oserror_for_caller_to_catch(self):
        with self.assertRaises(OSError):
            _tail_lines(os.path.join(tempfile.gettempdir(),
                                     "pytracking-no-such-log-xyz"), 40)

    def test_small_and_empty_files(self):
        for data in (b"", b"\n", b"one", b"one\n", b"a\nb\nc",
                     b"a\n\n\n", b"\n\n\n"):
            self.assert_matches_reference(data)
            self.assert_matches_reference(data, 1)
            self.assert_matches_reference(data, 2)

    def test_partial_final_line_is_kept(self):
        data = b"".join(b"line %d\n" % i for i in range(100)) + b"partial"
        self.assert_matches_reference(data)
        self.assertEqual(self.tail(data)[-1], "partial")

    def test_crlf_cr_and_unicode_boundaries(self):
        self.assert_matches_reference(b"a\r\nb\r\nc\r\n" * 30)
        self.assert_matches_reference(b"a\rb\rc\r" * 30)
        self.assert_matches_reference("a\u2028b\u2028c\n".encode() * 30)
        self.assert_matches_reference(b"a\r\nb\rc\nd\r\n" * 30)

    def test_invalid_utf8_and_multibyte(self):
        self.assert_matches_reference(b"\xff\xfe bad\nok\n" * 30)
        # Multi-byte characters straddling block boundaries.
        line = ("é🚀" * 40 + "\n").encode()
        self.assert_matches_reference(line * 200)

    def test_lines_longer_than_a_block(self):
        long_line = b"x" * (_DEBUG_LOG_TAIL_BLOCK * 3) + b"\n"
        self.assert_matches_reference(long_line + b"tail\n" * 50)
        self.assert_matches_reference(b"head\n" * 50 + long_line)
        self.assert_matches_reference(long_line.rstrip(b"\n"))

    def test_many_lines_exact_counts(self):
        data = b"".join(b"line %d\n" % i for i in range(5000))
        for max_lines in (1, 39, 40, 41, 5000, 5001):
            self.assert_matches_reference(data, max_lines)

    def test_non_positive_max_lines_keeps_slice_semantics(self):
        data = b"a\nb\nc\nd\n"
        self.assert_matches_reference(data, 0)
        self.assert_matches_reference(data, -2)

    def test_read_is_bounded_for_a_large_log(self):
        data = b"".join(b"2026-12-29 line %d padding-xxxxxxxxxx\n" % i
                        for i in range(200000))
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(data)
            path = handle.name
        self.addCleanup(os.unlink, path)

        read_bytes = []
        real_open = builtins.open

        class CountingReader:
            def __init__(self, raw):
                self.raw = raw

            def read(self, size=-1):
                chunk = self.raw.read(size)
                read_bytes.append(len(chunk))
                return chunk

            def __getattr__(self, name):
                return getattr(self.raw, name)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return self.raw.__exit__(*exc)

        with patch("builtins.open",
                   lambda *a, **kw: CountingReader(real_open(*a, **kw))):
            result = _tail_lines(path, 40)
        self.assertEqual(result, _reference(data, 40))
        # One or two blocks from the end, not the whole multi-MB file.
        self.assertLessEqual(sum(read_bytes), _DEBUG_LOG_TAIL_BLOCK * 2)
        self.assertLess(sum(read_bytes), len(data) // 100)


if __name__ == "__main__":
    unittest.main()
