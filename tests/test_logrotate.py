import os
import tempfile
import unittest

from tracker.logrotate import rotate_log, rotate_own_log


class RotateLogTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "forwarder.log")

    def write_log(self, lines):
        with open(self.path, "wb") as handle:
            for line in lines:
                handle.write(line)

    def read_log(self):
        with open(self.path, "rb") as handle:
            return handle.read()

    def test_small_log_untouched(self):
        self.write_log([b"one\n", b"two\n"])
        self.assertFalse(rotate_log(self.path, max_bytes=1024, keep_bytes=256))
        self.assertEqual(self.read_log(), b"one\ntwo\n")

    def test_missing_log_is_not_an_error(self):
        self.assertFalse(rotate_log(self.path, max_bytes=1, keep_bytes=1))

    def test_big_log_keeps_tail_same_inode(self):
        lines = [b"line %04d padding padding\n" % i for i in range(200)]
        self.write_log(lines)
        inode_before = os.stat(self.path).st_ino

        self.assertTrue(rotate_log(self.path, max_bytes=1024, keep_bytes=256))

        data = self.read_log()
        self.assertEqual(os.stat(self.path).st_ino, inode_before)
        self.assertLessEqual(len(data), 256 + 64)
        self.assertTrue(data.startswith(b"[log rotated:"))
        self.assertTrue(data.endswith(lines[-1]))
        # Tail starts on a whole line, no partial first line.
        body = data.split(b"\n", 1)[1]
        for line in body.splitlines():
            self.assertIn(line + b"\n", lines)

    def test_append_after_rotation_lands_after_tail(self):
        # Cron's shell holds an O_APPEND descriptor opened before rotation;
        # its writes must follow the kept tail, not the old end of file.
        self.write_log([b"x" * 99 + b"\n"] * 50)
        with open(self.path, "ab") as shell_side:
            self.assertTrue(
                rotate_log(self.path, max_bytes=1024, keep_bytes=256))
            shell_side.write(b"this run\n")
        data = self.read_log()
        self.assertTrue(data.endswith(b"this run\n"))
        self.assertLess(len(data), 1024)

    def test_rotate_own_log_beside_script(self):
        script = os.path.join(self.dir.name, "purge.py")
        self.write_log([b"y" * 99 + b"\n"] * 60000)  # ~6 MB, over default cap
        self.assertTrue(rotate_own_log(script, "forwarder.log"))
        self.assertLess(os.path.getsize(self.path), 300 * 1024)


if __name__ == "__main__":
    unittest.main()
