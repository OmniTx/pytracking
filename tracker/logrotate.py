# SPDX-License-Identifier: Apache-2.0
"""Self-rotation for the cron scripts' log files.

Cron appends each run's stdout to ``forwarder.log`` / ``purge.log`` beside
the script (``>> forwarder.log 2>&1``), so nothing else ever trims them and
they grow without bound. Each cron entry point calls :func:`rotate_own_log`
at startup: once the log passes ``MAX_LOG_BYTES`` it is cut back to its last
``KEEP_LOG_BYTES``.

The rewrite is in place (same inode), never a rename: the shell already
holds an append-mode descriptor to the file, so replacing the path would
send this run's output to the unlinked old file and leave the new one empty.
With ``O_APPEND`` the shell writes at the current end of file, so after the
in-place truncate this run's lines land right after the kept tail.

Best effort only: any failure leaves the log untouched and the cron run
proceeds. A concurrent run appending mid-rotation can lose the lines it
writes in that window; runs are short and the window is milliseconds.
"""

import os

MAX_LOG_BYTES = 5 * 1024 * 1024
KEEP_LOG_BYTES = 256 * 1024

_MARKER = b"[log rotated: earlier lines trimmed]\n"


def rotate_log(path, max_bytes=MAX_LOG_BYTES, keep_bytes=KEEP_LOG_BYTES):
    """Trim ``path`` to its last ``keep_bytes`` once it exceeds ``max_bytes``.

    Returns True when the file was trimmed. Never raises.
    """
    try:
        with open(path, "r+b") as handle:
            if not _try_lock(handle):
                return False
            size = os.fstat(handle.fileno()).st_size
            if size <= max_bytes:
                return False
            keep = max(0, min(keep_bytes, size))
            handle.seek(size - keep)
            tail = handle.read(keep)
            # Drop the partial first line so the tail starts clean.
            newline = tail.find(b"\n")
            if newline != -1:
                tail = tail[newline + 1:]
            data = _MARKER + tail
            handle.seek(0)
            handle.write(data)
            handle.truncate(len(data))
            handle.flush()
            return True
    except OSError:
        return False


def rotate_own_log(script_file, log_name):
    """Rotate ``log_name`` sitting beside the cron script at ``script_file``."""
    here = os.path.dirname(os.path.abspath(script_file))
    return rotate_log(os.path.join(here, log_name))


def _try_lock(handle):
    """Take a non-blocking exclusive lock where flock exists.

    Only cooperating rotators honour it; it stops two overlapping cron runs
    rotating at once. Without flock (non-POSIX) rotation still proceeds.
    """
    try:
        import fcntl
    except ImportError:
        return True
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True
