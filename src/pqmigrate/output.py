"""Write a report file without following a link planted at the output path."""

import os
import stat
import tempfile
from pathlib import Path

_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT


class UnsafeOutput(Exception):
    """The output path is a link or not a regular file, so nothing was written."""


def write_report(path: Path, text: str) -> None:
    """Replace PATH with TEXT (UTF-8) through a new temporary file in the same directory.

    The temporary file is created with O_EXCL, and os.replace swaps the directory entry
    itself, so a symlink created at PATH after the check is replaced, never followed.
    """
    try:
        current = os.lstat(path)
    except FileNotFoundError:
        current = None
    if current is not None:
        if (
            stat.S_ISLNK(current.st_mode)
            or getattr(current, "st_file_attributes", 0) & _REPARSE_POINT
        ):
            raise UnsafeOutput("is a symbolic link")
        if not stat.S_ISREG(current.st_mode):
            raise UnsafeOutput("is not a regular file")
        mode = stat.S_IMODE(current.st_mode)
    else:
        mask = os.umask(0)
        os.umask(mask)
        mode = 0o666 & ~mask
    directory = os.path.dirname(os.path.abspath(path))
    handle, temporary = tempfile.mkstemp(prefix=".pqmigrate-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", errors="replace") as stream:
            stream.write(text)
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
