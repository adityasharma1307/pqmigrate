"""Write a report file without following a link planted at the output path."""

import os
import stat
import tempfile
from pathlib import Path

_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT
_MOUNT_POINT = 0xA0000003  # IO_REPARSE_TAG_MOUNT_POINT (a directory junction)


class UnsafeOutput(Exception):
    """The output path is a link or not a regular file, so nothing was written."""


def _linked_directory(directory: str) -> bool:
    """Whether DIRECTORY (absolute, unresolved) or one of its parents is a symbolic link
    or junction that someone other than root could have made: a checkout can ship
    `reports -> ~/.ssh`. Root-owned links (macOS /tmp and /var) are system layout."""
    path = Path(directory)
    for component in (path, *path.parents):
        try:
            info = os.lstat(component)
        except OSError:
            continue
        linked = stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) == _MOUNT_POINT
        if linked and (os.name == "nt" or info.st_uid != 0):
            return True
    return False


def write_report(path: Path, text: str) -> None:
    """Replace PATH with TEXT (UTF-8) through a new temporary file in the same directory.

    The temporary file is created with O_EXCL, and os.replace swaps the directory entry
    itself, so a symlink created at PATH after the check is replaced, never followed. A
    directory on the way to PATH that is a link (other than a root-owned system link) is
    refused, so the report cannot be steered into another directory.
    """
    if ".." in Path(path).parts:
        # `link/..` is resolved by the kernel to the link target's parent, while the checks
        # below see the lexical path, so `..` is refused rather than interpreted.
        raise UnsafeOutput("contains a '..' component")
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
    if _linked_directory(directory):
        raise UnsafeOutput("is inside a directory reached through a symbolic link")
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
