"""Read regular files without following links or unpacking archives."""

import os
import stat
from collections.abc import Iterator
from pathlib import Path, PureWindowsPath

MAX_FILE_BYTES = 5_000_000
_SKIP = {".git", "node_modules"}
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
_FILE_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW
_DESCRIPTOR_WALK = bool(
    _NOFOLLOW and os.open in os.supports_dir_fd and os.scandir in os.supports_fd
)


def _link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE)


def _read_file(
    path: Path | str, info: os.stat_result, directory: int | None = None
) -> bytes | None:
    if not stat.S_ISREG(info.st_mode) or _link(info) or info.st_size > MAX_FILE_BYTES:
        return None
    try:
        fd = os.open(path, _FILE_FLAGS | _NOFOLLOW, dir_fd=directory)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as stream:
            current = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(current.st_mode)
                or not os.path.samestat(info, current)
                or current.st_size > MAX_FILE_BYTES
            ):
                return None
            data = stream.read(MAX_FILE_BYTES + 1)
            return data if len(data) <= MAX_FILE_BYTES else None
    except OSError:
        return None


def _relative_name(path: Path) -> str:
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in path.as_posix())


def _children(directory: Path | int) -> list[os.DirEntry]:
    try:
        with os.scandir(directory) as entries:
            return sorted(
                (entry for entry in entries if entry.name.lower() not in _SKIP),
                key=lambda entry: entry.name,
            )
    except OSError:
        return []


def _open_directory(path: Path | str, info: os.stat_result, parent: int | None = None) -> int:
    fd = os.open(path, _DIR_FLAGS, dir_fd=parent)
    try:
        if not os.path.samestat(info, os.fstat(fd)):
            raise OSError("Directory changed while scanning")
    except OSError:
        os.close(fd)
        raise
    return fd


def _walk_descriptors(root: Path, info: os.stat_result) -> Iterator[tuple[str, bytes]]:
    try:
        fd = _open_directory(root, info)
    except OSError:
        return
    stack = [(fd, Path(), iter(_children(fd)))]
    try:
        while stack:
            parent, relative, entries = stack[-1]
            entry = next(entries, None)
            if entry is None:
                stack.pop()
                os.close(parent)
                continue
            path = relative / entry.name
            try:
                entry_info = entry.stat(follow_symlinks=False)
                if _link(entry_info):
                    continue
                if stat.S_ISDIR(entry_info.st_mode):
                    child = _open_directory(entry.name, entry_info, parent)
                    stack.append((child, path, iter(_children(child))))
                    continue
            except OSError:
                continue
            data = _read_file(entry.name, entry_info, parent)
            if data is not None:
                yield _relative_name(path), data
    finally:
        for descriptor, _, _ in reversed(stack):
            os.close(descriptor)


def _walk_paths(root: Path) -> Iterator[tuple[str, bytes]]:
    pending = [root]
    while pending:
        path = pending.pop()
        try:
            info = path.lstat()
        except OSError:
            continue
        if _link(info):
            continue
        if stat.S_ISDIR(info.st_mode):
            pending.extend(Path(entry.path) for entry in reversed(_children(path)))
        elif (data := _read_file(path, info)) is not None:
            yield _relative_name(path.relative_to(root)), data


def walk(path: Path) -> Iterator[tuple[str, bytes]]:
    """Yield paths relative to a directory root (or just the supplied file's name)."""
    if os.name == "nt" and PureWindowsPath(path).drive.startswith("\\\\"):
        raise ValueError("Network and device paths cannot be scanned")
    if path.name.lower() in _SKIP:
        return
    info = path.lstat()
    if _link(info):
        return
    if stat.S_ISDIR(info.st_mode):
        if _DESCRIPTOR_WALK:
            yield from _walk_descriptors(path, info)
        else:
            yield from _walk_paths(path)
    elif (data := _read_file(path, info)) is not None:
        yield _relative_name(Path(path.name)), data
