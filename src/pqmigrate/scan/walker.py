"""Read regular files without following links or unpacking archives."""

import os
import stat
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path

if os.name == "nt":
    from pqmigrate.scan._windows import locked_directory, open_file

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
        if os.name == "nt":
            fd = open_file(Path(path))
        else:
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


def _walk_descriptors(fd: int) -> Iterator[tuple[str, bytes]]:
    """Take ownership of fd and keep each directory open during traversal."""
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
                yield path.as_posix(), data
    finally:
        for descriptor, _, _ in reversed(stack):
            os.close(descriptor)


def _walk_posix(path: Path) -> Iterator[tuple[str, bytes]]:
    parts = path.parts[bool(path.anchor) :]
    with ExitStack() as parents:
        parent = os.open(path.anchor or ".", _DIR_FLAGS)
        parents.callback(os.close, parent)
        for component in parts[:-1]:
            info = os.stat(component, dir_fd=parent, follow_symlinks=False)
            if _link(info):
                return
            parent = _open_directory(component, info, parent)
            parents.callback(os.close, parent)
        name = parts[-1] if parts else "."
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if _link(info):
            return
        if stat.S_ISDIR(info.st_mode):
            yield from _walk_descriptors(_open_directory(name, info, parent))
        elif (data := _read_file(name, info, parent)) is not None:
            yield name, data


def _walk_locked_paths(root: Path) -> Iterator[tuple[str, bytes]]:
    """Walk below an already locked Windows root, keeping ancestor handles open."""
    stack = [(ExitStack(), iter(_children(root)))]
    try:
        while stack:
            handles, entries = stack[-1]
            entry = next(entries, None)
            if entry is None:
                stack.pop()
                handles.close()
                continue
            path = Path(entry.path)
            try:
                info = entry.stat(follow_symlinks=False)
                if _link(info):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    with ExitStack() as directory:
                        directory.enter_context(locked_directory(path))
                        stack.append((directory.pop_all(), iter(_children(path))))
                    continue
            except OSError:
                continue
            if (data := _read_file(path, info)) is not None:
                yield path.relative_to(root).as_posix(), data
    finally:
        for handles, _ in reversed(stack):
            handles.close()


def _walk_windows(path: Path) -> Iterator[tuple[str, bytes]]:
    root = Path(os.path.abspath(path))
    if root.drive.startswith("\\\\"):
        raise ValueError("Network and device paths cannot be scanned")
    if any(":" in part for part in root.parts[1:]):
        raise ValueError("Alternate data streams cannot be scanned")
    with ExitStack() as parents:
        for component in reversed(root.parents):
            if _link(component.lstat()):
                return
            parents.enter_context(locked_directory(component))
        info = root.lstat()
        if _link(info):
            return
        if stat.S_ISDIR(info.st_mode):
            parents.enter_context(locked_directory(root))
            yield from _walk_locked_paths(root)
        elif (data := _read_file(root, info)) is not None:
            yield root.name, data


def walk(path: Path) -> Iterator[tuple[str, bytes]]:
    """Yield paths relative to a directory root (or just the supplied file's name)."""
    if any(part.lower() in _SKIP for part in path.parts[bool(path.anchor) :]):
        return
    if os.name == "nt":
        yield from _walk_windows(path)
    elif _DESCRIPTOR_WALK:
        yield from _walk_posix(path)
    else:
        raise OSError("This platform does not provide safe directory traversal")
