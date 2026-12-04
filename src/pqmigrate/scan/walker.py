"""Read regular files without following links or unpacking archives."""

import os
import stat
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

if os.name == "nt":
    from pqmigrate.scan._windows import locked_directory, open_file

MAX_FILE_BYTES = 5_000_000
# Matched exactly: a "Node_Modules" or ".GIT" directory is not what tools create, so it is
# scanned rather than silently ignored.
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


@dataclass(frozen=True)
class _WalkPolicy:
    exclude: tuple[tuple[str, ...], ...]
    on_skip: Callable[[str], None] | None
    on_skip_path: Callable[[str, str], None] | None = None
    # The entry being visited; every entry passes through rejects() before any skip.
    current: list[str] = field(default_factory=lambda: ["."])

    def skip(self, reason: str) -> None:
        if self.on_skip is not None:
            self.on_skip(reason)
        if self.on_skip_path is not None:
            self.on_skip_path(self.current[0], reason)

    def rejects(self, path: str, name: str, *, root: bool = False) -> bool:
        self.current[0] = path
        # The ignore list applies below the root only: a root the user named is scanned.
        if name in _SKIP and not root:
            self.skip("ignored_path")
            return True
        if self.exclude:
            parts = path.split("/")
            if any(_glob_matches(parts, pattern) for pattern in self.exclude):
                self.skip("excluded")
                return True
        return False

    def children(self, directory: Path | int) -> list[os.DirEntry]:
        try:
            return _children(directory)
        except OSError:
            self.skip("unreadable")
            return []


def _glob_matches(path: list[str], pattern: tuple[str, ...]) -> bool:
    positions = {0}
    for glob in pattern:
        if not positions:
            return False
        if glob == "**":
            positions = set(range(min(positions), len(path) + 1))
        else:
            positions = {i + 1 for i in positions if i < len(path) and fnmatchcase(path[i], glob)}
    return len(path) in positions


def _read_file(
    path: Path | str, info: os.stat_result, policy: _WalkPolicy, directory: int | None = None
) -> bytes | None:
    if not stat.S_ISREG(info.st_mode):
        policy.skip("not_regular")
        return None
    if info.st_size > MAX_FILE_BYTES:
        policy.skip("oversized")
        return None
    try:
        if os.name == "nt":
            fd = open_file(Path(path))
        else:
            fd = os.open(path, _FILE_FLAGS | _NOFOLLOW, dir_fd=directory)
    except OSError:
        policy.skip("unreadable")
        return None
    try:
        with os.fdopen(fd, "rb") as stream:
            current = os.fstat(stream.fileno())
            if not stat.S_ISREG(current.st_mode) or not os.path.samestat(info, current):
                policy.skip("changed")
                return None
            if current.st_size > MAX_FILE_BYTES:
                policy.skip("oversized")
                return None
            data = stream.read(current.st_size + 1)
            if len(data) > current.st_size:
                data += stream.read(MAX_FILE_BYTES + 1 - len(data))
            if len(data) > MAX_FILE_BYTES:
                policy.skip("oversized")
                return None
            return data
    except OSError:
        policy.skip("unreadable")
        return None


def _children(directory: Path | int) -> list[os.DirEntry]:
    with os.scandir(directory) as entries:
        return sorted(entries, key=lambda entry: entry.name)


def _open_directory(path: Path | str, info: os.stat_result, parent: int | None = None) -> int:
    fd = os.open(path, _DIR_FLAGS, dir_fd=parent)
    try:
        if not os.path.samestat(info, os.fstat(fd)):
            raise OSError("Directory changed while scanning")
    except OSError:
        os.close(fd)
        raise
    return fd


def _walk_descriptors(fd: int, policy: _WalkPolicy) -> Iterator[tuple[str, bytes]]:
    """Take ownership of fd and keep each directory open during traversal."""
    stack = [(fd, "", iter(policy.children(fd)))]
    try:
        while stack:
            parent, relative, entries = stack[-1]
            entry = next(entries, None)
            if entry is None:
                stack.pop()
                os.close(parent)
                continue
            path = f"{relative}/{entry.name}" if relative else entry.name
            if policy.rejects(path, entry.name):
                continue
            try:
                entry_info = entry.stat(follow_symlinks=False)
                if _link(entry_info):
                    policy.skip("symlink")
                    continue
                if stat.S_ISDIR(entry_info.st_mode):
                    child = _open_directory(entry.name, entry_info, parent)
                    stack.append((child, path, iter(policy.children(child))))
                    continue
            except OSError:
                policy.skip("unreadable")
                continue
            data = _read_file(entry.name, entry_info, policy, parent)
            if data is not None:
                yield path, data
    finally:
        for descriptor, _, _ in reversed(stack):
            os.close(descriptor)


def _walk_posix(path: Path, policy: _WalkPolicy) -> Iterator[tuple[str, bytes]]:
    parts = path.parts[bool(path.anchor) :]
    with ExitStack() as parents:
        parent = os.open(path.anchor or ".", _DIR_FLAGS)
        parents.callback(os.close, parent)
        for component in parts[:-1]:
            info = os.stat(component, dir_fd=parent, follow_symlinks=False)
            if _link(info):
                policy.skip("symlink")
                return
            parent = _open_directory(component, info, parent)
            parents.callback(os.close, parent)
        name = parts[-1] if parts else "."
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if _link(info):
            policy.skip("symlink")
            return
        if stat.S_ISDIR(info.st_mode):
            yield from _walk_descriptors(_open_directory(name, info, parent), policy)
        elif (
            not policy.rejects(name, name, root=True)
            and (data := _read_file(name, info, policy, parent)) is not None
        ):
            yield name, data


def _walk_locked_paths(root: Path, policy: _WalkPolicy) -> Iterator[tuple[str, bytes]]:
    """Walk below an already locked Windows root, keeping ancestor handles open."""
    stack = [(ExitStack(), iter(policy.children(root)))]
    try:
        while stack:
            handles, entries = stack[-1]
            entry = next(entries, None)
            if entry is None:
                stack.pop()
                handles.close()
                continue
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            if policy.rejects(relative, entry.name):
                continue
            try:
                info = path.lstat()
                if _link(info):
                    policy.skip("symlink")
                    continue
                if stat.S_ISDIR(info.st_mode):
                    with ExitStack() as directory:
                        directory.enter_context(locked_directory(path))
                        stack.append((directory.pop_all(), iter(policy.children(path))))
                    continue
            except OSError:
                policy.skip("unreadable")
                continue
            if (data := _read_file(path, info, policy)) is not None:
                yield relative, data
    finally:
        for handles, _ in reversed(stack):
            handles.close()


def _walk_windows(path: Path, policy: _WalkPolicy) -> Iterator[tuple[str, bytes]]:
    root = Path(os.path.abspath(path))
    if root.drive.startswith("\\\\"):
        raise ValueError("Network and device paths cannot be scanned")
    if any(":" in part for part in root.parts[1:]):
        raise ValueError("Alternate data streams cannot be scanned")
    with ExitStack() as parents:
        for component in reversed(root.parents):
            if _link(component.lstat()):
                policy.skip("symlink")
                return
            parents.enter_context(locked_directory(component))
        info = root.lstat()
        if _link(info):
            policy.skip("symlink")
            return
        if stat.S_ISDIR(info.st_mode):
            parents.enter_context(locked_directory(root))
            yield from _walk_locked_paths(root, policy)
        elif (
            not policy.rejects(root.name, root.name, root=True)
            and (data := _read_file(root, info, policy)) is not None
        ):
            yield root.name, data


def walk(
    path: Path,
    *,
    exclude: tuple[str, ...] = (),
    on_skip: Callable[[str], None] | None = None,
    on_skip_path: Callable[[str, str], None] | None = None,
) -> Iterator[tuple[str, bytes]]:
    """Yield paths relative to a directory root (or just the supplied file's name).

    on_skip receives each skip reason; on_skip_path also receives the relative path
    ("." for the root itself).
    """
    patterns = tuple(tuple(glob.removeprefix("./").rstrip("/").split("/")) for glob in exclude)
    policy = _WalkPolicy(patterns, on_skip, on_skip_path)
    if os.name == "nt":
        yield from _walk_windows(path, policy)
    elif _DESCRIPTOR_WALK:
        yield from _walk_posix(path, policy)
    else:
        raise OSError("This platform does not provide safe directory traversal")
