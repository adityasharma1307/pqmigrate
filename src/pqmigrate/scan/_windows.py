"""Open Windows directories and files without traversing reparse points."""

import ctypes
import msvcrt
import os
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path

_KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_GENERIC_READ = 0x80000000
_READ_ATTRIBUTES = 0x80
_LIST_DIRECTORY = 0x1
_SHARE_READ = 0x1
_OPEN_EXISTING = 3
_OPEN_REPARSE_POINT = 0x00200000
_BACKUP_SEMANTICS = 0x02000000
_DIRECTORY = 0x10
_REPARSE_POINT = 0x400
_FILE_ATTRIBUTE_TAG_INFO = 9


class _AttributeTag(ctypes.Structure):
    _fields_ = [("attributes", wintypes.DWORD), ("tag", wintypes.DWORD)]


_create = _KERNEL.CreateFileW
_create.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]
_create.restype = wintypes.HANDLE
_get_info = _KERNEL.GetFileInformationByHandleEx
_get_info.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
_get_info.restype = wintypes.BOOL
_close = _KERNEL.CloseHandle
_close.argtypes = [wintypes.HANDLE]
_close.restype = wintypes.BOOL


def _checked_handle(path: Path, *, directory: bool) -> int:
    # Do not share write or delete access: a checked directory stays in place
    # and cannot become a junction while its descendants are opened by path.
    handle = _create(
        str(path),
        _LIST_DIRECTORY | _READ_ATTRIBUTES if directory else _GENERIC_READ,
        _SHARE_READ,
        None,
        _OPEN_EXISTING,
        _OPEN_REPARSE_POINT | _BACKUP_SEMANTICS,
        None,
    )
    if handle == _INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = _AttributeTag()
        if not _get_info(handle, _FILE_ATTRIBUTE_TAG_INFO, ctypes.byref(info), ctypes.sizeof(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        if info.attributes & _REPARSE_POINT or bool(info.attributes & _DIRECTORY) != directory:
            raise OSError("Unexpected file type while scanning")
    except OSError:
        _close(handle)
        raise
    return handle


@contextmanager
def locked_directory(path: Path) -> Iterator[None]:
    handle = _checked_handle(path, directory=True)
    try:
        yield
    finally:
        _close(handle)


def open_file(path: Path) -> int:
    handle = _checked_handle(path, directory=False)
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        _close(handle)
        raise
