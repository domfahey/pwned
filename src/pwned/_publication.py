from __future__ import annotations

import errno
import os
import sys
from pathlib import Path


def try_exclusive_rename(source: Path, destination: Path) -> bool:
    """Return False only when the platform or filesystem lacks exclusive rename."""
    if sys.platform == "win32":
        os.rename(source, destination)
        return True

    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    result: int
    if sys.platform == "darwin" and (renamex := getattr(libc, "renamex_np", None)) is not None:
        renamex.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        result = renamex(os.fsencode(source), os.fsencode(destination), 4)  # RENAME_EXCL
    elif sys.platform == "linux" and (renameat := getattr(libc, "renameat2", None)) is not None:
        renameat.argtypes = (
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        )
        # AT_FDCWD with absolute paths, using RENAME_NOREPLACE.
        result = renameat(-100, os.fsencode(source), -100, os.fsencode(destination), 1)
    else:
        return False
    if result:
        error = ctypes.get_errno()
        if error in {errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS}:
            # The filesystem (NFS, FUSE, older ZFS) rejects the flag.
            return False
        raise OSError(error, os.strerror(error), destination)
    return True
