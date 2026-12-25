"""Private local state for both SQLite stores."""

import os
import stat
from pathlib import Path


def prepare_database(path: Path) -> None:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = path.with_name(path.name + suffix)
        # closing a second descriptor could release sqlite's process locks
        try:
            info = candidate.lstat()
        except FileNotFoundError:
            if suffix:
                continue
            try:
                fd = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            except FileExistsError:
                info = candidate.lstat()
            else:
                os.close(fd)
                continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError("SQLite files must be private regular files")
        if stat.S_IMODE(info.st_mode) != 0o600:
            try:
                os.chmod(candidate, 0o600, follow_symlinks=False)
            except FileNotFoundError:
                if not suffix:
                    raise
