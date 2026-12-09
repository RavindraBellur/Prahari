"""Where Prahari keeps its data: %USERPROFILE%\\.prahari (~/.prahari on a Mac).

Copies made before 1.39 used the old name, .netsentinel. The first start of 1.39 renames that folder
(and netsentinel.db inside it) to the new names, so settings, history, certificates and the update
state all come along. If Windows will not let go of the old folder yet (the previous version is
still closing after an update), this run keeps using it and the move happens on a later start -
data is never split between the two folders.
"""
import os
import time

NAME = ".prahari"
OLD_NAME = ".netsentinel"
DB_NAME = "prahari.db"
OLD_DB_NAME = "netsentinel.db"


def _move(src, dst, tries, wait):
    for i in range(tries):
        try:
            os.rename(src, dst)
            return True
        except OSError:
            if i + 1 < tries:
                time.sleep(wait)
    return False


def _resolve(tries=8, wait=1.0):
    home = os.path.expanduser("~")
    new, old = os.path.join(home, NAME), os.path.join(home, OLD_NAME)
    if os.path.isdir(new) or not os.path.isdir(old):
        return new
    return new if _move(old, new, tries, wait) else old


def _db_path(folder):
    new, old = os.path.join(folder, DB_NAME), os.path.join(folder, OLD_DB_NAME)
    if os.path.exists(new) or not os.path.exists(old):
        return new
    if _move(old, new, 3, 1.0):
        for ext in ("-wal", "-shm", "-journal"):
            if os.path.exists(old + ext):
                _move(old + ext, new + ext, 3, 0.5)
        return new
    return old


DATA_DIR = _resolve()
DB_PATH = _db_path(DATA_DIR)


def env(name, default=None):
    """PRAHARI_<name>, or the old NETSENTINEL_<name> that existing setups and scripts may still set."""
    return os.environ.get("PRAHARI_" + name, os.environ.get("NETSENTINEL_" + name, default))
