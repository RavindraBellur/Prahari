"""Nightly backup of the database, with rotation and an integrity check.

One SQLite file holds everything worth keeping: devices, history, incidents, users,
tokens. It is small (a few MB), so a plain copy is the right backup - taken with SQLite's
own backup API so it is consistent while the console is running.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import threading
import time

from . import settings, store

BACKUP_DIR = os.path.join(os.path.dirname(store.DB_PATH), "backups")
KEEP_DAILY = 7
KEEP_WEEKLY = 4
# 1.41.2: a backup is the whole database - users, password hashes, API token hashes. With
# Settings > Database backup > encrypt it is written sealed with the vault key and marked
# with this magic. Off by default: an encrypted copy restores only where vault.key is.
# Plain copies (a file starting "SQLite format 3") always verify and restore.
MAGIC = b"PRHBAK1\n"


def _stamp(ts=None):
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(ts or time.time()))


def make(keep_daily=KEEP_DAILY, keep_weekly=KEEP_WEEKLY):
    """Copy the live database safely and rotate old copies. Returns (path, size)."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    target = os.path.join(BACKUP_DIR, f"prahari-{_stamp()}.db")
    src = sqlite3.connect(store.DB_PATH, timeout=15)
    dst = sqlite3.connect(target)
    try:
        with dst:
            src.backup(dst)          # consistent even while the console is writing
    finally:
        src.close()
        dst.close()

    # integrity check on the copy, not on the live file
    ok = True
    try:
        chk = sqlite3.connect(target)
        ok = chk.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        chk.close()
    except Exception:
        ok = False
    if not ok:
        try:
            os.remove(target)
        except OSError:
            pass
        raise RuntimeError("the backup copy failed its integrity check and was discarded")

    if (settings.get("backup") or {}).get("encrypt"):
        _seal_file(target)
    rotate(keep_daily, keep_weekly)
    return target, os.path.getsize(target)


def _seal_file(path):
    """Encrypt the finished copy in place. Falls back to a plain file and says so."""
    from . import vault
    try:
        with open(path, "rb") as fh:
            blob = fh.read()
        sealed = vault.encrypt_bytes(blob)
        if not sealed:
            store.add_event("backup", "medium",
                            "backup written unencrypted: the 'cryptography' package is missing")
            return False
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(MAGIC + sealed)
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return True
    except Exception as exc:
        store.add_event("backup", "medium", f"backup could not be encrypted: {exc}")
        return False


def _readable(path):
    """(path, temp): decrypt an encrypted backup to a temp file; plain files pass through."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(len(MAGIC))
            if head != MAGIC:
                return path, None
            sealed = fh.read()
    except OSError:
        return path, None
    from . import vault
    plain = vault.decrypt_bytes(sealed)
    if plain is None:
        return None, None
    import tempfile
    fd, tmp = tempfile.mkstemp(suffix=".db", prefix="prahari-restore-")
    with os.fdopen(fd, "wb") as fh:
        fh.write(plain)
    return tmp, tmp


def rotate(keep_daily=KEEP_DAILY, keep_weekly=KEEP_WEEKLY):
    """Keep the last N daily copies plus one per week for the last M weeks."""
    try:
        # copies made before 1.39 are named netsentinel-<stamp>.db; sort old and new by the stamp
        files = sorted((f for f in os.listdir(BACKUP_DIR)
                        if f.startswith(("prahari-", "netsentinel-")) and f.endswith(".db")),
                       key=lambda f: f.split("-", 1)[1])
    except FileNotFoundError:
        return []
    keep = set(files[-keep_daily:]) if keep_daily else set()
    weekly = {}
    for name in files:
        try:
            day = name.split("-")[1][:8]
        except IndexError:
            continue
        weekly.setdefault(day, name)
    for day in sorted(weekly)[-keep_weekly:]:
        keep.add(weekly[day])
    removed = []
    for name in files:
        if name not in keep:
            try:
                os.remove(os.path.join(BACKUP_DIR, name))
                removed.append(name)
            except OSError:
                pass
    return removed


def listing(limit=20):
    try:
        names = sorted(os.listdir(BACKUP_DIR), key=lambda f: f.split("-", 1)[-1], reverse=True)[:limit]
    except FileNotFoundError:
        return []
    out = []
    for name in names:
        path = os.path.join(BACKUP_DIR, name)
        try:
            try:
                with open(path, "rb") as fh:
                    encrypted = fh.read(len(MAGIC)) == MAGIC
            except OSError:
                encrypted = False
            out.append({"name": name, "bytes": os.path.getsize(path),
                        "when": os.path.getmtime(path), "encrypted": encrypted})
        except OSError:
            continue
    return out


def verify(path):
    """Is this file a usable Prahari database?"""
    use, temp = _readable(path)
    if use is None:
        return False, ["the backup is encrypted with a key this PC does not have"]
    try:
        return _verify_file(use)
    finally:
        if temp:
            try:
                os.remove(temp)
            except OSError:
                pass


def _verify_file(path):
    try:
        conn = sqlite3.connect(path)
        ok = conn.execute("PRAGMA integrity_check").fetchone()[0]
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        conn.close()
        return (ok == "ok"), sorted(tables)
    except Exception as exc:
        return False, [str(exc)[:80]]


def restore(path, confirm=False):
    """Put a backup back in place. The current database is kept first.

    Returns (ok, message). Nothing happens unless confirm is True - a restore overwrites
    the live database, and that is not something to do by accident.
    """
    use, temp = _readable(path)
    if use is None:
        return False, f"{path} is encrypted with a key this PC does not have"
    try:
        return _restore_from(use, confirm, shown=path)
    finally:
        if temp:
            try:
                os.remove(temp)
            except OSError:
                pass


def _restore_from(path, confirm=False, shown=None):
    if not confirm:
        return False, "refusing to overwrite the live database without --confirm"
    if not os.path.exists(path):
        return False, f"{path} does not exist"
    ok, tables = verify(path)
    if not ok:
        return False, f"that file is not a healthy database: {tables}"
    if "incidents" not in tables or "samples" not in tables:
        return False, "that file is a database, but not a Prahari one"
    stamp = _stamp()
    current = store.DB_PATH
    keep = f"{current}.pre-restore-{stamp}"
    try:
        if os.path.exists(current):
            # Copy the live database WITH its recent changes: SQLite's backup API reads through
            # the write-ahead log, so nothing committed is lost from the safety copy.
            _copy_db(current, keep)
        # Write the backup into the live file through SQLite as well; this also clears the
        # old write-ahead log, so stale pages cannot be replayed over the restored data.
        _copy_db(path, current)
        ok2, tables2 = verify(current)
        if not ok2:
            _copy_db(keep, current)
            return False, f"the restored file failed its check - rolled back to {keep}"
        return True, (f"restored {os.path.basename(path)}; the previous database was kept "
                      f"as {os.path.basename(keep)}. Restart the console to use it.")
    except Exception as exc:
        return False, f"{exc.__class__.__name__}: {exc}"


def _copy_db(src_path, dst_path):
    """Consistent copy of one SQLite database onto another (creates dst if needed)."""
    src = sqlite3.connect(src_path)
    try:
        dst = sqlite3.connect(dst_path)
        try:
            src.backup(dst)
            dst.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            dst.close()
    finally:
        src.close()


def prune_restores(keep=3):
    """Remove old pre-restore copies."""
    try:
        names = sorted(n for n in os.listdir(os.path.dirname(store.DB_PATH))
                       if ".pre-restore-" in n)
    except FileNotFoundError:
        return []
    removed = []
    for name in names[:-keep] if keep else names:
        try:
            os.remove(os.path.join(os.path.dirname(store.DB_PATH), name))
            removed.append(name)
        except OSError:
            pass
    return removed


def status():
    cfg = settings.load()
    b = cfg.get("backup") or {}
    items = listing(5)
    return {"enabled": bool(b.get("enabled", True)),
            "every_hours": int(b.get("every_hours") or 24),
            "keep_daily": int(b.get("keep_daily") or KEEP_DAILY),
            "keep_weekly": int(b.get("keep_weekly") or KEEP_WEEKLY),
            "last": items[0] if items else None,
            "count": len(listing(999))}


class BackupThread(threading.Thread):
    """Runs a backup on start-up and then every N hours."""

    def __init__(self, log=None):
        super().__init__(daemon=True, name="backup")
        self.log = log or (lambda m: None)
        self._stop = threading.Event()
        self.last_error = ""
        self.last_path = ""

    def stop(self):
        self._stop.set()

    def run(self):
        self._stop.wait(120)                      # let the console settle first
        while not self._stop.is_set():
            cfg = settings.load()
            b = cfg.get("backup") or {}
            if b.get("enabled", True):
                try:
                    path, size = make(int(b.get("keep_daily") or KEEP_DAILY),
                                      int(b.get("keep_weekly") or KEEP_WEEKLY))
                    self.last_path = path
                    self.last_error = ""
                    self.log(f"backup written: {os.path.basename(path)} ({size / 1024:.0f} KB)")
                except Exception as exc:
                    self.last_error = f"{exc.__class__.__name__}: {exc}"
                    self.log(f"backup failed: {self.last_error}")
            hours = int(b.get("every_hours") or 24)
            self._stop.wait(max(3600, hours * 3600))
