"""Every installed copy since 1.18 must be able to take the next release, and 1.39's rename must not lose data."""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from tests import _env
from netscan import updater

# APP_TOP of the oldest updater in the field (1.18.0): an update zip may only contain these names.
LEGACY_APP_TOP = {"netscan", "netsentinel.py", "requirements.txt", "README.md", "EULA.txt", "sbom.json"}


def workflow():
    with open(os.path.join(_env.ROOT, ".github", "workflows", "build-windows-exe.yml"), encoding="utf-8") as fh:
        return fh.read()


class ReleaseCompatibility(unittest.TestCase):
    def test_app_zip_only_contains_names_old_copies_accept(self):
        top = re.search(r"top=\[([^\]]+)\]", workflow()).group(1)
        names = {x.strip().strip("'\"") for x in top.split(",")}
        self.assertTrue(names <= LEGACY_APP_TOP, names - LEGACY_APP_TOP)
        self.assertIn("netsentinel.py", names)          # old copies restart through this name

    def test_old_name_launcher_starts_prahari(self):
        r = subprocess.run([sys.executable, os.path.join(_env.ROOT, "netsentinel.py"), "--help"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--foreground", r.stdout)

    def test_current_updater_still_accepts_legacy_names(self):
        self.assertTrue(LEGACY_APP_TOP <= updater.APP_TOP)
        self.assertIn("prahari.py", updater.APP_TOP)

    def test_updates_come_from_the_renamed_repository(self):
        self.assertEqual(updater.REPO, "RavindraBellur/Prahari")
        self.assertIn("RavindraBellur/Prahari/releases", updater.LATEST_URL)

    def test_release_asset_names_match_what_is_built_and_signed(self):
        wf = workflow()
        with open(os.path.join(_env.ROOT, "tools", "sign_release.py"), encoding="utf-8") as fh:
            signer = fh.read()
        for asset in re.findall(r'"(\w[\w.-]*\.(?:exe|zip))"', signer.split("ASSETS", 1)[1].split("\n", 1)[0]):
            self.assertIn(f"dist/{asset}", wf.replace("\\\\", "/"))

    def test_data_folder_is_prahari(self):
        from netscan import settings, store
        self.assertTrue(settings.CONFIG_DIR.endswith(".prahari"))
        self.assertTrue(store.DB_PATH.endswith(os.path.join(".prahari", "prahari.db")))


class MoveFromOldName(unittest.TestCase):
    """A copy from before 1.39 has ~/.netsentinel; the first start of 1.39 must carry everything over."""

    def run_prahari(self, home, *args):
        env = dict(os.environ, HOME=home, USERPROFILE=home)
        return subprocess.run([sys.executable, os.path.join(_env.ROOT, "prahari.py")] + list(args),
                              capture_output=True, text=True, timeout=120, env=env)

    def test_old_folder_and_database_are_moved(self):
        home = tempfile.mkdtemp(prefix="prahari-move-")
        old = os.path.join(home, ".netsentinel")
        os.makedirs(os.path.join(old, "update"))
        with open(os.path.join(old, "config.json"), "w", encoding="utf-8") as fh:
            fh.write('{"site_name": "Old Hotel"}')
        with open(os.path.join(old, "update", "bad.json"), "w", encoding="utf-8") as fh:
            fh.write("{}")
        db = sqlite3.connect(os.path.join(old, "netsentinel.db"))
        db.execute("CREATE TABLE keepme (x TEXT)")
        db.execute("INSERT INTO keepme VALUES ('history')")
        db.commit()
        db.close()
        r = self.run_prahari(home, "--set-password", "Move-pass-123")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        new = os.path.join(home, ".prahari")
        self.assertFalse(os.path.exists(old), "old folder moved, not copied")
        self.assertTrue(os.path.isfile(os.path.join(new, "update", "bad.json")))
        with open(os.path.join(new, "config.json"), encoding="utf-8") as fh:
            self.assertIn("Old Hotel", fh.read())
        self.assertFalse(os.path.exists(os.path.join(new, "netsentinel.db")))
        db = sqlite3.connect(os.path.join(new, "prahari.db"))
        self.assertEqual(db.execute("SELECT x FROM keepme").fetchone()[0], "history")
        db.close()
        shutil.rmtree(home, ignore_errors=True)

    def test_existing_new_folder_wins(self):
        home = tempfile.mkdtemp(prefix="prahari-move-")
        os.makedirs(os.path.join(home, ".netsentinel"))
        os.makedirs(os.path.join(home, ".prahari"))
        r = self.run_prahari(home, "--set-password", "Move-pass-123")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(os.path.isdir(os.path.join(home, ".netsentinel")), "left alone once .prahari exists")
        self.assertTrue(os.path.isfile(os.path.join(home, ".prahari", "prahari.db")))
        shutil.rmtree(home, ignore_errors=True)


class Backups(unittest.TestCase):
    def test_old_and_new_backup_names_rotate_together(self):
        from netscan import backup
        d = tempfile.mkdtemp(prefix="prahari-bk-")
        saved = backup.BACKUP_DIR
        backup.BACKUP_DIR = d
        try:
            for name in ("netsentinel-20261101-0300.db", "netsentinel-20261120-0300.db",
                         "prahari-20261203-0300.db"):
                open(os.path.join(d, name), "w").close()
            backup.rotate(keep_daily=2, keep_weekly=1)
            self.assertEqual(sorted(os.listdir(d)), ["netsentinel-20261120-0300.db", "prahari-20261203-0300.db"])
            self.assertEqual(backup.listing()[0]["name"], "prahari-20261203-0300.db")
        finally:
            backup.BACKUP_DIR = saved


if __name__ == "__main__":
    unittest.main()
