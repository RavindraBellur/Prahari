"""Security regression tests for 1.41.2.

    python -m unittest discover -s tests -t .

Four things that used to be true and must not become true again:

  * SNMP community strings are device credentials and are not stored in clear.
  * A sensor cannot reach a public address, a cloud metadata endpoint, or a file
    outside the folders an administrator listed.
  * A backup is encrypted when the administrator turns it on (off by default, because
    an encrypted copy restores only where vault.key is), and plain backups still restore.
  * An install upgraded with sensors already in place keeps them working.
  * --no-auth never reaches a network address.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from netscan import backup, sensors, settings, store, vault

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _drop_db_connection():
    conn = getattr(store._local, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
        store._local.conn = None
    store._schema_ready = False


class _TempHome(unittest.TestCase):
    """Point every path at a temporary folder, the way a fresh install would look."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="prahari-sec-")
        self.saved = (settings.CONFIG_PATH, store.DB_PATH, vault.KEY_PATH, backup.BACKUP_DIR)
        settings.CONFIG_PATH = os.path.join(self.tmp, "config.json")
        store.DB_PATH = os.path.join(self.tmp, "prahari.db")
        vault.KEY_PATH = os.path.join(self.tmp, "vault.key")
        backup.BACKUP_DIR = os.path.join(self.tmp, "backups")
        settings.reset()
        _drop_db_connection()

    def tearDown(self):
        _drop_db_connection()
        (settings.CONFIG_PATH, store.DB_PATH, vault.KEY_PATH, backup.BACKUP_DIR) = self.saved
        settings.reset()
        shutil.rmtree(self.tmp, ignore_errors=True)


@unittest.skipUnless(vault.available(), "needs the cryptography package")
class CommunityStringTest(_TempHome):
    def test_communities_are_not_written_in_clear(self):
        settings.save({"discovery": {"snmp_communities": ["Secr3tCommunity", "public"]}})
        with open(settings.CONFIG_PATH, encoding="utf-8") as fh:
            disk = fh.read()
        self.assertNotIn("Secr3tCommunity", disk)
        self.assertIn(vault.PREFIX, disk)

    def test_communities_round_trip(self):
        settings.save({"discovery": {"snmp_communities": ["Secr3tCommunity", "public"]}})
        settings.reload()
        self.assertEqual(settings.get("discovery", "snmp_communities"),
                         ["Secr3tCommunity", "public"])

    def test_dashboard_gets_a_mask_not_the_value(self):
        settings.save({"discovery": {"snmp_communities": ["Secr3tCommunity"]}})
        view = settings.public_view()
        self.assertEqual(view["discovery"]["snmp_communities"], settings.MASK)
        self.assertTrue(view["discovery"]["snmp_communities_set"])

    def test_saving_the_mask_does_not_overwrite_the_real_value(self):
        settings.save({"discovery": {"snmp_communities": ["Secr3tCommunity"]}})
        # exactly what the dashboard sends back when the operator edits another field
        patch = {"discovery": {"snmp_communities": [settings.MASK], "interval_minutes": 5}}
        settings.save(settings.drop_masked(patch))
        self.assertEqual(settings.get("discovery", "snmp_communities"), ["Secr3tCommunity"])
        self.assertEqual(settings.get("discovery", "interval_minutes"), 5)

    def test_community_is_listed_as_protected(self):
        self.assertIn("discovery.snmp_communities", vault.status()["protected"])


class SensorScopeTest(_TempHome):
    def test_public_address_is_refused_by_default(self):
        ok, why = sensors._target_ok("8.8.8.8")
        self.assertFalse(ok)
        self.assertIn("not a private LAN address", why)

    def test_private_address_is_allowed(self):
        self.assertTrue(sensors._target_ok("192.168.1.10")[0])
        self.assertTrue(sensors._target_ok("10.0.0.5")[0])
        self.assertTrue(sensors._target_ok("127.0.0.1")[0])

    def test_cloud_metadata_is_refused_even_when_public_is_allowed(self):
        settings.save({"sensor_scope": {"allow_public": True}})
        for host in ("169.254.169.254", "metadata.google.internal", "100.100.100.200"):
            ok, why = sensors._target_ok(host)
            self.assertFalse(ok, host)
            self.assertIn("metadata", why)

    def test_allow_public_switch(self):
        self.assertFalse(sensors._target_ok("8.8.8.8")[0])
        settings.save({"sensor_scope": {"allow_public": True}})
        self.assertTrue(sensors._target_ok("8.8.8.8")[0])

    def test_checks_return_down_without_touching_the_network(self):
        down, _elapsed, why = sensors.check_tcp({"target": "8.8.8.8", "port": 443})
        self.assertEqual(down, "down")
        self.assertIn("not a private LAN address", why)
        down, _e, why = sensors.check_http({"target": "http://8.8.8.8/"})
        self.assertEqual(down, "down")

    def test_sqlite_sensor_is_confined_to_listed_folders(self):
        allowed = os.path.join(self.tmp, "dbs")
        os.makedirs(allowed, exist_ok=True)
        db = os.path.join(allowed, "billing.db")
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE invoices (id INTEGER)")
        conn.execute("INSERT INTO invoices VALUES (1)")
        conn.commit()
        conn.close()

        settings.save({"sensor_scope": {"sqlite_dirs": [allowed]}})
        self.assertTrue(sensors._sqlite_ok(db)[0])
        outside = os.path.join(self.tmp, "elsewhere.db")
        self.assertFalse(sensors._sqlite_ok(outside)[0])
        self.assertFalse(sensors._sqlite_ok("/etc/hosts")[0])

        up, _e, why = sensors.check_sqlite({"target": db, "query": "SELECT COUNT(*) FROM invoices"})
        self.assertEqual(up, "up", why)

    def test_sqlite_sensor_refuses_an_unlisted_file(self):
        settings.save({"sensor_scope": {"sqlite_dirs": []}})
        down, _e, why = sensors.check_sqlite({"target": "/etc/hosts", "query": "SELECT 1"})
        self.assertEqual(down, "down")
        self.assertIn("sqlite folders", why)


@unittest.skipUnless(vault.available(), "needs the cryptography package")
class BackupEncryptionTest(_TempHome):
    def setUp(self):
        super().setUp()
        settings.save({"backup": {"encrypt": True}})

    def _make_db(self):
        conn = sqlite3.connect(store.DB_PATH)
        conn.executescript(store.SCHEMA)
        conn.commit()
        conn.close()

    def test_backup_is_encrypted_and_still_verifies(self):
        self._make_db()
        path, size = backup.make()
        self.assertGreater(size, 0)
        with open(path, "rb") as fh:
            head = fh.read(len(backup.MAGIC))
        self.assertEqual(head, backup.MAGIC)
        with open(path, "rb") as fh:
            self.assertNotIn(b"SQLite format 3", fh.read(64))
        ok, tables = backup.verify(path)
        self.assertTrue(ok, tables)
        self.assertIn("incidents", tables)

    def test_listing_marks_a_backup_encrypted(self):
        self._make_db()
        backup.make()
        entry = backup.listing(1)[0]
        self.assertTrue(entry["encrypted"])

    def test_a_plain_legacy_backup_still_verifies(self):
        self._make_db()
        os.makedirs(backup.BACKUP_DIR, exist_ok=True)
        legacy = os.path.join(backup.BACKUP_DIR, "prahari-20250101-000000.db")
        shutil.copyfile(store.DB_PATH, legacy)
        ok, tables = backup.verify(legacy)
        self.assertTrue(ok, tables)
        self.assertIn("incidents", tables)

    def test_decrypt_round_trip(self):
        blob = b"prahari-test-blob" * 100
        sealed = vault.encrypt_bytes(blob)
        self.assertIsNotNone(sealed)
        self.assertNotIn(b"prahari-test-blob", sealed)
        self.assertEqual(vault.decrypt_bytes(sealed), blob)
        self.assertIsNone(vault.decrypt_bytes(b"garbage"))


class SensorBypassTest(_TempHome):
    def test_ipv6_wrapped_metadata_is_refused_even_with_public_allowed(self):
        settings.save({"sensor_scope": {"allow_public": True}})
        for host in ("::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1"):
            ok, why = sensors._target_ok(host)
            self.assertFalse(ok, host)
            self.assertIn("metadata", why)

    def test_redirect_to_metadata_is_refused(self):
        import http.server
        import threading

        class Bounce(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Bounce)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            state, _e, why = sensors.check_http(
                {"target": f"http://127.0.0.1:{srv.server_port}/", "timeout": 3})
        finally:
            srv.shutdown()
        self.assertEqual(state, "down")
        self.assertIn("metadata", why)

    def test_connected_peer_is_checked_not_just_the_name(self):
        class FakeSock:
            def getpeername(self):
                return ("169.254.169.254", 80)

            def close(self):
                pass

        with self.assertRaises(ConnectionRefusedError):
            sensors._peer_ok(FakeSock(), "rebinding.example")

    def test_public_peer_refused_when_public_is_off(self):
        class FakeSock:
            def getpeername(self):
                return ("8.8.8.8", 443)

            def close(self):
                pass

        settings.save({"sensor_scope": {"allow_public": False}})
        with self.assertRaises(ConnectionRefusedError):
            sensors._peer_ok(FakeSock(), "looks-local.example")

    @unittest.skipIf(sys.platform.startswith("win"), "symlinks need admin on Windows")
    def test_symlink_out_of_a_listed_folder_is_refused(self):
        allowed = os.path.join(self.tmp, "allowed")
        os.makedirs(allowed)
        outside = os.path.join(self.tmp, "secret.db")
        open(outside, "w").close()
        link = os.path.join(allowed, "link.db")
        os.symlink(outside, link)
        settings.save({"sensor_scope": {"sqlite_dirs": [allowed]}})
        self.assertFalse(sensors._sqlite_ok(link)[0])

    def test_mask_mixed_with_a_new_community_is_not_stored(self):
        patch = settings.drop_masked({"discovery": {"snmp_communities": [settings.MASK, "newcomm"]}})
        self.assertEqual(patch["discovery"]["snmp_communities"], ["newcomm"])


class BackupDefaultTest(_TempHome):
    def test_backup_is_plain_unless_encryption_is_turned_on(self):
        conn = sqlite3.connect(store.DB_PATH)
        conn.executescript(store.SCHEMA)
        conn.commit()
        conn.close()
        path, _size = backup.make()
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(15), b"SQLite format 3")
        self.assertFalse(backup.listing(1)[0]["encrypted"])


class UpgradeKeepsSensorsTest(_TempHome):
    def _write_old_config(self, cfg):
        import json
        with open(settings.CONFIG_PATH, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        settings.reload()

    def test_existing_public_sensor_keeps_working(self):
        self._write_old_config({"sensors": [{"type": "http", "target": "https://example.com"}]})
        self.assertTrue(settings.get("sensor_scope")["allow_public"])

    def test_existing_sqlite_sensor_folder_is_listed(self):
        db = os.path.join(self.tmp, "data", "billing.db")
        self._write_old_config({"sensors": [{"type": "sqlite", "target": db, "query": "SELECT 1"}]})
        scope = settings.get("sensor_scope")
        self.assertEqual(scope["sqlite_dirs"], [os.path.dirname(db)])
        self.assertFalse(scope["allow_public"])

    def test_new_install_is_locked_down(self):
        self._write_old_config({})
        self.assertEqual(settings.get("sensor_scope"), {"allow_public": False, "sqlite_dirs": []})

    def test_saved_scope_is_respected(self):
        self._write_old_config({"sensors": [{"type": "http", "target": "https://example.com"}],
                                "sensor_scope": {"allow_public": False, "sqlite_dirs": []}})
        self.assertFalse(settings.get("sensor_scope")["allow_public"])


class DashboardCommunityFieldTest(unittest.TestCase):
    def test_settings_page_copes_with_a_masked_community(self):
        # public_view() sends "********" (a string); calling .join on it broke the page.
        from netscan import webui
        src = open(webui.__file__, encoding="utf-8").read()
        self.assertNotIn("snmp_communities||[]).join", src)
        self.assertIn("Array.isArray(c)?c.join(', ')", src)


class NoAuthTest(unittest.TestCase):
    def test_no_auth_on_a_network_bind_is_refused(self):
        env = dict(os.environ, HOME=tempfile.mkdtemp(prefix="prahari-noauth-"))
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "prahari.py"), "--serve", "--lan",
             "--no-auth", "--port", "8931"],
            capture_output=True, text=True, timeout=60, cwd=ROOT, env=env)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("--no-auth is only allowed on 127.0.0.1", proc.stdout)

    def test_no_auth_on_loopback_is_still_allowed(self):
        # the flag keeps working for development; only the network bind is refused.
        # The server keeps running, so start it, read what it printed, then stop it.
        env = dict(os.environ, HOME=tempfile.mkdtemp(prefix="prahari-noauth2-"))
        proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "prahari.py"), "--serve", "--host", "127.0.0.1",
             "--no-auth", "--port", "8932", "--no-browser"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT, env=env)
        try:
            out, _ = proc.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
        self.assertNotIn("--no-auth is only allowed on 127.0.0.1", out or "")


if __name__ == "__main__":
    unittest.main()
