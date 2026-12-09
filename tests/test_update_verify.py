"""The update path is the one place where the product downloads code and runs it.

Two independent checks must hold: latest.json carries a valid Ed25519 signature from the
Prahari key, and every file in the zip lands where it is supposed to. Both are tested with
real throw-away keys and real zip files.
"""
import base64
import io
import json
import unittest
import zipfile

from tests import _env  # noqa: F401
from netscan import updater

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:      # pragma: no cover
    Ed25519PrivateKey = None


def keypair():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private, base64.b64encode(public).decode()


def signed(manifest, private=None, public_b64=None):
    if private is None:
        private, public_b64 = keypair()
    text = json.dumps(manifest)
    return {"manifest": text, "sig": base64.b64encode(private.sign(text.encode())).decode()}, public_b64


GOOD = {"version": "1.38.3", "tag": "v1.38.3",
        "assets": {"exe": {"file": "Prahari.exe", "sha256": "0" * 64, "size": 1234}}}


@unittest.skipIf(Ed25519PrivateKey is None, "cryptography is needed to verify updates")
class Signatures(unittest.TestCase):
    def test_a_correctly_signed_manifest_is_accepted(self):
        latest, public = signed(GOOD)
        self.assertEqual(updater.verify(latest, public_key=public)["version"], "1.38.3")

    def test_a_tampered_manifest_is_rejected(self):
        latest, public = signed(GOOD)
        poisoned = json.loads(latest["manifest"])
        poisoned["assets"]["exe"]["file"] = "evil.exe"
        latest["manifest"] = json.dumps(poisoned)
        with self.assertRaisesRegex(ValueError, "signature is not valid"):
            updater.verify(latest, public_key=public)

    def test_a_manifest_signed_by_a_different_key_is_rejected(self):
        latest, _ = signed(GOOD)
        with self.assertRaisesRegex(ValueError, "signature is not valid"):
            updater.verify(latest, public_key=keypair()[1])

    def test_a_garbage_signature_is_rejected_not_crashed(self):
        latest, public = signed(GOOD)
        for bad in ("", "not-base64!!!", base64.b64encode(b"too-short").decode()):
            with self.subTest(sig=bad):
                latest["sig"] = bad
                with self.assertRaises(ValueError):
                    updater.verify(latest, public_key=public)

    def test_a_build_without_an_update_key_refuses_to_verify(self):
        with self.assertRaisesRegex(ValueError, "no update key"):
            updater.verify(signed(GOOD)[0], public_key="__UNSET__")

    def test_a_signed_but_incomplete_manifest_is_rejected(self):
        for broken in ({"version": "1.0"}, {"assets": {}}, {"version": "", "assets": {}}, ["not", "a", "dict"]):
            with self.subTest(manifest=broken):
                latest, public = signed(broken)
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    updater.verify(latest, public_key=public)

    def test_a_truncated_latest_json_is_a_valueerror_not_a_crash(self):
        """verify() promises ValueError for anything it will not accept, so a caller that
        catches only ValueError never crashes on a half-downloaded latest.json."""
        _, public = keypair()
        for latest in ({"sig": "abc"}, {"manifest": "{}"}, {}, None, [], {"manifest": 5, "sig": "x"}):
            with self.subTest(latest=latest):
                with self.assertRaises(ValueError):
                    updater.verify(latest, public_key=public)


def make_zip(*names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name in names:
            zf.writestr(name, b"x")
    buffer.seek(0)
    return zipfile.ZipFile(buffer)


class ZipSafety(unittest.TestCase):
    def test_expected_files_are_accepted(self):
        for name in ("netscan/store.py", "netsentinel.py", "prahari.py", "README.md"):
            with self.subTest(name=name):
                self.assertEqual([n for _, n in updater.safe_members(make_zip(name))], [name])

    def test_unsafe_zip_members_are_refused(self):
        for name in ("../evil.py", "netscan/../../evil.py", "/etc/passwd", "C:evil.py",
                     "windows/system32/evil.dll", "evil.py"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "unexpected file in update"):
                    updater.safe_members(make_zip(name))

    def test_backslashes_are_normalised_before_the_check(self):
        self.assertEqual([n for _, n in updater.safe_members(make_zip("netscan\\store.py"))],
                         ["netscan/store.py"])

    def test_directory_entries_are_ignored(self):
        self.assertEqual([n for _, n in updater.safe_members(make_zip("netscan/", "netscan/store.py"))],
                         ["netscan/store.py"])


class Constants(unittest.TestCase):
    def test_the_update_source_is_https(self):
        self.assertTrue(updater.LATEST_URL.startswith("https://"))
        self.assertTrue(updater.ASSET_URL.startswith("https://"))

    def test_a_sane_download_ceiling_is_set(self):
        self.assertTrue(10 * 1024 * 1024 <= updater.MAX_SIZE <= 500 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
