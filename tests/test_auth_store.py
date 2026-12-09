"""Sign-in, roles and lockout for the built-in (non-Windows) user store.

The dashboard is what a duty manager leaves open on a shared PC: passwords must not be
recoverable from the database, a wrong password must cost something, and a role must not
do more than its name says.
"""
import unittest

from tests._fresh import FreshAuth, FreshDB
from netscan import auth

CLIENT, OTHER = "10.0.0.5", "10.0.0.6"


def make_user(store, username="admin", password="correct-horse", role="admin"):
    assert store.create_user(username, password, role)


class Passwords(FreshDB):
    def test_a_password_is_not_stored_in_the_clear(self):
        make_user(self.store)
        row = self.store._exec("SELECT * FROM users WHERE username=?", ("admin",), fetch=True)[0]
        self.assertNotIn("correct-horse", row["hash"] or "")
        self.assertGreaterEqual(len(row["salt"] or ""), 16, "every user needs their own salt")

    def test_same_password_different_hashes(self):
        self.store.create_user("alice", "same-password", "admin")
        self.store.create_user("bob", "same-password", "admin")
        a, b = self.store._exec("SELECT salt, hash FROM users ORDER BY username", fetch=True)
        self.assertNotEqual(a["salt"], b["salt"])
        self.assertNotEqual(a["hash"], b["hash"])

    def test_usernames_are_case_insensitive(self):
        make_user(self.store, "Admin")
        self.assertTrue(self.store.check_user("admin", "correct-horse"))
        self.assertTrue(self.store.check_user("ADMIN", "correct-horse"))

    def test_an_unknown_user_is_refused(self):
        make_user(self.store)
        self.assertIsNone(self.store.check_user("nobody", "correct-horse"))


class Login(FreshAuth):
    def setUp(self):
        super().setUp()
        make_user(self.store)

    def fail(self, client=CLIENT, times=1):
        for _ in range(times):
            self.auth.login(client, "admin", "wrong")

    def test_a_good_password_returns_a_session(self):
        token, message = self.auth.login(CLIENT, "admin", "correct-horse")
        self.assertEqual(message, "")
        record = self.auth.session(token)
        self.assertEqual((record["user"], record["role"]), ("admin", "admin"))

    def test_a_bad_password_returns_no_session(self):
        token, message = self.auth.login(CLIENT, "admin", "wrong")
        self.assertIsNone(token)
        self.assertIn("Wrong user name or password", message)

    def test_the_message_does_not_reveal_whether_the_user_exists(self):
        _, wrong_password = self.auth.login(CLIENT, "admin", "wrong")
        _, unknown_user = self.auth.login(CLIENT, "ghost", "wrong")
        self.assertEqual(wrong_password, unknown_user)

    def test_logout_ends_the_session(self):
        token, _ = self.auth.login(CLIENT, "admin", "correct-horse")
        self.auth.logout(token)
        self.assertIsNone(self.auth.session(token))

    def test_a_session_expires(self):
        token, _ = self.auth.login(CLIENT, "admin", "correct-horse", hours=1)
        self.clock["now"] += 3599
        self.assertIsNotNone(self.auth.session(token))
        self.clock["now"] += 2
        self.assertIsNone(self.auth.session(token))

    def test_a_forged_token_is_refused(self):
        for token in ("not-a-real-token", "", None):
            self.assertIsNone(self.auth.session(token))

    def test_five_wrong_passwords_lock_the_client_out(self):
        self.fail(times=self.auth.LOCK_AFTER)
        self.assertGreater(self.auth.locked(CLIENT), 0)
        token, message = self.auth.login(CLIENT, "admin", "correct-horse")
        self.assertIsNone(token, "the correct password must not work while locked out")
        self.assertIn("Too many failed attempts", message)

    def test_a_lockout_does_not_spread_to_another_client(self):
        self.fail(times=self.auth.LOCK_AFTER)
        self.assertEqual(self.auth.locked(OTHER), 0)
        self.assertTrue(self.auth.login(OTHER, "admin", "correct-horse")[0])

    def test_the_lockout_lifts_after_ten_minutes(self):
        self.fail(times=self.auth.LOCK_AFTER)
        self.clock["now"] += self.auth.LOCK_SECONDS + 1
        self.assertEqual(self.auth.locked(CLIENT), 0)
        self.assertTrue(self.auth.login(CLIENT, "admin", "correct-horse")[0])

    def test_a_successful_login_clears_earlier_failures(self):
        self.fail(times=self.auth.LOCK_AFTER - 1)
        self.assertTrue(self.auth.login(CLIENT, "admin", "correct-horse")[0])
        self.fail(times=self.auth.LOCK_AFTER - 1)
        self.assertEqual(self.auth.locked(CLIENT), 0)


class SecondFactorAndFirstAdmin(FreshAuth):
    def test_the_two_factor_token_works_once(self):
        token = self.auth.start_second_factor("admin")
        self.assertEqual(self.auth.second_factor_user(token), "admin")
        self.assertEqual(self.auth.finish_second_factor(token), "admin")
        self.assertEqual(self.auth.finish_second_factor(token), "", "the token must not be reusable")

    def test_the_two_factor_token_expires(self):
        token = self.auth.start_second_factor("admin", minutes=5)
        self.clock["now"] += 301
        self.assertEqual(self.auth.second_factor_user(token), "")

    def test_the_first_admin_gets_a_random_password(self):
        username, password = self.auth.ensure_admin()
        self.assertEqual(username, "admin")
        self.assertGreaterEqual(len(password), 12)
        self.assertTrue(self.store.check_user("admin", password))

    def test_no_second_admin_is_created(self):
        self.auth.ensure_admin()
        self.assertIsNone(self.auth.ensure_admin())
        self.assertEqual(self.store.user_count(), 1)

    def test_generated_passwords_differ_between_installs(self):
        first = self.auth.ensure_admin()[1]
        self.store._exec("DELETE FROM users")
        self.assertNotEqual(first, self.auth.ensure_admin()[1])


class Roles(unittest.TestCase):
    MATRIX = [
        ("viewer", "read", True), ("viewer", "scan", False), ("viewer", "remote", False),
        ("viewer", "settings", False),
        ("engineer", "read", True), ("engineer", "scan", True), ("engineer", "remote", True),
        ("engineer", "settings", False), ("engineer", "users", False),
        ("admin", "settings", True), ("admin", "users", True), ("admin", "alerts", True),
        ("admin", "delete_everything", False),
        (None, "read", True), (None, "settings", False),
        ("VIEWER", "read", True), ("made-up-role", "settings", False),
    ]

    def test_role_permissions(self):
        for role, action, expected in self.MATRIX:
            with self.subTest(role=role, action=action):
                self.assertIs(auth.can(role, action), expected)


if __name__ == "__main__":
    unittest.main()
