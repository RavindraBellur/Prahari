"""One-job commands (create a token, ...) must work while Prahari runs in the background."""
import contextlib
import io
import unittest
from unittest import mock

from tests._fresh import FreshDB
from netscan import apitokens, cli, service


class OneJobWhileRunning(FreshDB):
    def run_cli(self, *argv):
        out = io.StringIO()
        with mock.patch.object(service, "supported", return_value=True), \
                mock.patch.object(service, "installed", return_value=True), \
                mock.patch.object(service, "port_busy", return_value=True), \
                contextlib.redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_token_is_created_while_the_background_copy_runs(self):
        code, out = self.run_cli("--api-token-create", "noc-agent", "--api-token-scope", "read")
        self.assertEqual(code, 0)
        self.assertNotIn("already running", out)
        self.assertEqual([(t["name"], t["scope"]) for t in apitokens.listing()], [("noc-agent", "read")])

    def test_token_list_works_while_the_background_copy_runs(self):
        apitokens.create("noc-agent", "read")
        code, out = self.run_cli("--api-tokens")
        self.assertEqual(code, 0)
        self.assertIn("noc-agent", out)

    def test_starting_a_second_dashboard_is_still_refused(self):
        with mock.patch("builtins.input", side_effect=EOFError):
            code, out = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("already running", out)

    def test_every_one_job_name_is_a_real_option(self):
        parser_dests = set()
        real = cli.argparse.ArgumentParser.add_argument

        def spy(parser, *a, **k):
            action = real(parser, *a, **k)
            parser_dests.add(action.dest)
            return action
        with mock.patch.object(cli.argparse.ArgumentParser, "add_argument", spy), \
                mock.patch.object(cli.argparse.ArgumentParser, "parse_args", side_effect=SystemExit(0)):
            with self.assertRaises(SystemExit):
                cli.main([])
        self.assertEqual(set(cli.ONE_JOB) - parser_dests, set())


if __name__ == "__main__":
    unittest.main()
