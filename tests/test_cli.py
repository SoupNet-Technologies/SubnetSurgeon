"""Headless tests for the sntss.cli front end."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from sntss import cli


def run_cli(*argv):
    """Run main() in-process; returns (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        with mock.patch("sys.argv", ["sntss-cli", *argv]):
            try:
                code = cli.main()
            except SystemExit as exc:  # argparse --version / usage exits
                code = exc.code if isinstance(exc.code, int) else 0
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_simple_command(self):
        code, out, err = run_cli("subnet-id", "192.168.0.77", "255.255.255.0")
        self.assertEqual(code, 0)
        self.assertIn("192.168.0.0", out)
        self.assertEqual(err, "")

    def test_range_formatting(self):
        code, out, _ = run_cli("ip-range", "192.168.0.5", "24")
        self.assertEqual(code, 0)
        self.assertIn("192.168.0.0 - 192.168.0.255", out)

    def test_bool_words(self):
        _, out, _ = run_cli("in-subnet", "192.168.1.5", "192.168.1.0/24")
        self.assertIn("yes", out)
        _, out, _ = run_cli("unicast", "224.0.0.1")
        self.assertIn("no", out)

    def test_random_mask_default_and_explicit(self):
        _, out, _ = run_cli("random-mask", "24")
        self.assertIn("/24", out)
        self.assertIn("255.255.255.0", out)
        _, out, _ = run_cli("random-mask")
        self.assertIn("CIDR", out)

    def test_binary_output(self):
        _, out, _ = run_cli("ip-binary", "192.168.0.1")
        self.assertIn("binary 11000000", out)
        self.assertIn("hex    c0a80001", out)

    def test_error_exit_code_and_message(self):
        code, out, err = run_cli("subnet-id", "999.1.2.3", "24")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("error:", err)

    def test_every_command_registered(self):
        parser = cli.build_parser()
        registered = set(
            parser._subparsers._group_actions[0].choices)  # name -> parser map
        self.assertEqual(registered, set(cli.COMMANDS))

    def test_version(self):
        code, out, err = run_cli("--version")
        self.assertIn("sntss-cli", out + err)


if __name__ == "__main__":
    unittest.main()
