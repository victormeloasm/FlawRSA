#!/usr/bin/env python3
"""CLI integration tests against the deliberately offline mock executable."""

import math
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()
if BINARY.name not in ("FlawRSA-test-cli", "FlawRSA-test-cli-sanitize"):
    raise SystemExit("Use the offline mock executable (make test-cli).")
FULL = "--full" in sys.argv
if FULL:
    sys.argv.remove("--full")

NAMES = (
    "close_primes.txt", "unbalanced_primes.txt", "shared_prime.txt",
    "weak_prng.txt", "small_private_exponent.txt", "p_minus_1.txt",
    "p_plus_1.txt", "algebraic_primes.txt",
)

KEY = r"n = ([0-9]+)\ne = ([0-9]+)\n"


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = pathlib.Path(self.temp.name)

    def run_cli(self, *args):
        return subprocess.run(
            [str(BINARY), *args], cwd=self.directory,
            capture_output=True, text=True, check=False, timeout=2400,
        )

    def read_keys(self, name, expected_count):
        content = (self.directory / name).read_text()
        self.assertIsNotNone(re.fullmatch("\n".join([KEY] * expected_count), content))
        keys = [(int(n), int(e)) for n, e in re.findall(KEY, content)]
        self.assertEqual(len(keys), expected_count)
        for n, e in keys:
            self.assertEqual(n.bit_length(), 2048)
            self.assertGreater(e, 1)
            self.assertLess(e, n)
            self.assertEqual(e % 2, 1)
        return keys

    def test_help_and_list(self):
        result = self.run_cli("--help")
        self.assertEqual(result.returncode, 0)
        for option in ("--all", "--clean", "--rand-offline", "--version"):
            self.assertIn(option, result.stdout)
        version = self.run_cli("--version")
        self.assertEqual(version.returncode, 0)
        self.assertRegex(version.stdout, r"^FlawRSA \d+\.\d+\.\d+")
        listing = self.run_cli("--list")
        self.assertEqual(listing.returncode, 0)
        self.assertEqual(len(re.findall(r"^\d+\.", listing.stdout, re.M)), 9)

    def test_invalid_options(self):
        for args in (("--flaw", "0"), ("--flaw", "10"), ("--flaw", "no"),
                     ("--flaw", "1x"), ("--flaw",), ("--unknown",)):
            result = self.run_cli(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((self.directory / "challenge.txt").exists())

    def test_single_and_shared(self):
        for category, count in ((1, 1), (3, 2)):
            result = self.run_cli("--flaw", str(category))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "Challenge saved.\n")
            self.assertEqual(result.stderr, "")
            keys = self.read_keys("challenge.txt", count)
            if count == 2:
                self.assertEqual(math.gcd(keys[0][0], keys[1][0]).bit_length(), 1024)
                self.assertNotEqual(keys[0][0], keys[1][0])

    def test_explicit_factordb_failure(self):
        old = self.directory / "challenge.txt"
        old.write_text("sentinel")
        result = self.run_cli("--flaw", "9")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FactorDB submission failed", result.stderr)
        self.assertEqual(old.read_text(), "sentinel")

    def test_clean(self):
        known = ("challenge.txt", *NAMES, "factordb.txt")
        for name in known:
            (self.directory / name).write_text("synthetic challenge placeholder")
        unrelated = self.directory / "notes.txt"
        unrelated.write_text("keep me")
        nested = self.directory / "nested"
        nested.mkdir()
        (nested / "challenge.txt").write_text("keep me too")

        result = self.run_cli("--clean")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "Removed 10 challenge file(s).\n")
        self.assertEqual(result.stderr, "")
        self.assertTrue(all(not (self.directory / name).exists() for name in known))
        self.assertEqual(unrelated.read_text(), "keep me")
        self.assertEqual((nested / "challenge.txt").read_text(), "keep me too")

        again = self.run_cli("--clean")
        self.assertEqual(again.returncode, 0)
        self.assertEqual(again.stdout, "Removed 0 challenge file(s).\n")

    def test_clean_preserves_nonregular(self):
        directory = self.directory / "challenge.txt"
        directory.mkdir()
        unrelated = self.directory / "notes.txt"
        unrelated.write_text("sentinel")
        symlink = self.directory / "close_primes.txt"
        symlink.symlink_to(unrelated)

        result = self.run_cli("--clean")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("preserved", result.stderr)
        self.assertTrue(directory.is_dir())
        self.assertTrue(symlink.is_symlink())
        self.assertEqual(unrelated.read_text(), "sentinel")

    @unittest.skipUnless(FULL, "run make test-full to exercise randomized CLI and --all")
    def test_random_aliases(self):
        for arg in ("--rand", "-rand", "--rand-offline"):
            result = self.run_cli(arg)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "Challenge saved.\n")
            self.assertEqual(result.stderr, "")
            count = (self.directory / "challenge.txt").read_text().count("n = ")
            self.assertIn(count, (1, 2))
            self.read_keys("challenge.txt", count)

    @unittest.skipUnless(FULL, "run make test-full to generate all offline variants")
    def test_all_with_mock_failure(self):
        result = self.run_cli("--all")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FactorDB", result.stderr)
        self.assertFalse((self.directory / "factordb.txt").exists())
        previous = []
        for index, name in enumerate(NAMES):
            keys = self.read_keys(name, 2 if index == 2 else 1)
            for n, _ in keys:
                for earlier in previous:
                    self.assertEqual(math.gcd(n, earlier), 1)
            previous.extend(n for n, _ in keys)


if __name__ == "__main__":
    unittest.main()
