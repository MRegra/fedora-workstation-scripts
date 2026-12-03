#!/usr/bin/env python3
"""
Regression test for F-3089: ffuf_params() used to check is_in_scope(url, {})
against a hardcoded empty scope dict instead of the real scope, so the
in-scope/out-of-scope decision was never actually made against scope.yaml —
ffuf parameter discovery always short-circuited to [] regardless of url.

Run directly:
  python3 bug-bounty-agent/test_ffuf_params_scope.py
"""
import logging
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import orchestrator  # noqa: E402

REAL_SCOPE = {
    "in_scope": {
        "domains": ["example.com"],
    },
}

_LOG = logging.getLogger("test_ffuf_params_scope")
_LOG.addHandler(logging.NullHandler())


def _install_fake_ffuf(bin_dir: Path, result_json: Path) -> None:
    """Write a stub `ffuf` executable onto PATH that just touches the -o file."""
    fake_ffuf = bin_dir / "ffuf"
    fake_ffuf.write_text(
        "#!/bin/sh\n"
        f"echo '{{\"results\": []}}' > \"{result_json}\"\n"
        "exit 0\n"
    )
    fake_ffuf.chmod(fake_ffuf.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _install_argv_recording_ffuf(bin_dir: Path, argv_file: Path) -> None:
    """Write a stub `ffuf` that records its argv (one per line) and exits 0
    without writing the -o result file, so the test can inspect the command
    line ffuf_params() actually built."""
    fake_ffuf = bin_dir / "ffuf"
    fake_ffuf.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$@\" > \"{argv_file}\"\n"
        "exit 0\n"
    )
    fake_ffuf.chmod(fake_ffuf.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _install_failing_ffuf(bin_dir: Path) -> None:
    """Write a stub `ffuf` that fails without writing any -o result file,
    simulating a dead host / timeout / DNS error on a later URL."""
    fake_ffuf = bin_dir / "ffuf"
    fake_ffuf.write_text("#!/bin/sh\nexit 1\n")
    fake_ffuf.chmod(fake_ffuf.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


class FfufParamsScopeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.output_dir = Path(self._tmp.name) / "output"
        self.output_dir.mkdir()
        self.bin_dir = Path(self._tmp.name) / "bin"
        self.bin_dir.mkdir()
        _install_fake_ffuf(self.bin_dir, self.output_dir / "ffuf_result.json")

        self._old_path = os.environ["PATH"]
        os.environ["PATH"] = str(self.bin_dir) + os.pathsep + self._old_path
        self.addCleanup(lambda: os.environ.update(PATH=self._old_path))

    def test_rejects_url_out_of_real_scope(self):
        out_of_scope_url = "https://not-example.org/path"
        result = orchestrator.ffuf_params(
            out_of_scope_url, None, self.output_dir, _LOG, REAL_SCOPE
        )
        self.assertEqual(result, [])
        # Must have short-circuited before ever invoking ffuf.
        self.assertFalse((self.output_dir / "ffuf_result.json").exists())

    def test_accepts_url_in_real_scope(self):
        in_scope_url = "https://example.com/path"
        orchestrator.ffuf_params(in_scope_url, None, self.output_dir, _LOG, REAL_SCOPE)
        # Reached past the scope check: built-in wordlist written and ffuf invoked.
        self.assertTrue((self.output_dir / "builtin_params.txt").exists())
        self.assertTrue((self.output_dir / "ffuf_result.json").exists())

    def test_no_empty_dict_passed_to_is_in_scope(self):
        # Direct proof of the bug: an empty scope dict always rejects, while
        # the real scope accepts the same in-scope URL.
        in_scope_url = "https://example.com/path"
        self.assertFalse(orchestrator.is_in_scope(in_scope_url, {}))
        self.assertTrue(orchestrator.is_in_scope(in_scope_url, REAL_SCOPE))


class FfufParamsRateLimitTest(unittest.TestCase):
    """Regression for the adversary's F-3089 follow-up: enabling ffuf_params()
    must honor scope['rate_limit']['requests_per_second'] instead of a
    hardcoded -rate 30 / -t 10 that ignores the program's configured limit."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.output_dir = Path(self._tmp.name) / "output"
        self.output_dir.mkdir()
        self.bin_dir = Path(self._tmp.name) / "bin"
        self.bin_dir.mkdir()
        self.argv_file = Path(self._tmp.name) / "argv.txt"
        _install_argv_recording_ffuf(self.bin_dir, self.argv_file)

        self._old_path = os.environ["PATH"]
        os.environ["PATH"] = str(self.bin_dir) + os.pathsep + self._old_path
        self.addCleanup(lambda: os.environ.update(PATH=self._old_path))

    def test_rate_follows_configured_rate_limit(self):
        scope = {
            "in_scope": {"domains": ["example.com"]},
            "rate_limit": {"requests_per_second": 5},
        }
        orchestrator.ffuf_params("https://example.com/x", None, self.output_dir, _LOG, scope)
        argv = self.argv_file.read_text().splitlines()
        self.assertIn("-rate", argv)
        rate = int(argv[argv.index("-rate") + 1])
        self.assertLessEqual(rate, 5)
        threads = int(argv[argv.index("-t") + 1])
        self.assertLessEqual(threads, 5)

    def test_rate_defaults_to_five_without_rate_limit_config(self):
        scope = {"in_scope": {"domains": ["example.com"]}}
        orchestrator.ffuf_params("https://example.com/x", None, self.output_dir, _LOG, scope)
        argv = self.argv_file.read_text().splitlines()
        rate = int(argv[argv.index("-rate") + 1])
        self.assertLessEqual(rate, 5)

    def test_fractional_rate_is_coerced_to_a_valid_integer(self):
        # ffuf's -rate/-t flags only accept integers; a fractional
        # requests_per_second must not be passed through as-is (ffuf would
        # exit on a parse error and param discovery would silently no-op).
        scope = {
            "in_scope": {"domains": ["example.com"]},
            "rate_limit": {"requests_per_second": 0.5},
        }
        orchestrator.ffuf_params("https://example.com/x", None, self.output_dir, _LOG, scope)
        argv = self.argv_file.read_text().splitlines()
        rate = argv[argv.index("-rate") + 1]
        self.assertEqual(int(rate), float(rate))  # no decimal point, parses as int
        self.assertGreaterEqual(int(rate), 1)

    def test_invokes_ffuf_with_auto_calibration(self):
        # Without -ac, a page that ignores unknown query parameters returns
        # the same response for every wordlist entry, so ffuf (and thus
        # ffuf_params) would report every entry as a "discovered" hidden
        # parameter. -ac filters those out via ffuf's baseline calibration.
        scope = {"in_scope": {"domains": ["example.com"]}}
        orchestrator.ffuf_params("https://example.com/x", None, self.output_dir, _LOG, scope)
        argv = self.argv_file.read_text().splitlines()
        self.assertIn("-ac", argv)


class FfufParamsStaleResultTest(unittest.TestCase):
    """Regression for the adversary's F-3089 follow-up: a stale
    ffuf_result.json from a previous URL must not be reported as the next
    URL's discovered parameters when ffuf fails on that next URL."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.output_dir = Path(self._tmp.name) / "output"
        self.output_dir.mkdir()
        self.bin_dir = Path(self._tmp.name) / "bin"
        self.bin_dir.mkdir()
        self._old_path = os.environ["PATH"]
        os.environ["PATH"] = str(self.bin_dir) + os.pathsep + self._old_path
        self.addCleanup(lambda: os.environ.update(PATH=self._old_path))

    def test_failed_run_does_not_reuse_previous_urls_results(self):
        wildcard_scope = {"in_scope": {"domains": ["*.example.com"]}}
        result_json = self.output_dir / "ffuf_result.json"
        _install_fake_ffuf(self.bin_dir, result_json)
        found_a = orchestrator.ffuf_params(
            "https://a.example.com/", None, self.output_dir, _LOG, wildcard_scope
        )
        self.assertFalse(found_a)  # fake_ffuf's own run wrote "results": []
        # Simulate URL A genuinely having a discovered param on disk.
        result_json.write_text('{"results": [{"input": {"FUZZ": "debug"}}]}')

        # Now URL B's ffuf invocation fails outright (host down / timeout)
        # and writes nothing — ffuf_params() must not report URL A's stale
        # "debug" param for URL B.
        _install_failing_ffuf(self.bin_dir)
        found_b = orchestrator.ffuf_params(
            "https://b.example.com/", None, self.output_dir, _LOG, wildcard_scope
        )
        self.assertEqual(found_b, [])
        self.assertFalse(result_json.exists())


if __name__ == "__main__":
    unittest.main()
