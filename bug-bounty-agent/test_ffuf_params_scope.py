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
from unittest import mock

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


def _install_maxtime_aware_ffuf(bin_dir: Path, result_json: Path) -> None:
    """Write a stub `ffuf` that only writes the -o result file (with one
    discovered param) when actually invoked with -maxtime in its argv —
    proof that a partial ffuf_result.json (the only kind ffuf produces when
    -maxtime cuts a run short) is still parsed correctly."""
    fake_ffuf = bin_dir / "ffuf"
    fake_ffuf.write_text(
        "#!/bin/sh\n"
        "case \"$*\" in\n"
        f"  *-maxtime*) echo '{{\"results\": [{{\"input\": {{\"FUZZ\": \"debug\"}}}}]}}' > \"{result_json}\" ;;\n"
        "esac\n"
        "exit 0\n"
    )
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
        # ...and the configured 0.5 req/s must not be exceeded: one thread
        # with a >= 2s per-request delay, not -rate 1 (double the allowance).
        self.assertEqual(argv[argv.index("-t") + 1], "1")
        self.assertIn("-p", argv)
        self.assertGreaterEqual(float(argv[argv.index("-p") + 1]), 2.0)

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


class FfufParamsTimeBudgetTest(unittest.TestCase):
    """Regression for the adversary's F-3089 round-3 follow-up: ffuf ran
    under a hard timeout=120 subprocess kill while honoring the configured
    (often much lower than 30/s) rate_limit, so any wordlist over ~600
    entries always timed out and ffuf_params() returned [] — the same
    "always returns no params" symptom the item was filed for, plus wasted
    requests sent to the target. ffuf must instead be bounded by its own
    -maxtime (scaled to wordlist/rate, capped by scan.ffuf_max_seconds) so
    it exits cleanly and keeps partial results.

    run_tool/tool_available are mocked here (never a real subprocess call),
    so a future change that lets this time-budget math leak through to a
    real ffuf invocation inside the test suite would show up as a real,
    multi-minute wall-clock stall here first — see test_runs_well_under_a_second
    below, which is this module's own guard against exactly that."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.output_dir = Path(self._tmp.name) / "output"
        self.output_dir.mkdir()
        self.captured = {}

        def fake_run_tool(cmd, timeout=600, log=None):
            self.captured["cmd"] = [str(c) for c in cmd]
            self.captured["timeout"] = timeout
            return ""

        patcher_run_tool = mock.patch.object(orchestrator, "run_tool", side_effect=fake_run_tool)
        patcher_run_tool.start()
        self.addCleanup(patcher_run_tool.stop)
        patcher_tool_available = mock.patch.object(orchestrator, "tool_available", return_value=True)
        patcher_tool_available.start()
        self.addCleanup(patcher_tool_available.stop)

    def _maxtime(self):
        argv = self.captured["cmd"]
        return int(argv[argv.index("-maxtime") + 1])

    def test_maxtime_in_argv_and_below_subprocess_timeout(self):
        scope = {"in_scope": {"domains": ["example.com"]}, "rate_limit": {"requests_per_second": 5}}
        orchestrator.ffuf_params("https://example.com/x", None, self.output_dir, _LOG, scope)
        self.assertIn("-maxtime", self.captured["cmd"])
        self.assertLess(self._maxtime(), self.captured["timeout"])

    def test_builtin_wordlist_maxtime_well_below_cap(self):
        scope = {"in_scope": {"domains": ["example.com"]}, "rate_limit": {"requests_per_second": 5}}
        orchestrator.ffuf_params("https://example.com/x", None, self.output_dir, _LOG, scope)
        self.assertLess(self._maxtime(), orchestrator._FFUF_DEFAULT_MAX_SECONDS)

    def test_large_wordlist_hits_cap_and_warns_partial(self):
        wordlist = Path(self._tmp.name) / "big_wordlist.txt"
        wordlist.write_text("\n".join(f"param{i}" for i in range(6400)))
        scope = {"in_scope": {"domains": ["example.com"]}, "rate_limit": {"requests_per_second": 5}}
        with self.assertLogs(_LOG.name, level="WARNING") as logs:
            orchestrator.ffuf_params(
                "https://example.com/x", str(wordlist), self.output_dir, _LOG, scope
            )
        self.assertEqual(self._maxtime(), orchestrator._FFUF_DEFAULT_MAX_SECONDS)
        self.assertEqual(
            self.captured["timeout"],
            orchestrator._FFUF_DEFAULT_MAX_SECONDS + orchestrator._FFUF_EXIT_GRACE,
        )
        self.assertTrue(any("partial" in message for message in logs.output))

    def test_ffuf_max_seconds_override_is_honoured(self):
        scope = {
            "in_scope": {"domains": ["example.com"]},
            "rate_limit": {"requests_per_second": 5},
            "scan": {"ffuf_max_seconds": 30},
        }
        wordlist = Path(self._tmp.name) / "big_wordlist.txt"
        wordlist.write_text("\n".join(f"param{i}" for i in range(6400)))
        orchestrator.ffuf_params("https://example.com/x", str(wordlist), self.output_dir, _LOG, scope)
        self.assertEqual(self._maxtime(), 30)
        self.assertEqual(self.captured["timeout"], 30 + orchestrator._FFUF_EXIT_GRACE)

    def test_invalid_ffuf_max_seconds_falls_back_to_default(self):
        wordlist = Path(self._tmp.name) / "big_wordlist.txt"
        wordlist.write_text("\n".join(f"param{i}" for i in range(6400)))
        for bad_value in (0, -5, "abc"):
            with self.subTest(bad_value=bad_value):
                scope = {
                    "in_scope": {"domains": ["example.com"]},
                    "rate_limit": {"requests_per_second": 5},
                    "scan": {"ffuf_max_seconds": bad_value},
                }
                orchestrator.ffuf_params(
                    "https://example.com/x", str(wordlist), self.output_dir, _LOG, scope
                )
                self.assertEqual(self._maxtime(), orchestrator._FFUF_DEFAULT_MAX_SECONDS)


class FfufParamsHostileWordlistTest(unittest.TestCase):
    """Regression for the adversary's F-3089 round-4 follow-up: ffuf_params()
    counted the wordlist with Path(wl).read_text(), which raises
    UnicodeDecodeError on a wordlist containing a single non-UTF-8 byte (real
    public wordlists have these) and IsADirectoryError when the configured
    path is a directory. Both exceptions were uncaught and propagated out of
    phase_scan, losing every nuclei/nmap finding already collected in memory.
    Counting must be binary-safe, and a path that cannot be used as a
    wordlist must fall back to the built-in list instead of crashing."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.output_dir = Path(self._tmp.name) / "output"
        self.output_dir.mkdir()
        self.captured = {}

        def fake_run_tool(cmd, timeout=600, log=None):
            self.captured["cmd"] = [str(c) for c in cmd]
            self.captured["timeout"] = timeout
            return ""

        patcher_run_tool = mock.patch.object(orchestrator, "run_tool", side_effect=fake_run_tool)
        patcher_run_tool.start()
        self.addCleanup(patcher_run_tool.stop)
        patcher_tool_available = mock.patch.object(orchestrator, "tool_available", return_value=True)
        patcher_tool_available.start()
        self.addCleanup(patcher_tool_available.stop)

        self.scope = {"in_scope": {"domains": ["example.com"]}, "rate_limit": {"requests_per_second": 5}}

    def test_non_utf8_byte_in_wordlist_does_not_crash(self):
        wordlist = Path(self._tmp.name) / "wordlist.txt"
        wordlist.write_bytes(b"id\ndebug\ncaf\xe9\npage\n")
        result = orchestrator.ffuf_params(
            "https://example.com/x", str(wordlist), self.output_dir, _LOG, self.scope
        )
        self.assertEqual(result, [])
        # The original (hostile) wordlist was still used, not swapped for the
        # built-in list -- ffuf itself reads non-UTF-8 bytes without trouble,
        # only Python's text-mode read_text() choked on them.
        argv = self.captured["cmd"]
        self.assertEqual(argv[argv.index("-w") + 1], str(wordlist))

    def test_wordlist_path_is_directory_falls_back_to_builtin(self):
        result = orchestrator.ffuf_params(
            "https://example.com/x", str(self.output_dir), self.output_dir, _LOG, self.scope
        )
        self.assertEqual(result, [])
        argv = self.captured["cmd"]
        self.assertEqual(argv[argv.index("-w") + 1], str(self.output_dir / "builtin_params.txt"))
        self.assertTrue((self.output_dir / "builtin_params.txt").exists())


class FfufParamsPartialResultTest(unittest.TestCase):
    """A ffuf run cut short by -maxtime still exits 0 and writes whatever it
    found so far — that partial ffuf_result.json must be parsed like a
    complete one, not discarded."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.output_dir = Path(self._tmp.name) / "output"
        self.output_dir.mkdir()
        self.bin_dir = Path(self._tmp.name) / "bin"
        self.bin_dir.mkdir()
        _install_maxtime_aware_ffuf(self.bin_dir, self.output_dir / "ffuf_result.json")

        self._old_path = os.environ["PATH"]
        os.environ["PATH"] = str(self.bin_dir) + os.pathsep + self._old_path
        self.addCleanup(lambda: os.environ.update(PATH=self._old_path))

    def test_partial_output_is_parsed(self):
        scope = {"in_scope": {"domains": ["example.com"]}, "rate_limit": {"requests_per_second": 5}}
        result = orchestrator.ffuf_params("https://example.com/x", None, self.output_dir, _LOG, scope)
        self.assertEqual(result, ["debug"])


class FfufParamsSuiteWallClockTest(unittest.TestCase):
    """Regression guard for the F-3089 round-5 "script smoke test" hang
    (production regressed post-merge of PR #23/35c5443, rolled back as
    PR #25; CI run 47048083398 ran ~10 minutes before failing).

    Investigation of .github/workflows/ci.yml as it stood both at that merge
    and now found no step that imports orchestrator.py or calls
    ffuf_params()/is_in_scope() — this test file was never wired into any CI
    job (confirmed: no `unittest`/`discover`/`test_ffuf_params_scope`
    reference anywhere in .github/workflows/ or scripts/), so the hang could
    not be reproduced from the committed code path. What IS real and
    reproducible here: every scope/time-budget/hostile-wordlist test in this
    module mocks run_tool and tool_available (or stubs a trivial local ffuf
    script), so none of them ever waits on a real subprocess or network call
    — the whole suite must run in a small fraction of a second. If a future
    change makes any test above call through to a real, slow ffuf/network
    path (e.g. by dropping a mock or a stub), ffuf_params()'s own -maxtime
    math (default cap 600s + 30s grace, see _FFUF_DEFAULT_MAX_SECONDS/
    _FFUF_EXIT_GRACE) would make it block for up to ~10.5 minutes — the same
    order of magnitude as the reported hang. This test catches that
    regression in well under a second instead of ~10 minutes, and the new
    "Python unit tests" CI step (ci.yml) that now runs this file carries its
    own 3-minute step timeout as a second, independent backstop.
    """

    def test_module_has_no_real_network_or_sleep_dependent_tests(self):
        import time

        other_classes = [
            FfufParamsScopeTest,
            FfufParamsRateLimitTest,
            FfufParamsStaleResultTest,
            FfufParamsTimeBudgetTest,
            FfufParamsHostileWordlistTest,
            FfufParamsPartialResultTest,
        ]
        loader = unittest.defaultTestLoader
        suite = unittest.TestSuite(loader.loadTestsFromTestCase(cls) for cls in other_classes)

        start = time.monotonic()
        with open(os.devnull, "w") as devnull:
            runner = unittest.TextTestRunner(stream=devnull, verbosity=0)
            result = runner.run(suite)
        elapsed = time.monotonic() - start

        self.assertTrue(result.wasSuccessful(), f"suite failed: {result.errors + result.failures}")
        # Generous bound (real runs take well under 1s): catches a real ffuf/
        # network call or a sleep() slipping into any test's fast path long
        # before it could reach ffuf_params()'s own multi-minute -maxtime cap.
        self.assertLess(
            elapsed, 15,
            f"test suite took {elapsed:.1f}s — a mock/stub likely let a real "
            "subprocess or network call through",
        )


if __name__ == "__main__":
    unittest.main()
