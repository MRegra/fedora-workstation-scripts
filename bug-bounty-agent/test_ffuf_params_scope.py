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


if __name__ == "__main__":
    unittest.main()
