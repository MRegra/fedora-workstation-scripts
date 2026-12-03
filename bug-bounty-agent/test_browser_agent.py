#!/usr/bin/env python3
"""
Regression test for F-3088.

browser_agent.py's `done` tool call used to only `break` the inner
per-tool-call loop. That skipped appending a tool_result for the `done`
tool_use block, and never stopped the outer per-step loop — so the next
`messages.create` call carried a tool_use with no matching tool_result,
which the Anthropic API rejects. Because run_browser_session had no
except around that call, the exception propagated out and every finding
collected in the session (including already-reported ones) was lost.

This test drives run_browser_session() with a fake Claude client whose
first (and only scripted) response is a single `done` tool_use, and a
fake BrowserExecutor so no real browser/network is needed. It asserts:
  - run_browser_session returns normally (no exception)
  - it returns the findings collected before `done`
  - messages.create is called exactly once (the session must not loop
    back for a second API call after `done`)

Run with: python3 test_browser_agent.py
"""

import asyncio
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import browser_agent


class _FakeExecutor:
    """Stands in for BrowserExecutor: no real Playwright browser."""

    def __init__(self, scope, output_dir):
        self.scope = scope
        self.output_dir = output_dir
        self.torn_down = False

    async def setup(self):
        pass

    async def teardown(self):
        self.torn_down = True

    async def execute(self, name, args):
        if name == "report_finding":
            return {"finding": {"name": "Test IDOR", "severity": "high"}}
        if name == "done":
            return {"summary": "Finished testing, nothing else found."}
        return {}


def _tool_use_block(name, tool_id, tool_input=None):
    return SimpleNamespace(
        type="tool_use", id=tool_id, name=name, input=tool_input or {}
    )


class _FakeClient:
    """Fake anthropic.Anthropic whose messages.create is scripted."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.create_calls = 0

        class _Messages:
            def create(_self, **kwargs):
                self.create_calls += 1
                if not self._responses:
                    raise AssertionError(
                        "messages.create called more times than scripted — "
                        "the session loop did not stop after 'done'"
                    )
                return self._responses.pop(0)

        self.messages = _Messages()


class RunBrowserSessionDoneTest(unittest.TestCase):
    def test_done_ends_session_without_second_api_call(self):
        # First (and only) model turn: report a finding, then signal done.
        resp = SimpleNamespace(
            content=[
                _tool_use_block("report_finding", "tc_1"),
                _tool_use_block("done", "tc_2"),
            ],
            stop_reason="tool_use",
        )
        client = _FakeClient([resp])

        scope = {"program": {"name": "Test Program"}, "in_scope": {"domains": ["example.com"]}}

        with mock.patch.object(browser_agent, "BrowserExecutor", _FakeExecutor), \
             mock.patch.object(browser_agent, "_HAS_PLAYWRIGHT", True):
            findings = asyncio.run(
                browser_agent.run_browser_session(
                    url="https://example.com",
                    mode="discovery",
                    scope=scope,
                    output_dir=Path("/tmp/F-3088-test-output"),
                    test_accounts=[],
                    client=client,
                )
            )

        # run_browser_session must return normally with the findings
        # collected before 'done', not raise.
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["name"], "Test IDOR")

        # The session must stop after the 'done' tool call — no second
        # messages.create (which would have blown up on the missing
        # tool_result for 'done' before this fix).
        self.assertEqual(client.create_calls, 1)


if __name__ == "__main__":
    sys.exit(unittest.main())
