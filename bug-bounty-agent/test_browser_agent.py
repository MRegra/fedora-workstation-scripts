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

    def __init__(self, responses, validate_pairing=False):
        self._responses = list(responses)
        self.create_calls = 0
        self._validate_pairing = validate_pairing
        # Reference (not copy) to the `messages` list passed into the most
        # recent create() call. Since run_browser_session mutates that same
        # list in place with .append() after the call returns (and only
        # reassigns it to a new list object on the >20 history trim), this
        # keeps reflecting later appends — including the 'done' tool_result
        # — letting the test inspect the final state after the function
        # returns.
        self.last_messages_seen = None

        class _Messages:
            def create(_self, **kwargs):
                self.create_calls += 1
                self.last_messages_seen = kwargs.get("messages", [])
                if self._validate_pairing:
                    self._check_tool_use_pairing(self.last_messages_seen)
                if not self._responses:
                    raise AssertionError(
                        "messages.create called more times than scripted — "
                        "the session loop did not stop after 'done'"
                    )
                return self._responses.pop(0)

        self.messages = _Messages()

    def _check_tool_use_pairing(self, messages):
        """Mirrors the real Anthropic API: every tool_use in an assistant
        turn must be answered by a tool_result in the very next (user) turn.
        """
        for i, m in enumerate(messages):
            if m.get("role") != "assistant":
                continue
            content = m.get("content") or []
            ids = [
                getattr(b, "id", None) if not isinstance(b, dict) else b.get("id")
                for b in content
                if (getattr(b, "type", None) if not isinstance(b, dict) else b.get("type")) == "tool_use"
            ]
            if not ids:
                continue
            nxt = messages[i + 1] if i + 1 < len(messages) else None
            if nxt is None or nxt.get("role") != "user":
                raise RuntimeError(
                    f"400: tool_use ids {ids} at msg {i} not followed by a "
                    "user tool_result turn"
                )
            got = {
                b.get("tool_use_id")
                for b in (nxt.get("content") or [])
                if isinstance(b, dict) and b.get("type") == "tool_result"
            }
            if set(ids) - got:
                raise RuntimeError(f"400: missing tool_result for {set(ids) - got}")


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

        # The 'done' tool_use block must have gotten a tool_result appended
        # to the message history, not skipped. `client.last_messages_seen`
        # is the actual `messages` list object run_browser_session mutates
        # with .append() — it keeps reflecting those appends (including the
        # final tool_results turn built after 'done') even after the one
        # scripted create() call returns, since no history trim reassigns
        # it in this short session.
        final_messages = client.last_messages_seen
        self.assertIsNotNone(final_messages)
        last_turn = final_messages[-1]
        self.assertEqual(last_turn["role"], "user")
        result_ids = {
            block["tool_use_id"]
            for block in last_turn["content"]
            if block.get("type") == "tool_result"
        }
        self.assertIn(
            "tc_2", result_ids,
            "the 'done' tool_use block (id tc_2) must have a matching "
            "tool_result appended to the message history",
        )

    def test_long_session_history_trim_keeps_tool_use_paired(self):
        """Regression for the adversary-found 'major' finding: the history
        trim at >20 messages used to cut `messages[:2]`, stranding the
        step-0 assistant tool_use without its tool_result once the tail
        was spliced in — crashing any session longer than ~10 steps with
        the same 'missing tool_result' failure as the original 'done' bug.
        """
        for n_steps in (1, 9, 10, 11, 15, 30):
            with self.subTest(n_steps=n_steps):
                responses = []
                for i in range(n_steps - 1):
                    responses.append(SimpleNamespace(
                        content=[_tool_use_block("navigate", f"nav_{i}", {"url": "https://example.com"})],
                        stop_reason="tool_use",
                    ))
                responses.append(SimpleNamespace(
                    content=[
                        _tool_use_block("report_finding", "rf_1"),
                        _tool_use_block("done", "done_1"),
                    ],
                    stop_reason="tool_use",
                ))

                client = _FakeClient(responses, validate_pairing=True)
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

                self.assertEqual(len(findings), 1)
                self.assertEqual(client.create_calls, n_steps)


if __name__ == "__main__":
    sys.exit(unittest.main())
