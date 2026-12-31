#!/usr/bin/env python3
"""
Regression test for F-3090: memory.py's per-program enrichment read
state["all_findings"] / state["technologies"], keys orchestrator.py never
sets (it only ever sets state["triaged_findings"], see phase_scan/phase_poc
in orchestrator.py). That made known_endpoints/lessons silently never grow
from real scan results.

Stdlib-only (unittest), matching this repo's "no pytest/test framework
installed yet" state (see CLAUDE.md: "The Python side ... has no automated
tests or lint job yet"). Run directly:

    python3 -I bug-bounty-agent/test_memory.py
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import memory  # noqa: E402


def _orchestrator_shaped_state() -> dict:
    """A state dict shaped like what orchestrator.py's phase_scan/phase_poc
    actually produce (never "all_findings"/"technologies")."""
    return {
        "discovered_hosts": ["app.example.com"],
        "live_hosts": [{"url": "https://app.example.com"}],
        "crawled_urls": ["https://app.example.com/api/v1/users"],
        "discovered_urls": ["https://app.example.com/api/v1/users?id=1"],
        "js_secrets": [],
        "js_endpoints": ["https://app.example.com/api/internal/debug"],
        "triaged_findings": [
            {
                "name": "Hidden parameters discovered: https://app.example.com/login",
                "type": "param-discovery",
                "host": "https://app.example.com/login",
                "discovered_params": ["debug", "redirect"],
                "triage_note": "Parameters not in normal page flow — test for injection",
            },
            {
                "name": "Interesting open ports: 10.0.0.5",
                "type": "nmap",
                "host": "10.0.0.5",
                "open_ports": ["8080"],
                "triage_note": "Port 8080 open — review for admin panels",
            },
        ],
    }


class HeuristicUpdateTest(unittest.TestCase):
    def test_populates_known_endpoints_from_triaged_findings(self):
        state = _orchestrator_shaped_state()
        mem = memory.DEFAULT_MEMORY.copy()
        mem["known_endpoints"] = []
        mem["tech_stack"] = []

        updated = memory._heuristic_update(mem, state)

        self.assertIn("https://app.example.com/login", updated["known_endpoints"])
        self.assertIn("10.0.0.5", updated["known_endpoints"])

    def test_no_keyerror_on_real_state_shape(self):
        state = _orchestrator_shaped_state()
        mem = memory.DEFAULT_MEMORY.copy()
        try:
            memory._heuristic_update(mem, state)
        except KeyError as exc:
            self.fail(f"_heuristic_update raised KeyError on real state shape: {exc}")

    def test_missing_keys_still_degrade_gracefully(self):
        """An empty/legacy state (no triaged_findings at all) must not crash —
        it should simply add nothing."""
        mem = memory.DEFAULT_MEMORY.copy()
        updated = memory._heuristic_update(mem, {})
        self.assertEqual(updated["known_endpoints"], [])


class ClaudeUpdateFindingsSourceTest(unittest.TestCase):
    """_claude_update must build its prompt from the real "triaged_findings"
    key, not the stale "all_findings"/"technologies" ones, and must not
    KeyError on a realistic state. The Claude call itself is mocked."""

    def test_prompt_includes_triaged_findings_and_merges_response(self):
        state = _orchestrator_shaped_state()
        mem = memory.DEFAULT_MEMORY.copy()
        mem["known_endpoints"] = []
        mem["lessons"] = []

        captured_prompt = {}

        class _FakeContent:
            def __init__(self, text):
                self.text = text

        class _FakeResponse:
            def __init__(self, text):
                self.content = [_FakeContent(text)]

        class _FakeMessages:
            def create(self, model, max_tokens, messages):
                captured_prompt["text"] = messages[0]["content"]
                return _FakeResponse(
                    '{"new_lessons": ["login endpoint rate-limited after 10 attempts"], '
                    '"new_endpoints": ["https://app.example.com/login"], '
                    '"new_avoid": [], "tech_stack_additions": [], '
                    '"custom_wordlist_additions": [], "auth_notes": [], '
                    '"rate_limit_observations": {}}'
                )

        class _FakeClient:
            def __init__(self):
                self.messages = _FakeMessages()

        updated = memory._claude_update(mem, state, {}, _FakeClient(), None)

        # The finding only reachable via state["triaged_findings"] must have
        # made it into the prompt sent to Claude.
        self.assertIn("https://app.example.com/login", captured_prompt["text"])
        self.assertNotIn("Detected technologies", captured_prompt["text"])

        self.assertIn("login endpoint rate-limited after 10 attempts", updated["lessons"])
        self.assertIn("https://app.example.com/login", updated["known_endpoints"])


class MergeListOrderTest(unittest.TestCase):
    """F-4039: _merge_list (used inside _claude_update) must preserve the
    original list order of existing items and append new items after them,
    not round-trip through a set (which reorders by hash, unrelated to
    insertion order). format_context()/_heuristic_update rely on list order
    meaning "oldest ... newest" (they slice with [-N:] to show "newest N")."""

    @staticmethod
    def _fake_client(response_json: str):
        class _FakeContent:
            def __init__(self, text):
                self.text = text

        class _FakeResponse:
            def __init__(self, text):
                self.content = [_FakeContent(text)]

        class _FakeMessages:
            def create(self, model, max_tokens, messages):
                return _FakeResponse(response_json)

        class _FakeClient:
            def __init__(self):
                self.messages = _FakeMessages()

        return _FakeClient()

    def test_existing_order_preserved_and_new_items_appended(self):
        state = _orchestrator_shaped_state()
        mem = memory.DEFAULT_MEMORY.copy()
        # Enough distinct existing items that a set round-trip reordering
        # them would essentially never land back in insertion order by luck.
        existing = [f"https://app.example.com/ep{i}" for i in range(20)]
        mem["known_endpoints"] = list(existing)

        new_endpoints = ["https://app.example.com/new1", "https://app.example.com/new2"]
        response = (
            '{"new_lessons": [], '
            f'"new_endpoints": {new_endpoints!r}, '.replace("'", '"') +
            '"new_avoid": [], "tech_stack_additions": [], '
            '"custom_wordlist_additions": [], "auth_notes": [], '
            '"rate_limit_observations": {}}'
        )

        updated = memory._claude_update(mem, state, {}, self._fake_client(response), None)

        self.assertEqual(updated["known_endpoints"], existing + new_endpoints)

    def test_duplicates_in_new_items_are_dropped(self):
        state = _orchestrator_shaped_state()
        mem = memory.DEFAULT_MEMORY.copy()
        existing = ["https://app.example.com/dup", "https://app.example.com/ep1"]
        mem["known_endpoints"] = list(existing)

        # "dup" is already known; only "brand-new" should be added.
        response = (
            '{"new_lessons": [], '
            '"new_endpoints": ["https://app.example.com/dup", "https://app.example.com/brand-new"], '
            '"new_avoid": [], "tech_stack_additions": [], '
            '"custom_wordlist_additions": [], "auth_notes": [], '
            '"rate_limit_observations": {}}'
        )

        updated = memory._claude_update(mem, state, {}, self._fake_client(response), None)

        self.assertEqual(
            updated["known_endpoints"],
            existing + ["https://app.example.com/brand-new"],
        )


if __name__ == "__main__":
    unittest.main()
