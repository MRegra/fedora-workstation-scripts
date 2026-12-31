#!/usr/bin/env python3
"""
Regression test for F-4038.

BrowserExecutor.execute() only scope-checked the `navigate` tool (it takes
an explicit `url` argument and refuses out-of-scope URLs before calling
page.goto()). Every other tool that can also move the page's current
URL — `click` (a real <a href> click triggers a browser navigation),
`fill` (some pages auto-navigate on input), `submit_form` (submits to the
form's `action`) and `evaluate_js` (arbitrary JS can set
`window.location`) — had no such check at all. Nothing but the system
prompt's text instruction stopped the agent from leaving the authorized
bug-bounty scope through those tools.

This test drives BrowserExecutor.execute() directly against a fake
Playwright Page (no real browser needed) that simulates each tool
navigating off-scope, and asserts:
  - click/fill/submit_form/evaluate_js landing the page out of scope is
    caught: the tool call returns an {"error": ...} naming the
    out-of-scope host, and the page is reverted to the last in-scope URL
  - navigate's existing scope check is preserved
  - actions that stay in scope are unaffected (no error, no revert)

Run with: python3 test_browser_agent_scope.py
"""

import asyncio
import sys
import unittest
from pathlib import Path

import browser_agent
import playwright_mcp_server


class _FakeKeyboard:
    def __init__(self, page):
        self._page = page

    async def press(self, key):
        if key == "Enter" and self._page.submit_target:
            self._page._navigate(self._page.submit_target)


class FakePage:
    """Stands in for playwright's Page: no real browser/network."""

    def __init__(self, start_url: str):
        self.url = start_url
        self._history = [start_url]
        self.click_targets: dict[str, str] = {}
        self.fill_targets: dict[str, str] = {}
        self.js_targets: dict[str, str] = {}
        self.submit_target: str | None = None
        self.keyboard = _FakeKeyboard(self)

    def _navigate(self, url: str) -> None:
        self.url = url
        self._history.append(url)

    async def click(self, selector: str, timeout: int = 5000):
        if selector in self.click_targets:
            self._navigate(self.click_targets[selector])

    def get_by_text(self, text: str):
        raise AssertionError(f"unexpected get_by_text fallback for {text!r}")

    async def fill(self, selector: str, value: str, timeout: int = 5000):
        if selector in self.fill_targets:
            self._navigate(self.fill_targets[selector])

    async def evaluate(self, code: str):
        if code in self.js_targets:
            self._navigate(self.js_targets[code])
        return None

    async def go_back(self, wait_until: str = "domcontentloaded", timeout: int = 5000):
        if len(self._history) > 1:
            self._history.pop()
            self.url = self._history[-1]

    async def wait_for_timeout(self, ms: int):
        pass

    async def title(self):
        return "fake"

    async def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 15000):
        self._navigate(url)


def _make_executor() -> tuple[browser_agent.BrowserExecutor, FakePage]:
    scope = {"in_scope": {"domains": ["example.com"]}}
    executor = browser_agent.BrowserExecutor(scope, Path("/tmp/F-4038-test-output"))
    page = FakePage("https://example.com/start")
    executor.pages["default"] = page
    executor.current_session = "default"
    return executor, page


class ScopeEnforcedAfterActionTest(unittest.TestCase):
    def test_click_out_of_scope_is_blocked_and_reverted(self):
        executor, page = _make_executor()
        page.click_targets["a#evil"] = "https://evil.example.org/steal"

        result = asyncio.run(executor.execute("click", {"selector": "a#evil"}))

        self.assertIn("error", result)
        self.assertIn("evil.example.org", result["error"])
        self.assertEqual(page.url, "https://example.com/start")

    def test_fill_out_of_scope_is_blocked_and_reverted(self):
        executor, page = _make_executor()
        page.fill_targets["#search"] = "https://evil.example.org/track"

        result = asyncio.run(executor.execute("fill", {"selector": "#search", "value": "x"}))

        self.assertIn("error", result)
        self.assertIn("evil.example.org", result["error"])
        self.assertEqual(page.url, "https://example.com/start")

    def test_submit_form_out_of_scope_is_blocked_and_reverted(self):
        executor, page = _make_executor()
        page.submit_target = "https://evil.example.org/submit"

        result = asyncio.run(executor.execute("submit_form", {}))

        self.assertIn("error", result)
        self.assertIn("evil.example.org", result["error"])
        self.assertEqual(page.url, "https://example.com/start")

    def test_evaluate_js_out_of_scope_is_blocked_and_reverted(self):
        executor, page = _make_executor()
        page.js_targets["window.location = 'https://evil.example.org/'"] = "https://evil.example.org/"

        result = asyncio.run(executor.execute(
            "evaluate_js", {"code": "window.location = 'https://evil.example.org/'"}
        ))

        self.assertIn("error", result)
        self.assertIn("evil.example.org", result["error"])
        self.assertEqual(page.url, "https://example.com/start")

    def test_navigate_out_of_scope_is_still_rejected(self):
        """navigate's existing explicit scope check must still work."""
        executor, page = _make_executor()

        result = asyncio.run(executor.execute("navigate", {"url": "https://evil.example.org/"}))

        self.assertIn("error", result)
        self.assertIn("evil.example.org", result["error"])
        self.assertEqual(page.url, "https://example.com/start")

    def test_in_scope_actions_are_unaffected(self):
        """No behavior change for actions that stay in scope."""
        executor, page = _make_executor()
        page.click_targets["a#ok"] = "https://example.com/next"

        result = asyncio.run(executor.execute("click", {"selector": "a#ok"}))

        self.assertNotIn("error", result)
        self.assertEqual(result["url"], "https://example.com/next")
        self.assertEqual(page.url, "https://example.com/next")

        fill_result = asyncio.run(executor.execute("fill", {"selector": "#q", "value": "hello"}))
        self.assertNotIn("error", fill_result)
        self.assertEqual(fill_result, {"filled": "#q", "value": "hello"})

        js_result = asyncio.run(executor.execute("evaluate_js", {"code": "1 + 1"}))
        self.assertNotIn("error", js_result)


class ChromiumLaunchArgsWebRtcTest(unittest.TestCase):
    """F-4038 round 5: host-resolver-rules alone does not stop WebRTC ICE
    (STUN/TURN) from sending UDP straight to a literal out-of-scope IP —
    `_chromium_launch_args` must also carry the WebRTC IP-handling policy
    flag, alongside the resolver rules."""

    def test_browser_agent_chromium_launch_args_has_webrtc_and_resolver_rules(self):
        scope = {"in_scope": {"domains": ["example.com"]}}
        args = browser_agent._chromium_launch_args(scope)

        self.assertTrue(
            any(a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" for a in args),
            f"missing WebRTC UDP policy flag: {args}",
        )
        self.assertTrue(
            any(a.startswith("--host-resolver-rules=") for a in args),
            f"missing host-resolver-rules flag: {args}",
        )

    def test_playwright_mcp_server_launch_args_with_allowed_domains(self):
        original = playwright_mcp_server.ALLOWED_DOMAINS
        try:
            playwright_mcp_server.ALLOWED_DOMAINS = ["example.com"]
            args = playwright_mcp_server._launch_args()
        finally:
            playwright_mcp_server.ALLOWED_DOMAINS = original

        self.assertTrue(
            any(a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" for a in args),
            f"missing WebRTC UDP policy flag: {args}",
        )
        self.assertTrue(
            any(a.startswith("--host-resolver-rules=") for a in args),
            f"missing host-resolver-rules flag: {args}",
        )

    def test_playwright_mcp_server_launch_args_without_allowed_domains(self):
        original = playwright_mcp_server.ALLOWED_DOMAINS
        try:
            playwright_mcp_server.ALLOWED_DOMAINS = []
            args = playwright_mcp_server._launch_args()
        finally:
            playwright_mcp_server.ALLOWED_DOMAINS = original

        self.assertFalse(
            any(a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" for a in args),
            f"WebRTC UDP policy flag should not be set with no restriction configured: {args}",
        )
        self.assertFalse(
            any(a.startswith("--host-resolver-rules=") for a in args),
            f"host-resolver-rules should not be set with no restriction configured: {args}",
        )
        self.assertIn("--no-sandbox", args)


if __name__ == "__main__":
    sys.exit(unittest.main())
