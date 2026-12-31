#!/usr/bin/env python3
"""
Real-Chromium regression test for F-4038 (round 2).

test_browser_agent_scope.py proves the *code path* exists but drives a
FakePage that updates `page.url` synchronously inside click()/evaluate()/
keyboard.press() — that is not how a real browser behaves, and the PR's
first round was blocked on exactly that gap:

  - evaluate_js running `window.location = 'https://evil...'` returns
    before the navigation commits in real Playwright, so a check made
    right after `page.evaluate()` returns still sees the old, in-scope
    URL. The out-of-scope navigation completes anyway.
  - A delayed redirect (setTimeout) after an in-scope click fires after
    the one-off post-action check already ran and passed.
  - A post-hoc check only reverts (`go_back()`) after the out-of-scope
    request (a GET, or a form POST with its body/cookies) already left
    the browser.
  - `target=_blank` popups are a different Page object; the post-hoc
    check on `self._page.url` never looks at them.

This test drives the real `BrowserExecutor` against a real headless
Chromium instance (no network access needed or used: every host is
served locally via Playwright's own request routing) and asserts, for
each of those scenarios, that the out-of-scope *request* itself never
reaches the network — not just that the visible page URL gets reverted
afterwards.

Run with: python3 -m pytest test_browser_agent_scope_realbrowser.py -q
      or: python3 test_browser_agent_scope_realbrowser.py
"""

import sys
import unittest
from pathlib import Path

import browser_agent
from playwright.async_api import async_playwright

IN_SCOPE_HOST = "example.com"
OUT_OF_SCOPE_HOST = "evil.example.org"

PAGES = {
    f"https://{IN_SCOPE_HOST}/start": """
        <html><body>
          <a id="evil" href="https://{out}/steal">leave scope</a>
          <a id="ok" href="https://{inp}/next">stay in scope</a>
          <a id="blank" href="https://{out}/popup" target="_blank">popup leave scope</a>
          <a id="slow" href="https://{inp}/slow">slow redirect</a>
          <form id="f" action="https://{out}/submit" method="post">
            <input id="q" name="q">
          </form>
        </body></html>
    """.replace("{out}", OUT_OF_SCOPE_HOST).replace("{inp}", IN_SCOPE_HOST),
    f"https://{IN_SCOPE_HOST}/next": "<html><body>next page</body></html>",
    f"https://{IN_SCOPE_HOST}/slow": f"""
        <html><body>slow page
          <script>
            setTimeout(function() {{ location.href = 'https://{OUT_OF_SCOPE_HOST}/late'; }}, 300);
          </script>
        </body></html>
    """,
}


def _make_route_fixture(requests_seen: list):
    """A Playwright route handler that serves PAGES locally for any host,
    so the test needs no real network, and records every request that was
    actually let through to the 'network' (i.e. not aborted by the fix
    under test)."""

    async def handler(route, request):
        requests_seen.append(request.url)
        body = PAGES.get(request.url, "<html><body>generic page</body></html>")
        await route.fulfill(status=200, content_type="text/html", body=body)

    return handler


class RealBrowserScopeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.requests_seen: list[str] = []
        scope = {"in_scope": {"domains": [IN_SCOPE_HOST]}}
        self.executor = browser_agent.BrowserExecutor(scope, Path("/tmp/F-4038-realbrowser-output"))

        # Playwright runs route handlers most-recently-registered-first, and
        # a handler must call `route.fallback()` (not `continue_()`) to let
        # an earlier-registered handler see the request. BrowserExecutor
        # registers its scope-enforcing route inside `_new_context()`, with
        # no seam to add another route before it. To put a *local content
        # server* underneath that scope route (so in-scope requests get
        # served instead of going to the real network, while still letting
        # the executor's own route make the abort/allow decision first), we
        # wrap `browser.new_context` so our serving route is registered on
        # the new context *before* `_new_context()` adds the executor's
        # scope route — making the executor's route the one that runs
        # first, exactly as it does in production.
        self.executor.playwright = await async_playwright().start()
        self.executor.browser = await self.executor.playwright.chromium.launch(
            headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        real_new_context = self.executor.browser.new_context
        serving_handler = _make_route_fixture(self.requests_seen)

        async def patched_new_context(**kwargs):
            ctx = await real_new_context(**kwargs)
            await ctx.route("**/*", serving_handler)
            return ctx

        self.executor.browser.new_context = patched_new_context
        await self.executor._new_context("default")

        await self.executor.execute("navigate", {"url": f"https://{IN_SCOPE_HOST}/start"})
        self.requests_seen.clear()  # ignore the initial in-scope navigate

    async def asyncTearDown(self):
        await self.executor.teardown()

    def _any_request_reached(self, host: str) -> bool:
        return any(host in u for u in self.requests_seen)

    async def test_click_out_of_scope_link_never_reaches_network(self):
        result = await self.executor.execute("click", {"selector": "#evil"})
        self.assertIn("error", result)
        self.assertFalse(
            self._any_request_reached(OUT_OF_SCOPE_HOST),
            f"out-of-scope request was sent: {self.requests_seen}",
        )
        self.assertIn(IN_SCOPE_HOST, self.executor._page.url)

    async def test_evaluate_js_location_assignment_never_reaches_network(self):
        """The item's own example: window.location = <out-of-scope-url>."""
        result = await self.executor.execute(
            "evaluate_js", {"code": f"window.location = 'https://{OUT_OF_SCOPE_HOST}/x'"}
        )
        self.assertIn("error", result)
        self.assertFalse(
            self._any_request_reached(OUT_OF_SCOPE_HOST),
            f"out-of-scope request was sent: {self.requests_seen}",
        )
        state = await self.executor.execute("get_page_state", {})
        self.assertIn(IN_SCOPE_HOST, state["url"])
        self.assertNotIn(OUT_OF_SCOPE_HOST, state["url"])

    async def test_delayed_redirect_after_in_scope_click_never_reaches_network(self):
        # The click's own target (#slow) is in scope; its page fires a
        # setTimeout redirect to the out-of-scope host 300ms later, inside
        # click's own post-action wait — so the click call itself may
        # already report the blocked redirect. Either way, the delayed
        # redirect must never actually reach the network, and the browser
        # must never end up on the out-of-scope host.
        await self.executor.execute("click", {"selector": "#slow"})
        # Give the page's own setTimeout (300ms) more time, in case it
        # fires after click's own wait window closed.
        await self.executor._page.wait_for_timeout(1200)
        state = await self.executor.execute("get_page_state", {})
        self.assertFalse(
            self._any_request_reached(OUT_OF_SCOPE_HOST),
            f"delayed out-of-scope redirect reached the network: {self.requests_seen}",
        )
        self.assertNotIn(OUT_OF_SCOPE_HOST, state["url"])

    async def test_submit_form_out_of_scope_post_never_sent(self):
        await self.executor.execute("fill", {"selector": "#q", "value": "secret-token"})
        await self.executor.execute("submit_form", {})
        self.assertFalse(
            self._any_request_reached(OUT_OF_SCOPE_HOST),
            f"out-of-scope form POST reached the network: {self.requests_seen}",
        )

    async def test_target_blank_popup_out_of_scope_never_reaches_network(self):
        result = await self.executor.execute("click", {"selector": "#blank"})
        await self.executor._page.wait_for_timeout(500)
        self.assertFalse(
            self._any_request_reached(OUT_OF_SCOPE_HOST),
            f"out-of-scope popup reached the network: {self.requests_seen}",
        )
        # The tracked, in-scope page is unaffected.
        self.assertIn(IN_SCOPE_HOST, self.executor._page.url)

    async def test_in_scope_click_is_unaffected(self):
        result = await self.executor.execute("click", {"selector": "#ok"})
        self.assertNotIn("error", result)
        self.assertIn(f"{IN_SCOPE_HOST}/next", result["url"])
        self.assertTrue(self._any_request_reached(IN_SCOPE_HOST))

    async def test_navigate_out_of_scope_still_rejected_before_any_request(self):
        result = await self.executor.execute("navigate", {"url": f"https://{OUT_OF_SCOPE_HOST}/"})
        self.assertIn("error", result)
        self.assertEqual(self.requests_seen, [])


if __name__ == "__main__":
    sys.exit(unittest.main())
