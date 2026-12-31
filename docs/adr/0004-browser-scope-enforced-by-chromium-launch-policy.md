# ADR 0004: Browser scope is enforced by Chromium launch-level network policy

- Status: accepted
- Date: 2026-12-31
- Item: F-4038 (PR #33)

## Context

`browser_agent.py` (`BrowserExecutor`) and `playwright_mcp_server.py` give Claude
tools that drive a real Chromium browser: navigate, click, fill, submit_form and
evaluate_js. Originally only `navigate` checked scope. Five review rounds found
that every check that runs at or after the action can be bypassed:

- **Post-action URL check plus `go_back()`** (round 1). The request had already
  been sent before the check ran. It also missed delayed JS redirects and
  `target=_blank` popups.
- **`ctx.route()` on top-level navigations** (round 2). A route handler never
  sees redirect hops, so an in-scope open redirect escaped. `fetch`,
  `sendBeacon`, `Image.src` and XHR from evaluate_js weren't covered.
- **`route.fetch()` + `route.fulfill()` emulating redirect chains** (round 3).
  This broke `page.url` and `document.baseURI` after in-scope redirects.
  In-scope WebSockets stopped working. Any aborted sub-resource made the next
  action fail.
- **`--host-resolver-rules`** (round 4). This blocks DNS for out-of-scope hosts,
  literal IPs included, for HTTP(S), WebSocket, redirects and popups, without
  breaking in-scope behaviour. It misses WebRTC ICE (STUN/TURN over UDP to a
  literal IP), which never asks the resolver.
- **WebRTC UDP gap closed** (round 5, this change). `evaluate_js` could still
  create an `RTCPeerConnection` whose STUN/TURN server is a literal
  out-of-scope IP; that traffic is UDP and skips DNS entirely, so it sailed
  through the round-4 resolver rules.

## Decision

Scope in the browser tools is enforced when Chromium is launched, through one
helper per entrypoint: `browser_agent._chromium_launch_args(scope)` and
`playwright_mcp_server._launch_args()`. The helper sets:

1. `--host-resolver-rules`: excluded hosts get `~NOTFOUND` first, in-scope
   domains are EXCLUDEd, and everything else maps to `~NOTFOUND`.
2. `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, which stops
   ICE from sending UDP straight to any IP.

The `navigate` pre-check, the `requestfailed`-driven `blocked_nav` reporting
and `_revert_if_out_of_scope` stay as the way blocked navigations are reported
and as a defence-in-depth backstop. They are not the enforcement.

Any new browser channel that can reach the network without a DNS lookup must
get its own launch-level block. It also needs a real-Chromium regression test
that drives the real launch helper and asserts the packet or request never
arrives.

## Consequences

- Every tool and frame is covered uniformly, including evaluate_js, and
  in-scope pages behave like a normal browser.
- One browser process enforces one scope. That is already true today, since
  each `BrowserExecutor` gets its scope at construction.
- WebRTC to in-scope targets only works through a proxy. That is acceptable:
  no workflow in the repo uses WebRTC.
- Chromium flags can change between Playwright or Chromium versions. The
  real-browser test suite is the guard, and until it runs in CI it has to be
  run by hand after a Playwright bump.

## Rejected alternatives

- **Request interception (route) or post-action checks.** Rounds 1 to 3
  showed they can be bypassed or that they break in-scope behaviour.
- **An init script that deletes `RTCPeerConnection`.** Page JS or a fresh
  frame can get around it, and it only works at the JS level.
- **A system-level egress firewall or network namespace.** It is stronger,
  but it adds root and host setup that this personal workstation tool
  doesn't need. Revisit it if a non-DNS, non-WebRTC channel is ever found.
