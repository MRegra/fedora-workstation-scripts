# fedora-workstation-scripts

Personal toolbox for a Fedora Linux power user + bug bounty hunter (Intigriti / Bugcrowd).
Public repo; CI runs on the owner's home self-hosted runners.

## Repository structure

```
fedora-maintenance/  — DNF updates, cleanup, firmware, major upgrades (sudo fedora-maintenance.sh daily|monthly|major)
system-health/       — lightweight memory/swap pressure warning (system-health-check.sh)
soft-reboot/         — replicates reboot cleanup effects without rebooting (sudo soft-reboot.sh)
system-audit/        — read-only security + performance audit, PASS/WARN/ALERT, baseline diffing (system-audit.sh [--save-baseline])
local-ai-agent/      — MCP server exposing a local Ollama LLM to Claude Code
bug-bounty-agent/    — overnight AI pipeline: recon → scan → browser → PoC → report (see bug-bounty-agent/README.md)
scripts/             — CI support: test-smoke.sh (F-0024 regression guard) and its self-test,
                       test-health-check-gate.sh + test-gate-reachable.sh (F-2585 regression
                       guards), test-fedora-maintenance-daily.sh (F-2584), test-dry-run.sh (F-2583),
                       test-morning-review-findings.sh (F-3087)
docs/adr/            — Architecture Decision Records
renovate/default.json — shared Renovate preset other repos extend (see ADR 0002); Renovate itself is not enabled on this repo
.github/workflows/   — CI (ci.yml)
.github/actionlint.yaml — self-hosted runner label config for actionlint
```

Each shell entrypoint (`fedora-maintenance.sh`, `system-health-check.sh`,
`soft-reboot.sh`, `system-audit.sh`, `nightly-launch.sh`, `install-tools.sh`)
supports `-h`/`--help`, printing usage and exiting 0 with no privileged or
destructive work. `fedora-maintenance/` and `system-health/` have their own
`README.md` with full setup/automation instructions; `soft-reboot.sh` and
`system-audit.sh` are self-documenting via `--help`.

## CI (`.github/workflows/ci.yml`)

Runs on `push` to `main` and on every `pull_request`, on the owner's home
self-hosted runners (`runs-on: [self-hosted, home]` — see
`docs/adr/0001-ci-on-home-self-hosted-runners.md`). Four jobs, all required
checks:

- **shellcheck** — every `*.sh`, pinned to v0.9.0 (checksum-verified download).
- **actionlint** — lints the workflow files (`go run …@v1.7.7`).
- **gitleaks** — full-history secret scan, pinned to v8.30.1 (checksum-verified
  download, invoked directly — not via `gitleaks-action`).
- **script smoke test** (`scripts/test-smoke.sh` + `scripts/test-smoke-selftest.sh`)
  — the **F-0024 regression guard**: fails if an entrypoint behind a README
  symlink or a systemd `ExecStart=` is missing, non-executable, lacks a
  shebang, or declares `--help`/`# smoke-modes:` but doesn't honor it. This is
  the test suite for the shell scripts — run it locally with:

  ```bash
  bash scripts/test-smoke.sh
  bash scripts/test-smoke-selftest.sh
  ```

The runners have Docker but **no passwordless sudo**: do not add steps that
assume `apt`/`dnf install` will work without prompting. All GitHub Actions are
pinned to full commit SHAs with a `# vX.Y` comment.

## Conventions

- When you move or rename a script, update its README symlink line and any
  systemd `ExecStart=` example in the same change — the smoke test enforces
  this.
- When you add a mode to `fedora-maintenance.sh`, add it to its
  `# smoke-modes:` comment.
- Shell scripts must pass `shellcheck` at default (style) severity; justify
  any inline disable with a comment (see `SC2086`/`SC2009` in
  `fedora-maintenance.sh`/`system-audit.sh` for examples).

## Danger zones (bug-bounty-agent)

- `is_in_scope()` (in `orchestrator.py`) is called before every network
  operation — never remove or bypass it; it is the only thing stopping the
  overnight pipeline from touching out-of-scope hosts.
- `sqlmap` is hardcoded to `--level=1 --risk=1 --technique=BT --banner` in the
  PoC phase — never raise these to enable data exfiltration.
- Browser agent (`browser_agent.py`) is capped at 40 steps per session and 3
  sessions per host — do not remove these caps.
- `scope.yaml` and `memory/*.json` hold program-specific bug bounty data
  (targets, findings, submission status) — never commit real values; only
  `scope.example.yaml` is tracked.

## Where tests live

There is no application test suite — these are maintenance/automation
scripts. The CI safety net (`smoke` job in `.github/workflows/ci.yml`) is:

- `scripts/test-smoke.sh` (smoke-tests every shell entrypoint's `--help` path
  and README/systemd wiring) plus `scripts/test-smoke-selftest.sh` (proves
  the smoke test itself goes red on each F-0024 failure mode).
- `scripts/test-health-check-gate.sh` and `scripts/test-gate-reachable.sh`
  (regression guards for F-2585: `fedora-maintenance.sh` must run
  `system-health-check.sh --check-only` at the end of `daily`/`monthly`/
  `extended` — found symlink-safely via `REPO_ROOT`/`PATH`/`/usr/local/bin`,
  so it still works through the documented `/usr/local/bin/fedora-maintenance`
  install — and fold the result into one final notification, never silently
  skipping when the health check can't be found; `test-gate-reachable.sh`
  additionally proves the gate still runs when a step right before it exits
  with its own expected non-zero code under `set -Eeuo pipefail`. Both use a
  faked `free` so neither depends on this machine's real memory/swap state).
- `scripts/test-fedora-maintenance-daily.sh` (regression guard for F-2584:
  `daily` must default to notify-only and only install unattended when
  `AUTO_INSTALL=1` is set).
- `scripts/test-dry-run.sh` (regression guard for F-2583: `--dry-run` must
  never invoke a mutating dnf/flatpak/fwupdmgr/system-upgrade command).
- `scripts/test-morning-review-findings.sh` (regression guard for F-3087:
  `bug-bounty-agent/morning-review.py` and `polish-report.py` must read the
  files `orchestrator.py` actually writes — `poc_results.json` /
  `triaged_findings.json` / `raw_findings.json` — not the stale,
  never-written `output/findings.json`, AND must understand the finding
  shapes those files actually contain (nmap/secret-exposure/param-discovery
  dicts with `name`/`type`/`host`, raw nuclei JSON with `info.severity`, and
  `poc_status == "confirmed"` rather than an invented `poc_confirmed`
  field). `bug-bounty-agent/finding_shapes.py` derives id/title/severity/
  category/url/poc_confirmed from whichever shape arrived and is shared by
  both tools (and by `orchestrator.py`'s own report-filename slug) so they
  can't drift apart again. The test builds a fixture `output/` dir from
  orchestrator.py's real shapes and asserts morning-review.py shows all 5
  findings with the critical one ranked first and `polish-report.py`'s
  `find_report_by_rank()` resolves to that same finding's own report.
  `finding_shapes.assign_reports()` matches a draft report to a finding by
  hashing identity fields out of the finding JSON every report already
  embeds as its last `## Raw Finding` block — see
  `docs/adr/0003-match-draft-reports-by-finding-identity.md` for why a
  filename slug can't be the match key.

`shellcheck` and `gitleaks` run on every push/PR via CI (see above). The
Python side (`bug-bounty-agent/`, `local-ai-agent/`) has no automated tests or
lint job yet.
