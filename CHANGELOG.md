# Changelog

All notable changes to this project are documented in this file.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `fedora-maintenance.sh`: `daily`/`monthly`/`extended` (not `major`, which
  reboots) now run `system-health-check.sh --check-only` at the end of the
  run and fold the result into exactly one final notification — a
  distinctly-worded "Maintenance ran (...); health check flagged: ..." (or
  "...; health check NOT run (system-health-check not found)" if the script
  can't be found at all) in place of the normal "Completed" message — never
  a second notification stacked on top. The script is resolved
  symlink-safely (`$HEALTH_CHECK_CMD` override, then the repo copy via the
  maintenance script's own `readlink -f`'d `REPO_ROOT`, then `PATH`, then the
  documented `/usr/local/bin/system-health-check` symlink), so the gate still
  works through the documented `/usr/local/bin/fedora-maintenance` install
  that systemd/cron actually use. A missing health check is always logged
  loudly (`WARN: health check not run: ...`), never a silent skip. The gate
  is advisory and never changes the run's exit code. A cheap echo of
  Bluefin's "automatic update + easy rollback if it looks wrong" trust model
  on a traditional dnf Workstation that has no OS-level rollback.
  `maybe_reboot_hint`, `check_updates_daily` and `cleanup_system`'s
  old-kernel pruning step, all of which run right before the gate, now
  capture their commands' expected/possible non-zero exit codes
  (`needs-restarting -r` returning 1, `dnf check-update` returning 100, a
  failing `dnf repoquery`) with `|| rc=$?` instead of a bare `cmd; rc=$?` -
  under `set -Eeuo pipefail` the old form tripped `errexit` and aborted the
  run before the gate ever ran, on most update days and right after kernel
  updates. The fallback system path
  is overridable with `HEALTH_CHECK_SYSTEM_PATH` for test isolation, and a
  health check that exits with something other than 0 or 1 is now reported
  as "health check errored (rc=N)" instead of being guessed as pressure.
  New regression tests: `scripts/test-health-check-gate.sh` and
  `scripts/test-gate-reachable.sh` (F-2585, issue #14).
- `fedora-maintenance.sh`: `--dry-run` flag for `daily`/`monthly`/`major`/`extended`.
  Lists the pending dnf/flatpak/firmware/kernel-prune actions (and, for
  `major`, the system-upgrade download/reboot steps) without running any of
  them, and exits 0. Regression test: `scripts/test-dry-run.sh`, run by the
  `smoke` CI job on every push/PR. (#12)
- `fedora-maintenance.sh extended` mode: opt-in steps that update the other
  dev-stack ecosystems this repo already runs — `pip3 install --user
  --upgrade` for `bug-bounty-agent`'s deps (`UPDATE_PIP=1`) and `ollama pull`
  for every locally installed model used by `local-ai-agent` (`UPDATE_OLLAMA=1`).
  Both are off by default, independently toggleable, and logged the same way
  as the existing dnf/flatpak/firmware steps. The pip step also re-runs
  `python3 -m playwright install chromium` as the same user when
  `requirements.txt` pins `playwright`, so a Playwright upgrade doesn't leave
  `bug-bounty-agent`'s browser phase pointing at a Chromium build that's no
  longer cached. The Ollama step distinguishes "daemon unreachable" from "no
  local models" in its `SKIP` log. (#15)
- `fedora-maintenance.sh daily` now defaults to notify-only: it lists
  available DNF updates via a desktop notification instead of installing
  them, per Fedora's own guidance that a single workstation should default
  to notify/download-only. Set `AUTO_INSTALL=1` to restore the previous
  unattended-install behavior for `daily`. `monthly`/`major` are unchanged.
  Regression test: `scripts/test-fedora-maintenance-daily.sh`, run by the
  `smoke` CI job on every push/PR. (F-2584)
- `renovate/default.json`: shared Renovate preset other repos extend
  (`github>MRegra/fedora-workstation-scripts//renovate/default`). Weekly
  grouped non-major PRs per ecosystem, one PR per major update, immediate
  vulnerability-alert PRs, Renovate-side automerge for patch/digest/pin only
  after every check is green. Renovate itself is not enabled on this repo;
  see [ADR 0002](docs/adr/0002-shared-renovate-preset-in-this-public-repo.md)
  for why the preset lives here. (#9)
- CI (`.github/workflows/ci.yml`): shellcheck, actionlint, gitleaks and a
  script smoke test (`scripts/test-smoke.sh`) run on every push to `main` and
  every pull request. The smoke test is a regression guard for the F-0024
  `203/EXEC` systemd failure (moved/renamed script entrypoints). (#3)
- `-h`/`--help` on every shell entrypoint (`fedora-maintenance.sh`,
  `system-health-check.sh`, `soft-reboot.sh`, `system-audit.sh`,
  `nightly-launch.sh`, `install-tools.sh`), so each can be smoke-tested
  without sudo or side effects. (#3)
- `docs/adr/0001-ci-on-home-self-hosted-runners.md`: CI runs on the owner's
  home self-hosted runners instead of GitHub-hosted runners. (#5)
- `docs/runbook.md`: service map, health checks and failure modes (including
  F-0024).
- `docs/runbook.md`: "Known issues" entry documenting that systemd units
  created before the scripts moved into `fedora-maintenance/`/`system-health/`
  subdirectories may still have `ExecStart=` pointing at the old flat repo
  paths (`status=203/EXEC`), with the fix (point `ExecStart=` at the
  `/usr/local/bin`/`~/.local/bin` symlink, re-create the symlink if missing,
  `daemon-reload`).

### Changed

- CI jobs moved from GitHub-hosted (`ubuntu-24.04`) to the home self-hosted
  runners (`runs-on: [self-hosted, home]`); shellcheck and actionlint are now
  installed without sudo (pinned downloads / `actions/setup-go`). (#5)

### Fixed

- Root `README.md`, `fedora-maintenance/README.md` and
  `system-health/README.md` `ln -s`/`chmod` examples hardcoded the clone path
  as `/home/mregra/dev/fedora-workstation-scripts/...`, one path segment
  short of the owner's actual checkout
  (`/home/mregra/dev/maya/fedora-workstation-scripts/...`); copy-pasting them
  as written created a dangling symlink instead of the documented
  `/usr/local/bin`/`~/.local/bin` one. Corrected the path and noted it needs
  adjusting for a different checkout location. `docs/runbook.md`'s "Known
  issues" section now records this repo's current verified unit state
  instead of carrying forward a stale 2026-09-13 observation. (F-3948, #31)
- `bug-bounty-agent/morning-review.py` and `polish-report.py` now read
  whichever of `poc_results.json`, `triaged_findings.json` or
  `raw_findings.json` `orchestrator.py` actually wrote (never the stale,
  never-written `output/findings.json`), and understand every finding shape
  those files actually contain. Draft reports are matched to findings by
  identity (`finding_shapes.assign_reports()`, see
  [ADR 0003](docs/adr/0003-match-draft-reports-by-finding-identity.md)), not
  by filename slug. New `bug-bounty-agent/finding_shapes.py`; regression
  test `scripts/test-morning-review-findings.sh`. (F-3087, #21)
- `bug-bounty-agent/browser_agent.py`: a `done` tool call now appends its
  `tool_result` and stops the session cleanly, instead of skipping the
  result and crashing the next API call (losing every finding collected in
  that session). Regression test: `bug-bounty-agent/test_browser_agent.py`
  (run manually, not yet wired into CI). (F-3088, #22)
- `bug-bounty-agent/orchestrator.py`'s `ffuf_params()` now threads the run's
  real scope into the ffuf command (it previously checked
  `is_in_scope(url, {})`, an always-empty scope) and bounds the run with
  `-maxtime`. Landed, reverted post-merge when it regressed production
  (#23 → #25, F-3089), then re-landed with the time-budget fix and CI
  coverage. Regression test: `bug-bounty-agent/test_ffuf_params_scope.py`,
  run in CI (`smoke` job) with a 3-minute step timeout as a backstop beyond
  `-maxtime` itself. (F-3089, #26)
- `bug-bounty-agent/memory.py`'s per-program enrichment now reads
  `state["triaged_findings"]`, the key `orchestrator.py` actually sets,
  instead of the never-set `state["all_findings"]`/`state["technologies"]`,
  so `known_endpoints`/`lessons` actually grow from real scan results.
  Regression test: `bug-bounty-agent/test_memory.py` (run manually, not yet
  wired into CI). (F-3090, #24)
- `CLAUDE.md`: corrected the repository structure listing — the self-hosted
  runner label config for actionlint lives at `.github/actionlint.yaml`, not
  inside `.github/workflows/`. (docs pass, F-1595)
- `docs/runbook.md`: added a failure-mode row for a CI job being refused
  outright on the shared home runner host due to low disk space (observed on
  `gitleaks`, run 41771405938), distinct from the existing "runner offline"
  row — the host rejects the job before any of its steps run. (docs pass,
  F-2114)
- `docs/runbook.md`: cross-referenced **F-2582** (fixing already-installed
  systemd units with a pre-reorg `ExecStart=` path) from the `203/EXEC`
  failure-mode row and the "Known issues" entry — F-0024 is the repo-side
  guard that stops the bug from being reintroduced; F-2582 is the open
  workstation-side cleanup the guard can't do for units already installed.
  `CLAUDE.md`: listed the three Python `unittest` regression tests in
  `bug-bounty-agent/` (`test_ffuf_params_scope.py`, `test_memory.py`,
  `test_browser_agent.py`) and corrected the stale "no automated tests"
  claim — only `test_ffuf_params_scope.py` runs in CI today. (docs pass,
  F-3202)
- `bug-bounty-agent/README.md`: the "Files in This Directory" table was
  missing half the directory — `pre-run-check.py`, `nightly-launch.sh`,
  `morning-review.py`, `polish-report.py`, `finding_shapes.py`, `memory.py`,
  `daily-workflow.md` and the three `test_*.py` regression tests (added in
  PRs #21-#24, #26). Also added `pre-run-check.py` (pre-flight GO/WARN/BLOCK
  check) and `nightly-launch.sh` (detached overnight run) to the "Usage" and
  "Quick Start Checklist" sections — they existed in the directory and were
  never mentioned in either. (docs pass, F-3406)
- `CLAUDE.md`: noted `scripts/zz-trivial-check.sh` — a 2-line `echo
  trivial-ok` script added alongside the F-2584 daily-mode change (#17) that
  was never wired into `ci.yml` as its own step and isn't an "entrypoint"
  `scripts/test-smoke.sh` checks either (that script explicitly excludes
  `./scripts/*`); it is only reached by the generic `bash -n`/shellcheck
  sweep over every `*.sh` in the repo. It was undocumented anywhere before
  this pass. Left in place rather than removed (docs-only pass); flagging it
  here as a candidate for a follow-up cleanup PR that either gives it a real
  purpose or deletes it. (docs pass, F-3592)
- Root `README.md` and `CLAUDE.md`: documented `local-ai-agent/mcp_server.py`'s
  `openai` backend (`LOCAL_LLM_BACKEND=openai`, any OpenAI-compatible API
  including the one Codex CLI uses) and linked
  `local-ai-agent/prompt-codex-agent.md` — present in the repo since PR #1 but
  never referenced outside that file itself; only the `ollama` backend and
  `prompt-ollama-agent.md` were mentioned before this pass. (docs pass,
  F-3924)
