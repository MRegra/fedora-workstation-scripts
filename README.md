# Fedora Workstation Scripts

This repo contains small, focused scripts for maintaining a Fedora workstation,
plus a bug-bounty automation pipeline and a local-LLM MCP server. Each project
lives in its own folder; `fedora-maintenance/`, `system-health/` and
`bug-bounty-agent/` have a dedicated README with usage, install and setup
details. `soft-reboot/` and `system-audit/` are self-documenting via `--help`
(see each script's header comment).

## Projects

- `fedora-maintenance/`: system updates, cleanup, firmware, and major upgrades;
  `daily`/`monthly` end with a post-maintenance run of `system-health/system-health-check.sh`
  that notifies distinctly if it flags swap/RAM pressure (F-2585)
- `system-health/`: lightweight memory pressure warning
- `soft-reboot/`: replicates common reboot cleanup effects without rebooting (`sudo soft-reboot/soft-reboot.sh`)
- `system-audit/`: read-only security + performance audit with PASS/WARN/ALERT output and baseline diffing (`system-audit/system-audit.sh [--save-baseline]`)
- `local-ai-agent/`: MCP server (`local-ai-agent/mcp_server.py`) exposing a local
  Ollama LLM to Claude Code — see `local-ai-agent/prompt-ollama-agent.md`. It
  also supports an `openai` backend (`LOCAL_LLM_BACKEND=openai`, any
  OpenAI-compatible API including the one Codex CLI uses) for a second-model
  opinion or wiring the same MCP server into Codex CLI — see
  `local-ai-agent/prompt-codex-agent.md`
- `bug-bounty-agent/`: overnight AI pipeline (recon → scan → browser → PoC → report) for bug bounty hunting — see `bug-bounty-agent/README.md`

## Quick setup (symlinks)

User-local:

```bash
mkdir -p ~/.local/bin
ln -s /home/mregra/dev/maya/fedora-workstation-scripts/fedora-maintenance/fedora-maintenance.sh ~/.local/bin/fedora-maintenance
ln -s /home/mregra/dev/maya/fedora-workstation-scripts/system-health/system-health-check.sh ~/.local/bin/system-health-check
```

System-wide (for systemd system units):

```bash
sudo ln -s /home/mregra/dev/maya/fedora-workstation-scripts/fedora-maintenance/fedora-maintenance.sh /usr/local/bin/fedora-maintenance
sudo ln -s /home/mregra/dev/maya/fedora-workstation-scripts/system-health/system-health-check.sh /usr/local/bin/system-health-check
```

(Adjust the clone path above if your checkout lives somewhere else — these
commands only work if the source path on the left of `ln -s` actually exists.)

Then follow the per-project READMEs for configuration and automation details.

## Continuous integration

CI runs on the owner's home self-hosted runners (`server-dev1`/`server-dev2`,
labels `self-hosted, Linux, X64, home`) rather than GitHub-hosted runners — see
[ADR 0001](docs/adr/0001-ci-on-home-self-hosted-runners.md). Every push to
`main` and every pull request runs `.github/workflows/ci.yml`:

- **shellcheck** — static analysis of every `*.sh`. Pinned to v0.9.0 (the
  version Fedora/ubuntu-24.04 used to ship, stricter than newer releases on
  SC2015); the tarball is downloaded and checked against a sha256 pinned in
  the workflow before it's extracted and run.
- **actionlint** — lints the workflow files (`go run …@v1.7.7`, checked
  against the Go checksum database).
- **gitleaks** — scans the full git history for committed secrets. Pinned to
  v8.30.1; the tarball is downloaded and checked against a sha256 pinned in
  the workflow (matching gitleaks' own published checksums file) before it's
  extracted and run.
- **script smoke test** — `bash -n` on every script plus `scripts/test-smoke.sh`,
  which guards against the ways `fedora-maintenance.service` failed (F-0024). It
  reads the `ln -s` lines and the `ExecStart=` lines from the READMEs and fails if:
  - a script behind a symlink or a direct repo path (`%h/.../fedora-workstation-scripts/<path>`)
    is missing, has no shebang or is not committed as executable (`100755`),
    so the unit would fail with `status=203/EXEC`;
  - an `ExecStart` runs a `/usr/local/bin` or `~/.local/bin` name that no README
    symlink creates, or runs nothing from this repo;
  - a script that declares `# smoke-modes: ...` is started with no mode, an
    unknown mode, or `%i` in a unit that is not a template (`name@.service`),
    so it would exit 1 with its usage text;
  - a user unit (`~/.config/systemd/user`) runs a script that calls `need_root`
    without `sudo`.

  It also runs every `*.sh` outside `scripts/` with `--help` (no `sudo`, no side
  effects). A script whose source never mentions `--help` is reported and not
  run. `scripts/test-smoke-selftest.sh` proves the smoke test goes red on each
  of those failures. `scripts/test-health-check-gate.sh` (F-2585) proves
  `fedora-maintenance.sh daily|monthly|extended` runs `system-health-check.sh
  --check-only` at the end, resolved symlink-safely, and notifies distinctly
  when it flags swap/RAM pressure or can't find the health check at all.
- **dry-run regression test** (`scripts/test-dry-run.sh`) — sources
  `fedora-maintenance.sh` with `dnf`/`flatpak`/`fwupdmgr` stubbed on `PATH`
  and proves that `daily`/`monthly`/`major` under `DRY_RUN=1` never invoke a
  mutating command (including `major`'s `dnf -y system-upgrade reboot`
  trigger), while the same actions under `DRY_RUN=0` do invoke the stubs —
  so the test isn't vacuous. No root/sudo needed.

Every runnable script therefore supports `--help`. When you move a script,
update its README symlink line in the same change. When you add a mode to
`fedora-maintenance.sh`, add it to its `# smoke-modes:` line. Run the checks
locally with:

```bash
bash scripts/test-smoke.sh
bash scripts/test-smoke-selftest.sh
bash scripts/test-health-check-gate.sh
bash scripts/test-gate-reachable.sh
bash scripts/test-fedora-maintenance-daily.sh
bash scripts/test-dry-run.sh
```

`scripts/test-health-check-gate.sh` is the regression guard for F-2585: it
proves `fedora-maintenance.sh`'s `daily`/`monthly`/`extended` modes (not
`major`, which reboots) call `system-health-check.sh --check-only` at the end
of the run, that the health check is found through the documented symlink
install (not just a direct repo checkout) via `REPO_ROOT` / `PATH` /
`/usr/local/bin/system-health-check`, and that the run notifies distinctly
from system-health-check's own hourly notification when it flags swap/RAM
pressure or when the health check can't be found at all, using a faked
`free` so it never depends on this machine's real memory/swap state.
`scripts/test-gate-reachable.sh` is a second, narrower F-2585 regression
guard: it proves the gate is actually *reached* under `set -Eeuo pipefail`
even when a step right before it (`maybe_reboot_hint`'s `needs-restarting
-r`, `check_updates_daily`'s `dnf check-update`) returns its normal non-zero
"expected" exit code. `scripts/test-fedora-maintenance-daily.sh` (F-2584)
proves `daily` installs nothing and only lists updates unless `AUTO_INSTALL=1`
is set.

## Operating the scripts

See [`docs/runbook.md`](docs/runbook.md) for the service map, health checks
and known failure modes (including the `203/EXEC` systemd failure, F-0024,
and a known issue with units installed before the `fedora-maintenance/` /
`system-health/` reorg).

## Shared Renovate preset

[`renovate/default.json`](renovate/default.json) is a Renovate config preset
shared across the owner's repos. Renovate is **not enabled on this repo**;
this file only exists so other repos can extend it with:

```json
"extends": ["github>MRegra/fedora-workstation-scripts//renovate/default"]
```

It lives here (a public repo) because a consumer's fine-grained
`RENOVATE_TOKEN`, scoped to that one repo, can still read any public repo —
see [ADR 0002](docs/adr/0002-shared-renovate-preset-in-this-public-repo.md).
