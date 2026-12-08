# Runbook — fedora-workstation-scripts

This repo has no deployed service; it's a set of scripts run by systemd
timers/units and cron on the owner's own Fedora workstation(s), plus a
bug-bounty automation pipeline run manually/overnight. This runbook covers
operating the scripts and their automation, not a hosted app.

## Service map

| Script | Runs as | Scheduled by | Logs |
|---|---|---|---|
| `fedora-maintenance/fedora-maintenance.sh` | root | systemd timer (user or system, see `fedora-maintenance/README.md`) or cron | `/var/log/fedora-maintenance.log` (+ rotated copies) |
| `system-health/system-health-check.sh` | user | systemd user timer (hourly) or cron | desktop notification only (no log file) |
| `soft-reboot/soft-reboot.sh` | root | manual (`sudo soft-reboot/soft-reboot.sh`) | `/var/log/soft-reboot.log` |
| `system-audit/system-audit.sh` | root or user | manual | `/var/log/system-audit/` (root) or `~/.local/share/system-audit/logs` (user) |
| `bug-bounty-agent/orchestrator.py` | user | manual, or `nightly-launch.sh` (detached via `nohup`) | `output/` directory, see `bug-bounty-agent/README.md` |

No network service, no database, no deploy/rollback in the usual sense — a
"rollback" here is `git revert` on `main` plus re-pulling/re-symlinking the
script on the workstation.

## Health

- CI status: `.github/workflows/ci.yml` (shellcheck, actionlint, gitleaks,
  script smoke test) on every push to `main` and every PR — green CI is the
  health signal for the scripts themselves.
- Local check: `bash scripts/test-smoke.sh` — verifies every shell entrypoint
  is present, executable, has a shebang, and that README symlink targets and
  documented `ExecStart=` lines actually resolve to a script in the repo.
- `sudo systemctl --user status fedora-maintenance.timer system-health.timer`
  (or system units under `/etc/systemd/system/`) — confirms timers are active.
- `sudo tail -n 200 /var/log/fedora-maintenance.log` — last maintenance run.

## Failure modes

| Symptom | How to confirm | Mitigation | Reference |
|---|---|---|---|
| `fedora-maintenance.service` (or similar unit) fails with `status=203/EXEC` | `systemctl --user status fedora-maintenance.service` or `journalctl --user -u fedora-maintenance.service` shows `203/EXEC` | The unit's `ExecStart=` points at a path that no longer exists (script moved/renamed, e.g. into a per-tool subdirectory). Fix the `ExecStart=` path to match the current README symlink target, then `systemctl --user daemon-reload`. | F-0024 (repo guard); F-2582 (tracks fixing already-installed units, see "Known issues" below); guarded in CI by `scripts/test-smoke.sh` |
| Unit fails with `status=1/FAILURE` almost immediately | `journalctl` shows exit in a few ms, script printed usage text | `ExecStart=` is missing a required mode argument (e.g. `fedora-maintenance` needs `daily`/`monthly`/`major`). Add the mode to `ExecStart=`. `%i` only expands in a template unit (`name@.service`); a plain `name.service` with `%i` runs with an empty argument. | F-0024; guarded in CI by `scripts/test-smoke.sh` |
| `systemctl --user` unit fails because the script needs root | Script exits 1 with a "run as root" message in the journal | User units run as the invoking user, not root. Either run the maintenance script via `sudo -n` in `ExecStart=` with passwordless sudo configured for that command, or use a system unit (`/etc/systemd/system/`) instead. | F-0024; guarded in CI by `scripts/test-smoke.sh` |
| CI `shellcheck`/`actionlint`/`gitleaks` job goes red | Check the failing job in the Actions run | Fix the reported finding (shellcheck warning, workflow lint error, or committed secret — rotate the secret immediately if `gitleaks` finds a real one, then scrub history with the owner's help). | `.github/workflows/ci.yml` |
| CI jobs don't start or stay queued | Check runner status: the jobs target `runs-on: [self-hosted, home]` (server-dev1/server-dev2) | Confirm the home runners are online (owner-operated hardware, not in this repo's control). | `docs/adr/0001-ci-on-home-self-hosted-runners.md`, F-0704 |
| A job is refused before it runs, e.g. `gitleaks`, with a message like `"<host> disk at 85%: job refused; the cleanup frees space"` | Check the job's log for the refusal message (it appears before any of the job's own steps run); re-run the job later | Disk-capacity gate on the shared home runner host, not a problem with this repo's code or workflow. Wait for the host's own cleanup to free space, then re-run the failed job (`gh run rerun --failed`); this repo has no control over that host's disk. | runner host issue, outside this repo; the other jobs in the same run are unaffected |
| `fedora-maintenance.sh daily`/`monthly`/`extended` sends "Maintenance ran (...); health check NOT run (system-health-check not found)", or `/var/log/fedora-maintenance.log` has a `WARN: health check not run` line | Check the log line for which lookup steps were tried (`$HEALTH_CHECK_CMD`, the repo path, `PATH`, `/usr/local/bin/system-health-check`) | The `system-health/` directory is missing from the repo checkout and there's no `system-health-check` symlink on `PATH`/`/usr/local/bin`. Restore the checkout (e.g. re-clone/re-pull this repo) or create the `/usr/local/bin/system-health-check` symlink per `system-health/README.md`. The maintenance run itself still succeeds — this gate is advisory and never fails the run. | F-2585; guarded in CI by `scripts/test-health-check-gate.sh` and `scripts/test-gate-reachable.sh` |

## Known issues

- **Locally installed units may still point at pre-reorg script paths.** The
  scripts used to live flat at the repo root (`fedora-workstation-scripts/fedora-maintenance.sh`,
  `.../system-health-check.sh`) and were moved into the `fedora-maintenance/`
  and `system-health/` subdirectories. Any systemd unit created before that
  move (or hand-written against an old README) still has
  `ExecStart=.../fedora-workstation-scripts/fedora-maintenance.sh` (or the
  `system-health-check.sh` equivalent) and fails with `status=203/EXEC` — this
  was observed on the owner's workstation (both the `fedora-maintenance` and
  `system-health` user units) as of 2026-09-13. The current README/unit
  examples never hit this because they route through a stable
  `/usr/local/bin/<name>` (or `~/.local/bin/<name>`) symlink instead of a
  direct repo path (see `fedora-maintenance/README.md` and
  `system-health/README.md` "Setup (symlinks)" + "Automation"). Fix: point
  each unit's `ExecStart=` at the symlink, not the repo path, re-create the
  symlink if missing (`## Quick setup (symlinks)` in the root README), then
  `systemctl --user daemon-reload` (or `sudo systemctl daemon-reload` for
  system units). CI now guards against reintroducing this (`scripts/test-smoke.sh`,
  F-0024), but it cannot fix units already installed on a workstation outside
  this repo. **F-2582** tracks finding and re-pointing any unit still
  installed on the owner's workstation(s) with the pre-reorg `ExecStart=`
  path — the repo-side guard (F-0024/`scripts/test-smoke.sh`) stops the
  problem from being reintroduced in this repo, but each already-installed
  unit has to be fixed by hand with the steps above.

## Data

No database. `bug-bounty-agent/scope.yaml` and `bug-bounty-agent/memory/*.json`
hold program-specific targets and findings on the operator's machine only —
never committed (only `scope.example.yaml` is tracked). No backup/restore
procedure; these are local working files, not systems of record.

## Escalation

Everything here runs on the owner's own workstation and home self-hosted CI
runners — there is no third-party account, DNS or paid service to escalate
to. If the home runners (server-dev1/server-dev2) are down, that's an
owner-only hardware/network check, not something fixable from this repo.
