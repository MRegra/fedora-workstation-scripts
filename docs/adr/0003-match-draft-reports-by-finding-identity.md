# ADR 0003: match draft reports to findings by exact finding identity, not by filename slug

- Status: accepted (F-3087, round 3)
- Context item: F-3087

## Context

`morning-review.py` and `polish-report.py` must show each finding its own
draft report and polish it. `orchestrator.py`'s `phase_report` names reports
`{ts}-{slug}.md`, where `slug` is the finding's `name` cut to 50 chars
(`finding-{n}` for raw nuclei findings, which have no top-level `name`). That slug is
not a unique identifier:

- the same nuclei `info.name` fires on many hosts;
- `"Header injection: {header} reflected"` doesn't include the host
  (`test_header_injection()` keeps the URL in `host`, not in `name`);
- `"Hidden parameters discovered: {url}"` (`phase_scan`'s ffuf step) collides
  across every URL on one host once the 50-char cut is applied.

`reports/` is created with `mkdir(exist_ok=True)` (`claude_validate_and_report()`)
and is never cleared between nightly runs, so it accumulates reports across
many nights. Two earlier review rounds of F-3087 showed filename heuristics
(first a bare fallback, then a slug substring match) attaching the wrong
host's draft, or a previous night's draft, to a finding — and that wrong
draft then went into the LLM polish step.

## Decision

A report's identity is the finding JSON `orchestrator.py` already embeds as
the last `## Raw Finding` block of every report it writes
(`claude_validate_and_report()`):

- `finding_shapes.finding_key(raw)` hashes the identity fields only: the
  full (untruncated) display name, `template-id`, `type`, and the target
  (`matched-at`, `url`, `host` or `target` — the same precedence
  `orchestrator.py`'s `_target_url()` uses). `poc_*`, `triage_note` and
  `timestamp` are excluded, so a `poc_results.json` entry and the same
  finding embedded in its own report always hash to the same key.
- `finding_shapes.report_finding(path)` parses the fenced JSON after the
  **last** `## Raw Finding` heading in a report. Any parse error, or a
  missing block, returns `None` — that report is then never assigned to any
  finding.
- `finding_shapes.assign_reports()` matches each finding to the newest
  report (by mtime, then filename) whose embedded finding has an equal
  `finding_key`, ignoring any report older than the findings file being
  read (it predates this run's PoC results) and `*-CHAIN-ANALYSIS.md`
  summaries. No key match means no draft — the tools never guess.
- `deduplicate()` is keyed on `finding_key()` too, which also fixes the
  param-discovery truncation collision inside one run.
- Which findings file is read is decided once, in
  `finding_shapes.load_findings_file()`: `poc_results.json`, then
  `triaged_findings.json`, then `raw_findings.json`, except that a
  `poc_results.json` older than `triaged_findings.json` is skipped as a
  previous run's (e.g. after a `--phases recon scan`-only night).
- The filename slug is now cosmetic only; both tools call the same
  `rank_findings()` / `assign_reports()` so rank N means the same finding in
  `morning-review.py --top N` and `polish-report.py --rank N`.

## Alternatives considered

- **Hash in the filename** (`{ts}-{slug}-{key}.md`): needs an
  `orchestrator.py` write-path change and doesn't cover reports already on
  disk.
- **A reports index** (`reports/index.json`, or a `report_path` written
  back into `poc_results.json`): adds new mutable state that can drift or
  go stale across nights, and still doesn't cover existing reports.
- **Slug plus a host substring check in the report body**: still a
  heuristic — the LLM-written prose can legitimately mention other hosts.

## Consequences

- Exact and backward compatible: every report `orchestrator.py` has ever
  written carries the `## Raw Finding` block, so old reports keep matching.
- No `orchestrator.py` write-path change and no new state file.
- Matching doesn't depend on iteration order, so `--top N` and `--rank N`
  agree with each other.
- Reads every report once per invocation — fine for a hand-run CLI over
  tens of files, not meant to scale past that.
- If `orchestrator.py` ever stops writing the `Raw Finding` block, or
  changes its format, nothing gets a draft (fails safe: no wrong draft, not
  a wrong one). `scripts/test-morning-review-findings.sh` builds reports in
  that exact format, so a change there is caught by CI.
- Reports from a run before the current findings file are deliberately
  ignored, even if their key happens to match.
- Rollback: revert the PR; `morning-review.py`/`polish-report.py` go back to
  the broken slug-substring match (not recommended — that's the bug this
  ADR fixes).
