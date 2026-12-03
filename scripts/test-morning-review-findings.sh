#!/usr/bin/env bash
# Regression test for F-3087: morning-review.py and polish-report.py read
# output/findings.json, a file orchestrator.py never writes. orchestrator.py's
# phase_scan writes raw_findings.json/triaged_findings.json and phase_poc
# writes poc_results.json (see orchestrator.py phase_report's own fallback
# order at ~line 1463) — no phase ever writes a consolidated findings.json.
# Before the first fix, load_findings()/find_report_by_rank() only looked at
# findings.json, so the documented daily-workflow.md routine
# ("python3 morning-review.py --dir output/") always reported zero findings.
#
# A later review round found that fixing the filename wasn't enough: the
# fixture used an invented shape (top-level id/category/url/poc_confirmed,
# a reports/<id>.md filename) that orchestrator.py never actually writes.
# On real orchestrator.py output — nmap/secret-exposure/param-discovery
# dicts with name/type/host, and raw nuclei JSON with info.severity — the
# readers collapsed every finding into one "[INFO] unknown on —" row, never
# credited a confirmed PoC, and always fell back to the alphabetically
# first report. This fixture is rebuilt from orchestrator.py's real shapes
# (via finding_shapes.py, shared by morning-review.py/polish-report.py) so
# it actually guards those fixes.
#
# A third review round found two more gaps on *that* fixture, because it
# gave every finding its own report and no CHAIN-ANALYSIS file — not what
# orchestrator.py actually produces:
#   1. phase_report (orchestrator.py claude_validate_and_report) only ever
#      sees state["triaged_findings"] = confirmed + partial poc_results
#      (phase_poc, ~:1457); not_applicable/needs_manual findings, and ones
#      Claude rejects as false positives, never get a report. It also
#      writes a {ts}-CHAIN-ANALYSIS.md into the same reports/ dir whenever
#      2+ findings were reported (:565/:608). assign_reports() was handing
#      those report-less findings someone else's report (or the chain
#      analysis) instead of resolving to "no draft report found".
#   2. deduplicate()'s (category, url, severity) key used the first nuclei
#      tag as category, so two distinct critical CVEs hitting the same
#      endpoint (same first tag, e.g. "cve") collapsed into one row, and
#      polish-report.py (which didn't dedup at all) ranked differently
#      from morning-review.py.
# This fixture now mirrors phase_poc's real confirmed/partial split (only
# the secret-exposure and param-discovery findings are "confirmed"; nmap
# and both nuclei CVEs are not_applicable/needs_manual) and writes a
# CHAIN-ANALYSIS.md alongside the two real per-finding reports, so it
# actually catches both regressions.
#
# Usage: bash scripts/test-morning-review-findings.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$HERE/../bug-bounty-agent"
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

status=0
pass() { printf 'ok     %s\n' "$1"; }
bad()  { printf 'NOT OK %s\n' "$1"; status=1; }

OUT="$WORK/output"
mkdir -p "$OUT/reports"

# Build the fixture with python so the finding shapes and the report
# filenames use the real algorithms orchestrator.py/finding_shapes.py use
# (slug of the finding's name, or info.name for nuclei-shaped findings),
# instead of hand-typed JSON that drifts from the real schema again.
python3 -I - "$AGENT_DIR" "$OUT" <<'PYEOF'
import json
import sys
from pathlib import Path

agent_dir, out = sys.argv[1], Path(sys.argv[2])
sys.path.insert(0, agent_dir)
from finding_shapes import display_name, slugify

# Shapes orchestrator.py's phase_scan actually writes to
# triaged_findings.json: nmap (orchestrator.py ~:801), ffuf param-discovery
# (~:821), a JS secret finding (~:842), and two raw nuclei JSON findings
# (~:782) whose severity lives under info.severity, not top-level
# "severity" — none of these carry an "id", "category", top-level "url" or
# "poc_confirmed". The two nuclei findings share a host/matched-at and the
# first info.tags entry ("cve"), to guard against deduplicate() collapsing
# distinct CVEs that merely share a tag.
scan_findings = [
    {"name": "Interesting open ports: db.internal.test", "type": "nmap",
     "host": "db.internal.test", "open_ports": ["6379"],
     "triage_note": "Ports ['6379'] open — review for admin panels, debug endpoints, databases"},
    {"name": "Secret exposed in JS: aws_key", "type": "secret-exposure",
     "host": "https://app.example.test/assets/main.js", "secret_type": "aws_key",
     "snippet": "AKIA...REDACTED...",
     "triage_note": "aws_key found in public JS file — verify if live credential"},
    {"name": "Hidden parameters discovered: https://app.example.test/", "type": "param-discovery",
     "host": "https://app.example.test/", "discovered_params": ["debug"],
     "triage_note": "Parameters ['debug'] not in normal page flow — test for injection"},
    {"template-id": "CVE-2021-44228",
     "info": {"name": "Log4Shell RCE", "severity": "critical", "tags": ["cve", "rce"]},
     "host": "https://app.example.test", "matched-at": "https://app.example.test/api/lookup"},
    {"template-id": "CVE-2022-22965",
     "info": {"name": "Spring4Shell RCE", "severity": "critical", "tags": ["cve", "rce"]},
     "host": "https://app.example.test", "matched-at": "https://app.example.test/api/lookup"},
]
(out / "triaged_findings.json").write_text(json.dumps(scan_findings, indent=2))

# phase_poc spreads {**finding, "poc_status": ...}. Only the secret-exposure
# branch (_poc_secret, always "confirmed" once a secret is found in public
# JS) and the param-discovery branch (explicit "confirmed" at ~:1427)
# produce a confirmed PoC here; nmap and both nuclei CVEs fall into
# phase_poc's default branch (_categorize() returns "generic" for all
# three, since none of their name/template-id/tags match a known
# category), so they land on not_applicable. orchestrator.py never writes
# a "poc_confirmed" boolean.
CONFIRMED_NAMES = {"Secret exposed in JS: aws_key", "Hidden parameters discovered: https://app.example.test/"}
poc_results = []
for f in scan_findings:
    if f.get("name") in CONFIRMED_NAMES:
        poc_results.append({**f, "poc_status": "confirmed",
                             "poc_note": "Confirmed during PoC phase"})
    else:
        poc_results.append({**f, "poc_status": "not_applicable",
                             "poc_note": "Manual verification required — check poc_results.json"})
(out / "poc_results.json").write_text(json.dumps(poc_results, indent=2))

# phase_report (claude_validate_and_report) only ever receives
# state["triaged_findings"] = confirmed + partial poc_results
# (orchestrator.py ~:1457) — not_applicable findings never reach it, so
# nmap and both nuclei CVEs get NO report. It writes one {ts}-{slug}.md per
# reported finding (slug = name, or info.name for nuclei — orchestrator.py
# ~:544), and because 2+ findings were reported it also writes a
# {ts}-CHAIN-ANALYSIS.md into the same reports/ dir (~:565/:608). That
# chain-analysis file is not any single finding's draft and must never be
# assigned to one.
reported = [f for f in poc_results if f.get("poc_status") == "confirmed"]
reports_dir = out / "reports"
reported_slugs = []
for i, f in enumerate(reported):
    slug = slugify(display_name(f))
    reported_slugs.append(slug)
    (reports_dir / f"202612030101{i:02d}-{slug}.md").write_text(
        f"# {display_name(f)}\n\nDraft report body.\n"
    )
if len(reported) >= 2:
    (reports_dir / "20261203010199-CHAIN-ANALYSIS.md").write_text(
        "# Attack Chain Analysis\n\nNot any single finding's draft report.\n"
    )

nuclei_slugs = [slugify(display_name(f)) for f in scan_findings if "template-id" in f]
(out / "_fixture_slugs.json").write_text(json.dumps({
    "reported": reported_slugs,
    "nuclei": nuclei_slugs,
}))
PYEOF

LOG4SHELL_SLUG="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['nuclei'][0])" "$OUT/_fixture_slugs.json")"

# --- morning-review.py must report all 5 findings, not collapse the two
#     critical nuclei CVEs (same host/matched-at, same first tag) into 1 ---
review_out="$(cd "$AGENT_DIR" && python3 morning-review.py --dir "$OUT" --all 2>&1)"
review_status=$?

if [[ $review_status -ne 0 ]]; then
    bad "morning-review.py exited $review_status: $review_out"
else
    pass "morning-review.py exits 0 on real orchestrator.py output"
fi

if echo "$review_out" | grep -qi "Did the orchestrator run"; then
    bad "morning-review.py reported no findings against real triaged_findings.json/poc_results.json"
else
    pass "morning-review.py does not fall back to 'Did the orchestrator run?'"
fi

if echo "$review_out" | grep -q "Total findings: 5"; then
    pass "morning-review.py shows all 5 findings (nmap/secret/param-discovery/2 nuclei CVEs), not 1"
else
    bad "morning-review.py did not report 'Total findings: 5'. Output:\n$review_out"
fi

if echo "$review_out" | grep -q "Log4Shell RCE" && echo "$review_out" | grep -q "Spring4Shell RCE"; then
    pass "both critical nuclei CVEs are shown — deduplicate() did not collapse them on a shared tag/url"
else
    bad "one of the two distinct critical CVEs was dropped by deduplicate(). Output:\n$review_out"
fi

if echo "$review_out" | grep -q "1. \[CRITICAL\] Log4Shell RCE"; then
    pass "the critical nuclei finding (info.severity) is labeled CRITICAL and ranked first"
else
    bad "the critical nuclei finding was not ranked/labeled CRITICAL first. Output:\n$review_out"
fi

if echo "$review_out" | grep -q "PoC: YES"; then
    pass "the poc_status == 'confirmed' finding is reflected as PoC: YES"
else
    bad "no finding showed 'PoC: YES' for a confirmed finding. Output:\n$review_out"
fi

# phase_report never reports on not_applicable findings (nmap, both nuclei
# CVEs here) — they must show "no draft report found", never another
# finding's report or the CHAIN-ANALYSIS.md summary.
if echo "$review_out" | grep -A3 "1\. \[CRITICAL\] Log4Shell RCE" | grep -q "no draft report found"; then
    pass "the top-ranked finding with no report of its own shows 'no draft report found'"
else
    bad "the top-ranked finding (no report in phase_report's output) did not show 'no draft report found'. Output:\n$review_out"
fi

if echo "$review_out" | grep -q "CHAIN-ANALYSIS"; then
    bad "CHAIN-ANALYSIS.md (not any single finding's draft) was shown as a Draft"
else
    pass "CHAIN-ANALYSIS.md is never assigned to a finding as its draft"
fi

# --- polish-report.py's find_report_by_rank() must resolve rank 1 to the
#     critical nuclei finding with NO report (not a fallback to another
#     finding's report or CHAIN-ANALYSIS.md) ---
lookup() {
    cd "$AGENT_DIR" && python3 -c "
import sys
sys.path.insert(0, '.')
import importlib.util
spec = importlib.util.spec_from_file_location('polish_report', 'polish-report.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
from pathlib import Path
report_path, finding = mod.find_report_by_rank(Path('$OUT'), $1)
print('REPORT_PATH=%s' % report_path)
print('FINDING_TITLE=%s' % (finding.get('title') if finding else None))
" 2>&1
}

rank1_out="$(lookup 1)"
if echo "$rank1_out" | grep -q "FINDING_TITLE=Log4Shell RCE"; then
    pass "polish-report.py find_report_by_rank() resolves rank 1 to the top-ranked finding"
else
    bad "polish-report.py find_report_by_rank() did not resolve rank 1 to Log4Shell RCE. Output:\n$rank1_out"
fi

if echo "$rank1_out" | grep -q "REPORT_PATH=None"; then
    pass "rank 1 (no report in phase_report's output) resolves to no report, not a fallback"
else
    bad "rank 1 should have no report (phase_report never reported on it), got:\n$rank1_out"
fi

# Rank 3 (the confirmed secret-exposure finding, by score) must resolve to
# its own report, not the chain analysis or the param-discovery report.
rank3_out="$(lookup 3)"
if echo "$rank3_out" | grep -q "REPORT_PATH=.*$LOG4SHELL_SLUG\|REPORT_PATH=.*CHAIN-ANALYSIS\|REPORT_PATH=None"; then
    bad "a confirmed, reported finding resolved to the wrong report. Output:\n$rank3_out"
else
    pass "a confirmed, reported finding resolves to its own report, not CHAIN-ANALYSIS or another finding's"
fi

exit $status
