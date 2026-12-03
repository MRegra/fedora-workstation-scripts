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
# (~:821), a JS secret finding (~:842), and a raw nuclei JSON line (~:782)
# whose severity lives under info.severity, not top-level "severity" — none
# of these carry an "id", "category", top-level "url" or "poc_confirmed".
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
]
(out / "triaged_findings.json").write_text(json.dumps(scan_findings, indent=2))

# phase_poc spreads {**finding, "poc_status": ...}. Only the param-discovery
# branch unconditionally sets poc_status == "confirmed" (orchestrator.py
# ~line 1420: "Hidden params discovered — include in XSS/SQLi tests
# above"); everything else here falls into phase_poc's default branch.
# orchestrator.py never writes a "poc_confirmed" boolean.
poc_results = []
for f in scan_findings:
    if f.get("type") == "param-discovery":
        poc_results.append({**f, "poc_status": "confirmed",
                             "poc_note": "Hidden params discovered — include in XSS/SQLi tests above"})
    else:
        poc_results.append({**f, "poc_status": "not_applicable",
                             "poc_note": "Manual verification required — check poc_results.json"})
(out / "poc_results.json").write_text(json.dumps(poc_results, indent=2))

# phase_report names reports f"{ts}-{slug}.md" where slug is
# finding.get("name") or, for nuclei-shaped findings with no top-level
# "name", info.name (orchestrator.py ~line 544).
reports_dir = out / "reports"
slugs = []
for i, f in enumerate(scan_findings):
    slug = slugify(display_name(f))
    slugs.append(slug)
    (reports_dir / f"202612030101{i:02d}-{slug}.md").write_text(
        f"# {display_name(f)}\n\nDraft report body.\n"
    )

(out / "_fixture_slugs.json").write_text(json.dumps(slugs))
PYEOF

NUCLEI_SLUG="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))[3])" "$OUT/_fixture_slugs.json")"

# --- morning-review.py must report all 4 findings, not collapse to 1 ---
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

if echo "$review_out" | grep -q "Total findings: 4"; then
    pass "morning-review.py shows all 4 findings (nmap/secret/param-discovery/nuclei), not 1"
else
    bad "morning-review.py did not report 'Total findings: 4'. Output:\n$review_out"
fi

if echo "$review_out" | grep -q "1. \[CRITICAL\]"; then
    pass "the critical nuclei finding (info.severity) is labeled CRITICAL and ranked first"
else
    bad "the critical nuclei finding was not ranked/labeled CRITICAL first. Output:\n$review_out"
fi

if echo "$review_out" | grep -q "PoC: YES"; then
    pass "the poc_status == 'confirmed' finding is reflected as PoC: YES"
else
    bad "no finding showed 'PoC: YES' for the confirmed param-discovery finding. Output:\n$review_out"
fi

if echo "$review_out" | grep -q "no draft report found"; then
    bad "a finding with a matching report under reports/ was shown as having no draft"
else
    pass "every fixture finding resolved to a draft report"
fi

# --- polish-report.py's find_report_by_rank() must resolve rank 1 to the
#     critical nuclei finding and its own report, not a fallback to the
#     alphabetically first report or another finding's report ---
lookup_out="$(cd "$AGENT_DIR" && python3 -c "
import sys
sys.path.insert(0, '.')
import importlib.util
spec = importlib.util.spec_from_file_location('polish_report', 'polish-report.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
from pathlib import Path
report_path, finding = mod.find_report_by_rank(Path('$OUT'), 1)
print('REPORT_PATH=%s' % report_path)
print('FINDING_TITLE=%s' % (finding.get('title') if finding else None))
" 2>&1)"

if echo "$lookup_out" | grep -q "FINDING_TITLE=Log4Shell RCE"; then
    pass "polish-report.py find_report_by_rank() resolves rank 1 to the critical nuclei finding"
else
    bad "polish-report.py find_report_by_rank() did not resolve to the top-ranked finding. Output:\n$lookup_out"
fi

if echo "$lookup_out" | grep -q "REPORT_PATH=.*$NUCLEI_SLUG"; then
    pass "polish-report.py find_report_by_rank() returns the nuclei finding's own report, not another finding's"
else
    bad "polish-report.py find_report_by_rank() did not return the matching report. Output:\n$lookup_out"
fi

exit $status
