#!/usr/bin/env bash
# Regression test for F-3087: morning-review.py and polish-report.py read
# output/findings.json, a file orchestrator.py never writes. orchestrator.py's
# phase_scan writes raw_findings.json/triaged_findings.json and phase_poc
# writes poc_results.json (see orchestrator.py phase_report's own fallback
# order at ~line 1463) — no phase ever writes a consolidated findings.json.
# Before this fix, load_findings()/find_report_by_rank() only looked at
# findings.json, so the documented daily-workflow.md routine
# ("python3 morning-review.py --dir output/") always reported zero findings.
#
# This builds a fixture output/ directory that reproduces what
# phase_scan + phase_poc actually write (triaged_findings.json,
# poc_results.json, plus a draft report under reports/) and asserts
# morning-review.py reports the findings instead of "No ... Did the
# orchestrator run?", and that polish-report.py's find_report_by_rank()
# (the pure lookup part, which needs no network/API key) resolves rank 1 to
# that finding.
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

cat >"$OUT/triaged_findings.json" <<'EOF'
[
  {"id": "idor-001", "name": "IDOR on /api/users/{id}", "category": "idor",
   "severity": "high", "url": "https://example.test/api/users/42",
   "evidence": ["response leaked other user's email"]}
]
EOF

cat >"$OUT/poc_results.json" <<'EOF'
[
  {"id": "idor-001", "name": "IDOR on /api/users/{id}", "category": "idor",
   "severity": "high", "url": "https://example.test/api/users/42",
   "poc_status": "confirmed", "poc_confirmed": true,
   "evidence": ["response leaked other user's email"]}
]
EOF

cat >"$OUT/reports/idor-001.md" <<'EOF'
# IDOR on /api/users/{id}
Draft report body.
EOF

# --- morning-review.py must report the finding, not "No findings" ---
review_out="$(cd "$AGENT_DIR" && python3 morning-review.py --dir "$OUT" --top 5 2>&1)"
review_status=$?

if [[ $review_status -ne 0 ]]; then
    bad "morning-review.py exited $review_status: $review_out"
elif echo "$review_out" | grep -qi "Did the orchestrator run"; then
    bad "morning-review.py reported no findings against a real poc_results.json/triaged_findings.json fixture"
else
    pass "morning-review.py exits 0 without the 'Did the orchestrator run?' fallback"
fi

if echo "$review_out" | grep -q "idor-001\|IDOR on /api/users"; then
    pass "morning-review.py lists the fixture finding"
else
    bad "morning-review.py did not list the fixture finding. Output:\n$review_out"
fi

if echo "$review_out" | grep -q "Total findings: 1"; then
    pass "morning-review.py counts exactly the 1 fixture finding (no stale findings.json double count)"
else
    bad "morning-review.py did not report 'Total findings: 1'. Output:\n$review_out"
fi

# --- polish-report.py's find_report_by_rank() must resolve rank 1 to it ---
# Call the pure lookup function directly (no ANTHROPIC_API_KEY / network needed).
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
print('FINDING_ID=%s' % (finding.get('id') if finding else None))
" 2>&1)"

if echo "$lookup_out" | grep -q "FINDING_ID=idor-001"; then
    pass "polish-report.py find_report_by_rank() resolves rank 1 to the fixture finding"
else
    bad "polish-report.py find_report_by_rank() did not resolve the fixture finding. Output:\n$lookup_out"
fi

if echo "$lookup_out" | grep -q "REPORT_PATH=None"; then
    bad "polish-report.py find_report_by_rank() returned no report path"
else
    pass "polish-report.py find_report_by_rank() returns a report path"
fi

exit $status
