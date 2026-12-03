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
# A fourth review round (adversary, round 3) proved that even an exact
# slug match isn't a unique finding id: orchestrator.py gives the same
# name to a nuclei template firing on several hosts, to "Header injection:
# X reflected" on every target, and (after the 50-char slug cut) to every
# URL's "Hidden parameters discovered: {url}" on one host. assign_reports()
# now matches on finding_shapes.finding_key() — a hash of the untruncated
# identity fields parsed back out of the report's own embedded
# '## Raw Finding' json block — instead of any filename slug. Cases A-E
# below build reports in that real format (header + LLM body + the
# '## Raw Finding' block orchestrator.py always appends) and were each
# confirmed to FAIL against the slug-matching assign_reports() on commit
# 10c4117 before this fix (see the PR description for that run's output).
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
python3 -I - "$AGENT_DIR" "$WORK" <<'PYEOF'
import json
import os
import sys
import time
from pathlib import Path

agent_dir, work = sys.argv[1], Path(sys.argv[2])
sys.path.insert(0, agent_dir)
from finding_shapes import display_name, slugify

out = work / "output"
(out / "reports").mkdir(parents=True, exist_ok=True)


def write_report(path, finding, body="Draft report body."):
    """Mirror orchestrator.py's claude_validate_and_report(): header, LLM
    body, then the finding's own JSON as the LAST '## Raw Finding' section
    — the only thing assign_reports() now trusts to identify a report."""
    path.write_text(
        f"# {display_name(finding)}\n\n"
        f"**Program:** demo | **Platform:** intigriti | **Generated:** now\n\n"
        f"---\n\n{body}\n\n"
        f"---\n\n## Raw Finding\n\n```json\n{json.dumps(finding, indent=2)}\n```\n",
        encoding="utf-8",
    )


def age_files(paths, mtime):
    for p in paths:
        os.utime(p, (mtime, mtime))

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
poc_path = out / "poc_results.json"
poc_path.write_text(json.dumps(poc_results, indent=2))
base = time.time()
age_files([poc_path], base)

# phase_report (claude_validate_and_report) only ever receives
# state["triaged_findings"] = confirmed + partial poc_results
# (orchestrator.py ~:1457) — not_applicable findings never reach it, so
# nmap and both nuclei CVEs get NO report. It writes one {ts}-{slug}.md per
# reported finding (slug = name, or info.name for nuclei — orchestrator.py
# ~:544), and because 2+ findings were reported it also writes a
# {ts}-CHAIN-ANALYSIS.md into the same reports/ dir (~:565/:608). That
# chain-analysis file is not any single finding's draft and must never be
# assigned to one. Reports are always written after poc_results.json in a
# real run, so they're aged to a later mtime here too.
reported = [f for f in poc_results if f.get("poc_status") == "confirmed"]
reports_dir = out / "reports"
reported_slugs = []
report_paths = []
for i, f in enumerate(reported):
    slug = slugify(display_name(f))
    reported_slugs.append(slug)
    p = reports_dir / f"202612030101{i:02d}-{slug}.md"
    write_report(p, f)
    report_paths.append(p)
if len(reported) >= 2:
    chain_path = reports_dir / "20261203010199-CHAIN-ANALYSIS.md"
    chain_path.write_text(
        "# Attack Chain Analysis\n\nNot any single finding's draft report.\n"
    )
    report_paths.append(chain_path)
age_files(report_paths, base + 10)

nuclei_slugs = [slugify(display_name(f)) for f in scan_findings if "template-id" in f]
(out / "_fixture_slugs.json").write_text(json.dumps({
    "reported": reported_slugs,
    "nuclei": nuclei_slugs,
}))

# --- Case A: the same nuclei finding on two hosts, only one reported.
# Under the old slug-substring match both shared one id; assign_reports()
# must now key on finding_key() (which includes the target), so rank 1
# (host a, no report) resolves to None and rank 2 (host b) to its own
# report, never the other host's.
case_a = work / "caseA" / "output"
(case_a / "reports").mkdir(parents=True)
finding_a_host_a = {"template-id": "CVE-2021-44228",
                     "info": {"name": "Log4Shell RCE", "severity": "critical", "tags": ["cve", "rce"]},
                     "host": "https://a.example.test", "matched-at": "https://a.example.test/api",
                     "poc_status": "confirmed", "poc_note": "Confirmed during PoC phase"}
finding_a_host_b = {**finding_a_host_a, "host": "https://b.example.test",
                    "matched-at": "https://b.example.test/api"}
a_poc = case_a / "poc_results.json"
a_poc.write_text(json.dumps([finding_a_host_a, finding_a_host_b], indent=2))
age_files([a_poc], base)
a_report_b = case_a / "reports" / "20261203010100-Log4Shell-RCE.md"
write_report(a_report_b, finding_a_host_b)
age_files([a_report_b], base + 10)

# --- Case B: a backdated report from a previous night for a different
# host, plus tonight's report for tonight's finding. Rank 1 must resolve
# to tonight's report, never last night's stale one.
case_b = work / "caseB" / "output"
(case_b / "reports").mkdir(parents=True)
finding_b_tonight = {"template-id": "CVE-2021-44228",
                      "info": {"name": "Log4Shell RCE", "severity": "critical", "tags": ["cve", "rce"]},
                      "host": "https://new.example.test", "matched-at": "https://new.example.test/api",
                      "poc_status": "confirmed", "poc_note": "Confirmed during PoC phase"}
finding_b_last_night = {**finding_b_tonight, "host": "https://old.example.test",
                         "matched-at": "https://old.example.test/api"}
b_poc = case_b / "poc_results.json"
b_poc.write_text(json.dumps([finding_b_tonight], indent=2))
age_files([b_poc], base)
b_report_old = case_b / "reports" / "20261202010100-Log4Shell-RCE.md"
write_report(b_report_old, finding_b_last_night)
age_files([b_report_old], base - 100000)  # last night, well before tonight's poc_results.json
b_report_new = case_b / "reports" / "20261203010100-Log4Shell-RCE.md"
write_report(b_report_new, finding_b_tonight)
age_files([b_report_new], base + 10)

# --- Case C: header injection with the same display name on two targets
# (orchestrator.py keeps the URL in "host", not in the name). Each must
# resolve to its own report.
case_c = work / "caseC" / "output"
(case_c / "reports").mkdir(parents=True)
finding_c1 = {"name": "Header injection: X-Forwarded-Host reflected", "type": "header-injection",
              "host": "https://t1.example.test", "poc_status": "confirmed"}
finding_c2 = {**finding_c1, "host": "https://t2.example.test"}
c_poc = case_c / "poc_results.json"
c_poc.write_text(json.dumps([finding_c1, finding_c2], indent=2))
age_files([c_poc], base)
c_report_1 = case_c / "reports" / "20261203010100-Header-injection-X-Forwarded-Host-reflect.md"
c_report_2 = case_c / "reports" / "20261203010101-Header-injection-X-Forwarded-Host-reflect.md"
write_report(c_report_1, finding_c1)
write_report(c_report_2, finding_c2)
age_files([c_report_1, c_report_2], base + 10)

# --- Case D: two param-discovery findings on one host whose names are
# identical after the slug's 50-char cut (the URLs differ only after
# character 19). Both must survive dedup() and each resolve to its own
# report.
case_d = work / "caseD" / "output"
(case_d / "reports").mkdir(parents=True)
url_d1 = "https://example.test/x?a=1"
url_d2 = "https://example.test/x?a=2"
finding_d1 = {"name": f"Hidden parameters discovered: {url_d1}", "type": "param-discovery",
              "host": "https://example.test", "matched-at": url_d1, "poc_status": "confirmed"}
finding_d2 = {"name": f"Hidden parameters discovered: {url_d2}", "type": "param-discovery",
              "host": "https://example.test", "matched-at": url_d2, "poc_status": "confirmed"}
assert slugify(display_name(finding_d1)) == slugify(display_name(finding_d2)), "fixture bug: case D names must collide after the 50-char slug cut"
d_poc = case_d / "poc_results.json"
d_poc.write_text(json.dumps([finding_d1, finding_d2], indent=2))
age_files([d_poc], base)
d_report_1 = case_d / "reports" / "20261203010100-Hidden-parameters-discovered-https-exam.md"
d_report_2 = case_d / "reports" / "20261203010101-Hidden-parameters-discovered-https-exam.md"
write_report(d_report_1, finding_d1)
write_report(d_report_2, finding_d2)
age_files([d_report_1, d_report_2], base + 10)

# --- Case E: a report whose '## Raw Finding' block is missing/malformed
# must never be assigned to any finding.
case_e = work / "caseE" / "output"
(case_e / "reports").mkdir(parents=True)
finding_e = {"name": "Broken Report Test", "type": "misconfiguration",
             "host": "https://broken.example.test", "poc_status": "confirmed"}
e_poc = case_e / "poc_results.json"
e_poc.write_text(json.dumps([finding_e], indent=2))
age_files([e_poc], base)
e_report = case_e / "reports" / "20261203010100-Broken-Report-Test.md"
e_report.write_text("# Broken Report Test\n\nNo Raw Finding section at all.\n")
age_files([e_report], base + 10)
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
    local dir="$1" rank="$2"
    cd "$AGENT_DIR" && python3 -c "
import sys
sys.path.insert(0, '.')
import importlib.util
spec = importlib.util.spec_from_file_location('polish_report', 'polish-report.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
from pathlib import Path
report_path, finding = mod.find_report_by_rank(Path('$dir'), $rank)
print('REPORT_PATH=%s' % report_path)
print('FINDING_TITLE=%s' % (finding.get('title') if finding else None))
" 2>&1
}

rank1_out="$(lookup "$OUT" 1)"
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
rank3_out="$(lookup "$OUT" 3)"
if echo "$rank3_out" | grep -q "REPORT_PATH=.*$LOG4SHELL_SLUG\|REPORT_PATH=.*CHAIN-ANALYSIS\|REPORT_PATH=None"; then
    bad "a confirmed, reported finding resolved to the wrong report. Output:\n$rank3_out"
else
    pass "a confirmed, reported finding resolves to its own report, not CHAIN-ANALYSIS or another finding's"
fi

# --- Case A: same nuclei finding on two hosts, only host b reported.
#     Rank 1 (host a) must resolve to no report; rank 2 (host b) to its own. ---
CASE_A="$WORK/caseA/output"
a_rank1="$(lookup "$CASE_A" 1)"
if echo "$a_rank1" | grep -q "REPORT_PATH=None"; then
    pass "case A: host a (no report of its own) resolves to no report, not host b's"
else
    bad "case A: host a should have no report, got:\n$a_rank1"
fi
a_rank2="$(lookup "$CASE_A" 2)"
if echo "$a_rank2" | grep -q "REPORT_PATH=.*20261203010100-Log4Shell-RCE.md"; then
    pass "case A: host b resolves to its own report"
else
    bad "case A: host b did not resolve to its report. Output:\n$a_rank2"
fi
a_review="$(cd "$AGENT_DIR" && python3 morning-review.py --dir "$CASE_A" --all 2>&1)"
if echo "$a_review" | grep -q "no draft report found"; then
    pass "case A: morning-review.py shows 'no draft report found' for the unreported host"
else
    bad "case A: morning-review.py did not show 'no draft report found'. Output:\n$a_review"
fi

# --- Case B: a backdated report from last night for a different host,
#     plus tonight's report. Rank 1 must resolve to tonight's report. ---
CASE_B="$WORK/caseB/output"
b_rank1="$(lookup "$CASE_B" 1)"
if echo "$b_rank1" | grep -q "REPORT_PATH=.*20261203010100-Log4Shell-RCE.md"; then
    pass "case B: rank 1 resolves to tonight's report, not last night's stale one"
else
    bad "case B: rank 1 did not resolve to tonight's report. Output:\n$b_rank1"
fi

# --- Case C: header injection with the same display name on two targets;
#     each must resolve to its own report. ---
CASE_C="$WORK/caseC/output"
c_rank1="$(lookup "$CASE_C" 1)"
c_rank2="$(lookup "$CASE_C" 2)"
c1_path="$(echo "$c_rank1" | sed -n 's/^REPORT_PATH=//p')"
c2_path="$(echo "$c_rank2" | sed -n 's/^REPORT_PATH=//p')"
if [[ -n "$c1_path" && "$c1_path" != "None" && -n "$c2_path" && "$c2_path" != "None" && "$c1_path" != "$c2_path" ]]; then
    pass "case C: the two same-name header-injection findings each resolve to their own distinct report"
else
    bad "case C: expected two distinct non-None reports, got rank1=$c1_path rank2=$c2_path"
fi

# --- Case D: two param-discovery URLs on one host whose names collide
#     after the 50-char slug cut; both must survive dedup and each must
#     resolve to its own report. ---
CASE_D="$WORK/caseD/output"
d_review="$(cd "$AGENT_DIR" && python3 morning-review.py --dir "$CASE_D" --all 2>&1)"
if echo "$d_review" | grep -q "Total findings: 2"; then
    pass "case D: both param-discovery findings survive dedup despite the same 50-char slug"
else
    bad "case D: expected 'Total findings: 2'. Output:\n$d_review"
fi
d_rank1="$(lookup "$CASE_D" 1)"
d_rank2="$(lookup "$CASE_D" 2)"
d1_path="$(echo "$d_rank1" | sed -n 's/^REPORT_PATH=//p')"
d2_path="$(echo "$d_rank2" | sed -n 's/^REPORT_PATH=//p')"
if [[ -n "$d1_path" && "$d1_path" != "None" && -n "$d2_path" && "$d2_path" != "None" && "$d1_path" != "$d2_path" ]]; then
    pass "case D: the two slug-colliding param-discovery findings each resolve to their own distinct report"
else
    bad "case D: expected two distinct non-None reports, got rank1=$d1_path rank2=$d2_path"
fi

# --- Case E: a report with a missing '## Raw Finding' block must never
#     be assigned to any finding. ---
CASE_E="$WORK/caseE/output"
e_rank1="$(lookup "$CASE_E" 1)"
if echo "$e_rank1" | grep -q "REPORT_PATH=None"; then
    pass "case E: a report with a missing Raw Finding block is never assigned"
else
    bad "case E: a malformed report was assigned to a finding. Output:\n$e_rank1"
fi

# --- Case F: polish-report.py's load_context() must not crash on the dict
#     poc_evidence orchestrator.py's CORS/redirect/secret PoC helpers write
#     (slicing a dict raised before polish() was ever reached). ---
f_out="$(cd "$AGENT_DIR" && python3 -c "
import importlib.util, sys
from pathlib import Path
sys.path.insert(0, '.')
spec = importlib.util.spec_from_file_location('polish_report', 'polish-report.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
ctx = mod.load_context(Path('$WORK'), {'poc_status': 'confirmed',
    'poc_evidence': {'ACAO': 'https://evil.example', 'ACAC': 'true'}})
print('CTX_OK' if 'evil.example' in ctx else 'CTX_MISSING')
" 2>&1)"
if [[ "$f_out" == *CTX_OK* ]]; then
    pass "case F: load_context() handles dict poc_evidence (CORS/redirect/secret PoC) without crashing"
else
    bad "case F: load_context() failed on dict poc_evidence. Output:\n$f_out"
fi

# --- Cases G/H: built in one python fixture step. ---
python3 -I - "$WORK" <<'PYEOF'
import json
import os
import sys
import time
from pathlib import Path

work = Path(sys.argv[1])
base = time.time() - 3600


def write_report(path, finding):
    path.write_text(
        f"# x\n\nbody\n\n---\n\n## Raw Finding\n\n```json\n{json.dumps(finding, indent=2)}\n```\n",
        encoding="utf-8",
    )


def at(path, mtime):
    os.utime(path, (mtime, mtime))

# Case G: a finding with no matched-at/url/host/target (e.g. one an LLM
# triage pass rewrote) must still match the report that embeds it — the
# normalized finding must hash to the same finding_key() as the raw one.
g = work / "caseG" / "output"
(g / "reports").mkdir(parents=True)
finding_g = {"name": "Targetless finding", "type": "other",
             "severity": "high", "poc_status": "confirmed"}
(g / "poc_results.json").write_text(json.dumps([finding_g]))
at(g / "poc_results.json", base)
write_report(g / "reports" / "20261203010100-Targetless-finding.md", finding_g)
at(g / "reports" / "20261203010100-Targetless-finding.md", base + 10)

# Case H: last night ran all phases (poc_results.json + its report);
# tonight ran `--phases recon scan` only, so triaged_findings.json is newer
# than poc_results.json. The tools must show tonight's triaged finding,
# not last night's stale PoC results.
h = work / "caseH" / "output"
(h / "reports").mkdir(parents=True)
old = {"name": "Last night finding", "type": "nmap", "host": "old.example.test",
       "poc_status": "confirmed"}
new = {"name": "Tonight finding", "type": "nmap", "host": "new.example.test"}
(h / "poc_results.json").write_text(json.dumps([old]))
at(h / "poc_results.json", base - 86400)
write_report(h / "reports" / "20261202010100-Last-night-finding.md", old)
at(h / "reports" / "20261202010100-Last-night-finding.md", base - 86000)
(h / "triaged_findings.json").write_text(json.dumps([new]))
at(h / "triaged_findings.json", base)
PYEOF

CASE_G="$WORK/caseG/output"
if lookup "$CASE_G" 1 | grep -q "REPORT_PATH=.*Targetless-finding.md"; then
    pass "case G: a finding with no target still resolves to its own report"
else
    bad "case G: target-less finding did not resolve to its report. Output:\n$(lookup "$CASE_G" 1)"
fi

CASE_H="$WORK/caseH/output"
h_rank1="$(lookup "$CASE_H" 1)"
if echo "$h_rank1" | grep -q "FINDING_TITLE=Tonight finding"; then
    pass "case H: a poc_results.json older than triaged_findings.json is treated as stale"
else
    bad "case H: stale poc_results.json was read instead of tonight's triaged_findings.json. Output:\n$h_rank1"
fi

exit $status
