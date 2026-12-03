#!/usr/bin/env python3
"""
Morning triage — reads overnight findings and shows a ranked, actionable summary.

Usage:
  python3 morning-review.py                    # reads ./output/
  python3 morning-review.py --dir ./output/    # explicit path
  python3 morning-review.py --top 3            # show top 3 only
"""

import argparse
import json
import os
import sys
from pathlib import Path

# python3 -I (isolated mode, used by the test suite and recommended for
# running untrusted scripts) drops the script's own directory from
# sys.path, so the sibling import below would otherwise fail with
# ModuleNotFoundError. Add it back explicitly.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from finding_shapes import assign_reports, rank_findings

CATEGORY_TIME = {
    "idor": 20, "auth": 20, "sqli": 15, "ssrf": 15, "ssti": 15,
    "xss": 10, "cors": 10, "lfi": 10, "redirect": 8, "header-injection": 8,
    "secret": 8, "logic": 20, "misconfiguration": 8, "exposure": 6,
}

RESET = "\033[0m"
RED = "\033[31m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"

def _color(text, code):
    return f"{code}{text}{RESET}" if sys.stdout.isatty() else text

def _severity_color(s):
    s = s.lower()
    if s == "critical": return _color(s.upper(), RED + BOLD)
    if s == "high": return _color(s.upper(), RED)
    if s == "medium": return _color(s.upper(), YELLOW)
    return _color(s.upper(), DIM)

def _est_time(f):
    cat = f.get("category", "").lower()
    return CATEGORY_TIME.get(cat, 12)

def load_findings(output_dir):
    # orchestrator.py never writes a consolidated findings.json. Each phase
    # writes its own file: poc_results.json (phase_poc, most complete —
    # includes poc_status/poc_confirmed) or, if PoC wasn't run yet,
    # triaged_findings.json (phase_scan). Mirror orchestrator.py's
    # phase_report fallback order so morning-review sees what actually ran.
    # The path is also returned so assign_reports() can ignore reports from
    # before this run (reports/ is never cleared between nightly runs).
    for name in ("poc_results.json", "triaged_findings.json", "raw_findings.json"):
        fpath = output_dir / name
        if fpath.exists():
            with open(fpath) as f:
                data = json.load(f)
            raw = data if isinstance(data, list) else data.get("findings", [])
            return raw, fpath
    return [], None

def print_header(output_dir, findings):
    total = len(findings)
    by_sev = {}
    for f in findings:
        s = f.get("severity", "info").lower()
        by_sev[s] = by_sev.get(s, 0) + 1

    print(_color("\n╔══════════════════════════════════════════════════╗", CYAN))
    print(_color("║         OVERNIGHT FINDINGS — MORNING REVIEW       ║", CYAN + BOLD))
    print(_color("╚══════════════════════════════════════════════════╝", CYAN))
    print(f"\n  Output: {output_dir}")
    print(f"  Total findings: {_color(str(total), BOLD)}", end="  ")
    for sev in ["critical", "high", "medium", "low"]:
        n = by_sev.get(sev, 0)
        if n:
            print(f"{_severity_color(sev)}: {n}", end="  ")
    print()

def print_finding(rank, f, report_path):
    sev = f.get("severity", "info")
    cat = f.get("category", "unknown")
    url = f.get("url", f.get("target", "—"))
    title = f.get("title", f"{cat} on {url[:60]}")
    poc = f.get("poc_confirmed", False)
    source = f.get("source", "scan")
    est = _est_time(f)

    print(f"\n  {_color(str(rank), BOLD + CYAN)}. [{_severity_color(sev)}] {title}")
    print(f"     URL     : {url[:90]}")
    print(f"     Category: {cat}  |  Source: {source}  |  PoC: {'YES' if poc else 'no'}  |  Est. submit time: ~{est} min")

    evidence = f.get("evidence", [])
    if evidence:
        print(f"     Evidence: {evidence[0][:100]}")

    if report_path:
        print(f"     Draft   : {report_path}")
    else:
        print(f"     Draft   : {_color('no draft report found', DIM)}")

def print_summary(ranked, report_paths):
    total_time = sum(_est_time(f) for f in ranked)
    with_poc = sum(1 for f in ranked if f.get("poc_confirmed"))
    with_draft = sum(1 for p in report_paths if p is not None)

    print(_color("\n  ─────────────────────────────────────────────", DIM))
    print(f"  Findings shown: {len(ranked)}  |  With PoC: {with_poc}  |  With draft: {with_draft}")
    print(f"  Total submit time estimate: ~{total_time} min")
    print()

def print_next_steps(ranked, platform, output_dir):
    print(_color("  WHAT TO DO NOW (1-hour routine):", BOLD))
    print()
    print("  1. Pick the top 1–2 findings above (prioritize: has PoC + high severity)")
    print("  2. Polish the draft report:")
    print(f"       python3 polish-report.py --dir {output_dir} --rank 1 --platform {platform}")
    print("  3. Review the polished output, paste into the platform, submit")
    print("  4. Queue tonight's run:")
    print(f"       python3 orchestrator.py --scope scope.yaml &")
    print()
    print(_color("  TIP: Submit no more than 2 reports per day. Quality over speed.", DIM))
    print()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="./output", help="Output directory from orchestrator")
    ap.add_argument("--top", type=int, default=5, help="Show top N findings (default: 5)")
    ap.add_argument("--platform", default="intigriti", choices=["intigriti", "bugcrowd"])
    ap.add_argument("--all", action="store_true", help="Show all findings, not just top N")
    args = ap.parse_args()

    output_dir = Path(args.dir)
    if not output_dir.exists():
        print(f"Output directory not found: {output_dir}", file=sys.stderr)
        sys.exit(1)

    raw, findings_path = load_findings(output_dir)
    if not raw:
        print(f"\n  No poc_results.json/triaged_findings.json/raw_findings.json in {output_dir}. "
              f"Did the orchestrator run?\n")
        sys.exit(0)

    findings = rank_findings(raw)

    print_header(output_dir, findings)

    show = findings if args.all else findings[: args.top]
    report_paths = assign_reports(show, output_dir, findings_path)
    for i, (f, rpath) in enumerate(zip(show, report_paths), 1):
        print_finding(i, f, rpath)
        f["_rank"] = i  # tag for polish-report

    print_summary(show, report_paths)
    print_next_steps(show, args.platform, output_dir)


if __name__ == "__main__":
    main()
