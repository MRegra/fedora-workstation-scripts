"""
Shared finding-shape helpers for morning-review.py and polish-report.py.

orchestrator.py writes several different dict shapes depending on which
phase produced a finding:
  - nmap / secret-exposure / param-discovery / header-injection findings:
    {"name": ..., "type": ..., "host": ..., ...} (orchestrator.py phase_scan)
  - raw nuclei JSON lines: {"template-id": ..., "info": {"name": ...,
    "severity": ...}, "host": ..., "matched-at": ...} (phase_scan, nuclei
    branch)
  - phase_poc spreads the original finding plus "poc_status" (confirmed /
    reflected / not_confirmed / needs_manual / ...), never a boolean
    "poc_confirmed".

orchestrator.py never writes a top-level "id", "title", "category", "url"
or "poc_confirmed" — those are derived here from whichever shape actually
arrived, so morning-review.py and polish-report.py work on real output
instead of an invented schema.
"""

import re

SEVERITY_SCORE = {"critical": 100, "high": 80, "medium": 50, "low": 15, "info": 2}


def display_name(raw: dict) -> str:
    """The human name for a finding, independent of shape."""
    return (
        raw.get("name")
        or raw.get("info", {}).get("name")
        or raw.get("template-id")
        or "finding"
    )


def slugify(name: str) -> str:
    """Mirror orchestrator.py's phase_report slug — report filenames are
    f"{ts}-{slug}.md" — so finding <-> report matching works on real
    output."""
    return re.sub(r"[^a-zA-Z0-9-]", "-", name)[:50]


def normalize_finding(raw: dict) -> dict:
    """Derive id/title/severity/category/url/poc_confirmed from whatever
    shape orchestrator.py actually produced, without discarding the
    original fields (poc_evidence, triage_note, host, etc. stay available)."""
    name = display_name(raw)
    severity = (raw.get("severity") or raw.get("info", {}).get("severity") or "info").lower()
    category = (
        raw.get("category")
        or raw.get("type")
        or (raw.get("info", {}).get("tags") or [None])[0]
        or "unknown"
    )
    url = raw.get("url") or raw.get("matched-at") or raw.get("host") or raw.get("target") or "—"
    poc_confirmed = bool(raw.get("poc_confirmed")) or raw.get("poc_status") == "confirmed"

    out = dict(raw)
    out["id"] = raw.get("id") or slugify(name)
    out["title"] = raw.get("title") or name
    out["severity"] = severity
    out["category"] = category
    out["url"] = url
    out["poc_confirmed"] = poc_confirmed
    return out


def score(f: dict) -> int:
    """Ranking score — same weights morning-review.py has always used for
    severity/PoC/evidence/source, now applied to a normalized finding so
    poc_status == 'confirmed' actually earns its +15."""
    base = SEVERITY_SCORE.get(f.get("severity", "info").lower(), 2)
    poc = 15 if f.get("poc_confirmed") else 0
    evidence = min(len(f.get("evidence", [])) * 3, 15)
    browser = 10 if f.get("source") == "browser" else 0
    return base + poc + evidence + browser


def deduplicate(findings: list) -> list:
    """Drop exact repeats of the same finding.

    Keyed on (id, url, severity) rather than (category, url, severity):
    category is often just the first nuclei tag (e.g. "cve"), so two
    distinct CVEs on the same endpoint share a category and would otherwise
    collapse into one row. id is derived from the finding's own name
    (slugify(display_name(...))), so distinct findings keep distinct keys
    even when they share a category, url and severity.
    """
    seen = set()
    out = []
    for f in findings:
        key = (f.get("id", ""), f.get("url", "")[:80], f.get("severity", ""))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def rank_findings(raw_findings: list) -> list:
    """Normalize, deduplicate and sort findings the same way everywhere, so
    morning-review.py's rank N and polish-report.py's --rank N always refer
    to the same finding."""
    findings = deduplicate([normalize_finding(f) for f in raw_findings])
    findings.sort(key=score, reverse=True)
    return findings


def _is_report_file(path) -> bool:
    """orchestrator.py's phase_report also writes a {ts}-CHAIN-ANALYSIS.md
    summary into the same reports/ dir whenever there are 2+ findings. That
    file isn't any single finding's draft report, so it must never be
    assigned to one."""
    return "CHAIN-ANALYSIS" not in path.name


def assign_reports(findings: list, output_dir) -> list:
    """Match each (already-normalized) finding, in the given order, to a
    report under output_dir/reports.

    Only exact slug matches (finding id is a substring of the report
    filename) count. orchestrator.py's phase_report only writes a report for
    confirmed/partial findings and skips false positives (:539-542,
    :1457), so a normal run has findings with no report at all — those must
    resolve to None rather than being handed another finding's report (or
    the {ts}-CHAIN-ANALYSIS.md summary) as a false "draft".
    """
    reports_dir = output_dir / "reports"
    if not reports_dir.exists():
        return [None] * len(findings)
    all_reports = sorted(r for r in reports_dir.glob("*.md") if _is_report_file(r))
    if not all_reports:
        return [None] * len(findings)

    remaining = list(all_reports)
    result = [None] * len(findings)
    for i, f in enumerate(findings):
        fid = f.get("id", "")
        match = next((r for r in remaining if fid and fid in r.name), None)
        if match:
            result[i] = match
            remaining.remove(match)
    return result
