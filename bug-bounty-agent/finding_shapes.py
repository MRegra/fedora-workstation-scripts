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

import hashlib
import json
import re
from pathlib import Path

SEVERITY_SCORE = {"critical": 100, "high": 80, "medium": 50, "low": 15, "info": 2}


FINDINGS_FILES = ("poc_results.json", "triaged_findings.json", "raw_findings.json")


def load_findings_file(output_dir):
    """Return (raw_findings, path) for the findings file to read, or ([], None).

    orchestrator.py never writes a consolidated findings.json: phase_scan
    writes raw_findings.json then triaged_findings.json, phase_poc writes
    poc_results.json. Prefer them in that (phase_report) order, except that
    a poc_results.json older than triaged_findings.json is from a previous
    run — e.g. last night was `--phases recon scan` only — and reading it
    would hide tonight's findings behind stale ones.
    """
    output_dir = Path(output_dir)
    paths = [output_dir / name for name in FINDINGS_FILES]
    present = [p for p in paths if p.exists()]
    poc, triaged = paths[0], paths[1]
    if poc in present and triaged in present:
        try:
            if poc.stat().st_mtime < triaged.stat().st_mtime:
                present.remove(poc)
        except OSError:
            pass
    for fpath in present:
        with open(fpath) as f:
            data = json.load(f)
        raw = data if isinstance(data, list) else data.get("findings", [])
        return raw, fpath
    return [], None


def display_name(raw: dict) -> str:
    """The human name for a finding, independent of shape."""
    return (
        raw.get("name")
        or raw.get("info", {}).get("name")
        or raw.get("template-id")
        or "finding"
    )


def slugify(name: str) -> str:
    """Same character rule as orchestrator.py's report-filename slug. Used
    only for the derived display "id" — reports are matched by
    finding_key(), never by filename."""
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
    # No "—" placeholder here: finding_key() reads "url", so a sentinel would
    # give a target-less finding a different key than the same finding
    # embedded in its report. Display code supplies its own placeholder.
    url = raw.get("url") or raw.get("matched-at") or raw.get("host") or raw.get("target")
    poc_confirmed = bool(raw.get("poc_confirmed")) or raw.get("poc_status") == "confirmed"

    out = dict(raw)
    out["id"] = raw.get("id") or slugify(name)
    out["title"] = raw.get("title") or name
    out["severity"] = severity
    out["category"] = category
    if url:
        out["url"] = url
    out["poc_confirmed"] = poc_confirmed
    return out


def _target(raw: dict) -> str:
    """Mirror orchestrator.py's _target_url(), plus the "target" field some
    PoC branches use, so finding_key() ties a finding to the exact host/URL
    it was found on."""
    return raw.get("matched-at") or raw.get("url") or raw.get("host") or raw.get("target") or ""


def finding_key(raw: dict) -> str:
    """Stable identity for a finding, independent of shape, truncation or
    volatile fields (poc_*, triage_note, timestamp).

    Report filenames are a slug of display_name() cut to 50 chars, which
    collides across hosts/targets (same nuclei template on many hosts,
    "Header injection: X reflected" on every target, "Hidden parameters
    discovered: {url}" cut identically for every URL on one host). This key
    instead hashes the untruncated identity fields, so a poc_results.json
    entry and the same finding embedded in its report (orchestrator.py's
    '## Raw Finding' block) always produce the same key.
    """
    identity = {
        "name": display_name(raw),
        "template-id": raw.get("template-id") or "",
        "type": raw.get("type") or "",
        "target": _target(raw),
    }
    blob = json.dumps(identity, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def report_finding(path: Path) -> dict | None:
    """Parse the finding JSON embedded as the LAST '## Raw Finding' section
    of a report (orchestrator.py's claude_validate_and_report() appends it after the
    LLM-written text,
    so it is always the final section). Returns None on any parse error —
    a malformed or missing block must never be assigned to a finding."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    marker = "## Raw Finding"
    idx = text.rfind(marker)
    if idx == -1:
        return None
    match = re.search(r"```json\s*\n(.*?)\n```", text[idx:], re.S)
    if not match:
        return None
    try:
        data = json.loads(match.group(1))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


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

    Keyed on finding_key() rather than (id, url, severity): id is
    slugify(display_name(...)) cut to 50 chars, which collapses distinct
    param-discovery findings on the same host once their URLs agree in the
    first 50 characters. finding_key() hashes the untruncated identity
    fields, so only true repeats are removed.
    """
    seen = set()
    out = []
    for f in findings:
        key = finding_key(f)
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


def assign_reports(findings: list, output_dir, findings_file=None) -> list:
    """Match each (already-normalized) finding, in the given order, to the
    report that was actually written for it.

    Identity, not filename: report filenames are only a cosmetic slug.
    Every report orchestrator.py writes ends with the exact finding JSON in
    a '## Raw Finding' block (claude_validate_and_report, orchestrator.py).
    A report only matches a finding when finding_key(report_finding(report))
    == finding_key(finding) — no slug or substring matching.

    reports/ is created once and never cleared across nightly runs
    (orchestrator.py's mkdir(exist_ok=True)), so a report older than the
    findings file being read is from a previous run, before this run's PoC
    results existed, and must be ignored even if its key happens to match.
    If two surviving reports share a key, the newest one (by mtime, then
    filename) wins. phase_report never writes a report for a skipped/false
    -positive finding, so "no report" (None) is the correct, common result
    — not a fallback to another finding's report or to the
    {ts}-CHAIN-ANALYSIS.md summary.
    """
    reports_dir = output_dir / "reports"
    if not reports_dir.exists():
        return [None] * len(findings)
    all_reports = [r for r in reports_dir.glob("*.md") if _is_report_file(r)]
    if not all_reports:
        return [None] * len(findings)

    min_mtime = None
    if findings_file is not None:
        try:
            min_mtime = Path(findings_file).stat().st_mtime
        except OSError:
            min_mtime = None

    index: dict[str, Path] = {}
    index_mtime: dict[str, float] = {}
    for r in all_reports:
        try:
            mtime = r.stat().st_mtime
        except OSError:
            continue
        if min_mtime is not None and mtime < min_mtime:
            continue
        raw = report_finding(r)
        if raw is None:
            continue
        key = finding_key(raw)
        prev_mtime = index_mtime.get(key)
        if prev_mtime is None or mtime > prev_mtime or (
            mtime == prev_mtime and r.name > index[key].name
        ):
            index[key] = r
            index_mtime[key] = mtime

    return [index.get(finding_key(f)) for f in findings]
