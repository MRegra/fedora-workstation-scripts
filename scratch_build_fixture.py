import json
import sys
import tempfile
from pathlib import Path

agent_dir = "/home/mregra/dev/fleet/work/F-3087-impl/bug-bounty-agent"
sys.path.insert(0, agent_dir)
from finding_shapes import display_name, slugify

work = Path(tempfile.mkdtemp())
out = work / "output"
(out / "reports").mkdir(parents=True)

scan_findings = [
    {"name": "Interesting open ports: db.internal.test", "type": "nmap",
     "host": "db.internal.test", "open_ports": ["6379"],
     "triage_note": "ports open"},
    {"name": "Secret exposed in JS: aws_key", "type": "secret-exposure",
     "host": "https://app.example.test/assets/main.js", "secret_type": "aws_key",
     "snippet": "AKIA...REDACTED...",
     "triage_note": "verify if live credential"},
    {"name": "Hidden parameters discovered: https://app.example.test/", "type": "param-discovery",
     "host": "https://app.example.test/", "discovered_params": ["debug"],
     "triage_note": "test for injection"},
    {"template-id": "CVE-2021-44228",
     "info": {"name": "Log4Shell RCE", "severity": "critical", "tags": ["cve", "rce"]},
     "host": "https://app.example.test", "matched-at": "https://app.example.test/api/lookup"},
]
(out / "triaged_findings.json").write_text(json.dumps(scan_findings, indent=2))

poc_results = []
for f in scan_findings:
    if f.get("type") == "param-discovery":
        poc_results.append({**f, "poc_status": "confirmed",
                             "poc_note": "include in XSS/SQLi tests above"})
    else:
        poc_results.append({**f, "poc_status": "not_applicable",
                             "poc_note": "manual verification required"})
(out / "poc_results.json").write_text(json.dumps(poc_results, indent=2))

reports_dir = out / "reports"
slugs = []
for i, f in enumerate(scan_findings):
    slug = slugify(display_name(f))
    slugs.append(slug)
    (reports_dir / f"202612030101{i:02d}-{slug}.md").write_text(
        f"# {display_name(f)}\n\nDraft report body.\n"
    )

print("OUT_DIR=%s" % out)
print("SLUGS=%s" % slugs)
