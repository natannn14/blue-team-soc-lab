#!/usr/bin/env python3
"""Prioritize Trivy findings by context, not by CVSS alone.

Reads a Trivy JSON report (`trivy image --format json -o scan.json IMAGE`) and a
small context file written by the analyst, then prints a prioritized table.

    python3 scripts/triage_cves.py scan.json --context context.json
    python3 scripts/triage_cves.py scan.json --context context.json --format json

Context file (all keys optional except `exposure`):

    {
      "asset": "soc-lab-target",
      "exposure": "internet" | "internal" | "isolated",
      "criticality": "low" | "medium" | "high",
      "known_exploited": ["CVE-..."],   # listed in CISA KEV when checked
      "public_exploit": ["CVE-..."],    # public PoC / Exploit-DB entry found
      "checked_on": "2026-12-17"        # when the two lists above were checked
    }

The two exploit lists are evidence the analyst gathers (CISA KEV, Exploit-DB,
vendor advisories). The script does not look anything up: a priority is only as
good as that evidence, and the output says when it was checked.

Priority rules (lab policy, adjust the deadlines to the organization):

    P1  listed as known exploited, OR (CVSS >= 7.0 AND public exploit AND internet-facing)
    P2  CVSS >= 7.0 otherwise; a Medium finding moves up to P2 when it is
        internet-facing, has a public exploit, or sits on a high-criticality asset
    P3  CVSS 4.0-6.9, or a Low finding with one of those three signals
    P4  CVSS < 4.0 with no signal

Context only ever moves a finding UP. Moving it down needs evidence of a
compensating control, which a flag in a file cannot prove, so that stays a human
decision recorded in the report.

Stdlib only. Exit code 1 with --fail-on-p1 when any P1 finding exists.
"""

import argparse
import json
import sys
from pathlib import Path

DEADLINES = {
    "P1": "24 hours",
    "P2": "next maintenance window (30 days at most)",
    "P3": "90 days",
    "P4": "backlog, review quarterly",
}

# Used only when Trivy gives no numeric CVSS v3 score for the finding.
SEVERITY_FALLBACK = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}


def cvss_v3(vuln):
    """Best CVSS v3 score for a Trivy finding: NVD first, then any other source."""
    sources = vuln.get("CVSS") or {}
    scores = []
    if "nvd" in sources and sources["nvd"].get("V3Score") is not None:
        return float(sources["nvd"]["V3Score"]), "nvd"
    for name, data in sources.items():
        if data.get("V3Score") is not None:
            scores.append((float(data["V3Score"]), name))
    if scores:
        return max(scores)
    label = (vuln.get("Severity") or "").upper()
    if label in SEVERITY_FALLBACK:
        return SEVERITY_FALLBACK[label], f"severity label {label}"
    return None, "none"


def prioritize(cvss, exposure, kev, public_exploit, criticality):
    """Return (priority, reason). `cvss` may be None when nothing is known."""
    internet = exposure == "internet"
    high_asset = criticality == "high"

    if kev:
        return "P1", "listed as known exploited: attackers are using it now"
    if cvss is None:
        return "P3", "no CVSS score available: review by hand"
    if cvss >= 7.0:
        if public_exploit and internet:
            return "P1", f"CVSS {cvss}, public exploit and internet-facing"
        reason = f"CVSS {cvss}, no public exploit evidence" if not public_exploit else f"CVSS {cvss}, public exploit but not internet-facing"
        if exposure != "internet":
            reason += f", {exposure} asset"
        return "P2", reason

    signals = [
        name
        for name, present in (
            ("internet-facing", internet),
            ("public exploit", public_exploit),
            ("high-criticality asset", high_asset),
        )
        if present
    ]
    level = 3 if cvss >= 4.0 else 4
    if signals:
        return f"P{level - 1}", f"CVSS {cvss} raised by: {', '.join(signals)}"
    return f"P{level}", f"CVSS {cvss}, no context signal"


def action(vuln):
    fixed = (vuln.get("FixedVersion") or "").strip()
    if fixed:
        return f"upgrade {vuln.get('PkgName', '?')} to {fixed}"
    return "no fix released: mitigate (restrict exposure) or accept with a review date"


def build_findings(report, context):
    exposure = context.get("exposure", "internal")
    criticality = context.get("criticality", "medium")
    kev = set(context.get("known_exploited", []))
    exploits = set(context.get("public_exploit", []))

    findings = {}
    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            cve = vuln.get("VulnerabilityID", "?")
            score, source = cvss_v3(vuln)
            priority, reason = prioritize(score, exposure, cve in kev, cve in exploits, criticality)
            finding = {
                "cve": cve,
                "package": vuln.get("PkgName", "?"),
                "installed": vuln.get("InstalledVersion", "?"),
                "fixed": vuln.get("FixedVersion") or "",
                "cvss": score,
                "cvss_source": source,
                "priority": priority,
                "deadline": DEADLINES[priority],
                "reason": reason,
                "action": action(vuln),
                "target": result.get("Target", "?"),
            }
            # The same CVE can appear under several targets; keep the worst entry.
            old = findings.get(cve)
            if old is None or finding["priority"] < old["priority"]:
                findings[cve] = finding
    order = sorted(findings.values(), key=lambda f: (f["priority"], -(f["cvss"] or 0), f["cve"]))
    return order


def provenance(report, context):
    """What the scan was run against, so a finding can be reproduced later."""
    meta = report.get("Metadata") or {}
    return {
        "artifact": report.get("ArtifactName", "unknown"),
        "image_id": meta.get("ImageID", "not recorded"),
        "repo_digests": meta.get("RepoDigests") or [],
        "scanned_at": report.get("CreatedAt", "not recorded"),
        "asset": context.get("asset", "unnamed asset"),
        "exposure": context.get("exposure", "internal"),
        "criticality": context.get("criticality", "medium"),
        "evidence_checked_on": context.get("checked_on", "not recorded"),
    }


def render_markdown(prov, findings):
    lines = [
        f"**Scanned artifact:** `{prov['artifact']}`  ",
        f"**Image ID:** `{prov['image_id']}`  ",
        "**Repo digests:** " + (", ".join(f"`{d}`" for d in prov["repo_digests"]) or "none recorded (a `latest` tag alone is not reproducible)") + "  ",
        f"**Scanned at:** {prov['scanned_at']}  ",
        f"**Asset context:** {prov['asset']}, {prov['exposure']}, criticality {prov['criticality']}  ",
        f"**Exploit evidence last checked:** {prov['evidence_checked_on']}",
        "",
        "| Priority | CVE | Package (installed -> fixed) | CVSS | Why | Action | Deadline |",
        "| :-: | :-- | :-- | :-: | :-- | :-- | :-- |",
    ]
    for f in findings:
        fixed = f["fixed"] or "no fix"
        cvss = "n/a" if f["cvss"] is None else f["cvss"]
        lines.append(
            f"| {f['priority']} | {f['cve']} | `{f['package']}` {f['installed']} -> {fixed} | {cvss} "
            f"| {f['reason']} | {f['action']} | {f['deadline']} |"
        )
    counts = {p: sum(1 for f in findings if f["priority"] == p) for p in DEADLINES}
    lines += ["", "**Summary:** " + ", ".join(f"{p}: {n}" for p, n in counts.items()) + f" ({len(findings)} unique CVEs)"]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("report", help="Trivy JSON report")
    parser.add_argument("--context", help="asset context JSON (see module docstring)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--fail-on-p1", action="store_true", help="exit 1 if a P1 finding exists")
    args = parser.parse_args(argv)

    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    context = json.loads(Path(args.context).read_text(encoding="utf-8")) if args.context else {}
    findings = build_findings(report, context)
    prov = provenance(report, context)

    if args.format == "json":
        print(json.dumps({"provenance": prov, "findings": findings}, indent=2))
    else:
        print(render_markdown(prov, findings))
    if args.fail_on_p1 and any(f["priority"] == "P1" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
