#!/usr/bin/env python3
"""Riduce il JSON di Trivy ai soli campi utili per report e LLM."""
import argparse
import json
from datetime import datetime, timezone

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
DESC_MAX = 300


def truncate(text, n=DESC_MAX):
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--min-severity", default="HIGH", choices=list(SEV_ORDER))
    ap.add_argument("--only-fixed", default="true")
    args = ap.parse_args()

    only_fixed = str(args.only_fixed).lower() == "true"
    threshold = SEV_ORDER[args.min_severity]

    with open(args.input, encoding="utf-8") as f:
        raw = json.load(f)

    totals = {s: 0 for s in SEV_ORDER}  # conteggi su TUTTE le vulnerabilità
    vulns, seen = [], set()

    for res in raw.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            sev = v.get("Severity", "UNKNOWN")
            totals[sev] = totals.get(sev, 0) + 1

            if SEV_ORDER.get(sev, 4) > threshold:
                continue
            if only_fixed and not v.get("FixedVersion"):
                continue

            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen:
                continue
            seen.add(key)

            vulns.append({
                "id": v.get("VulnerabilityID"),
                "pkg": v.get("PkgName"),
                "installed": v.get("InstalledVersion"),
                "fixed": v.get("FixedVersion") or "",
                "severity": sev,
                "title": truncate(v.get("Title"), 150),
                "description": truncate(v.get("Description")),
                "url": v.get("PrimaryURL") or "",
                "target": res.get("Target"),
                "class": res.get("Class"),
            })

    vulns.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 4), x["pkg"] or "", x["id"] or ""))

    out = {
        "meta": {
            "image": args.target,
            "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "os": (raw.get("Metadata", {}).get("OS") or {}),
            "filters": {"min_severity": args.min_severity, "only_fixed": only_fixed},
            "totals_all": totals,
            "reported": len(vulns),
        },
        "vulnerabilities": vulns,
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"{len(vulns)} vulnerabilità nel report (totali: {totals})")


if __name__ == "__main__":
    main()
