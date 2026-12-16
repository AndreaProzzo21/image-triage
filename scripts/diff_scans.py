#!/usr/bin/env python3
"""Confronta due scansioni Trivy grezze (stessa immagine, due tag) e produce diff.json.

Il diff è calcolato sui dati NON filtrati: se confrontassimo dopo un filtro "solo con fix" o "severità minima",
una vulnerabilità che ottiene un fix tra le due versioni risulterebbe "nuova". I filtri si applicano solo alla
visualizzazione (nel report) e mai al calcolo. Nessuna chiamata LLM qui: è tutto deterministico.

SICUREZZA: per i segreti si registrano solo regola, file e riga, mai il valore.
"""
import argparse
import json
from datetime import datetime, timezone

from filter_trivy import SEV_ORDER, age_days, load_trivy, truncate

MAX_LIST = 300
MAX_UNCHANGED = 1500


def parse_scan(path):
    raw = load_trivy(path)
    md = raw.get("Metadata") or {}
    cfg = md.get("ImageConfig") or {}
    c = cfg.get("config") or {}
    os_info = md.get("OS") or {}

    vulns = {}
    secrets = {}
    for res in raw.get("Results") or []:
        cls, typ = res.get("Class"), res.get("Type")
        for v in res.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"))
            if key in vulns:
                continue
            vulns[key] = {
                "id": v.get("VulnerabilityID"), "pkg": v.get("PkgName"),
                "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion") or "",
                "severity": v.get("Severity", "UNKNOWN"), "status": v.get("Status") or "",
                "title": truncate(v.get("Title"), 150), "description": truncate(v.get("Description")),
                "url": v.get("PrimaryURL") or "", "class": cls, "type": typ,
            }
        for s in res.get("Secrets") or []:       # niente Match/Code: potrebbero contenere il valore
            key = (s.get("RuleID"), res.get("Target"))
            secrets.setdefault(key, {"rule": s.get("RuleID"), "severity": s.get("Severity", "UNKNOWN"),
                                     "title": truncate(s.get("Title"), 120), "target": res.get("Target"),
                                     "line": s.get("StartLine")})
    return {
        "vulns": vulns,
        "secrets": secrets,
        "ctx": {
            "os": " ".join(x for x in (os_info.get("Family"), os_info.get("Name")) if x) or None,
            "os_end_of_life": bool(os_info.get("EOSL")),
            "user": c.get("User") or "",
            "entrypoint": c.get("Entrypoint"), "cmd": c.get("Cmd"),
            "ports": sorted((c.get("ExposedPorts") or {}).keys()),
            "layers": (cfg.get("rootfs") or {}).get("diff_ids") or [],
            "created": cfg.get("created"), "age_days": age_days(cfg.get("created")),
            "digest": (md.get("RepoDigests") or [None])[0], "image_id": md.get("ImageID"),
        },
    }


def count(items, only_fixed=False):
    out = {s: 0 for s in SEV_ORDER}
    for v in items:
        if only_fixed and not v.get("fixed"):
            continue
        out[v.get("severity", "UNKNOWN")] = out.get(v.get("severity", "UNKNOWN"), 0) + 1
    return out


def sort_key(v):
    return (SEV_ORDER.get(v.get("severity"), 4), v.get("pkg") or "", v.get("id") or "")


def shared_prefix(a, b):
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def context_changes(b, t):
    """Solo ciò che è davvero cambiato (più i dati strutturali dei layer, sempre presenti)."""
    ch = {}
    if b["os"] != t["os"]:
        ch["os"] = {"from": b["os"], "to": t["os"]}
    if b["os_end_of_life"] != t["os_end_of_life"]:
        ch["os_end_of_life"] = {"from": b["os_end_of_life"], "to": t["os_end_of_life"]}
    if b["user"] != t["user"]:
        ch["user"] = {"from": b["user"] or "(not set, likely root)", "to": t["user"] or "(not set, likely root)"}
    for k in ("entrypoint", "cmd"):
        if b[k] != t[k]:
            ch[k] = {"from": truncate(json.dumps(b[k]), 200), "to": truncate(json.dumps(t[k]), 200)}
    added, removed = sorted(set(t["ports"]) - set(b["ports"])), sorted(set(b["ports"]) - set(t["ports"]))
    if added or removed:
        ch["ports"] = {"added": added, "removed": removed}
    ch["layers"] = {"from_total": len(b["layers"]), "to_total": len(t["layers"]),
                    "shared_prefix": shared_prefix(b["layers"], t["layers"])}
    ch["same_image"] = bool(b["image_id"]) and b["image_id"] == t["image_id"]
    return ch


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True, help="trivy-raw.json del tag attuale")
    ap.add_argument("--target", required=True, help="trivy-raw.json del tag candidato")
    ap.add_argument("--image", required=True)
    ap.add_argument("--from-tag", required=True)
    ap.add_argument("--to-tag", required=True)
    ap.add_argument("--min-severity", default="HIGH", choices=list(SEV_ORDER))
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    base, target = parse_scan(args.base), parse_scan(args.target)
    bk, tk = set(base["vulns"]), set(target["vulns"])

    new = sorted((target["vulns"][k] for k in tk - bk), key=sort_key)
    resolved = sorted((base["vulns"][k] for k in bk - tk), key=sort_key)
    unchanged = []
    for k in tk & bk:
        v = dict(target["vulns"][k])
        if base["vulns"][k]["installed"] != v["installed"]:
            v["installed_before"] = base["vulns"][k]["installed"]
        unchanged.append(v)
    unchanged.sort(key=sort_key)

    b_all, t_all = list(base["vulns"].values()), list(target["vulns"].values())
    sec_new = [target["secrets"][k] for k in set(target["secrets"]) - set(base["secrets"])]
    sec_res = [base["secrets"][k] for k in set(base["secrets"]) - set(target["secrets"])]

    def side(scan):
        c = scan["ctx"]
        return {"digest": c["digest"], "image_id": c["image_id"], "created": c["created"], "age_days": c["age_days"]}

    out = {
        "meta": {
            "image": args.image, "from_tag": args.from_tag, "to_tag": args.to_tag,
            "min_severity": args.min_severity,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "from": side(base), "to": side(target),
            "counts": {"from": count(b_all), "to": count(t_all),
                       "from_fixable": count(b_all, True), "to_fixable": count(t_all, True)},
        },
        "changes": {
            "new_total": len(new), "resolved_total": len(resolved), "unchanged_total": len(unchanged),
            "new_by_severity": count(new), "resolved_by_severity": count(resolved),
            "unchanged_by_severity": count(unchanged),
        },
        "context_changes": context_changes(base["ctx"], target["ctx"]),
        "new": new[:MAX_LIST],
        "resolved": resolved[:MAX_LIST],
        "unchanged": [{k: v.get(k) for k in ("id", "pkg", "installed", "fixed", "severity", "installed_before") if v.get(k)}
                      for v in unchanged[:MAX_UNCHANGED]],
        "secrets": {"new": sec_new[:20], "resolved": sec_res[:20]},
    }
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"{args.image}: {args.from_tag} -> {args.to_tag}: +{len(new)} nuove, -{len(resolved)} risolte, "
          f"{len(unchanged)} invariate")


if __name__ == "__main__":
    main()