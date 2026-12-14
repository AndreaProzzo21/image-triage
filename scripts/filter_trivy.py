#!/usr/bin/env python3
"""Riduce il JSON di Trivy (e, opzionalmente, quello di Dockle) ai campi utili,
arricchendolo di contesto per l'LLM.

SICUREZZA: per i segreti NON si copia mai il contenuto trovato (Match/Code): solo regola, gravità,
file e riga. Così nessun valore sensibile finisce nel report né nel prompt dell'LLM.
"""
import argparse
import json
import sys
from datetime import datetime, timezone

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
DOCKLE_ORDER = {"FATAL": 0, "WARN": 1}      # INFO/SKIP/PASS vengono solo contati
DESC_MAX = 300
MAX_SECRETS, MAX_MISCONF, MAX_DOCKLE = 50, 50, 30


def fail(msg):
    print(f"::error::{msg}")
    sys.exit(1)


def warn(msg):
    print(f"::warning::{msg}")


def truncate(text, n=DESC_MAX):
    text = " ".join((text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def load_trivy(path):
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except FileNotFoundError:
        fail(f"{path} non trovato: la scansione Trivy non ha prodotto output")
    except json.JSONDecodeError as e:
        fail(f"JSON di Trivy non valido: {e}")
    if not isinstance(raw, dict):
        fail("Formato JSON di Trivy inatteso")
    return raw


def clean_created_by(s):
    s = s or ""
    for junk in ("/bin/sh -c #(nop) ", "/bin/sh -c ", " # buildkit"):
        s = s.replace(junk, " ")
    return truncate(s, 140)


def build_layers(raw):
    """Mappa DiffID -> indice di layer, con il comando Dockerfile che lo ha creato."""
    cfg = (raw.get("Metadata") or {}).get("ImageConfig") or {}
    diff_ids = (cfg.get("rootfs") or {}).get("diff_ids") or []
    # i layer reali corrispondono, in ordine, alle voci di history senza empty_layer
    history = [h for h in (cfg.get("history") or []) if not h.get("empty_layer")]
    layers = []
    for i, d in enumerate(diff_ids):
        cb = clean_created_by(history[i].get("created_by")) if i < len(history) else ""
        layers.append({"index": i, "created_by": cb, "vulns_total": 0, "vulns_reported": 0})
    return layers, {d: i for i, d in enumerate(diff_ids)}


def age_days(created):
    try:
        dt = datetime.fromisoformat(str(created).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - dt).days)
    except (ValueError, TypeError):
        return None


def image_context(raw, n_layers, target):
    md = raw.get("Metadata") or {}
    cfg = md.get("ImageConfig") or {}
    c = cfg.get("config") or {}
    os_info = md.get("OS") or {}
    user = c.get("User") or ""
    # NB: le variabili d'ambiente (Env) NON vengono incluse di proposito: possono contenere segreti
    return {
        "repo_tags": md.get("RepoTags") or [],
        "architecture": cfg.get("architecture"),
        "os_family": os_info.get("Family"),
        "os_name": os_info.get("Name"),
        "os_end_of_life": bool(os_info.get("EOSL")),
        "created": cfg.get("created"),
        "age_days": age_days(cfg.get("created")),
        "tag_is_latest": target.rsplit(":", 1)[-1] == "latest",
        "user": user or "(not set, so most likely root)",
        "entrypoint": truncate(json.dumps(c.get("Entrypoint")), 200) if c.get("Entrypoint") else None,
        "cmd": truncate(json.dumps(c.get("Cmd")), 200) if c.get("Cmd") else None,
        "exposed_ports": sorted((c.get("ExposedPorts") or {}).keys()),
        "layers_count": n_layers,
    }


def parse_dockle(path):
    """Legge il JSON di Dockle. Qualsiasi problema => None (Dockle è opzionale, non deve rompere nulla)."""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
        details = d.get("details") or []
        counts = {}
        findings = []
        for x in details:
            level = str(x.get("level", "")).upper()
            counts[level] = counts.get(level, 0) + 1
            if level in DOCKLE_ORDER:
                findings.append({
                    "code": x.get("code"),
                    "title": truncate(x.get("title"), 150),
                    "level": level,
                    "alerts": [truncate(a, 200) for a in (x.get("alerts") or [])[:5]],
                })
        findings.sort(key=lambda f: (DOCKLE_ORDER[f["level"]], f["code"] or ""))
        return {"counts": counts, "findings": findings[:MAX_DOCKLE]}
    except (OSError, json.JSONDecodeError, AttributeError, TypeError) as e:
        warn(f"Output di Dockle non utilizzabile, lo ignoro ({type(e).__name__})")
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--min-severity", default="HIGH", choices=list(SEV_ORDER))
    ap.add_argument("--only-fixed", default="true")
    ap.add_argument("--dockle", help="JSON di Dockle (opzionale)")
    args = ap.parse_args()

    only_fixed = str(args.only_fixed).lower() == "true"
    threshold = SEV_ORDER[args.min_severity]

    raw = load_trivy(args.input)
    layers, layer_map = build_layers(raw)

    totals = {s: 0 for s in SEV_ORDER}      # conteggi su TUTTE le vulnerabilità
    fixable = {s: 0 for s in SEV_ORDER}     # quante hanno un fix disponibile
    totals_by_class = {}
    vulns, seen = [], set()
    secrets, misconfigs = [], []

    for res in raw.get("Results") or []:
        cls, typ = res.get("Class"), res.get("Type")

        for v in res.get("Vulnerabilities") or []:
            sev = v.get("Severity", "UNKNOWN")
            totals[sev] = totals.get(sev, 0) + 1
            totals_by_class[cls] = totals_by_class.get(cls, 0) + 1
            if v.get("FixedVersion"):
                fixable[sev] = fixable.get(sev, 0) + 1
            layer_idx = layer_map.get((v.get("Layer") or {}).get("DiffID"))
            if layer_idx is not None:
                layers[layer_idx]["vulns_total"] += 1

            if SEV_ORDER.get(sev, 4) > threshold:
                continue
            if only_fixed and not v.get("FixedVersion"):
                continue

            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen:
                continue
            seen.add(key)
            if layer_idx is not None:
                layers[layer_idx]["vulns_reported"] += 1

            path = v.get("PkgPath") or ""
            vulns.append({
                "id": v.get("VulnerabilityID"),
                "pkg": v.get("PkgName"),
                "installed": v.get("InstalledVersion"),
                "fixed": v.get("FixedVersion") or "",
                "severity": sev,
                "status": v.get("Status") or "",
                "title": truncate(v.get("Title"), 150),
                "description": truncate(v.get("Description")),
                "url": v.get("PrimaryURL") or "",
                "target": res.get("Target"),
                "class": cls,                       # os-pkgs | lang-pkgs
                "type": typ,                        # debian, alpine, jar, npm, ...
                "pkg_path": path[-80:] if cls == "lang-pkgs" else "",
                "layer": layer_idx,
            })

        # Segreti: SOLO metadati, mai Match/Code (potrebbero contenere il valore)
        for s in res.get("Secrets") or []:
            secrets.append({
                "rule": s.get("RuleID"),
                "category": s.get("Category"),
                "severity": s.get("Severity", "UNKNOWN"),
                "title": truncate(s.get("Title"), 120),
                "target": res.get("Target"),
                "line": s.get("StartLine"),
            })

        for m in res.get("Misconfigurations") or []:
            if m.get("Status") not in (None, "", "FAIL"):
                continue
            sev = m.get("Severity", "UNKNOWN")
            if SEV_ORDER.get(sev, 4) > threshold:
                continue
            misconfigs.append({
                "id": m.get("AVDID") or m.get("ID"),
                "title": truncate(m.get("Title"), 150),
                "severity": sev,
                "message": truncate(m.get("Message"), 220),
                "resolution": truncate(m.get("Resolution"), 220),
                "url": m.get("PrimaryURL") or "",
            })

    vulns.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 4), x["pkg"] or "", x["id"] or ""))
    secrets.sort(key=lambda x: SEV_ORDER.get(x["severity"], 4))
    misconfigs.sort(key=lambda x: SEV_ORDER.get(x["severity"], 4))

    dockle = parse_dockle(args.dockle) if args.dockle else None

    out = {
        "meta": {
            "image": args.target,
            "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "os": (raw.get("Metadata") or {}).get("OS") or {},
            "filters": {"min_severity": args.min_severity, "only_fixed": only_fixed},
            "totals_all": totals,
            "totals_fixable": fixable,
            "totals_by_class": totals_by_class,
            "reported": len(vulns),
        },
        "image_info": image_context(raw, len(layers), args.target),
        "layers": [l for l in layers if l["vulns_total"] > 0],
        "vulnerabilities": vulns,
        "secrets": secrets[:MAX_SECRETS],
        "misconfigurations": misconfigs[:MAX_MISCONF],
        "dockle": dockle,
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"{len(vulns)} vulnerabilità, {len(secrets)} segreti, {len(misconfigs)} misconfigurazioni"
          f"{', Dockle: ' + str(len(dockle['findings'])) + ' avvisi' if dockle else ''} (totali: {totals})")


if __name__ == "__main__":
    main()