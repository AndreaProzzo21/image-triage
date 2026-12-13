#!/usr/bin/env python3
"""Riduce il JSON di Trivy ai campi utili e lo arricchisce di contesto per l'LLM."""
import argparse
import json
import sys
from datetime import datetime, timezone

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
DESC_MAX = 300


def fail(msg):
    print(f"::error::{msg}")
    sys.exit(1)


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


def image_context(raw, n_layers):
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
        "user": user or "(not set, so most likely root)",
        "entrypoint": truncate(json.dumps(c.get("Entrypoint")), 200) if c.get("Entrypoint") else None,
        "cmd": truncate(json.dumps(c.get("Cmd")), 200) if c.get("Cmd") else None,
        "exposed_ports": sorted((c.get("ExposedPorts") or {}).keys()),
        "layers_count": n_layers,
    }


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

    raw = load_trivy(args.input)
    layers, layer_map = build_layers(raw)

    totals = {s: 0 for s in SEV_ORDER}      # conteggi su TUTTE le vulnerabilità
    totals_by_class = {}
    fixable = {k: 0 for k in SEV_ORDER}     # quante hanno un fix disponibile
    vulns, seen = [], set()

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

    vulns.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 4), x["pkg"] or "", x["id"] or ""))

    out = {
        "meta": {
            "image": args.target,
            "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "os": (raw.get("Metadata") or {}).get("OS") or {},
            "filters": {"min_severity": args.min_severity, "only_fixed": only_fixed},
            "totals_all": totals,
            "totals_by_class": totals_by_class,
            "totals_fixable": fixable,
            "reported": len(vulns),
        },
        "image_info": image_context(raw, len(layers)),
        "layers": [l for l in layers if l["vulns_total"] > 0],
        "vulnerabilities": vulns,
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)
    print(f"{len(vulns)} vulnerabilità nel report (totali: {totals})")


if __name__ == "__main__":
    main()