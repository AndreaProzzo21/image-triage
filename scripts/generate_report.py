#!/usr/bin/env python3
"""Chiama l'LLM sul JSON filtrato e genera report.html (con fallback se l'LLM fallisce)."""
import argparse
import html
import json
import os
import re
import time

import requests

API_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
DEFAULT_MODEL = "gemini-3.5-flash-lite"
MAX_VULNS_TO_LLM = 60          # tiene il prompt compatto
SEV_COLORS = {"CRITICAL": "#b71c1c", "HIGH": "#e65100", "MEDIUM": "#f9a825",
              "LOW": "#2e7d32", "UNKNOWN": "#616161"}

SYSTEM_PROMPT = (
    "Sei un esperto di sicurezza dei container. Analizzi l'output di una scansione Trivy "
    "e rispondi SOLO con un oggetto JSON valido, senza testo extra né backtick, in italiano."
)

USER_TEMPLATE = """Analizza questa scansione. Dati (JSON):
{data}

Restituisci un JSON con esattamente queste chiavi:
- "risk_level": "CRITICO" | "ALTO" | "MEDIO" | "BASSO"
- "summary": riassunto esecutivo, 3-5 frasi
- "top_actions": lista di max 5 oggetti {{"priority": 1, "action": "...", "rationale": "..."}}
  (distingui tra aggiornare la base image e fare upgrade di pacchetti specifici)
- "notes": lista di note su possibili falsi positivi o contesto (es. pacchetti build/dev vs runtime,
  vulnerabilità non raggiungibili). Sii prudente: se non puoi saperlo dai dati, dillo.
Non inventare CVE o versioni che non compaiono nei dati."""


def call_llm(data: dict) -> dict:
    key = os.environ.get("LLM_API_KEY")
    if not key:
        raise RuntimeError("LLM_API_KEY non impostata")

    compact = {
        "meta": data["meta"],
        "vulnerabilities": [
            {k: v[k] for k in ("id", "pkg", "installed", "fixed", "severity", "title", "target")}
            for v in data["vulnerabilities"][:MAX_VULNS_TO_LLM]
        ],
        "omitted": max(0, len(data["vulnerabilities"]) - MAX_VULNS_TO_LLM),
    }
    model = os.environ.get("LLM_MODEL") or DEFAULT_MODEL
    body = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [
            {"text": USER_TEMPLATE.format(data=json.dumps(compact, ensure_ascii=False))}]}],
        "generationConfig": {"responseMimeType": "application/json", "maxOutputTokens": 4000},
    }
    resp = None
    for attempt in range(3):  # il free tier ha rate limit: riprova su 429/5xx
        resp = requests.post(
            API_URL.format(model=model),
            headers={"x-goog-api-key": key, "content-type": "application/json"},
            json=body,
            timeout=120,
        )
        if resp.status_code not in (429, 500, 503):
            break
        time.sleep(15 * (attempt + 1))
    resp.raise_for_status()
    parts = resp.json()["candidates"][0]["content"]["parts"]
    text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    return json.loads(text)


def esc(x):
    return html.escape(str(x if x is not None else ""))


def safe_url(u):
    return u if isinstance(u, str) and u.startswith(("https://", "http://")) else ""


def render_ai(ai):
    if not ai or "error" in ai:
        msg = esc((ai or {}).get("error", "Analisi AI non disponibile"))
        return f'<div class="ai warn"><h2>Analisi AI</h2><p>⚠️ Analisi AI non disponibile: {msg}. ' \
               f'Il report sotto è basato solo sui dati Trivy.</p></div>'
    actions = "".join(
        f"<li><b>{esc(a.get('action'))}</b><br><span class='muted'>{esc(a.get('rationale'))}</span></li>"
        for a in ai.get("top_actions", []))
    notes = "".join(f"<li>{esc(n)}</li>" for n in ai.get("notes", []))
    return f"""<div class="ai"><h2>Analisi AI <span class="risk">Rischio: {esc(ai.get('risk_level'))}</span></h2>
<p>{esc(ai.get('summary'))}</p>
<h3>Azioni consigliate</h3><ol>{actions}</ol>
<h3>Note e possibili falsi positivi</h3><ul>{notes}</ul>
<p class="muted">Generato da un LLM: verifica i suggerimenti prima di applicarli.</p></div>"""


def render_html(data, ai):
    m = data["meta"]
    badges = "".join(
        f'<span class="badge" style="background:{SEV_COLORS[s]}">{s}: {m["totals_all"].get(s, 0)}</span>'
        for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    rows = []
    for v in data["vulnerabilities"]:
        url = safe_url(v["url"])
        cve = f'<a href="{esc(url)}" target="_blank" rel="noopener">{esc(v["id"])}</a>' if url else esc(v["id"])
        rows.append(
            f'<tr><td><span class="badge" style="background:{SEV_COLORS.get(v["severity"], "#616161")}">'
            f'{esc(v["severity"])}</span></td><td>{cve}</td><td>{esc(v["pkg"])}</td>'
            f'<td>{esc(v["installed"])}</td><td>{esc(v["fixed"]) or "—"}</td>'
            f'<td>{esc(v["title"] or v["description"])}</td></tr>')
    f = m["filters"]
    return f"""<!DOCTYPE html><html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Report sicurezza – {esc(m['image'])}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1200px;padding:0 1rem;color:#222}}
h1{{margin-bottom:.2rem}} .muted{{color:#666;font-size:.9em}}
.badge{{color:#fff;padding:2px 8px;border-radius:10px;font-size:.8em;font-weight:600;margin-right:4px}}
.ai{{background:#eef4ff;border-left:5px solid #1976d2;padding:1rem 1.5rem;margin:1.5rem 0;border-radius:6px}}
.ai.warn{{background:#fff8e1;border-color:#f9a825}} .risk{{font-size:.6em;margin-left:1rem}}
table{{border-collapse:collapse;width:100%;font-size:.9em}}
th,td{{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}}
th{{background:#f5f5f5;position:sticky;top:0}}
.wrap{{overflow-x:auto}}
</style></head><body>
<h1>{esc(m['image'])}</h1>
<p class="muted">Scansione: {esc(m['scanned_at'])} · OS: {esc(m['os'].get('Family',''))} {esc(m['os'].get('Name',''))}
 · Filtro: ≥ {esc(f['min_severity'])}{', solo con fix' if f['only_fixed'] else ''}</p>
<p>{badges}</p>
{render_ai(ai)}
<h2>Vulnerabilità ({m['reported']})</h2>
<div class="wrap"><table><thead><tr><th>Severità</th><th>CVE</th><th>Pacchetto</th>
<th>Installata</th><th>Fix</th><th>Descrizione</th></tr></thead><tbody>
{''.join(rows) or '<tr><td colspan="6">Nessuna vulnerabilità con i filtri applicati 🎉</td></tr>'}
</tbody></table></div></body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--summary", help="Path del GITHUB_STEP_SUMMARY (opzionale)")
    args = ap.parse_args()

    with open(args.input, encoding="utf-8") as f:
        data = json.load(f)

    ai = None
    if data["vulnerabilities"]:
        try:
            ai = call_llm(data)
        except Exception as e:  # il report deve esistere comunque
            print(f"::warning::Chiamata LLM fallita: {type(e).__name__}")
            ai = {"error": type(e).__name__}

    with open(args.output, "w", encoding="utf-8") as f:
        f.write(render_html(data, ai))

    if args.summary:
        m = data["meta"]
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(f"### Scansione {m['image']}\n\n")
            f.write(" · ".join(f"**{s}**: {n}" for s, n in m["totals_all"].items() if s != "UNKNOWN") + "\n\n")
            if ai and "error" not in ai:
                f.write(f"**Rischio (AI):** {ai.get('risk_level')}\n\n{ai.get('summary')}\n\n")
            f.write("Il report HTML completo è negli artifact del run.\n")
    print(f"Report scritto in {args.output}")


if __name__ == "__main__":
    main()