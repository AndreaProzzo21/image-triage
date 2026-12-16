#!/usr/bin/env python3
"""Genera report.html per il confronto tra due tag, a partire da diff.json.

- La valutazione di base (BETTER / WORSE / MIXED / SIMILAR) è deterministica e compare sempre.
- L'LLM viene chiamato UNA volta sola, con un payload compatto, e solo se c'è davvero qualcosa da spiegare.
- Riusa trasporto LLM, prompt e helper HTML di generate_report.py.
"""
import argparse
import json
import sys

from filter_trivy import SEV_ORDER
from generate_report import (DEFAULT_EXPOSURE, DEFAULT_PERSPECTIVE, I18N as BASE_I18N, LLMError, RISK_LEVELS,
                             SEV_COLORS, _list, _s, badge, esc, exploit_cell, kev_flag, llm_request, page,
                             render_prompts, safe_url, table, write_summary)

MAX_NEW, MAX_RESOLVED, MAX_DESCRIPTIONS, MAX_NOTABLE = 40, 30, 15, 10
WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
KEV_BONUS = 20
RECS = ("PROCEED", "PROCEED_WITH_CHECKS", "HOLD", "NO_MEANINGFUL_CHANGE")
BASE_COLORS = {"BETTER": "#2e7d32", "WORSE": "#b71c1c", "MIXED": "#e65100", "SIMILAR": "#616161"}
REC_COLORS = {"PROCEED": "#2e7d32", "PROCEED_WITH_CHECKS": "#1565c0", "HOLD": "#b71c1c", "NO_MEANINGFUL_CHANGE": "#616161"}

C18N = {
    "en": dict(
        cmp_title="Tag comparison", from_label="From (current)", to_label="To (candidate)",
        baseline_title="Automatic assessment", baseline_note="Computed from the scan differences, without AI.",
        baselines=dict(BETTER="Fewer and less severe issues", WORSE="More or more severe issues",
                       MIXED="Mixed: some fixed, some new", SIMILAR="No meaningful difference"),
        recs=dict(PROCEED="Proceed", PROCEED_WITH_CHECKS="Proceed, with checks", HOLD="Hold off",
                  NO_MEANINGFUL_CHANGE="No meaningful change"),
        ai_rec="Recommendation", improvements="What improves", regressions="What gets worse",
        unchanged_risks="What stays the same", before="Before you switch",
        counts_title="Vulnerabilities by severity", col_from="From", col_to="To", col_delta="Change",
        with_fix="with fix", new_title="New in the candidate", resolved_title="Resolved by the candidate",
        none_listed="None at or above the filter.", unchanged_note="{n} vulnerabilities are present in both tags.",
        ctx_title="Changes in the image", digest="Digest",
        ctx_same="Both tags point to the same image: there is nothing to compare.",
        ctx_layers_none="No layers in common: the base image changed or the image was rebuilt from scratch.",
        ctx_layers="{shared} of {total} layers of the previous tag are shared with the candidate.",
        ctx_os="Operating system: {a} → {b}", ctx_eol="End-of-life status: {a} → {b}", ctx_user="User: {a} → {b}",
        ctx_ports="Ports: added {added}; removed {removed}", ctx_entry="The entrypoint changed.",
        ctx_cmd="The default command changed.",
        secrets_new="New secrets found in the candidate: {n}", secrets_gone="Secrets present before and gone now: {n}",
        kev_new_banner="⚠️ {n} new vulnerability(ies) in the candidate are in CISA's Known Exploited Vulnerabilities catalog",
        kev_still="{n} vulnerability(ies) listed in CISA KEV remain in both tags.",
        summary_cmp="Comparison of", no_ai_diff="No differences found: AI analysis skipped.", new_label="new",
        resolved_label="resolved",
    ),
    "es": dict(
        cmp_title="Comparación de etiquetas", from_label="Desde (actual)", to_label="Hasta (candidata)",
        baseline_title="Evaluación automática", baseline_note="Calculada a partir de las diferencias entre escaneos, sin IA.",
        baselines=dict(BETTER="Menos problemas y menos graves", WORSE="Más problemas o más graves",
                       MIXED="Mixto: unos corregidos, otros nuevos", SIMILAR="Sin diferencia relevante"),
        recs=dict(PROCEED="Adelante", PROCEED_WITH_CHECKS="Adelante, con comprobaciones", HOLD="Esperar",
                  NO_MEANINGFUL_CHANGE="Sin cambio relevante"),
        ai_rec="Recomendación", improvements="Qué mejora", regressions="Qué empeora",
        unchanged_risks="Qué se mantiene", before="Antes de cambiar",
        counts_title="Vulnerabilidades por severidad", col_from="Desde", col_to="Hasta", col_delta="Cambio",
        with_fix="con corrección", new_title="Nuevas en la candidata", resolved_title="Resueltas por la candidata",
        none_listed="Ninguna en el nivel del filtro o superior.", unchanged_note="{n} vulnerabilidades están presentes en ambas etiquetas.",
        ctx_title="Cambios en la imagen", digest="Digest",
        ctx_same="Ambas etiquetas apuntan a la misma imagen: no hay nada que comparar.",
        ctx_layers_none="Ninguna capa en común: la imagen base cambió o la imagen se reconstruyó desde cero.",
        ctx_layers="{shared} de {total} capas de la etiqueta anterior se comparten con la candidata.",
        ctx_os="Sistema operativo: {a} → {b}", ctx_eol="Fin de vida: {a} → {b}", ctx_user="Usuario: {a} → {b}",
        ctx_ports="Puertos: añadidos {added}; eliminados {removed}", ctx_entry="Cambió el entrypoint.",
        ctx_cmd="Cambió el comando por defecto.",
        secrets_new="Secretos nuevos en la candidata: {n}", secrets_gone="Secretos que había y ya no están: {n}",
        kev_new_banner="⚠️ {n} vulnerabilidad(es) nueva(s) de la candidata figuran en el catálogo KEV de CISA (explotadas conocidas)",
        kev_still="{n} vulnerabilidad(es) del catálogo KEV de CISA siguen en ambas etiquetas.",
        summary_cmp="Comparación de", no_ai_diff="No se encontraron diferencias: se omitió el análisis de IA.",
        new_label="nuevas", resolved_label="resueltas",
    ),
    "it": dict(
        cmp_title="Confronto tra tag", from_label="Da (attuale)", to_label="A (candidato)",
        baseline_title="Valutazione automatica", baseline_note="Calcolata dalle differenze tra le scansioni, senza AI.",
        baselines=dict(BETTER="Meno problemi e meno gravi", WORSE="Più problemi o più gravi",
                       MIXED="Misto: alcuni risolti, altri nuovi", SIMILAR="Nessuna differenza rilevante"),
        recs=dict(PROCEED="Procedi", PROCEED_WITH_CHECKS="Procedi, con verifiche", HOLD="Attendi",
                  NO_MEANINGFUL_CHANGE="Nessun cambiamento rilevante"),
        ai_rec="Raccomandazione", improvements="Cosa migliora", regressions="Cosa peggiora",
        unchanged_risks="Cosa resta uguale", before="Prima di cambiare",
        counts_title="Vulnerabilità per severità", col_from="Da", col_to="A", col_delta="Variazione",
        with_fix="con fix", new_title="Nuove nel candidato", resolved_title="Risolte dal candidato",
        none_listed="Nessuna al livello del filtro o superiore.", unchanged_note="{n} vulnerabilità sono presenti in entrambi i tag.",
        ctx_title="Cambiamenti nell'immagine", digest="Digest",
        ctx_same="Entrambi i tag puntano alla stessa immagine: non c'è nulla da confrontare.",
        ctx_layers_none="Nessun layer in comune: la base image è cambiata o l'immagine è stata ricostruita da zero.",
        ctx_layers="{shared} di {total} layer del tag precedente sono condivisi col candidato.",
        ctx_os="Sistema operativo: {a} → {b}", ctx_eol="Fine vita: {a} → {b}", ctx_user="Utente: {a} → {b}",
        ctx_ports="Porte: aggiunte {added}; rimosse {removed}", ctx_entry="L'entrypoint è cambiato.",
        ctx_cmd="Il comando di default è cambiato.",
        secrets_new="Nuovi segreti nel candidato: {n}", secrets_gone="Segreti presenti prima e ora spariti: {n}",
        kev_new_banner="⚠️ {n} nuova/e vulnerabilità del candidato sono nel catalogo KEV di CISA (sfruttate note)",
        kev_still="{n} vulnerabilità del catalogo KEV di CISA restano in entrambi i tag.",
        summary_cmp="Confronto di", no_ai_diff="Nessuna differenza trovata: analisi AI saltata.",
        new_label="nuove", resolved_label="risolte",
    ),
}


# --------------------------------------------------------------------------- logica deterministica
def visible(items, min_sev):
    threshold = SEV_ORDER[min_sev]
    return [v for v in items if SEV_ORDER.get(v.get("severity"), 4) <= threshold or v.get("kev")]


def score(items):
    return sum(WEIGHT.get(v.get("severity"), 0) + (KEV_BONUS if v.get("kev") else 0) for v in items)


def context_penalty(diff):
    """Regressioni di contesto che il solo conteggio delle CVE non vede."""
    ch, penalty = diff["context_changes"], 0
    penalty += 20 * len(diff["secrets"]["new"])
    u = ch.get("user")
    if u and "not set" not in u["from"] and "not set" in u["to"]:     # da non-root a (probabile) root
        penalty += 10
    e = ch.get("os_end_of_life")
    if e and e["to"] and not e["from"]:
        penalty += 10
    return penalty


def baseline(diff):
    new, res = diff["new"], diff["resolved"]
    ns, rs = score(new) + context_penalty(diff), score(res)
    if max(ns, rs) < 3:
        verdict = "SIMILAR"
    elif ns == 0 or rs >= 2 * ns:
        verdict = "BETTER"
    elif rs == 0 or ns >= 2 * rs:
        verdict = "WORSE"
    else:
        verdict = "MIXED"
    return {"verdict": verdict, "new_score": ns, "resolved_score": rs,
            "new_kev": sum(1 for v in new if v.get("kev")), "resolved_kev": sum(1 for v in res if v.get("kev"))}


def has_differences(diff):
    ch = diff["context_changes"]
    other = [k for k in ch if k not in ("layers", "same_image")]
    return bool(diff["new"] or diff["resolved"] or diff["secrets"]["new"] or diff["secrets"]["resolved"] or other)


# --------------------------------------------------------------------------- LLM
def build_payload(diff, base):
    m = diff["meta"]
    keep = ("id", "pkg", "installed", "fixed", "severity", "title", "class", "type", "status",
            "epss", "epss_pct", "kev", "kev_ransomware")
    vn, vr = visible(diff["new"], m["min_severity"]), visible(diff["resolved"], m["min_severity"])
    new_items = []
    for i, v in enumerate(vn[:MAX_NEW]):
        item = {k: v.get(k) for k in keep if v.get(k) not in (None, "")}
        if i < MAX_DESCRIPTIONS and v.get("description"):
            item["description"] = v["description"]
        new_items.append(item)
    res_items = [{k: v.get(k) for k in keep if v.get(k) not in (None, "")} for v in vr[:MAX_RESOLVED]]
    notable = [{k: v.get(k) for k in ("id", "pkg", "installed", "fixed", "severity", "epss", "epss_pct", "kev",
                                       "kev_ransomware") if v.get(k) not in (None, "")}
               for v in diff["unchanged"] if v.get("kev") or v.get("severity") == "CRITICAL"][:MAX_NOTABLE]
    side = lambda s: {k: s.get(k) for k in ("digest", "created", "age_days")}   # noqa: E731
    return {
        "meta": {"image": m["image"], "from_tag": m["from_tag"], "to_tag": m["to_tag"],
                 "min_severity": m["min_severity"], "from": side(m["from"]), "to": side(m["to"]),
                 "counts": m["counts"], "exploit_data": m.get("exploit_data")},
        "changes": diff["changes"],
        "baseline_assessment": base,
        "new": new_items, "new_omitted": max(0, len(vn) - len(new_items)),
        "resolved": res_items, "resolved_omitted": max(0, len(vr) - len(res_items)),
        "unchanged_notable": notable,
        "context_changes": diff["context_changes"],
        "secrets": diff["secrets"],
    }


def _pairs(x, n, sev=False):
    out = []
    for i in (x[:n] if isinstance(x, list) else []):
        if isinstance(i, dict) and i.get("title"):
            item = {"title": _s(i["title"], 200), "details": _s(i.get("details"))}
            if sev:
                s = _s(i.get("severity")).upper()
                item["severity"] = s if s in RISK_LEVELS else ""
            out.append(item)
    return out


def normalize_cmp(ai):
    if not isinstance(ai, dict):
        raise LLMError("unexpected response format")
    rec = _s(ai.get("recommendation")).upper()
    out = {
        "recommendation": rec if rec in RECS else "",
        "summary": _s(ai.get("summary"), 4000),
        "improvements": _pairs(ai.get("improvements"), 5),
        "regressions": _pairs(ai.get("regressions"), 5, sev=True),
        "unchanged_risks": _pairs(ai.get("unchanged_risks"), 4),
        "before_you_switch": _list(ai.get("before_you_switch"), 6, 400),
        "notes": _list(ai.get("notes"), 10, 600),
    }
    if not (out["summary"] or out["improvements"] or out["regressions"]):
        raise LLMError("response without content")
    return out


def call_llm_compare(diff, base, lang, perspective, exposure):
    system, user = render_prompts(lang, json.dumps(build_payload(diff, base), ensure_ascii=False),
                                  perspective, exposure, user_file="compare_user.md")
    return llm_request(system, user, normalize_cmp)


# --------------------------------------------------------------------------- HTML
def short_digest(d):
    d = (d or "").split("@")[-1]
    return d[:19] if d else ""


def vuln_table(items, t, has_exploit):
    rows = []
    for v in items:
        url = safe_url(v.get("url"))
        cve = f'<a href="{esc(url)}" target="_blank" rel="noopener">{esc(v.get("id"))}</a>' if url else esc(v.get("id"))
        sev = v.get("severity", "UNKNOWN")
        rows.append(f'<tr><td>{badge(t["risk_levels"].get(sev, sev), SEV_COLORS.get(sev, "#616161"))}</td><td>{cve}</td>'
                    f'<td>{esc(v.get("pkg"))}</td><td>{esc(v.get("installed"))}</td><td>{esc(v.get("fixed")) or "—"}</td>'
                    f'{exploit_cell(v, t) if has_exploit else ""}<td>{esc(v.get("title") or v.get("description"))}</td></tr>')
    headers = [t["sev"], "CVE", t["pkg"], t["installed"], t["fix"]] + ([t["exploit_col"]] if has_exploit else []) + [t["desc"]]
    return table(headers, rows)


def counts_table(m, t):
    c = m["counts"]
    rows = []
    for s in RISK_LEVELS:
        a, b = c["from"].get(s, 0), c["to"].get(s, 0)
        d = b - a
        color = "#b71c1c" if d > 0 else "#2e7d32" if d < 0 else "#616161"
        rows.append(f'<tr><td>{badge(t["risk_levels"][s], SEV_COLORS[s])}</td>'
                    f'<td>{a} <span class="muted">({c["from_fixable"].get(s, 0)} {esc(t["with_fix"])})</span></td>'
                    f'<td>{b} <span class="muted">({c["to_fixable"].get(s, 0)} {esc(t["with_fix"])})</span></td>'
                    f'<td style="color:{color};font-weight:600">{d:+d}</td></tr>')
    return table([t["sev"], t["col_from"], t["col_to"], t["col_delta"]], rows)


def render_context(diff, t):
    ch, m = diff["context_changes"], diff["meta"]
    lines = []
    if ch.get("same_image"):
        lines.append(t["ctx_same"])
    else:
        lay = ch["layers"]
        lines.append(t["ctx_layers_none"] if lay["shared_prefix"] == 0 and lay["from_total"] else
                     t["ctx_layers"].format(shared=lay["shared_prefix"], total=lay["from_total"]))
    if "os" in ch:
        lines.append(t["ctx_os"].format(a=ch["os"]["from"] or "?", b=ch["os"]["to"] or "?"))
    if "os_end_of_life" in ch:
        lines.append(t["ctx_eol"].format(a=ch["os_end_of_life"]["from"], b=ch["os_end_of_life"]["to"]))
    if "user" in ch:
        lines.append(t["ctx_user"].format(a=ch["user"]["from"], b=ch["user"]["to"]))
    if "ports" in ch:
        lines.append(t["ctx_ports"].format(added=", ".join(ch["ports"]["added"]) or "–",
                                           removed=", ".join(ch["ports"]["removed"]) or "–"))
    if "entrypoint" in ch:
        lines.append(t["ctx_entry"])
    if "cmd" in ch:
        lines.append(t["ctx_cmd"])
    if diff["secrets"]["new"]:
        lines.append(t["secrets_new"].format(n=len(diff["secrets"]["new"])))
    if diff["secrets"]["resolved"]:
        lines.append(t["secrets_gone"].format(n=len(diff["secrets"]["resolved"])))
    items = "".join(f"<li>{esc(x)}</li>" for x in lines)
    return f'<h3>{t["ctx_title"]}</h3><ul>{items}</ul>'


def pair_list(items, with_sev, t):
    out = []
    for i in items:
        sev = badge(t["risk_levels"].get(i["severity"], i["severity"]), SEV_COLORS[i["severity"]]) \
            if with_sev and i.get("severity") else ""
        out.append(f"<li>{sev} <b>{esc(i['title'])}</b><br>{esc(i['details'])}</li>")
    return "".join(out)


def block(title, tag, inner):
    return f"<h3>{esc(title)}</h3><{tag}>{inner}</{tag}>" if inner else ""


def render_ai(ai, t, reason, skipped):
    if skipped:
        return f'<div class="ai"><p>{esc(t["no_ai_diff"])}</p></div>'
    if not ai:
        return (f'<div class="ai warn"><h2>{t["ai_title"]}</h2>'
                f'<p>⚠️ {esc(t["ai_unavailable"].format(reason=reason or "n/a"))}</p></div>')
    rec = ""
    if ai["recommendation"]:
        rec = (f' <span class="risk">{t["ai_rec"]}: '
               f'{badge(t["recs"][ai["recommendation"]], REC_COLORS[ai["recommendation"]])}</span>')
    return (f'<div class="ai"><h2>{t["ai_title"]}{rec}</h2><p>{esc(ai["summary"])}</p>'
            f'{block(t["improvements"], "ul", pair_list(ai["improvements"], False, t))}'
            f'{block(t["regressions"], "ul", pair_list(ai["regressions"], True, t))}'
            f'{block(t["unchanged_risks"], "ul", pair_list(ai["unchanged_risks"], False, t))}'
            f'{block(t["before"], "ul", "".join(f"<li>{esc(x)}</li>" for x in ai["before_you_switch"]))}'
            f'{block(t["notes"], "ul", "".join(f"<li>{esc(x)}</li>" for x in ai["notes"]))}'
            f'<p class="muted">{t["ai_disclaimer"]}</p></div>')


def render_html(diff, base, ai, lang, reason, perspective, exposure, skipped=False):
    t = {**BASE_I18N[lang], **C18N[lang]}
    m = diff["meta"]
    has_exploit = bool((m.get("exploit_data") or {}).get("available"))
    vn, vr = visible(diff["new"], m["min_severity"]), visible(diff["resolved"], m["min_severity"])
    new_kev = [v for v in diff["new"] if v.get("kev")]
    still_kev = [v for v in diff["unchanged"] if v.get("kev")]

    kev_banner = ""
    if new_kev:
        kev_banner = (f'<div class="ai err"><h2>{esc(t["kev_new_banner"].format(n=len(new_kev)))}</h2>'
                      f'<p>{" ".join(kev_flag(v, t) + " " + esc(v.get("id")) + " (" + esc(v.get("pkg")) + ")" for v in new_kev[:10])}</p></div>')
    still = f'<p class="muted">{esc(t["kev_still"].format(n=len(still_kev)))}</p>' if still_kev else ""

    fd, td = short_digest(m["from"].get("digest")), short_digest(m["to"].get("digest"))
    persp, expo = t["perspectives"].get(perspective, perspective), t["exposures"].get(exposure, exposure)
    b = base["verdict"]
    banner = (f'<div class="ai" style="border-color:{BASE_COLORS[b]}"><h2>{t["baseline_title"]}: '
              f'{badge(t["baselines"][b], BASE_COLORS[b])}</h2>'
              f'<p class="muted">{t["baseline_note"]} (+{len(diff["new"])} {t["new_label"]}, '
              f'−{len(diff["resolved"])} {t["resolved_label"]})</p></div>')

    new_html = vuln_table(vn, t, has_exploit) if vn else f'<p>{t["none_listed"]}</p>'
    res_html = vuln_table(vr, t, has_exploit) if vr else f'<p>{t["none_listed"]}</p>'
    body = f"""<h1>{esc(m['image'])}</h1>
<p><b>{esc(m['from_tag'])}</b> → <b>{esc(m['to_tag'])}</b></p>
<p class="muted">{t['from_label']}: {esc(m['from_tag'])} {esc(fd)} · {t['to_label']}: {esc(m['to_tag'])} {esc(td)}
 · {esc(m['generated_at'])} · {t['perspective_label']}: {esc(persp)} · {t['exposure_label']}: {esc(expo)}</p>
{banner}
{kev_banner}
<h3>{t['counts_title']}</h3>
{counts_table(m, t)}
<p class="muted">{t['badges_note']}{' ' + t['exploit_note'] if has_exploit else ''}</p>
{render_ai(ai, t, reason, skipped)}
{render_context(diff, t)}
<details open><summary>{t['new_title']} ({len(vn)})</summary>{new_html}</details>
<details><summary>{t['resolved_title']} ({len(vr)})</summary>{res_html}</details>
<p class="muted">{esc(t['unchanged_note'].format(n=diff['changes']['unchanged_total']))}</p>
{still}"""
    return page(lang, f"{t['cmp_title']} – {m['image']}", body)


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, help="diff.json")
    ap.add_argument("--output", required=True)
    ap.add_argument("--summary", help="Path del GITHUB_STEP_SUMMARY (opzionale)")
    ap.add_argument("--lang", default="en")
    ap.add_argument("--perspective", default=DEFAULT_PERSPECTIVE)
    ap.add_argument("--exposure", default=DEFAULT_EXPOSURE)
    args = ap.parse_args()
    lang = args.lang if args.lang in BASE_I18N else "en"
    t = {**BASE_I18N[lang], **C18N[lang]}

    with open(args.input, encoding="utf-8") as f:
        diff = json.load(f)
    base = baseline(diff)

    ai, reason, skipped = None, "", False
    if not has_differences(diff) or diff["context_changes"].get("same_image"):
        skipped = True
    else:
        try:
            ai = call_llm_compare(diff, base, lang, args.perspective, args.exposure)
        except LLMError as e:           # errore previsto: il report esce comunque
            reason = str(e)
            print(f"::warning::LLM: {reason}")
        except Exception as e:          # errore imprevisto: stesso fallback, ma lo tracciamo
            reason = f"unexpected error: {type(e).__name__}"
            print(f"::warning::LLM: {reason}")

    with open(args.output, "w", encoding="utf-8") as f:
        f.write(render_html(diff, base, ai, lang, reason, args.perspective, args.exposure, skipped))

    m = diff["meta"]
    out = f"### {t['summary_cmp']} {m['image']}: {m['from_tag']} → {m['to_tag']}\n\n"
    out += f"**{t['baseline_title']}:** {t['baselines'][base['verdict']]} (+{len(diff['new'])} / −{len(diff['resolved'])})\n\n"
    if base["new_kev"]:
        out += f"⚠️ **{t['kev_new_banner'].format(n=base['new_kev'])}**\n\n"
    if ai:
        rec = t["recs"].get(ai["recommendation"], "")
        out += (f"**{t['ai_rec']}:** {rec}\n\n" if rec else "") + f"{ai['summary']}\n\n"
    elif reason:
        out += f"⚠️ {t['ai_unavailable'].format(reason=reason)}\n\n"
    out += t["summary_artifact"] + "\n"
    write_summary(args.summary, out)
    print(f"Report scritto in {args.output}")


if __name__ == "__main__":
    main()