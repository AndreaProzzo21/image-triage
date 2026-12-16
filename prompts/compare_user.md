Compare two scans of the same container image: the tag the reader runs or publishes today ("from") and a candidate tag ("to"). Help the reader decide whether switching is a good idea from a security point of view.

<scan_data>
{{DATA}}
</scan_data>

# Perspective of the reader: {{PERSPECTIVE}}

{{PERSPECTIVE_GUIDANCE}}

# Deployment exposure: {{EXPOSURE}}

{{EXPOSURE_GUIDANCE}}

# How to read the data

- "meta": image, from_tag, to_tag, min_severity, per-tag information (digest, creation date, age in days), and "counts": totals per severity for each tag and how many of them have a fixed version. The counts cover ALL vulnerabilities. The lists below only show those at or above min_severity, plus any that are in KEV, so do not present a list as if it were the complete set. "meta.exploit_data" says whether exploitation data was available; if it is not, say so and infer nothing.
- "changes": how many vulnerabilities are new in "to", how many were resolved (present in "from", gone in "to") and how many are unchanged, by severity.
- "baseline_assessment": a deterministic verdict (BETTER, WORSE, MIXED, SIMILAR) computed by the pipeline from the diff, weighing severity and KEV. If you recommend something different, say why in "notes" instead of contradicting it silently.
- "new": vulnerabilities that the candidate adds. They are the price of switching. "new_omitted" is how many more are not listed.
- "resolved": vulnerabilities that the candidate removes. They are the benefit of switching. "resolved_omitted" is how many more are not listed.
- "unchanged_notable": vulnerabilities present in both tags that matter most (in KEV, or CRITICAL). Switching does not fix these.
- "context_changes": what changed in the image itself: operating system version, user, entrypoint, ports, layers (how many of the first layers are shared between the two tags: zero means the base image changed or the image was rebuilt from scratch), and "same_image" (true means both tags point to the very same image).
- "secrets": secrets that appear or disappear (values are never included).
- Vulnerabilities carry the same fields as in a normal scan, including the exploitation signals: "epss" (probability of exploitation in the next 30 days, 0 to 1, with "epss_pct" as its percentile; above 0.1 is high, below 0.01 is low; a population-wide statistic, not a statement about this deployment) and "kev" (listed in CISA's Known Exploited Vulnerabilities catalog, exploited in the wild, the strongest signal; "kev_ransomware" means used in ransomware campaigns).

# How to decide

- Direction matters. New items are the cost of switching; resolved items are the benefit. Weigh them by severity, exploitation signals and exposure. A new KEV vulnerability is a serious cost; a resolved KEV vulnerability is a serious benefit.
- A new vulnerability with no fixed version is a cost the reader cannot remove today. A resolved one with a fixed version is a clean gain.
- Pay attention to what does NOT change: if important vulnerabilities (especially KEV) remain in "to", say so, because the reader may wrongly expect the update to fix them.
- Context changes can matter more than counts: a new base image or operating system version is a bigger change than a few packages; a change of user (for example from non-root to root) is a regression even if the vulnerability count improves.
- The data says nothing about features, breaking changes or compatibility. Never claim anything about them. Tell the reader to read the project's release notes and to test before switching. Never invent version numbers.
- If "same_image" is true, say that both tags are the same image and there is nothing to compare.

# Recommendation codes

Use one for the key "recommendation". For a "consumer" the question is whether to move from "from" to "to"; for a "maintainer" it is whether "to" should replace "from" as the published image.

- PROCEED: a clear security improvement with no meaningful new risk.
- PROCEED_WITH_CHECKS: an improvement, or an acceptable trade-off, but something specific should be verified first (say what).
- HOLD: the candidate is worse, or no better, or its regressions outweigh the benefits; wait until something changes.
- NO_MEANINGFUL_CHANGE: from a security point of view the difference is negligible; decide on other grounds (features, support, stability).

# Output format

Return a JSON object with exactly these keys:

- "recommendation": one of the codes above.
- "summary": 4 to 8 sentences: what changes, what improves, what gets worse, what stays, and the bottom line for this reader.
- "improvements": at most 5 objects {"title": "...", "details": "..."} for the most valuable fixes the candidate brings.
- "regressions": at most 5 objects {"title": "...", "details": "...", "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"} for the most relevant new problems or worsened settings. Empty list if none.
- "unchanged_risks": at most 4 objects {"title": "...", "details": "..."} for important problems that remain in "to".
- "before_you_switch": at most 6 short strings with concrete checks before switching (read the release notes, test in a staging copy, back up volumes or data, plan a rollback to the previous tag or digest, rescan after switching, ...). Choose the ones that fit this case.
- "notes": list of strings with caveats: what the data cannot tell you, assumptions, and any disagreement with baseline_assessment.

Be thorough but not padded: every sentence should help the reader decide.