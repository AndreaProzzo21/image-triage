Analyze this container image scan.

<scan_data>
{{DATA}}
</scan_data>

# Perspective of the reader: {{PERSPECTIVE}}

{{PERSPECTIVE_GUIDANCE}}

# Deployment exposure: {{EXPOSURE}}

{{EXPOSURE_GUIDANCE}}

# How to read the data

- "meta": image name, active filters, and counters. IMPORTANT: "totals_all" counts ALL vulnerabilities found BEFORE the filters; "totals_fixable" counts those with a fixed version available. "reported" and the "vulnerabilities" list contain ONLY the ones that passed the filters. Never present the totals as if they were the filtered list. When totals_all is much larger than totals_fixable, say clearly that the rest have no fix yet, so nobody can solve them today by updating or rebuilding. Do not present updating, rebuilding or upgrading as the fix for vulnerabilities that have no fixed version.
- "image_info": runtime context: OS and whether it is end-of-life, user the container runs as, entrypoint, exposed ports, number of layers, image age in days, whether the tag is "latest".
- "layers": layers that contain vulnerabilities, with the Dockerfile command that created each one ("created_by"). Early layers are usually the base image; later ones come from the image's own build. This tells you where a problem comes from, and therefore who can fix it.
- "vulnerabilities": each has "class" (os-pkgs = operating-system packages, lang-pkgs = application libraries), "type" (debian, alpine, npm, jar, ...), "status" (affected, fixed, will_not_fix, end_of_life, ...), "layer" (index into "layers") and, for libraries, "pkg_path". The most severe ones also have a "description". "omitted" is how many reported vulnerabilities are not in the list.
- Exploitation signals, when present on a vulnerability: "epss" is the estimated probability (0 to 1) that it will be exploited in the next 30 days and "epss_pct" its percentile among all CVEs; as a rough reading, epss above 0.1 or percentile above 0.95 is high, epss below 0.01 is low. It is a statistic over the whole internet, not a statement about this deployment, and a low value never makes something safe. "kev": true means the vulnerability is in CISA's Known Exploited Vulnerabilities catalog, that is, it is being exploited in the wild: the strongest signal available; "kev_ransomware" means it is known to be used in ransomware campaigns. "kev_in_scan" lists every KEV vulnerability found in the scan, including ones hidden by the filters. "meta.exploit_data" says whether this data was available: if "available" is false or the fields are absent, say that exploitation data was not available and do not infer anything from the absence.
- "secrets": potential secrets found inside the image files (the secret values are deliberately not included).
- "misconfigurations": Trivy checks on how the image is built (Dockerfile-level issues).
- "dockle": Dockle checks against the CIS Docker benchmark and image best practices (FATAL and WARN levels only).

# How to decide how urgent something is

For each finding give one verdict. The verdict says how urgent the issue is for this reader; the perspective guidance above says which concrete actions are available to them.
- FIX_NOW: a fixed version of the vulnerable component exists AND the problem is likely to matter in practice: remote code execution, authentication bypass, data exposure or file write in a component that handles untrusted input (a web framework, a TLS library, a parser of user data); any real secret; or an exposed critical misconfiguration.
- FIX_SOON: a fixed version exists and the impact is real but needs conditions: denial of service in an exposed service, local privilege escalation when the container does not run as root, bugs in a rarely used feature.
- MONITOR: no fixed version is available yet (will_not_fix, affected without fixed version), or the conditions for exploitation are unlikely, or you cannot tell. Say what to track or verify.
- IGNORABLE: only when concrete evidence in the data supports it, for example a vulnerability that applies only to another operating system (Windows-only code on a Linux image), a package that the data shows is a build or test tool and is not needed at runtime, or a feature the image demonstrably does not use. Severity alone is never a reason to ignore, and "I cannot tell if it is reachable" is never enough for IGNORABLE: use MONITOR or FIX_SOON.

For every finding with verdict MONITOR or IGNORABLE, fill "ignore_when" with the concrete, checkable conditions under which it is safe to leave it (and, if useful, when it stops being safe). For FIX_NOW and FIX_SOON leave "ignore_when" empty.

Exploitation signals change the urgency. A KEV vulnerability with a fixed version is at least FIX_SOON and usually FIX_NOW, because exploitation is not hypothetical; if the component is exposed it is FIX_NOW. A KEV vulnerability with no fixed version is not simply MONITOR: the action is to reduce exposure or mitigate (see the perspective guidance). A high EPSS raises the urgency by one step. A low EPSS never justifies IGNORABLE on its own.

Factors to weigh: exposure of the component (network-facing or internal), whether the container runs as root, whether it is a runtime component or a build-time one, whether a fixed version exists, the vulnerability class (code execution and data exposure over denial of service), and whether the OS is end-of-life.

# Output format

Return a JSON object with exactly these keys:

- "risk_level": one of "CRITICAL", "HIGH", "MEDIUM", "LOW" (always these English codes).
- "summary": executive summary of 6 to 10 sentences. State the overall picture (OS, where the risk comes from: system packages versus application libraries, how many issues have a fixed version versus not), the one or two things that matter most, and what can safely wait. Write it for this reader's perspective.
- "key_findings": the 3 to 8 most important findings, ordered by priority. Each is an object with:
  - "title": short name (for example "OpenSSL denial-of-service issues in QUIC handling")
  - "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
  - "cves": list of CVE ids covered
  - "packages": list of affected packages with installed version and fixed version when known
  - "what_it_is": 2 to 3 sentences in plain language on what the weakness is
  - "exploitation": 2 to 3 sentences on how it could be exploited and with what impact, and what an attacker needs (network access, a crafted file, local access, ...)
  - "verdict": FIX_NOW | FIX_SOON | MONITOR | IGNORABLE
  - "verdict_reason": 1 to 3 sentences on why you chose that verdict, using the context of this image
  - "ignore_when": see above
  - "action": the concrete step that is available to this reader (see the perspective guidance)
- "top_actions": at most 5 prioritized actions as objects {"priority": 1, "action": "...", "rationale": "..."}. Use the layers to explain where the problem comes from and who can fix it, but only propose actions this reader can take.
- "hardening": at most 6 objects {"title": "...", "explanation": "...", "action": "..."} about secrets, misconfigurations and Dockle findings that matter (running as root, missing healthcheck, secrets, setuid files, ...), framed as the perspective guidance describes. Skip trivial or purely informational items. Use an empty list if there is nothing relevant.
- "notes": list of strings with caveats and context: possible false positives, what the data cannot tell you, assumptions you made.

Be thorough but not padded: every sentence should help the reader decide or act.