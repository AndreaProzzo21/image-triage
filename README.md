# image-triage

Make sense of container image scans. A small GitHub Actions pipeline that runs [Trivy](https://github.com/aquasecurity/trivy), filters the noise, and asks an LLM to explain what actually matters and what to do about it, whether you maintain an image or just deploy someone else's.

## Why

Raw Trivy output is hard to read from a terminal: hundreds of CVEs, mixed severities, and no clear answer to the questions that matter. *Which of these should I act on today? Which can wait? Which are probably irrelevant for the way I use this image?*

It gets more practical when you deploy public images (in a homelab, a self-hosted stack, a small internal platform). Before running something you want to know what you are about to deploy and how much to worry, and a list of CVEs you cannot patch does not tell you that.

The idea behind this project is simple: keep the scanner for the facts, and use an LLM for the interpretation. The result is an HTML report with operational explanations in the middle of the noise, adapted to who is reading it.

It is a proof of concept, built to be cloned, tweaked and made your own.

## What it does

Give it an `image:tag`. It will:

1. Scan it with **Trivy** (vulnerabilities, secrets, misconfigurations) and, optionally, **Dockle** (CIS Docker best practices).
2. **Filter and clean** the results: severity threshold, only issues with a fix (optional), truncated descriptions. Add context: OS, user, layers and the Dockerfile command that created each one.
3. Add free **exploitability data**: CISA KEV and EPSS (see below).
4. Ask an **LLM** for an analysis tailored to who is reading and how the service is exposed (see *Perspective* and *Exposure* below): executive summary, the main findings explained in plain language, how urgent each one is, what has no fix yet, and when something can reasonably be ignored (and when it cannot).
5. Produce a self-contained **`report.html`** (English, Italian or Spanish), uploaded as a workflow artifact.

A second workflow **compares two tags** of the same image (see *Compare two tags*).

If the LLM fails, the report is still generated from the scanner data, with a notice in the AI box. If a scan step fails, you get an error report that tells you which one.

```
workflow_dispatch ──► Trivy (+ Dockle) ──► filter_trivy.py ──► exploit_data.py ──► generate_report.py ──► report.html
 image, tag, ...        raw JSON            compact JSON        EPSS + KEV          LLM + HTML           (artifact)
```

## Sample reports

You can open two example HTML reports directly in your browser:

- [Single image scan report](https://AndreaProzzo21.github.io/image-triage/report.html)
- [Tag comparison report](https://AndreaProzzo21.github.io/image-triage/compare.html)

## Quick start

1. **Fork or clone** this repository to your own GitHub account.
2. Add a repository secret named `LLM_API_KEY` (*Settings → Secrets and variables → Actions*).
   The default provider is the Google Gemini API; a free key from [Google AI Studio](https://aistudio.google.com/) is enough to start.
3. *(Optional)* Add a repository variable `LLM_MODEL` to choose the model (default: `gemini-3.5-flash-lite`). Larger models give more detailed explanations.
   You can also set `LLM_API_URL` to change the endpoint (default: the Gemini `generateContent` endpoint; `{model}` in the URL is replaced by the model name).
4. Run it from **Actions → Scan image → Run workflow**, or from the terminal with the [GitHub CLI](https://cli.github.com/):

```bash
gh workflow run scan-image.yml \
  -f image=nginx -f tag=1.27.3 \
  -f language=en -f perspective=consumer -f min_severity=HIGH -f only_fixed=true

gh run watch                 # follow the run
gh run download <run-id>     # get report.html
```

### Inputs

| Input | Description | Default |
|---|---|---|
| `image` | Image name (`nginx`, `ghcr.io/org/app`, ...) | – |
| `tag` | Image tag | `latest` |
| `language` | Report language: `it`, `en`, `es` | `it` |
| `perspective` | Who is reading: `consumer` (you deploy a public image) or `maintainer` (you own the image) | `consumer` |
| `exposure` | How the service is reachable: `unknown`, `internet` or `internal` | `unknown` |
| `min_severity` | Lowest severity included in the report | `HIGH` |
| `only_fixed` | Only issues that have a fixed version | `true` |
| `run_dockle` | Also run Dockle best-practice checks | `true` |

The header counters always show totals for the whole scan; the tables and the AI analysis only cover what passed the filters.

### Perspective: deployer or maintainer

The same finding calls for different advice depending on who you are. If you *deploy* a public image, "update your Dockerfile" is useless: you can move to a newer tag, pin a version, harden the deployment or consider an alternative. If you *maintain* the image, rebuilding with a fresh base is exactly the answer. The `perspective` input selects which:

| Value | You are | Advice focuses on |
|---|---|---|
| `consumer` (default) | deploying a public image that someone else builds | newer tags, pinning, deployment hardening (non-root, read-only filesystem, capabilities, exposure), upstream activity, alternatives |
| `maintainer` | the owner of the image | Dockerfile, base image, dependencies, rebuild and release |

Facts, severities and the urgency verdicts work the same way in both; only the actions change. The report states the perspective in its header.

### Exposure

How a service is reachable changes how urgent a finding is: a denial of service in an internet-facing service is not the same as in one that lives on a LAN. The `exposure` input tells the analysis which case applies:

| Value | Meaning |
|---|---|
| `unknown` (default) | not assumed; where it matters, the analysis says how the verdict would change |
| `internet` | reachable from the internet (directly, through a reverse proxy or a tunnel) |
| `internal` | reachable only from a trusted LAN, VPN or private network |

### Exploitability data (EPSS and CISA KEV)

Severity says how bad a flaw could be, not whether anyone is exploiting it. The pipeline adds two free signals, with no API keys:

- **KEV**: CISA's catalog of vulnerabilities known to be exploited in the wild. It is the strongest signal available. A banner lists every KEV vulnerability found in the image, including the ones hidden by your filters.
- **EPSS** (FIRST.org): the estimated probability of exploitation in the next 30 days. It is a statistic over the whole internet, not a statement about your deployment, and a low value never makes something safe.

This step never blocks the pipeline: if either service is unreachable, the report is produced without these columns and says so. Only CVE IDs are sent to `api.first.org`. Set the repository variable `EXPLOIT_DATA` to `false` to turn it off.

## Compare two tags

The second workflow, `compare-tags.yml`, answers the question people ask before an update: *if I move from tag A to tag B, is it better, worse or the same from a security point of view?*

```bash
gh workflow run compare-tags.yml \
  -f image=nginx -f from_tag=1.27.2 -f to_tag=1.27.3 \
  -f language=en -f perspective=consumer -f exposure=internal
```

How it works:

- Both tags are scanned **in parallel**, on two runners.
- The diff (new, resolved and unchanged vulnerabilities, plus changes in OS, user, ports and shared layers) is computed by plain Python on the **unfiltered** data. No LLM is involved. It also produces an *automatic assessment* (better, worse, mixed, similar) that appears even if the LLM fails.
- **One** LLM call, with a compact payload, explains the result: what improves, what gets worse, what stays the same, and what to check before switching. It is skipped when there is nothing to explain, for example when both tags are the same image.
- The report records image digests, because tags are mutable: `latest` today is not `latest` of last month.

What it cannot tell you: the diff says nothing about features or breaking changes, so read the release notes and test before switching. To keep it fast, the comparison covers vulnerabilities and secrets only (no Dockle, no misconfiguration checks).

## Make it yours

- **Prompts:** `prompts/system.md` and `prompts/user.md` control the shared core of the analysis: tone, depth, the criteria for "fix now / fix soon / monitor / ignorable", the output format. `prompts/perspective_*.md` and `prompts/exposure_*.md` hold what changes per perspective and per exposure, and `prompts/compare_user.md` is the prompt of the comparison. Edit them without touching any code. Placeholders: `{{LANGUAGE}}`, `{{PERSPECTIVE}}`, `{{PERSPECTIVE_GUIDANCE}}`, `{{EXPOSURE}}`, `{{EXPOSURE_GUIDANCE}}` and `{{DATA}}`.
- **New perspective or exposure:** add `prompts/perspective_<name>.md` (for example `auditor`) or `prompts/exposure_<name>.md`, and list `<name>` in the options of the workflow input.
- **LLM provider:** `LLM_API_URL` only changes where the request goes (for example a proxy or a regional endpoint), and the API must speak the same Gemini format. To use a different provider, replace `call_llm()` in `scripts/generate_report.py`; it only needs to return the same JSON structure (see `normalize_ai()`).
- **Languages:** add a block to the `I18N` dictionary in `generate_report.py` and to `C18N` in `generate_compare.py`.
- **Repository variables** (*Settings → Secrets and variables → Actions → Variables*), all optional:

| Variable | Purpose | Default |
|---|---|---|
| `LLM_MODEL` | Model to use | `gemini-3.5-flash-lite` |
| `LLM_API_URL` | Endpoint (`{model}` is replaced by the model name) | Gemini `generateContent` |
| `EXPLOIT_DATA` | Set to `false` to skip EPSS and KEV | enabled |
| `LLM_MAX_VULNS` | Vulnerabilities listed to the LLM in a scan | `60` |
| `LLM_MAX_DESCRIPTIONS` | How many of them also carry a description | `25` |
| `LLM_MAX_OUTPUT_TOKENS` | Output budget of the LLM answer | `8192` |

  The fixed part of the prompts is small (roughly 3,000 to 3,500 tokens, by estimate), so context windows are not the limit you will meet. The ones to watch are your provider's quotas and output truncation: if the report says the quota is exhausted or the response was truncated, choose another model or lower these values.
- **Local use:** the scripts do not depend on GitHub.

```bash
trivy image -f json -o trivy-raw.json nginx:1.27.3
python scripts/filter_trivy.py --input trivy-raw.json --output filtered.json \
  --target nginx:1.27.3 --min-severity HIGH --only-fixed true
LLM_API_KEY=... python scripts/generate_report.py \
  --input filtered.json --output report.html --lang en --perspective consumer
```

## Repository layout

```
.github/workflows/scan-image.yml     scan one image
.github/workflows/compare-tags.yml   compare two tags
scripts/filter_trivy.py              clean and enrich scanner output
scripts/exploit_data.py              EPSS and CISA KEV (never blocks)
scripts/diff_scans.py                deterministic diff between two scans
scripts/generate_report.py           LLM call and HTML report (single scan)
scripts/generate_compare.py          HTML report for the comparison
prompts/system.md, user.md           shared prompts
prompts/compare_user.md              prompt of the comparison
prompts/perspective_*.md             advice per perspective (consumer, maintainer)
prompts/exposure_*.md                urgency per exposure (unknown, internet, internal)
requirements.txt
```

## Scope: a proof of concept for public images

image-triage is a proof of concept. It is meant for scanning **public images** that you pick yourself, using your own LLM key. It is not a hardened service, and the points below explain why.

**What leaves the runner.** Trivy and Dockle run inside the GitHub runner. Only a compact summary of the scan is sent to the LLM provider: image name, OS, package names and versions, CVE IDs and descriptions, the image's user, entrypoint and exposed ports, and the Dockerfile commands that created each layer. Secret values are never included (only rule, severity, file and line). For a public image all of this is public information anyway. The exploitability step also sends CVE IDs (and nothing else) to `api.first.org` and downloads CISA's public KEV catalog.

**Why not private images (yet).** On free tiers, LLM providers may use submitted data to improve their products (check your provider's terms). For a private image, the summary above would reveal your internal software inventory and build commands, which is useful reconnaissance even without any secret in it. For private images, use a paid tier whose terms exclude training on your data, or a self-hosted model. Private registries also need authentication setup that is not included here.

**Untrusted images.** The author of an image controls part of the text the LLM reads (layer commands, entrypoint, file paths), so in theory a malicious image could try to steer the analysis (prompt injection). The impact here is limited: the LLM has no tools and no access to your repository or secrets, scan data is delimited and flagged as untrusted in the prompt, and all output is HTML-escaped. The vulnerability tables and severity counters come straight from the scanner, so you can always cross-check them against the AI summary. It is a non-issue when you choose the images yourself; worth keeping in mind if you let others submit images.

**The LLM can be wrong.** Treat its output as a well-informed first read, not a verdict, and verify before acting.

**Who can run it.** The workflow only runs manually (`workflow_dispatch`), which requires write access to your repository. Forks and clones copy the code, not your secrets or variables: whoever forks the project needs to add their own `LLM_API_KEY`. Keep your collaborator list tight, since anyone with write access can use your key. On a public repository, workflow runs, logs and artifacts are visible to others, which is fine for reports about public images (see *Keeping results private* below if you want to avoid that).

## Keeping results private

On a public repository, workflow logs, job summaries and artifacts can be seen by others. If you do not want that, keep this repository public as the shareable project and run your scans from a **private copy**:

1. On this repository's page, click **Use this template → Create a new repository** and choose **Private**. From the terminal:
   ```bash
   gh repo create my-image-triage --template YOUR_USER/image-triage --private
   ```
   Forks of a public repository cannot be made private, which is why a template is used instead.
2. In the new repository, add `LLM_API_KEY` (and optionally `LLM_MODEL`): secrets and variables are not copied over.
3. Run the workflow from there. Logs, summaries and artifacts are visible only to people with access to the private repository.

Two things to keep in mind:

- Private repositories have a monthly quota of free Actions minutes; check GitHub's current limits for your plan.
- A private copy hides the results from other GitHub users, but scan data is still sent to your LLM provider. The free-tier caveat above still applies to private images.
