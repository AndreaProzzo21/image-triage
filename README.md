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
3. Ask an **LLM** for an analysis tailored to who is reading (see *Perspective* below): executive summary, the main findings explained in plain language, how urgent each one is, what has no fix yet, and when something can reasonably be ignored (and when it cannot).
4. Produce a self-contained **`report.html`** (English, Italian or Spanish), uploaded as a workflow artifact.

If the LLM fails, the report is still generated from the scanner data, with a notice in the AI box. If a scan step fails, you get an error report that tells you which one.

```
workflow_dispatch ──► Trivy (+ Dockle) ──► filter_trivy.py ──► generate_report.py ──► report.html
 image, tag, ...        raw JSON            compact JSON         LLM + HTML           (artifact)
```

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
| `min_severity` | Lowest severity included in the report | `HIGH` |
| `only_fixed` | Only issues that have a fixed version | `true` |
| `run_dockle` | Also run Dockle best-practice checks | `true` |

The header counters always show totals for the whole scan; the tables and the AI analysis only cover what passed the filters.

### Perspective: deployer or maintainer

The same finding calls for different advice depending on who you are. If you *deploy* public images, "update your Dockerfile" is useless: you can move to a newer tag, pin a version, harden the deployment or consider an alternative. If you *maintain* the image, rebuilding with a fresh base is exactly the answer. The `perspective` input selects which:

| Value | You are | Advice focuses on |
|---|---|---|
| `consumer` (default) | deploying a public image that someone else builds | newer tags, pinning, deployment hardening (non-root, read-only filesystem, capabilities, exposure), upstream activity, alternatives |
| `maintainer` | the owner of the image | Dockerfile, base image, dependencies, rebuild and release |

Facts, severities and the urgency verdicts work the same way in both; only the actions change. The report states the perspective in its header.

## Make it yours

- **Prompts:** `prompts/system.md` and `prompts/user.md` control the shared core of the analysis: tone, depth, the criteria for "fix now / fix soon / monitor / ignorable", the output format. `prompts/perspective_*.md` hold what changes per perspective. Edit them without touching any code. Placeholders: `{{LANGUAGE}}`, `{{PERSPECTIVE}}`, `{{PERSPECTIVE_GUIDANCE}}` and `{{DATA}}`.
- **New perspective:** add `prompts/perspective_<name>.md` (for example `auditor`) and list `<name>` in the workflow's `perspective` options.
- **LLM provider:** `LLM_API_URL` only changes where the request goes (for example a proxy or a regional endpoint), and the API must speak the same Gemini format. To use a different provider, replace `call_llm()` in `scripts/generate_report.py`; it only needs to return the same JSON structure (see `normalize_ai()`).
- **Languages:** add a block to the `I18N` dictionary in `generate_report.py`.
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
.github/workflows/scan-image.yml   the pipeline
scripts/filter_trivy.py            clean and enrich scanner output
scripts/generate_report.py         LLM call and HTML report
prompts/system.md, user.md         shared prompts
prompts/perspective_*.md           advice per perspective (consumer, maintainer)
requirements.txt
```

## Scope: a proof of concept for public images

image-triage is a proof of concept. It is meant for scanning **public images** that you pick yourself, using your own LLM key. It is not a hardened service, and the points below explain why.

**What leaves the runner.** Trivy and Dockle run inside the GitHub runner. Only a compact summary of the scan is sent to the LLM provider: image name, OS, package names and versions, CVE IDs and descriptions, the image's user, entrypoint and exposed ports, and the Dockerfile commands that created each layer. Secret values are never included (only rule, severity, file and line). For a public image all of this is public information anyway.

**Why not private images (yet).** On free tiers, LLM providers may use submitted data to improve their products (check your provider's terms). For a private image, the summary above would reveal your internal software inventory and build commands, which is useful reconnaissance even without any secret in it. For private images, use a paid tier whose terms exclude training on your data, or a self-hosted model. Private registries also need authentication setup that is not included here.

**Untrusted images.** The author of an image controls part of the text the LLM reads (layer commands, entrypoint, file paths), so in theory a malicious image could try to steer the analysis (prompt injection). The impact here is limited: the LLM has no tools and no access to your repository or secrets, scan data is delimited and flagged as untrusted in the prompt, and all output is HTML-escaped. The vulnerability tables and severity counters come straight from the scanner, so you can always cross-check them against the AI summary. It is a non-issue when you choose the images yourself; worth keeping in mind if you let others submit images.

**The LLM can be wrong.** Treat its output as a well-informed first read, not a verdict, and verify before acting.

**Who can run it.** The workflow only runs manually (`workflow_dispatch`), which requires write access to your repository. Forks and clones copy the code, not your secrets or variables: whoever forks the project needs to add their own `LLM_API_KEY`. Keep your collaborator list tight, since anyone with write access can use your key. On a public repository, workflow runs, logs and artifacts are visible to others, which is fine for reports about public images (see *Keeping results private* below if you want to avoid that).

## Keeping results private

On a public repository, workflow logs, job summaries and artifacts can be seen by others. If you do not want that, keep this repository public as the shareable project and run your scans from a **private copy**:

1. On this repository's page, click **Use this template → Create a new repository** and choose **Private**. From the terminal:
   ```bash
   gh repo create my-image-triage --template AndreaProzzo21/image-triage --private
   ```
   Forks of a public repository cannot be made private, which is why a template is used instead.
2. In the new repository, add `LLM_API_KEY` (and optionally `LLM_MODEL`): secrets and variables are not copied over.
3. Run the workflow from there. Logs, summaries and artifacts are visible only to people with access to the private repository.

Two things to keep in mind:

- Private repositories have a monthly quota of free Actions minutes; check GitHub's current limits for your plan.
- A private copy hides the results from other GitHub users, but scan data is still sent to your LLM provider. The free-tier caveat above still applies to private images.
