# ReconOne

> Deep passive recon, the first step of a professional penetration test. One command, one target, a full detailed report.

[![Version](https://img.shields.io/badge/version-1.2.0-blue)](https://github.com/) [![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/) [![Platform](https://img.shields.io/badge/platform-Linux-green)](https://github.com/) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

![ReconOne report preview for example.com](docs/screenshot.png)

*Report preview above, generated with Pillow from the real example.com run. It is a preview of the report, not a browser screenshot. The full interactive report is in `example-output/report.html`.*

## What it is

ReconOne is a command-line tool that maps everything publicly visible about a target before any live testing starts. Give it only a domain or a program URL and it returns a full report: scope, assets, subdomains, live hosts, technology, content, APIs, JavaScript, parameters, authentication flows, cloud assets, email and DNS posture, related domains, and a coverage proof that shows exactly what was checked and what is still unchecked.

It is the first step of a pentest, done properly, so a pentester does not need to run a dozen separate tools and stitch the results together by hand.

## What it is not

- **Not an exploit tool.** ReconOne does not log in, does not attack, does not exploit, and does not test authenticated roles. It maps and records.
- **Not a scanner that runs by default.** The default run is passive and read-only. Port scanning, DNS brute-force, directory brute-force, vhost brute-force, GraphQL introspection and takeover probes run only when you pass `--active`, and only on a target you are authorised to test.
- **Not a magic finder.** A ranked lead is a lead, not a confirmed vulnerability. Every lead needs a live, two-account test and a duplicate check before it is reported.
- **Not a replacement for the program policy.** If a program policy is supplied with `--policy`, ReconOne reads it. Without one, scope is marked as assumed and safe harbour is marked unknown. Always verify scope against the real program page before testing.

## Features

Checklist sections 2-14, each with its own section in the HTML report:

- **2. Passive recon:** WHOIS/RDAP, ASN and IP ranges, certificate transparency, recorded search-engine dork queries (no Google scraping), Shodan/Censys/FOFA/ZoomEye only with a configured API key, archives (Wayback, Common Crawl, URLScan, AlienVault OTX), code-leak search (GitHub/GitLab only with a token), public docs, tech hints. Breach-data checks are off by default.
- **3. Subdomain enumeration:** passive sources, DNS brute-force with a bundled wordlist, permutations, recursive enumeration, reverse DNS, zone-transfer attempt, vhost brute-force, full DNS records (A, AAAA, CNAME, MX, TXT, NS, SRV), subdomain-takeover checks, merge and dedupe. Brute-force, zone transfer, vhost and takeover confirmation are active-only.
- **4. Live host and port scanning:** live web probing (status, title, tech, redirects, length), port scan (naabu/masscan/nmap if installed, otherwise a limited built-in socket scan), non-standard web ports, screenshots only with `--browser`, non-web banner grabs only, no login attempts. Port scanning and banner grabs are active-only.
- **5. Technology fingerprinting:** server, language, framework, CMS and version, security headers and cookies, WAF/CDN detection, origin-IP hints (evidence only, never a claimed origin IP), JS library versions matched to a local known-CVE list, login/admin panels (status only).
- **6. Content and hidden page discovery:** robots.txt, sitemap.xml, `/.well-known/`, security.txt, crawling, historical URLs, directory/file brute-force, sensitive files, debug/admin paths, backup/temp files, 403/401 bypass candidates (noted only, no bypass attempted), recursive brute-force on interesting directories. Brute-force is active-only.
- **7. API discovery:** Swagger/OpenAPI docs, GraphQL endpoints (introspection POST is active-only), API versions, public Postman collections, WebSocket endpoints, mobile-app endpoints (manual note).
- **8. JavaScript analysis:** all JS including webpack chunks and source maps, hidden endpoints, routes and parameters, secret hunt (values redacted), role checks, feature flags, hidden admin functions.
- **9. Parameter and input discovery:** hidden parameters, forms, hidden inputs, cookies, custom headers, file-upload, search, redirect and callback parameters, reflected/stored input points (noted, not exploited).
- **10. Authentication and application mapping:** login, registration, password-reset, MFA, SSO/OAuth/SAML flow discovery (GET only), user roles, session handling (cookie flags, token type, JWT header/payload decode only, no cracking), business-logic flows.
- **11. Cloud and third-party assets:** bucket checks (HEAD only, in-scope only, never claimed open without evidence), cloud IP ranges (manual note), third-party services, CORS policies, exposed storage links.
- **12. Email and DNS posture:** SPF, DKIM, DMARC, MX records, mail subdomains.
- **13. Expanding the target:** related domains, other TLDs, shared favicon hash, shared analytics IDs, SSL cert organisation fields, acquisitions/subsidiaries (manual note).
- **14. Automation and monitoring:** all modules chained into one pipeline, every run saved (`report.json` plus `run-history.json`), diff against the last run (`--diff` / `--diff-against`), alerts for new subdomains, new ports, new endpoints, and changed pages.

Other features:

- Parallel passive modules (default 6 workers), per-host rate limiting, per-module timings in `report.json`.
- Coverage tracker: endpoint x role x param matrix, with a coverage percentage computed from real data.
- Lead ranking with reason, evidence, and a repro template.
- Duplicate checker: known-pattern matching plus a no-key public search, recorded honestly. No duplicate is ever invented.
- Resume and cache: `--resume` reuses finished modules, `--fresh` ignores the cache.
- Optional AI (`--ai`) and optional browser (`--browser`), both off by default, both skipped gracefully when not configured.
- Every module records ok / partial / skipped / failed with a reason. A failed source never crashes the whole run.

## Prerequisites

- **Python 3.10+** (3.9 also works; 3.10+ is recommended)
- **Linux** (main platform; macOS works for the Python parts, Windows is untested)
- **pip** (usually comes with Python)
- **git** (to clone the repository)
- No API key, no browser, no paid service, and no account are required for a normal run.

Check your versions first:

```sh
python3 --version
pip --version
git --version
```

Python must print 3.10 or higher. If `pip` is missing, install it with your system package manager first, for example `sudo apt install python3-pip` on Debian/Ubuntu.

## Install, step by step

### Step 1. Clone the repository

```sh
git clone https://github.com/<your-username>/reconone.git
cd reconone
```

Replace `<your-username>` with the GitHub username or organisation that hosts the repository. If you downloaded the ZIP instead, unzip it and `cd` into the `reconone` folder.

### Step 2. Install ReconOne

Pick one of these two ways. Both do the same Python install.

**Way A: the installer script (recommended on Linux)**

```sh
bash install.sh
```

This installs the Python package in editable mode and then attempts the optional external tools (apt for nmap/whois/dnsutils/whatweb/ffuf, Go for subfinder/amass/httpx/naabu/katana/gau, pip for wafw00f/arjun). Each tool prints OK / SKIP / FAIL, and a failure never aborts the rest of the install.

To install Python deps only, skip the external tools:

```sh
bash install.sh --python-only
# or
RECONONE_SKIP_TOOLS=1 bash install.sh
```

**Way B: pip only**

```sh
pip install -e .
```

On Debian/Ubuntu, if pip refuses because of the externally-managed environment, use:

```sh
pip install --break-system-packages -e .
```

The only required libraries are `requests`, `reportlab`, and `dnspython` (see `requirements.txt`).

### Step 3. Verify the install

```sh
reconone --version
```

You should see:

```text
ReconOne 1.2.0
```

Then check the optional external tools. This installs nothing, it only lists what is present:

```sh
reconone --check-tools
```

You will see a table like this (your numbers will differ):

```text
Optional external tools (3 of 16 optional tools installed):
nmap         installed
dig          installed
dnspython    installed
subfinder    missing
...
Missing tools are optional: ReconOne uses its built-in fallback and logs the skip.
```

Missing tools are fine. ReconOne uses a built-in fallback for each one and logs the skip in the report.

To install the missing optional tools later, only when you explicitly ask:

```sh
reconone --install-tools
reconone --install-tools --install-tools-dry-run   # show the commands only, install nothing
```

A normal recon run never installs anything.

## First run, step by step

### Step 1. Run it on a safe test target first

```sh
reconone example.com
```

`example.com` is a public demo domain. Use it first to confirm the install works before you run ReconOne on any real target.

### Step 2. Watch what happens

You will see progress like this:

```text
Passive only (default). Active checks are off; run with --active to enable them.
ReconOne 1.2.0 - target example.com
Output: /tmp/reconone-screenshot
[run] scope...
[run] assets...
[run] jsapi...
[run] urls...
[run] business...
[run] duplicates...
[run] passive...
[run] subdomains...
[run] livehosts...
...
Done in 64.7s.
Endpoints: 0 | Subdomains: 46 | Leads: 0 | Coverage: 50.0%
Report: /tmp/reconone-screenshot/report.html
```

`[partial]` next to a module means that module finished but one of its sources failed or was skipped. The reason is in the report, under that module. The run still succeeds.

### Step 3. Find the output folder

By default ReconOne creates a folder named like this in the current directory:

```text
reconone-output-example.com-<timestamp>/
```

You can choose the folder yourself:

```sh
reconone example.com --output my-first-run
```

The folder contains:

```text
report.html       # interactive report, the main deliverable
report.pdf        # PDF export of the same report
report.json       # raw data, including the full coverage matrix
report.md         # Markdown report
reconone.log      # log file for the run
run-history.json  # summary for diffing against later runs
```

### Step 4. Open the report

Open `report.html` in a browser. On Linux:

```sh
xdg-open my-first-run/report.html
```

Or open the file from your file manager. The report is a single self-contained HTML file, no server is needed. It has a cover, a table of contents, and a search box that filters the tables and leads.

A ready-made example is in this repository at `example-output/report.html`. It is the real output of `reconone example.com` on 2026-11-21.

## Usage: every flag, with an example

### `--output`, `-o`: choose the output folder

```sh
reconone example.com --output my-run
reconone example.com -o my-run
```

Default: `./reconone-output-<domain>-<timestamp>`.

### `--depth`: crawl depth, 0 to 3

```sh
reconone example.com --depth 1
reconone example.com --depth 3
```

Default: 2. Higher depth finds more pages but takes longer. Use 0 or 1 for a quick first look.

### `--timeout`: HTTP timeout in seconds

```sh
reconone example.com --timeout 5
reconone example.com --timeout 15
```

Default: 8, with one short retry on timeout. A dead source fails fast instead of stalling the run. Lower values make the run faster; higher values help on slow targets.

### `--workers`: parallel workers for passive modules

```sh
reconone example.com --workers 4
reconone example.com --workers 10
```

Default: 6. Independent passive modules run in parallel. Active brute-force stays sequential and rate-limited whatever this is set to.

### `--rate-limit`: minimum seconds between requests to the same host

```sh
reconone example.com --rate-limit 0.5
reconone example.com --rate-limit 0.1
```

Default: 0.2. This is per host, so requests to different hosts do not queue behind each other. Raise it on a sensitive target; never set it to 0 on a real target.

### `--policy`: program policy URL, file, or inline text

```sh
reconone example.com --policy https://example.com/security.txt
reconone example.com --policy ./policy.txt
reconone example.com --policy "In scope: example.com. Out of scope: admin.example.com."
```

Optional. Without a policy, scope is marked as assumed and safe harbour is marked unknown. Always verify scope against the real program page.

### `--config`: path to a JSON config file

```sh
reconone example.com --config ./my-config.json
```

Optional. No config file is required; built-in defaults are used without one.

### `--init-config`: write a sample config file and exit

```sh
reconone --init-config
```

This writes `reconone.json` in the current folder. Edit it, then run ReconOne normally. Config keys include `timeout`, `depth`, `rate_limit`, `parallel_workers`, `browser_timeout`, `ai_timeout`, `ai_provider`, `ai_model`, `ai_base_url`, and `ai_api_key`.

### `--active`: enable active checks (in-scope only)

```sh
reconone example.com --active
```

Default is passive only. `--active` turns on port scanning, DNS brute-force, directory/file brute-force, vhost brute-force, GraphQL introspection, and takeover probes. These are in-scope only, rate-limited, and capped.

> **Warning:** only use `--active` on a target you are authorised to test, and only inside the scope in the program policy. Never use it on a target you do not have permission for.

### `--ai`: optional AI review

```sh
export RECONONE_AI_KEY="your-key"
reconone example.com --ai
```

See [AI (optional)](#ai-optional) below. Off by default. Without a key, `--ai` is skipped gracefully and core ranking is used.

### `--ai-key`: optional AI API key for one run

```sh
reconone example.com --ai --ai-key "your-key"
```

Prefer the `RECONONE_AI_KEY` or `OPENAI_API_KEY` environment variable, so the key is not saved in shell history. The key is only held in memory for that run and is never logged.

### `--ai-provider` and `--ai-model`: choose the AI provider and model

```sh
reconone example.com --ai --ai-provider openai --ai-model gpt-4o-mini
reconone example.com --ai --ai-provider anthropic --ai-model claude-3-5-sonnet-20241022
```

Default provider is `openai`, default model `gpt-4o-mini` (OpenAI) or `claude-3-5-sonnet-20241022` (Anthropic).

### `--browser`: optional browser rendering

```sh
reconone example.com --browser
```

See [Browser (optional)](#browser-optional) below. Off by default. Without Playwright or Chromium, `--browser` is skipped gracefully.

### `--diff`: compare two runs

```sh
reconone --diff run1 run2
reconone --diff run1/report.json run2/report.json
```

Pass two output folders or two `report.json` files. The diff shows new, removed, and unchanged endpoints, subdomains, IPs, params, and leads, plus leads whose score changed. Output is `diff.json` and `diff.md` in the output folder.

### `--diff-against`: include a diff in a normal run

```sh
reconone example.com --diff-against run1
```

Runs a normal recon, then compares it against an older output folder or `report.json`, and includes the diff in the report. This is how you spot new subdomains, new ports, and changed pages.

### `--resume` and `--fresh`: reuse or ignore the cache

```sh
reconone example.com --output my-run --resume
reconone example.com --output my-run --fresh
```

`--resume` reuses finished modules from `.reconone-cache.json` in the output folder, so a second run is faster. `--fresh` ignores the cache and runs every module again.

### `--no-colour`: disable coloured output

```sh
reconone example.com --no-colour
```

Use this when you save the output to a file or run ReconOne in a script, so no colour codes end up in the log.

### `--api-key`: optional API key for one run

```sh
reconone example.com --api-key "your-key"
```

Optional, not required, only held in memory for that run. In practice, use the named environment variables instead (see [External tools](#external-tools)).

### `--check-tools`: list optional external tools, install nothing

```sh
reconone --check-tools
```

Lists subfinder, amass, httpx, naabu, nmap, katana, gau, ffuf, whatweb, wafw00f, Arjun, x8, whois, dig, Playwright and dnspython as installed or missing, then exits. Nothing is installed.

### `--install-tools`: install missing optional tools (only when you ask)

```sh
reconone --install-tools
reconone --install-tools --install-tools-dry-run
```

Attempts to install the missing optional tools (apt / go / pip, as appropriate for Linux). Only runs when you pass this flag. A normal recon run never installs anything.

### `--install-tools-dry-run`: show install commands only

```sh
reconone --install-tools --install-tools-dry-run
```

Use it with `--install-tools` to see what would be installed, without installing anything.

### `--version`, `-v`: show the version and exit

```sh
reconone --version
reconone -v
```

Output: `ReconOne 1.2.0`.

### `--help`, `-h`: show all flags and exit

```sh
reconone --help
```

### Running without installing: `python -m reconone`

```sh
python -m reconone example.com
python -m reconone example.com --active
```

This works from inside the repository folder, without installing the `reconone` command.

## Active run

```sh
reconone example.com --active
```

This is the same first-step recon, plus the active checks: port scan, DNS brute-force, directory/file brute-force, vhost brute-force, GraphQL introspection, and takeover probes. They are rate-limited and capped, and brute-force stays sequential so it does not flood the target.

> **Warning:** only use `--active` on a target you are authorised to test, inside the scope in the program policy. Passive is the default for a reason: it is safe to run first on any target you are allowed to look at.

On `example.com` in this environment, the active run took about 168 seconds (passive: about 65-84 seconds). Your times will vary with the target and the network.

## AI (optional)

AI is strictly optional and off by default. Nothing about `--ai` is required, and a run without a key behaves exactly like a normal run (core ranking is used).

Step 1, set a key (pick one):

```sh
export RECONONE_AI_KEY="your-key"
# or
export OPENAI_API_KEY="your-key"
# or, for Anthropic:
export ANTHROPIC_API_KEY="your-key"
```

Step 2, run with `--ai`:

```sh
reconone example.com --ai
reconone example.com --ai --ai-provider anthropic --ai-model claude-3-5-sonnet-20241022
```

Or set `ai_api_key` in `reconone.json`, or pass `--ai-key` for one run (prefer the env var, so the key is not in shell history).

What AI does: it re-ranks leads by real impact, explains business logic and owner binding, drafts repro steps, and adds duplicate notes. Without a key, `--ai` skips gracefully and core ranking is used. An invalid key (HTTP 401) is reported as an invalid key, and a timed-out AI call is retried once and then reported as a timeout. Either way the run continues with core ranking. No key value is ever logged.

## Browser (optional)

Browser rendering is strictly optional and off by default. Nothing about `--browser` is required, and a run without a browser behaves exactly like a normal run (static recon is used).

Step 1, install Playwright and Chromium (once):

```sh
pip install 'reconone[browser]'
playwright install chromium
```

Step 2, run with `--browser`:

```sh
reconone example.com --browser
```

With Playwright installed, ReconOne renders the homepage in headless Chromium and captures real network API calls, finding dynamic endpoints that static JS misses. With a Chromium binary and no Playwright, it uses headless Chromium `--dump-dom` to read the rendered page. If neither is installed, `--browser` skips gracefully with a clear message and static recon is used. If the page takes too long to render, the timeout is reported as a browser timeout (default `browser_timeout` 30s in config) and the run continues. The default run never needs a browser.

## Diff run

Compare two runs, for example yesterday's run and today's run:

```sh
reconone --diff run1 run2
```

Or include the diff in a new run:

```sh
reconone example.com --diff-against run1
```

The diff shows new, removed, and unchanged endpoints, subdomains, IPs, params, and leads. Fresh assets are usually the least tested and the most likely to be vulnerable, so this is the fastest way to spot what changed. Output is `diff.json` and `diff.md` in the output folder.

## How to read the report

Open `report.html` in a browser. It has a search box at the top that filters the tables and leads.

- **Cover:** target, date, run time, and the headline numbers (endpoints, subdomains, ranked leads, coverage).
- **Executive summary:** what the run did, the top lead (or "No ranked lead found"), and the coverage number. It also says plainly that no duplicate was confirmed unless a real disclosed report matches.
- **Scope:** the policy source, safe harbour status, in-scope and out-of-scope lists. If no policy was supplied, this says "assumed defaults" and safe harbour is "unknown".
- **Asset inventory:** IPs, DNS, TLS, homepage (status, title), tech stack, the full subdomain list with its sources, robots.txt, and sitemap URLs.
- **API map:** endpoints, parameters, secret-like patterns (values redacted), OpenAPI docs, GraphQL candidates.
- **Business logic:** roles, data objects, lifecycle states, owner-binding candidates, endpoint groups. Roles are inferred from endpoint names and page text, not from an authenticated session.
- **Checklist 2-14:** one section per item, each with a status (ok / partial / skipped / failed), the findings in a table, and the errors or skipped sources underneath. A skipped source is a fact, not a finding.
- **Ranked leads:** the leads in order, with reason, evidence, and a repro template. "No ranked lead was found" is a result, not a failure, on a target with no public surface.
- **AI review / Browser rendering / Diff:** each says skipped, with how to enable it, unless that option was used in this run.
- **Coverage proof:** the overall percentage, the endpoint and asset numbers behind it, and the full endpoint x role x param matrix (up to 200 rows in HTML, the full matrix in JSON).
- **Module status:** every module, its status, and its note, plus the duplicate-check result and the URLs discovered.

## Output formats

One run produces all of these in the output folder:

| File | What it is for |
| --- | --- |
| `report.html` | Interactive report, the main deliverable. Open it in a browser, search and filter it, print it. |
| `report.pdf` | PDF export of the same report, for sharing. |
| `report.json` | Raw data. Use it for scripts, diffing, and the full coverage matrix. Per-module timings are in `module_status[].elapsed_seconds`. |
| `report.md` | Markdown report, for pasting into notes or a ticket. |
| `reconone.log` | Log file for the run. |
| `run-history.json` | Short summary (domain, endpoints, subdomains, leads, coverage, date) for diffing. |

### Coverage proof, explained

Overall coverage is calculated as:

```text
overall = (endpoint coverage + asset coverage) / 2
```

- Endpoint coverage = endpoints with discovery proof / total endpoints.
- Asset coverage = asset checks with a result / asset checks attempted (DNS, TLS, homepage, subdomains).
- Role rows are unchecked in this passive step by design. They need a live, authenticated test.

**What 50% means on example.com:** the passive step is done, the live step is not. Asset checks were completed, but endpoint and role checks need live testing with accounts, which is outside passive recon. 50% is not a failure and not a score for how vulnerable the target is. It is a record of how much of the checklist this passive run could prove, and what is still unchecked.

### How to use the JSON and Markdown outputs

Read the numbers from JSON in a script:

```sh
python3 -c "import json; d=json.load(open('my-run/report.json')); print(d['coverage'], d['subdomains'])"
```

The full coverage matrix is in the JSON file. The Markdown file (`report.md`) is the same report in plain text, useful for notes, tickets, and version control.

## No API, no key, no browser required

By default ReconOne needs nothing except Python and the target name. It uses free public sources and direct HTTP requests only.

- No login, no password, no account setup.
- No API key. Shodan, Censys, FOFA, ZoomEye, GitHub and GitLab are only queried when you configure a key for them.
- No browser. `--browser` is optional, see above.
- No paid service.

Optional keys, read from the environment or from `reconone.json`:

| Key | Used for |
| --- | --- |
| `SHODAN_API_KEY` | Shodan scanner data |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | Censys scanner data |
| `FOFA_API_KEY` | FOFA scanner data |
| `ZOOMEYE_API_KEY` | ZoomEye scanner data |
| `GITHUB_TOKEN`, `GITLAB_TOKEN` | Code-leak search |
| `RECONONE_AI_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` | `--ai` review |

Without a key, that source is skipped gracefully and the run continues.

## External tools

None of these are required. ReconOne wraps them if they are installed on PATH, otherwise it uses a built-in fallback and logs the tool as skipped.

```sh
reconone --check-tools      # list installed / missing, install nothing
reconone --install-tools    # install the missing ones, only when you ask
```

| Tool | Used for |
| --- | --- |
| subfinder, amass, assetfinder, findomain, chaos | Subdomain enumeration |
| httpx | Live host probing, tech detection |
| naabu, masscan, nmap | Port scanning (active only) |
| katana, hakrawler, gospider | Crawling |
| gau, waybackurls | Historical URLs |
| ffuf, feroxbuster, dirsearch | Directory brute-force (active only; ReconOne uses its own built-in brute-force if none is installed) |
| wafw00f | WAF detection |
| trufflehog, gitleaks | Code-leak pattern style (ReconOne scans fetched public code with the same pattern style; the external tools are not run) |
| subzy, nuclei | Subdomain-takeover templates (ReconOne does its own dangling-CNAME check) |
| Arjun, x8 | Hidden-parameter fuzzing (active only) |
| whois, dig, nslookup | WHOIS / DNS records |
| Playwright / Chromium | `--browser` rendering and screenshots |

Install them with `reconone --install-tools` (Linux: apt for nmap/whois/dig/whatweb/ffuf, Go for subfinder/amass/httpx/naabu/katana/gau, pip for wafw00f/arjun/playwright; x8 needs `cargo install x8`). A normal run never installs anything.

## Example run

Real output from `reconone example.com` on 2026-11-21, in this environment:

```text
Passive only (default). Active checks are off; run with --active to enable them.
ReconOne 1.2.0 - target example.com
[run] scope...
[run] assets...
[run] jsapi...
[run] urls...
[run] business...
[run] duplicates...
[run] passive...
[run] subdomains...
[run] livehosts...
[run] fingerprint...
[run] content...
[run] apidiscovery...
[run] jsanalysis...
[run] params...
[run] authmap...
[run] cloud...
[run] emaildns...
[run] expand...
[run] monitor...
Done in 64.7s.
Endpoints: 0 | Subdomains: 46 | Leads: 0 | Coverage: 50.0%
Report: /tmp/reconone-screenshot/report.html
```

0 endpoints and 0 leads are correct for `example.com`: it is a static demo page with no API and no login. The 46 subdomains come from certificate transparency and from hostnames observed in archive URLs. Coverage is 50.0% for the reason explained above: the passive step is done, live role testing is the other half.

The full output of that run is in `example-output/` in this repository: `report.html`, `report.json`, `report.md`, and `report.pdf`.

## Project structure

```text
reconone/
  README.md                 # this file
  LICENSE                   # MIT
  CHANGELOG.md
  CONTRIBUTING.md
  pyproject.toml            # package, version 1.2.0, entry point: reconone
  requirements.txt          # requests, reportlab, dnspython
  install.sh                # Linux installer, Python + optional tools
  reconone/                 # the tool itself
    cli.py                  # CLI, flags, pipeline, parallel run
    scope.py                # program policy parsing
    assets.py               # DNS, TLS, IPs, tech stack
    passive.py              # WHOIS, ASN, CT, archives, dorks
    subdomains.py           # subdomain enumeration, permutations, takeover
    livehosts.py            # live hosts, port scan, banners
    fingerprint.py          # tech fingerprinting, WAF/CDN, headers
    content.py              # content discovery, sensitive files, brute-force
    apidiscovery.py         # OpenAPI, GraphQL, API versions
    jsapi.py                # JS/API endpoint extraction
    jsanalysis.py           # JS analysis, secrets, role checks
    params.py               # parameter discovery
    authmap.py              # auth flows, roles, sessions, JWT decode
    business.py             # business-logic model
    cloud.py                # cloud buckets, third-party, CORS
    emaildns.py             # SPF, DKIM, DMARC, MX
    expand.py               # related domains, other TLDs, analytics IDs
    coverage.py             # coverage matrix
    ranking.py              # lead ranking
    duplicates.py           # duplicate checker
    report.py               # HTML report
    pdfgen.py               # PDF report
    diff.py                 # diff mode
    monitor.py              # pipeline, run history, alerts
    ai.py                   # optional AI review
    browser.py              # optional browser rendering
    tools.py                # --check-tools / --install-tools catalog
    config.py               # config file handling
    utils.py                # HTTP session, rate limiter, helpers
  tests/                    # 54 tests
  docs/
    screenshot.png          # report preview (Pillow render, see note at the top)
  example-output/           # real example.com run: report.html, report.json, report.md, report.pdf
```

## Tests

```sh
python -m unittest discover -s tests -q
```

54 tests, all passing in this environment. If you have pytest installed, this also works:

```sh
python -m pytest tests -q
```

## Safety and legal

- **In-scope only.** Only run ReconOne on a target you are authorised to test, inside the scope in the program policy. Passive recon is still recon: do not run it on a target you have no permission to look at.
- **Passive by default.** The default run is read-only. Active checks run only with `--active`.
- **Rate-limited.** Requests to the same host are spaced out (default 0.2s), active brute-force is sequential and capped, and timeouts are short so a dead source fails fast.
- **No DoS, no mass scanning.** ReconOne does not flood a target, does not try logins, and does not attack.
- **No data is invented.** Every module records ok / partial / skipped / failed with a reason. A skipped source is a fact, not a finding.
- **Secrets are redacted.** Secret-like patterns found in JS are reported as patterns, never with their values.
- You are responsible for following the target program's rules and your local law. If in doubt, ask the program owner first.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Short version: fork the repository, make a focused change, add or update a test, run `python -m unittest discover -s tests -q`, and open a pull request with a clear description of what changed and what you verified.

## Changelog

See [CHANGELOG.md](CHANGELOG.md). Current version: **1.2.0**.

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Zain / ReconOne.
