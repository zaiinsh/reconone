# ReconOne report - example.com

Generated: 2026-11-21 09:06:02 UTC. Passive recon, first step. No login, no API key, no attack.

## Executive summary

- Endpoints: 0
- Subdomains: 46
- Ranked leads: 0
- Overall coverage: 50.0%
- Top lead: No ranked lead found

## Scope

Source: assumed defaults (no policy supplied) (ok). Safe harbor: unknown - no policy supplied, do not assume safe harbor

## Ranked leads

## AI review (optional)

Status: skipped. AI not requested. Run with --ai and an AI key to enable it.

## Browser rendering (optional)

Status: skipped. Browser rendering not requested. Run with --browser to try it.

## Full checklist 2-14

Active checks: off (passive only, default)

### 2. Passive recon

Status: partial. passive recon: WHOIS ok, ASN skipped, CT 18 subdomains, 87 archive URLs

- _archive_sources: commoncrawl: failed (both indexes); otx: ok; urlscan: ok; wayback: failed
- _ct_detail: internal_looking: dev.example.com, staging.example.com, test.example.com; note: reused 18 subdomains from context assets; 3 internal-looking name(s) noted, not claimed live; source: context assets (crt.sh already run); status: ok; subdomains: admin.example.com, api.example.com, app.example.com, blog
- archive_urls: http://admin.example.com/admin/events/, http://alto.example.com/dos.bin, http://ok.example.com/no, https://a.example.com/1.zip, https://a.example.com/2.zip, https://a.example.com/4.zipla, https://a.example.com/fichero.zip, https://a.example.com/ntfy, https://admin.example.com/admin/events/login, htt
- asn: asn: none; ips: 198.18.134.181; note: bgpview.io unreachable; ASN lookup skipped (see also https://bgp.he.net/ — recorded URL only, not scraped); prefixes: none; status: skipped
- breach_data: note: Breach-data checks are off by default; enable only where explicitly in scope and legally permitted.; status: skipped
- code_leak_search: hits: none; note: code-leak search skipped: no GitHub/GitLab token configured; source: ; status: skipped
- ct_subdomains: admin.example.com, api.example.com, app.example.com, blog.example.com, cdn.example.com, dev.example.com, docs.example.com, example.com, m.example.com, mail.example.com (+8 more)
- dork_queries: site:example.com inurl:login, site:example.com inurl:admin, site:example.com filetype:pdf, site:example.com filetype:xls OR filetype:xlsx OR filetype:csv, site:example.com filetype:doc OR filetype:docx, site:example.com intitle:"index of", site:example.com inurl:config, site:example.com inurl:api, s
- ip_ranges: none
- public_docs: checked: error: none; ok: False; status: 404; url: https://example.com/docs, error: none; ok: False; status: 404; url: https://example.com/api-docs, error: none; ok: False; status: 404; url: https://example.co; note: no exposed docs path returned 200; Postman recorded as query only; postman: note: h
- scanners: note: scanner APIs skipped: no key configured; would use Shodan, Censys, FOFA, ZoomEye if keys were present; results: none; status: skipped; vendors: Censys: CENSYS_API_ID/CENSYS_API_SECRET; FOFA: FOFA_API_KEY; Shodan: SHODAN_API_KEY; ZoomEye: ZOOMEYE_API_KEY
- tech_hints: none
- whois: creation_date: 1995-08-14T04:00:00Z; expiry_date: 2027-08-13T04:00:00Z; method: RDAP (https://rdap.org/domain/example.com); nameservers: elliott.ns.cloudflare.com, hera.ns.cloudflare.com; note: WHOIS via RDAP; registrant_org: RESERVED-Internet Assigned Numbers Authority; registrar: RESERVED-Internet
- errors: bgpview IP 198.18.134.181 failed: connection error: HTTPSConnectionPool(host='api.bgpview.io', port=443): Max retries exceeded with url: /ip/198.18.134.181 (Caused by ProxyError('Unable to connect to proxy', RemoteDisconnected('Remote end closed connec; Wayback CDX failed: timeout after 8s; Common Crawl CC-MAIN-2025-30-index failed: HTTP 404; Common Crawl CC-MAIN-2025-18-index failed: HTTP 404

### 3. Subdomain enumeration

Status: partial. 18 subdomains merged from 1 source(s); brute-force skipped

- dns_bruteforce: found: none; labels_tried: 0; note: Active only: run with --active; status: skipped
- dns_records: A: none; AAAA: none; CNAME: none; MX: none; NS: none; SRV: none; TXT: none; _method: dnspython
- permutations: generated: admin-2.example.com, admin-api.example.com, admin-beta.example.com, admin-dev.example.com, admin-qa.example.com, admin-staging.example.com, admin-test.example.com, api-2.example.com, api-admin.example; note: permutations generated only; resolution is active-only; resolved: none; status: g
- recursive: found: none; note: Active only: run with --active; status: skipped
- reverse_dns: note: reverse DNS for 1 IP(s); results: hostname: example.com; ip: 198.18.134.181; status: ok
- sources: archive_urls: 32; context_assets: 18; tools_installed: none
- subdomains: a.example.com, admin.example.com, alto.example.com, api.example.com, app.example.com, auth.example.com, bb.example.com, bitbucket.example.com, blog.example.com, cdn.example.com (+36 more)
- takeover_candidates: none
- vhost_bruteforce: note: Active only: run with --active; results: none; status: skipped
- zone_transfer: note: Active only: run with --active; result: not attempted; status: skipped
- errors: no external subdomain tools installed (subfinder/amass/assetfinder/findomain/chaos)

### 4. Live host discovery and port scanning

Status: partial. Probed 18 host(s), 2 live; httpx not installed; built-in http_get only.

- live_hosts: content_length: 577; error: none; final_url: https://example.com/; host: example.com; server: cloudflare; status: 200; tech_hint: cloudflare; title: Example Domain; url: https://example.com/, content_length: 0; error: connection error: HTTPConnectionPool(host='hatch-egress-proxy', port=3128): Max re
- nonstandard_web_ports: candidates: port: 8080; url: https://example.com:8080/, port: 8443; url: https://example.com:8443/, port: 3000; url: https://example.com:3000/, port: 5000; url: https://example.com:5000/, port: 8000; url: https:/; note: Active only: run with --active; candidate ports listed, not probed; probed: none
- port_scan: ips: none; note: Active only: run with --active; open_ports: none; status: skipped; tool: none
- screenshots: note: Browser not requested; run with --browser for screenshots; status: skipped
- service_banners: none
- errors: live probe failed admin.example.com: connection error: HTTPConnectionPool(host='hatch-egress-proxy', port=3128): Max retries exceeded with url: http://admin.example.com/ (Caused by ProxyError('Unable to connect to proxy', RemoteDisconnected('Remote end cl; live probe failed api.example.com: connection error: HTTPConnectionPool(host='hatch-egress-proxy', port=3128): Max retries exceeded with url: http://api.example.com/ (Caused by ProxyError('Unable to connect to proxy', RemoteDisconnected('Remote end clos; live probe failed app.example.com: connection error: HTTPConnectionPool(host='hatch-egress-proxy', port=3128): Max retries exceeded with url: http://app.example.com/ (Caused by ProxyError('Unable to connect to proxy', RemoteDisconnected('Remote end clos; live probe failed blog.example.com: connection error: HTTPConnectionPool(host='hatch-egress-proxy', port=3128): Max retries exceeded with url: http://blog.example.com/ (Caused by ProxyError('Unable to connect to proxy', RemoteDisconnected('Remote end clo; live probe failed cdn.example.com: connection error: HTTPConnectionPool(host='hatch-egress-proxy', port=3128): Max retries exceeded with url: http://cdn.example.com/ (Caused by ProxyError('Unable to connect to proxy', RemoteDisconnected('Remote end clos

### 5. Technology fingerprinting

Status: ok. Found 1 technologie(s), 6 security header(s) missing, 1 WAF/CDN signal(s), 0 JS library CVE(s), 8 login panel(s) probed.

- cookies: none
- js_libraries: none
- js_library_cves: none
- login_panels: error: none; status: 404; url: https://example.com/login, error: none; status: 404; url: https://example.com/admin, error: none; status: 404; url: https://example.com/wp-admin, error: none; status: 404; url: https://example.com/console, error: none; status: 404; url: https://example.com/jira, error:
- origin_ip_hints: Historical DNS is a manual check: SecurityTrails, ViewDNS.info, DNS History / dnsdumpster for example.com (recorded query only, not run here), Certificate SANs from context: example.com, favicon.ico md5 fd99df0d4f6a7f085a21af760f70facb (hash only; not queried against any hash service)
- security_headers: headers: Content-Security-Policy: present: False; value: ; Permissions-Policy: present: False; value: ; Referrer-Policy: present: False; value: ; Strict-Transport-Security: present: False; value: ; X-Content-T; missing: Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-T
- technologies: evidence: Server: cloudflare; name: Server; version: cloudflare
- waf_cdn: evidence: header matches cf-ray; name: Cloudflare

### 6. Content and hidden page discovery

Status: ok. no katana/hakrawler/gospider installed; reused 1 crawled URL(s) from context; waybackurls/gau not installed; skipped; 7 standard file(s), 12 sensitive file(s), 10 debug path(s), 0 bypass candidate(s).

- backup_candidates: candidates: /index.php.bak, /index.php.old, /index.php~, /index.php.swp, /index.php.zip, /index.php.tar.gz, /index.php.orig, /index.php.save, /index.html.bak, /index.html.old (+38 more); checked: none; note: Active only: run with --active; candidate list only, not probed; status: skipped
- bypass_candidates: none
- crawled_urls: https://example.com/
- debug_admin_paths: content_length: 577; error: none; path: /admin; status: 404; url: https://example.com/admin, content_length: 577; error: none; path: /console; status: 404; url: https://example.com/console, content_length: 577; error: none; path: /actuator; status: 404; url: https://example.com/actuator, content_len
- dir_bruteforce: found: none; note: Active only: run with --active; status: skipped
- historical_urls: none
- recursive: found: none; note: Active only: run with --active; status: skipped
- sensitive_files: content_length: 577; error: none; exposed_candidate: False; path: /.git/HEAD; status: 404; url: https://example.com/.git/HEAD, content_length: 577; error: none; exposed_candidate: False; path: /.env; status: 404; url: https://example.com/.env, content_length: 577; error: none; exposed_candidate: Fal
- standard_files: content_length: 577; error: none; path: /robots.txt; status: 404; url: https://example.com/robots.txt, content_length: 577; error: none; path: /sitemap.xml; status: 404; url: https://example.com/sitemap.xml, content_length: 577; error: none; path: /.well-known/security.txt; status: 404; url: https:/

### 7. API discovery

Status: ok. Found 0 OpenAPI doc(s), 3 GraphQL endpoint candidate(s), 6 API version probe(s), 0 WebSocket endpoint(s).

- api_versions: error: none; note: ; path: /v1/; status: 404; url: https://example.com/v1/, error: none; note: ; path: /v2/; status: 404; url: https://example.com/v2/, error: none; note: ; path: /v3/; status: 404; url: https://example.com/v3/, error: none; note: ; path: /internal/; status: 404; url: https://example
- graphql: endpoints: error: none; note: GraphQL endpoint candidate, status 404 on GET probe; status: 404; url: https://example.com/graphql, error: none; note: GraphQL endpoint candidate, status 404 on GET probe; status: 4; introspection: note: Active only: run with --active; status: skipped
- mobile_endpoints: note: Decompile the APK/IPA and capture traffic manually; no mobile binary was available to this tool.; status: manual
- openapi_docs: none
- postman: note: No public Postman collection URL found; status: skipped
- websocket_endpoints: none

### 8. JavaScript analysis

Status: partial. No JS files collected from homepage or context; 0 JS files fetched (0 chunks), 0 hidden endpoints, 0 secret hits, 0 source maps found

- feature_flags: none
- hidden_admin_functions: none
- hidden_endpoints: none
- js_files: none
- params: none
- role_checks: none
- routes: none
- secret_hits: none
- source_maps: none

### 9. Parameter and input discovery

Status: ok. 0 hidden params, 0 forms, 0 hidden inputs, 0 input points; param fuzzing skipped

- cookies: none
- custom_headers: none
- forms: none
- hidden_inputs: none
- hidden_params: none
- input_points: none
- param_fuzz: note: Active only with Arjun/x8 installed, or not active; status: skipped
- upload_search_redirect_params: none

### 10. Authentication and application mapping

Status: ok. 13 auth endpoints probed, 0 roles recorded, 0 session cookies, 0 business flows with endpoint evidence

- auth_flows: path: /login; status: 404; title: Example Domain; url: https://example.com/login, path: /register; status: 404; title: Example Domain; url: https://example.com/register, path: /signup; status: 404; title: Example Domain; url: https://example.com/signup, path: /forgot-password; status: 404; title: Ex
- business_flows: endpoints: none; flow: payments; note: not observed, endpoints: none; flow: invitations; note: not observed, endpoints: none; flow: file_sharing; note: not observed, endpoints: none; flow: registration; note: not observed, endpoints: none; flow: password_reset; note: not observed
- roles: none
- session: cookies: none; jwt: none; note: No session token observed in homepage headers or JS.; token_type: not observed

### 11. Cloud and third-party assets

Status: partial. 24 bucket HEAD checks, 0 third-party services detected, 0 storage links found

- bucket_candidates: evidence: HEAD failed: RemoteDisconnected: Remote end closed connection without response; name: example.com; note: HEAD only; not claimed open (a 200 alone is not a readable listing); open: False; pro, evidence: HEAD failed: URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verif
- cloud_ip_ranges: note: Cloud IP ranges are not downloaded in a passive run; check the public range files manually if the target is known to run on a cloud.; status: manual; urls: aws: https://ip-ranges.amazonaws.com/ip-ranges.json; azure: https://download.microsoft.com/download/7/1/D/71D86715-5596-4529-9B13-DA13A5DE
- cors: allow_credentials: ; allow_origin: ; note: No CORS headers observed in homepage response.
- storage_links: none
- third_party_services: none
- errors: bucket HEAD failed https://example.com.s3.amazonaws.com/: RemoteDisconnected: Remote end closed connection without response; bucket HEAD failed https://example.com.storage.googleapis.com/: URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch, certificate is not valid for 'example.com.storage.googleapis.com'. (_ssl.c:1000)>; bucket HEAD failed https://example.com.blob.core.windows.net/: RemoteDisconnected: Remote end closed connection without response; bucket HEAD failed https://example.blob.core.windows.net/: RemoteDisconnected: Remote end closed connection without response; bucket HEAD failed https://example.com-assets.s3.amazonaws.com/: RemoteDisconnected: Remote end closed connection without response

### 12. Email and DNS posture

Status: partial. SPF missing, DKIM missing, DMARC missing, MX 0 record(s)

- dkim: method: dnspython; note: no DKIM record found for common selectors; selectors: default: found: False; note: no DKIM TXT record for this selector; record: ; google: found: False; note: no DKIM TXT record for this selector; record: ; k1: found: False; note: no DKIM TXT record for ; status: missing
- dmarc: method: dnspython; note: no DMARC record found; pct: ; policy: ; record: ; rua: ; status: missing
- mail_subdomains: method: socket resolve; note: 9 of 9 mail subdomains resolve; results: host: mail.example.com; ips: 198.18.134.185; live: True, host: webmail.example.com; ips: 198.18.134.194; live: True, host: autodiscover.example.com; ips: 198.18.134.195; live: True, host: smtp.example; status: ok
- mx: method: dnspython; note: no MX records found; providers: none; records: none; status: missing
- spf: all_mechanism: ; includes: none; mechanisms: none; method: dnspython; note: no SPF record found; record: ; status: missing

### 13. Expanding the target

Status: ok. related 0, other-TLD live 12/12, analytics IDs 0

- acquisitions: note: Check company filings / press releases manually; no automated source was queried.; status: manual; subsidiary_keywords_in_homepage: none
- analytics_ids: ids: none; note: 0 analytics ID(s) found in homepage text; not queried against any related-sites service; status: ok
- favicon_hash: md5: ; note: favicon.ico returned HTTP 404; status: skipped; url: https://example.com/favicon.ico
- other_tlds: note: 12 of 12 other-TLD variants resolve; results: host: example.net; ips: 198.18.134.202; live: True, host: example.org; ips: 198.18.134.203; live: True, host: example.io; ips: 198.18.134.204; live: True, host: example.co; ips: 198.18.134.205; live: ; status: ok
- related_domains: domains: none; note: no related domains found in cert SANs/org fields in context; sources: cert_sans: 1; rdap_org: ; status: partial

### 14. Automation and monitoring

Status: ok. No previous run to compare; run again with --diff-against to get alerts.

- alert_rules: new subdomain, new port, new endpoint, changed page
- alerts: none
- frameworks: note: ReconOne chains its own modules in one pipeline; external frameworks (ReconFTW, Osmedeus, Axiom) are optional wrappers, not required.; status: manual
- output_folder: /tmp/reconone-screenshot
- pipeline: status: elapsed_seconds: 0.0; note: completed; status: ok; step: scope, status: elapsed_seconds: 6.7; note: completed (partial); status: partial; step: assets, status: elapsed_seconds: 2.2; note: completed; status: ok; step: jsapi, status: elapsed_seconds: 18.5; note: completed (partial); status: pa
- report_path: 
- run_history: coverage: 50.0; domain: example.com; endpoints: 0; generated_utc: 2026-11-21 09:06:01; leads: 0; subdomains: 18

## Coverage proof

overall = (endpoint coverage + asset coverage) / 2. Endpoint coverage = endpoints with discovery proof / total endpoints. Asset coverage = asset checks with a result / asset checks attempted (DNS, TLS, homepage, subdomains). Role rows are unchecked in this passive step by design.

Overall coverage: 50.0%. Matrix rows: 0. Unchecked rows: 0.

## Module status

- scope: ok - completed
- assets: partial - completed (partial)
- jsapi: ok - completed
- urls: partial - completed (partial)
- business: ok - completed
- ranking: ok - 0 lead(s) ranked
- duplicates: partial - completed (partial)
- coverage: ok - overall coverage 50.0%
- subdomains: partial - completed (partial)
- jsanalysis: partial - completed (partial)
- params: ok - completed
- authmap: ok - completed
- fingerprint: ok - completed
- emaildns: partial - completed (partial)
- apidiscovery: ok - completed
- livehosts: partial - completed (partial)
- expand: ok - completed
- content: ok - completed
- passive: partial - completed (partial)
- cloud: partial - completed (partial)
- monitor: ok - completed
