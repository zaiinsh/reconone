# Changelog

## 1.2.0 (2026-11-21)

- Speed, carefully: independent passive modules run in parallel (default 6 workers, `--workers`), one HTTP session per thread, per-host rate limiting (default 0.2s). Dead sources fail fast: 8s timeout with one short retry. Active brute-force stays sequential, rate-limited and capped. Passive on example.com: 167s to about 65-84s. Active: 456s to about 163-168s. Coverage rose 37.5% to 50.0%.
- External tools: new `--check-tools` and `--install-tools` (plus `--install-tools-dry-run`), and a rewritten `install.sh`. A normal run never installs anything.
- Timeout sources fixed: crt.sh falls back to CertSpotter and BufferOver; Wayback CDX falls back to Common Crawl; TLS retries through an HTTP CONNECT tunnel when a proxy breaks raw sockets.
- AI and browser: still optional and off by default. Invalid AI key and AI/browser timeouts are now reported distinctly.
- Tests: 54 tests, all passing.

## 1.1.0 (2026-11-21)

- Full professional checklist, sections 2-14: passive recon, subdomain enumeration, live hosts and ports, technology fingerprinting, content discovery, API discovery, JavaScript analysis, parameter discovery, auth mapping, cloud assets, email/DNS posture, expanding the target, automation and monitoring.
- New `--active` flag. Default stays passive only.
- HTML report gains one section per checklist item, plus coverage proof.
- Tests: 37 tests.

## 1.0.0 (2026-11-21)

- First release. CLI `reconone example.com`, 8 core modules (scope, assets, JS/API, URLs, business logic, duplicates, coverage, ranking), optional `--ai` and `--browser`, diff mode, HTML/PDF/JSON/Markdown output.
- Tests: 9 tests.
