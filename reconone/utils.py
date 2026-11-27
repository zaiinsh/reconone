"""Shared helpers: HTTP, rate limiting, logging, colour, safe text.

1.2.0: one reusable HTTP session per thread (connection reuse, no new
TLS handshake per request), a thread-safe rate limiter so parallel
modules stagger instead of bursting, and http_get_with_retry: one short
retry (8s timeout) for flaky public sources instead of a single 15s
stall. Nothing here invents data; every failure is still returned as
a dict, never raised.
"""
import html
import logging
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

import requests

USER_AGENT = "ReconOne/1.2 (passive recon; read-only)"
DEFAULT_TIMEOUT = 8

ANSI = {
    "reset": "\033[0m", "bold": "\033[1m", "green": "\033[32m",
    "yellow": "\033[33m", "red": "\033[31m", "cyan": "\033[36m",
    "grey": "\033[90m",
}

_thread_local = threading.local()


def get_session():
    """One requests.Session per thread: connection pooling + keep-alive.

    A Session is not shared across threads (each thread gets its own),
    which keeps connection reuse safe under ThreadPoolExecutor. The
    session honours the environment proxy (HTTP_PROXY/HTTPS_PROXY),
    which is what makes HTTPS work in proxied environments where a raw
    socket to port 443 gets an HTTP proxy reply instead of TLS.
    """
    sess = getattr(_thread_local, "session", None)
    if sess is None:
        sess = requests.Session()
        sess.headers.update({"User-Agent": USER_AGENT})
        adapter = requests.adapters.HTTPAdapter(pool_connections=10,
                                               pool_maxsize=10, max_retries=0)
        sess.mount("http://", adapter)
        sess.mount("https://", adapter)
        _thread_local.session = sess
    return sess


def colour(text, name, enabled=True):
    if not enabled or name not in ANSI:
        return text
    return ANSI[name] + text + ANSI["reset"]


def setup_logger(log_path):
    logger = logging.getLogger("reconone")
    logger.setLevel(logging.INFO)
    logger.handlers = []
    logger.propagate = False
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    fh = logging.FileHandler(str(log_path), encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    sh.setLevel(logging.WARNING)
    logger.addHandler(sh)
    return logger


def clean_domain(target):
    """Accept a domain, URL, or program URL and return a bare domain."""
    raw = (target or "").strip()
    if not raw:
        raise ValueError("target is empty")
    if "://" not in raw:
        raw = "https://" + raw
    host = urlparse(raw).netloc or urlparse(raw).path
    host = host.split("/")[0].split(":")[0].strip().lower()
    host = host[4:] if host.startswith("www.") else host
    if not host or "." not in host:
        raise ValueError("could not parse a domain from target: %s" % target)
    return host


def normalise_url(base, link):
    try:
        joined = urljoin(base, link)
        parts = urlparse(joined)
        if parts.scheme not in ("http", "https"):
            return None
        return joined.split("#")[0]
    except Exception:
        return None


def same_host(url, domain):
    try:
        host = urlparse(url).netloc.lower()
        return host == domain or host.endswith("." + domain)
    except Exception:
        return False


class RateLimiter:
    """Minimum gap between requests *to the same host*, safe to share.

    Threads reserve their slot (updating the host's last time) under a
    lock, then sleep outside the lock, so parallel modules stagger
    their starts for a given host while their network waits still
    overlap -- and requests to *different* hosts (crt.sh vs Wayback
    vs the target) do not block each other. A single global limiter
    would serialize every request in the whole run through one 0.4s
    slot and cancel out all parallelism.
    """

    def __init__(self, min_interval=0.2):
        self.min_interval = max(0.0, float(min_interval))
        self._last_by_host = {}
        self._lock = threading.Lock()

    def wait(self, host=None):
        key = (host or "default").lower()
        with self._lock:
            now = time.monotonic()
            last = self._last_by_host.get(key, 0.0)
            gap = now - last
            delay = self.min_interval - gap if gap < self.min_interval else 0.0
            # Reserve the slot now so the next thread staggers after us.
            self._last_by_host[key] = now + delay
        if delay > 0:
            time.sleep(delay)


def http_get(url, timeout=DEFAULT_TIMEOUT, limiter=None, session=None):
    """GET with a clear result dict. Never raises for HTTP/network errors."""
    if limiter:
        try:
            host = urlparse(url).netloc
        except Exception:
            host = None
        limiter.wait(host)
    sess = session or get_session()
    try:
        resp = sess.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT},
                        allow_redirects=True)
        return {"ok": True, "status": resp.status_code, "url": resp.url,
                "headers": dict(resp.headers), "text": resp.text,
                "content": resp.content, "error": None}
    except requests.exceptions.Timeout:
        return {"ok": False, "status": None, "url": url, "headers": {},
                "text": "", "content": b"", "error": "timeout after %ss" % timeout}
    except requests.exceptions.ConnectionError as exc:
        return {"ok": False, "status": None, "url": url, "headers": {},
                "text": "", "content": b"", "error": "connection error: %s" % _short_error(exc)}
    except Exception as exc:
        return {"ok": False, "status": None, "url": url, "headers": {},
                "text": "", "content": b"", "error": "%s: %s" % (type(exc).__name__, _short_error(exc))}


def _is_transient(result):
    """True when a retry is worth it: timeout or connection error only.

    HTTP errors (4xx/5xx) are answers, not stalls, and are not retried.
    """
    err = (result or {}).get("error") or ""
    return "timeout" in err or "connection error" in err


def http_get_with_retry(url, timeout=DEFAULT_TIMEOUT, limiter=None, session=None,
                        retries=1, backoff=0.5, _get=None):
    """GET with one short retry on timeout/connection error.

    Default is a single retry after a short pause, so a dead source
    costs at most ~2 x timeout (default 16s) instead of stalling the
    run, and a flaky source gets a second chance. ``_get`` is the fetch
    callable (defaults to this module's http_get); callers pass their
    own module-level http_get so tests can mock it as before.
    The result dict carries ``attempts`` and ``retried`` for honesty.
    """
    fetch = _get or http_get
    result = fetch(url, timeout=timeout, limiter=limiter, session=session)
    attempts = 1
    retried = False
    while retries > 0 and _is_transient(result):
        retries -= 1
        retried = True
        if backoff > 0:
            time.sleep(backoff)
        result = fetch(url, timeout=timeout, limiter=limiter, session=session)
        attempts += 1
    result["attempts"] = attempts
    result["retried"] = retried
    return result


def parallel_map(func, items, max_workers=6):
    """Apply func to independent items in parallel, results in input order.

    For independent same-host probes (one GET per path/host): each item
    still goes through the shared rate limiter, so starts are staggered,
    while the network waits overlap. A func that raises for one item
    yields None for that item instead of failing the whole batch --
    callers that need the error use funcs that return error dicts
    (http_get never raises, so this is only a backstop).
    """
    items = list(items)
    if not items:
        return []
    if len(items) == 1:
        try:
            return [func(items[0])]
        except Exception:
            return [None]
    workers = max(1, min(max_workers, len(items)))

    def _safe(item):
        try:
            return func(item)
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_safe, items))


def _short_error(exc):
    msg = str(exc)
    return msg[:200] if msg else type(exc).__name__


def resolve_host(domain, timeout=5):
    try:
        socket.setdefaulttimeout(timeout)
        info = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
        ips = sorted({item[4][0] for item in info})
        return {"ok": True, "ips": ips, "error": None}
    except Exception as exc:
        return {"ok": False, "ips": [], "error": "%s: %s" % (type(exc).__name__, _short_error(exc))}


def esc(value):
    return html.escape(str(value) if value is not None else "")


def extract_title(text):
    match = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.I | re.S)
    if not match:
        return ""
    title = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", match.group(1))).strip()
    return title[:200]


def redact(value, keep=6):
    """Redact a secret-like value, keep only a short prefix for proof of shape."""
    value = str(value or "")
    if len(value) <= keep:
        return "***"
    return value[:keep] + "*** (redacted, length %d)" % len(value)
