"""Optional external tools: detection, --check-tools, --install-tools.

ReconOne never requires any of these. When a tool is installed it is
wrapped; when it is missing the built-in fallback runs and the skip is
logged. This module only *reports* presence by default. Installation
happens only when the user explicitly runs ``reconone --install-tools``
(or ./install.sh), never during a normal recon run, and every install
attempt records ok / already-installed / failed with its reason --
never a silent failure.
"""
import os
import shutil
import subprocess

# name, purpose, how to install on Linux (apt / go / pip / other).
# "go" entries need `go` on PATH; "apt" entries need sudo/root for
# apt-get (they are attempted with sudo when not root, and a clear
# failure is recorded when sudo is unavailable).
TOOLS = [
    {"name": "subfinder", "purpose": "Subdomain enumeration (passive)",
     "install": {"go": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"}},
    {"name": "amass", "purpose": "Subdomain enumeration (passive)",
     "install": {"apt": "amass", "go": "go install -v github.com/owasp-amass/amass/v4/cmd/amass@latest"}},
    {"name": "httpx", "purpose": "Live host probing, tech detection",
     "install": {"go": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"}},
    {"name": "naabu", "purpose": "Port scanning (active only)",
     "install": {"go": "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"}},
    {"name": "nmap", "purpose": "Port scanning (active only)",
     "install": {"apt": "nmap"}},
    {"name": "katana", "purpose": "Crawling",
     "install": {"go": "go install -v github.com/projectdiscovery/katana/cmd/katana@latest"}},
    {"name": "gau", "purpose": "Historical URLs (getallurls)",
     "install": {"go": "go install -v github.com/lc/gau/v2/cmd/gau@latest"}},
    {"name": "ffuf", "purpose": "Directory/file brute-force (active only)",
     "install": {"apt": "ffuf", "go": "go install -v github.com/ffuf/ffuf/v2@latest"}},
    {"name": "whatweb", "purpose": "Technology fingerprinting",
     "install": {"apt": "whatweb"}},
    {"name": "wafw00f", "purpose": "WAF detection",
     "install": {"pip": "wafw00f", "apt": "wafw00f"}},
    {"name": "arjun", "purpose": "Hidden-parameter discovery (active only)",
     "install": {"pip": "arjun"}},
    {"name": "x8", "purpose": "Hidden-parameter discovery (active only)",
     "install": {"other": "cargo install x8  (needs Rust/cargo; no apt/go package)"}},
    {"name": "whois", "purpose": "WHOIS lookups",
     "install": {"apt": "whois"}},
    {"name": "dig", "purpose": "DNS records (part of dnsutils/bind9-dnsutils)",
     "install": {"apt": "dnsutils"}},
    {"name": "playwright", "purpose": "Browser rendering for --browser (needs Chromium too)",
     "install": {"pip": "playwright", "other": "playwright install chromium  (after pip install playwright)"}},
]

# Python packages that improve the built-in fallbacks (not binaries).
# "import_name" is the module to import to test presence (differs from
# the pip name for dnspython, whose importable module is `dns`).
PYTHON_TOOLS = [
    {"name": "dnspython", "import_name": "dns",
     "purpose": "Full DNS record queries (A/AAAA/MX/TXT/NS/SRV)",
     "install": {"pip": "dnspython"}},
]


def _tool_version(path, name):
    for args in (["--version"], ["-version"], ["version"]):
        try:
            proc = subprocess.run([path] + args, capture_output=True, text=True, timeout=5)
            out = ((proc.stdout or "") + " " + (proc.stderr or "")).strip().splitlines()
            if out and out[0].strip():
                return out[0].strip()[:120]
        except Exception:
            continue
    return ""


def check_tools():
    """Return installed/missing status for every optional tool. Never raises."""
    tools = []
    for spec in TOOLS:
        path = shutil.which(spec["name"])
        # Go-installed binaries usually land in ~/go/bin, which may not
        # be on PATH; check there too before calling a tool missing.
        if not path:
            gobin = os.path.expanduser("~/go/bin/%s" % spec["name"])
            if os.path.isfile(gobin) and os.access(gobin, os.X_OK):
                path = gobin
        tools.append({
            "name": spec["name"],
            "purpose": spec["purpose"],
            "installed": bool(path),
            "path": path or "",
            "version": _tool_version(path, spec["name"]) if path else "",
            "install": spec["install"],
        })
    py = []
    for spec in PYTHON_TOOLS:
        try:
            __import__(spec.get("import_name", spec["name"]))
            installed = True
        except Exception:
            installed = False
        py.append({"name": spec["name"], "purpose": spec["purpose"],
                   "installed": installed, "path": "", "version": "",
                   "install": spec["install"]})
    all_tools = tools + py
    return {
        "tools": all_tools,
        "installed": [t["name"] for t in all_tools if t["installed"]],
        "missing": [t["name"] for t in all_tools if not t["installed"]],
        "summary": "%d of %d optional tools installed" % (
            len([t for t in all_tools if t["installed"]]), len(all_tools)),
    }


def _run(cmd, timeout=300):
    """Run one shell command, return (ok, output-tail). Never raises."""
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              timeout=timeout)
        tail = ((proc.stdout or "") + (proc.stderr or "")).strip().splitlines()
        tail = "\n".join(tail[-5:])
        return proc.returncode == 0, tail[:500]
    except subprocess.TimeoutExpired:
        return False, "timed out after %ss" % timeout
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, str(exc)[:200])


def _install_commands(spec):
    """Ordered install attempts for one tool: (method, command) pairs."""
    install = spec.get("install", {})
    cmds = []
    if "apt" in install:
        pkg = install["apt"]
        prefix = "" if os.geteuid() == 0 else "sudo "
        cmds.append(("apt", "%sapt-get update -qq && %sapt-get install -y %s" % (prefix, prefix, pkg)))
    if "go" in install and shutil.which("go"):
        gobin = os.path.expanduser("~/go/bin")
        cmds.append(("go", "%s && mkdir -p %s" % (install["go"], gobin)))
    elif "go" in install:
        cmds.append(("go", ""))  # recorded as skipped: go not installed
    if "pip" in install:
        cmds.append(("pip", "python3 -m pip install --break-system-packages %s 2>/dev/null || python3 -m pip install %s" % (install["pip"], install["pip"])))
    if "other" in install:
        cmds.append(("other", install["other"]))
    return cmds


def install_tools(names=None, dry_run=False):
    """Attempt to install the named tools (default: all missing ones).

    Only called from --install-tools / install.sh -- never from a recon
    run. Returns a per-tool record; a tool is only reported installed
    after shutil.which finds it again. ``dry_run`` lists the commands
    without running them (used by tests and by --install-tools --dry-run
    style checks).
    """
    status = check_tools()
    wanted = set(names) if names else set(status["missing"])
    results = []
    for spec in TOOLS + PYTHON_TOOLS:
        name = spec["name"]
        if name not in wanted:
            continue
        if name not in status["missing"]:
            results.append({"name": name, "status": "already-installed",
                            "method": "", "detail": "already on PATH"})
            continue
        attempted = []
        installed = False
        for method, cmd in _install_commands(spec):
            if not cmd:
                attempted.append({"method": method, "status": "skipped",
                                  "detail": "go is not installed, cannot use go install"})
                continue
            if dry_run:
                attempted.append({"method": method, "status": "dry-run",
                                  "detail": cmd})
                continue
            ok, detail = _run(cmd)
            attempted.append({"method": method, "status": "ok" if ok else "failed",
                              "detail": detail})
            if ok and shutil.which(name):
                installed = True
                break
            if ok and name in ("dnspython",):
                try:
                    __import__("dns")
                    installed = True
                    break
                except Exception:
                    pass
        if dry_run:
            results.append({"name": name, "status": "dry-run", "method": "",
                            "detail": "; ".join(a["detail"] for a in attempted)[:500],
                            "attempts": attempted})
        elif installed:
            results.append({"name": name, "status": "installed", "method": "",
                            "detail": "verified on PATH after install", "attempts": attempted})
        else:
            results.append({"name": name, "status": "failed", "method": "",
                            "detail": "install attempted but tool still not found; see attempts",
                            "attempts": attempted})
    return {"results": results,
            "summary": "%d installed, %d already installed, %d failed, %d dry-run" % (
                sum(1 for r in results if r["status"] == "installed"),
                sum(1 for r in results if r["status"] == "already-installed"),
                sum(1 for r in results if r["status"] == "failed"),
                sum(1 for r in results if r["status"] == "dry-run"))}


def format_tools_table(status):
    """Plain-text table for --check-tools output."""
    lines = ["Optional external tools (%s):" % status["summary"], ""]
    lines.append("%-12s %-10s %s" % ("TOOL", "STATUS", "PURPOSE / PATH"))
    for tool in status["tools"]:
        state = "installed" if tool["installed"] else "missing"
        where = tool["path"] or "(not on PATH)"
        if tool.get("version"):
            where += "  " + tool["version"]
        lines.append("%-12s %-10s %s - %s" % (tool["name"], state, tool["purpose"], where))
    lines.append("")
    if status["missing"]:
        lines.append("Missing tools are optional: ReconOne uses its built-in fallback and logs the skip.")
        lines.append("To install them, run: reconone --install-tools")
        lines.append("  (apt tools need sudo/root; Go tools need `go`; pip tools need pip.)")
    return "\n".join(lines)
