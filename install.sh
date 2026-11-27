#!/bin/sh
# ReconOne installer (Linux): Python 3.9+, no API key, no browser, no paid service required.
# Usage:
#   ./install.sh               install Python deps + attempt optional external tools
#   ./install.sh --python-only install Python deps only, skip external tools
#   RECONONE_SKIP_TOOLS=1 ./install.sh   same as --python-only
# A normal `reconone` run never installs anything; external tools are only
# installed here or via `reconone --install-tools`. Each tool install is
# attempted separately and a failure is printed, never silent, and never
# aborts the rest of the install.
cd "$(dirname "$0")"
python3 --version
python3 -m pip install --upgrade pip || python3 -m pip install --break-system-packages --upgrade pip
python3 -m pip install -e . || python3 -m pip install --break-system-packages -e .
echo "Python install done. Try: reconone --help"

if [ "$1" = "--python-only" ] || [ "$RECONONE_SKIP_TOOLS" = "1" ]; then
  echo "Skipping optional external tools (--python-only)."
  echo "Check them any time with: reconone --check-tools"
  exit 0
fi

echo ""
echo "Optional external tools (best effort; missing ones use ReconOne's built-in fallback):"
echo "  reconone --check-tools    to list installed / missing tools"
echo "  reconone --install-tools  to install the missing ones later"
echo ""

# --- helpers: each prints OK / SKIP / FAIL and never aborts the script ---
HAVE_APT=0; HAVE_GO=0; HAVE_PIP=0
command -v apt-get >/dev/null 2>&1 && HAVE_APT=1
command -v go >/dev/null 2>&1 && HAVE_GO=1
command -v python3 >/dev/null 2>&1 && HAVE_PIP=1
SUDO=""
[ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"

apt_install() { # $1 = binary to check, $2 = apt package
  if command -v "$1" >/dev/null 2>&1; then echo "  OK   $1 (already installed)"; return 0; fi
  if [ "$HAVE_APT" = "0" ]; then echo "  SKIP $1 (no apt-get on this system; install $2 manually)"; return 0; fi
  echo "  ... installing $1 (apt: $2)"
  if $SUDO apt-get install -y "$2" >/tmp/reconone-install.log 2>&1; then
    if command -v "$1" >/dev/null 2>&1; then echo "  OK   $1 installed"; else echo "  FAIL $1 (apt succeeded but $1 still not on PATH)"; fi
  else
    echo "  FAIL $1 (apt install failed; see /tmp/reconone-install.log; ReconOne will use its built-in fallback)"
  fi
}

go_install() { # $1 = binary, $2 = go package path
  if command -v "$1" >/dev/null 2>&1 || [ -x "$HOME/go/bin/$1" ]; then echo "  OK   $1 (already installed)"; return 0; fi
  if [ "$HAVE_GO" = "0" ]; then echo "  SKIP $1 (Go not installed; see https://go.dev/dl/ then: go install $2@latest)"; return 0; fi
  echo "  ... installing $1 (go install $2@latest)"
  if go install -v "$2@latest" >/tmp/reconone-install.log 2>&1; then
    echo "  OK   $1 installed (add \$HOME/go/bin to PATH if reconone --check-tools still says missing)"
  else
    echo "  FAIL $1 (go install failed; see /tmp/reconone-install.log; ReconOne will use its built-in fallback)"
  fi
}

pip_install() { # $1 = binary/package to check, $2 = pip package
  if command -v "$1" >/dev/null 2>&1 || python3 -c "import $1" >/dev/null 2>&1; then echo "  OK   $1 (already installed)"; return 0; fi
  echo "  ... installing $1 (pip: $2)"
  if python3 -m pip install --break-system-packages "$2" >/tmp/reconone-install.log 2>&1 || python3 -m pip install "$2" >/tmp/reconone-install.log 2>&1; then
    echo "  OK   $1 installed"
  else
    echo "  FAIL $1 (pip install failed; see /tmp/reconone-install.log; ReconOne will use its built-in fallback)"
  fi
}

if [ "$HAVE_APT" = "1" ]; then
  echo "  ... apt-get update"
  $SUDO apt-get update -qq >/tmp/reconone-install.log 2>&1 || echo "  FAIL apt-get update (continuing anyway; per-tool installs may still work)"
fi

apt_install nmap nmap
apt_install whois whois
apt_install dig dnsutils
apt_install whatweb whatweb
apt_install ffuf ffuf
apt_install wafw00f wafw00f
go_install subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder
go_install amass github.com/owasp-amass/amass/v4/cmd/amass
go_install httpx github.com/projectdiscovery/httpx/cmd/httpx
go_install naabu github.com/projectdiscovery/naabu/v2/cmd/naabu
go_install katana github.com/projectdiscovery/katana/cmd/katana
go_install gau github.com/lc/gau/v2/cmd/gau
pip_install wafw00f wafw00f
pip_install arjun arjun
echo "  SKIP x8 (no apt/go package; install with: cargo install x8)"
echo "  SKIP playwright (optional, only for --browser; install with: pip install playwright && playwright install chromium)"
echo ""
echo "Installed. Try: reconone --help"
echo "Test run: reconone example.com"
echo "Verify tools: reconone --check-tools"
echo "Optional browser support: pip install 'reconone[browser]' && playwright install chromium"
