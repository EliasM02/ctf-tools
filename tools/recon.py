#!/usr/bin/env python3
"""
tools/recon.py – Automated recon for CTFs
Runs nmap, parses results, and automatically launches gobuster/ffuf on HTTP ports.

Called via:
    python3 ctf.py recon <target> [options]

Options:
    target                  IP or hostname, e.g. 10.10.10.5
    --tool   gobuster|ffuf  Web enumeration tool (default: gobuster)
    --wordlist <path>       Path to wordlist
    --extensions <list>     Comma-separated file extensions
    --out <dir>             Output directory
    --no-web                Skip web enumeration
    --nmap-extra "<flags>"  Extra nmap flags, e.g. "-p- --min-rate 5000"
"""

import argparse
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path


# ─────────────────────────────────────────────────────────────
#  Config / defaults
# ─────────────────────────────────────────────────────────────

DEFAULT_WORDLIST   = "/usr/share/wordlists/dirb/common.txt"
DEFAULT_EXTENSIONS = "php,html,txt,js,json,bak,xml"
DEFAULT_THREADS    = "50"

COMMON_HTTP_PORTS  = {80, 443, 8080, 8443, 8000, 8888, 5000, 3000}
HTTP_SERVICE_NAMES = {"http", "https", "http-alt", "http-proxy", "httpd"}

COLORS = {
    "blue":   "\033[94m",
    "green":  "\033[92m",
    "yellow": "\033[93m",
    "red":    "\033[91m",
    "cyan":   "\033[96m",
    "bold":   "\033[1m",
    "reset":  "\033[0m",
}


# ─────────────────────────────────────────────────────────────
#  Logging
# ─────────────────────────────────────────────────────────────

def c(text, color):
    return COLORS.get(color, "") + str(text) + COLORS["reset"]

def log_info(msg):    print(c("[*]", "blue")   + f" {msg}")
def log_ok(msg):      print(c("[+]", "green")  + f" {msg}")
def log_warn(msg):    print(c("[!]", "yellow") + f" {msg}")
def log_err(msg):     print(c("[-]", "red")    + f" {msg}")
def log_section(msg): print("\n" + c("━" * 60, "cyan") + f"\n{c(msg, 'bold')}\n" + c("━" * 60, "cyan"))


# ─────────────────────────────────────────────────────────────
#  Helpers
# ─────────────────────────────────────────────────────────────

def tool_exists(name: str) -> bool:
    return subprocess.run(["which", name], capture_output=True).returncode == 0


def ensure_dir(path: Path):
    path.mkdir(parents=True, exist_ok=True)


def run_command(cmd: list, label: str) -> int:
    """Run a command and stream output directly to the terminal."""
    log_info(f"Running: {c(' '.join(cmd), 'bold')}")
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for line in proc.stdout:
            print(line, end="")
        proc.wait()
        return proc.returncode
    except FileNotFoundError:
        log_err(f"Tool not found: {cmd[0]} – is it installed?")
        return 1


# ─────────────────────────────────────────────────────────────
#  Nmap
# ─────────────────────────────────────────────────────────────

def run_nmap(target: str, out_dir: Path, extra_flags: list) -> Path:
    log_section("NMAP SCAN")

    normal_out = out_dir / "nmap.txt"
    xml_out    = out_dir / "nmap.xml"

    cmd = (
        ["nmap", "-sC", "-sV", "-T4", "--open"]
        + extra_flags
        + ["-oN", str(normal_out), "-oX", str(xml_out), target]
    )

    run_command(cmd, "nmap")

    if not xml_out.exists():
        log_err("Nmap XML not found – did nmap complete successfully?")
        sys.exit(1)

    log_ok(f"Nmap output saved → {normal_out}")
    return xml_out


def parse_open_ports(xml_path: Path) -> list:
    """Parse nmap XML and return a list of open ports."""
    tree = ET.parse(xml_path)
    root = tree.getroot()
    ports = []

    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue

        svc = port_el.find("service")
        ports.append({
            "port":    int(port_el.get("portid")),
            "proto":   port_el.get("protocol", "tcp"),
            "service": svc.get("name", "unknown") if svc is not None else "unknown",
            "product": svc.get("product", "")     if svc is not None else "",
            "version": svc.get("version", "")     if svc is not None else "",
            "tunnel":  svc.get("tunnel", "")      if svc is not None else "",
        })

    return ports


def print_port_summary(ports: list):
    log_section("OPEN PORTS")
    if not ports:
        log_warn("No open ports found.")
        return
    for p in ports:
        svc_str = p["service"]
        if p["product"]:
            svc_str += f" ({p['product']} {p['version']})".strip()
        print(f"  {c(str(p['port']), 'green')}/{p['proto']}\t{svc_str}")


# ─────────────────────────────────────────────────────────────
#  HTTP detection
# ─────────────────────────────────────────────────────────────

def is_http_port(p: dict) -> bool:
    svc  = p["service"].lower()
    prod = p["product"].lower()
    return (
        svc in HTTP_SERVICE_NAMES
        or p["port"] in COMMON_HTTP_PORTS
        or "http" in prod
        or "apache" in prod
        or "nginx" in prod
    )

def is_tls(p: dict) -> bool:
    return (
        p["tunnel"] == "ssl"
        or p["port"] in {443, 8443}
        or "https" in p["service"].lower()
    )

def build_url(target: str, port: int, tls: bool) -> str:
    scheme = "https" if tls else "http"
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{target}"
    return f"{scheme}://{target}:{port}"


# ─────────────────────────────────────────────────────────────
#  Web enumeration
# ─────────────────────────────────────────────────────────────

def run_gobuster(url: str, wordlist: str, extensions: str, out_dir: Path):
    safe  = url.replace("://", "_").replace("/", "_").replace(":", "_")
    out_f = out_dir / f"gobuster_{safe}.txt"

    cmd = [
        "gobuster", "dir",
        "-u", url,
        "-w", wordlist,
        "-x", extensions,
        "-t", DEFAULT_THREADS,
        "--timeout", "5s",
        "--no-error", "-q",
        "-o", str(out_f),
    ]
    run_command(cmd, f"gobuster {url}")
    log_ok(f"Gobuster output → {out_f}")


def run_ffuf(url: str, wordlist: str, extensions: str, out_dir: Path):
    safe  = url.replace("://", "_").replace("/", "_").replace(":", "_")
    out_f = out_dir / f"ffuf_{safe}.json"
    ext_flag = "." + ",.".join(extensions.split(",")) if extensions else ""

    cmd = [
        "ffuf",
        "-u", f"{url}/FUZZ",
        "-w", wordlist,
        "-t", DEFAULT_THREADS,
        "-timeout", "5",
        "-c", "-ic",
        "-o", str(out_f), "-of", "json",
    ]
    if ext_flag:
        cmd += ["-e", ext_flag]

    run_command(cmd, f"ffuf {url}")
    log_ok(f"Ffuf output → {out_f}")


def enumerate_web(http_ports: list, target: str, args, out_dir: Path):
    log_section("WEB ENUMERATION")

    if not http_ports:
        log_warn("No HTTP ports found – skipping web enumeration.")
        return

    tool = args.tool
    if not tool_exists(tool):
        fallback = "ffuf" if tool == "gobuster" else "gobuster"
        log_warn(f"{tool} not found, trying {fallback}...")
        if tool_exists(fallback):
            tool = fallback
        else:
            log_err("Neither gobuster nor ffuf found. Please install one of them.")
            return

    for p in http_ports:
        tls = is_tls(p)
        url = build_url(target, p["port"], tls)
        log_info(f"Enumerating {c(url, 'cyan')} with {tool}")

        if tool == "gobuster":
            run_gobuster(url, args.wordlist, args.extensions, out_dir)
        else:
            run_ffuf(url, args.wordlist, args.extensions, out_dir)


# ─────────────────────────────────────────────────────────────
#  Summary
# ─────────────────────────────────────────────────────────────

def write_summary(target: str, ports: list, http_ports: list, out_dir: Path):
    lines = [
        "CTF Recon Summary",
        "=" * 40,
        f"Target : {target}",
        f"Time   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Output : {out_dir}",
        "",
        "Open ports:",
    ]
    for p in ports:
        svc = p["service"]
        if p["product"]:
            svc += f" ({p['product']} {p['version']})".strip()
        lines.append(f"  {p['port']}/{p['proto']}  {svc}")

    if http_ports:
        lines += ["", "HTTP ports (web enumeration ran):"]
        for p in http_ports:
            lines.append(f"  {build_url(target, p['port'], is_tls(p))}")

    out_file = out_dir / "summary.txt"
    out_file.write_text("\n".join(lines) + "\n")
    log_ok(f"Summary → {out_file}")


# ─────────────────────────────────────────────────────────────
#  CLI – called from ctf.py with sys.argv[2:]
# ─────────────────────────────────────────────────────────────

def parse_args(argv: list):
    parser = argparse.ArgumentParser(
        prog="ctf.py recon",
        description="Recon: nmap → gobuster/ffuf on HTTP ports",
    )
    parser.add_argument("target",
        help="IP or hostname, e.g. 10.10.10.5")
    parser.add_argument("--tool", choices=["gobuster", "ffuf"], default="gobuster",
        help="Web enumeration tool (default: gobuster)")
    parser.add_argument("--wordlist", default=DEFAULT_WORDLIST,
        help=f"Path to wordlist (default: {DEFAULT_WORDLIST})")
    parser.add_argument("--extensions", default=DEFAULT_EXTENSIONS,
        help=f"Comma-separated file extensions (default: {DEFAULT_EXTENSIONS})")
    parser.add_argument("--out", default=None,
        help="Output directory (default: ./recon_<target>_<timestamp>)")
    parser.add_argument("--no-web", action="store_true",
        help="Run nmap only, skip web enumeration")
    parser.add_argument("--nmap-extra", default="",
        help='Extra nmap flags, e.g. --nmap-extra "-p- --min-rate 5000"')
    return parser.parse_args(argv)


def run(argv: list):
    """Entry point called by ctf.py dispatcher."""
    args = parse_args(argv)

    ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(args.out) if args.out else Path(f"recon_{args.target.replace('/', '_')}_{ts}")
    ensure_dir(out_dir)
    log_ok(f"Output directory: {c(str(out_dir), 'cyan')}")

    if not tool_exists("nmap"):
        log_err("nmap not found. Please install it and try again.")
        sys.exit(1)

    extra_nmap = args.nmap_extra.split() if args.nmap_extra else []

    xml_path   = run_nmap(args.target, out_dir, extra_nmap)
    ports      = parse_open_ports(xml_path)
    print_port_summary(ports)

    http_ports = [p for p in ports if is_http_port(p)]
    if http_ports:
        log_ok(f"Found {len(http_ports)} HTTP port(s): " +
               ", ".join(str(p["port"]) for p in http_ports))
    else:
        log_warn("No HTTP ports identified.")

    if not args.no_web:
        enumerate_web(http_ports, args.target, args, out_dir)
    else:
        log_warn("--no-web flag set, skipping web enumeration.")

    write_summary(args.target, ports, http_ports, out_dir)

    log_section("DONE")
    log_ok(f"All files saved in: {c(str(out_dir), 'cyan')}")