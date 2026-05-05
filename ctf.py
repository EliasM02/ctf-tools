#!/usr/bin/env python3
"""
ctf.py – CTF Tools entry point

Usage:
    python3 ctf.py <tool> [options]
    python3 ctf.py recon 10.10.10.5
    python3 ctf.py recon 10.10.10.5 --tool ffuf --nmap-extra "-p- --min-rate 5000"
    python3 ctf.py list
"""

import argparse
import sys
from tools import TOOLS


BANNER = """\033[96m
  ██████╗████████╗███████╗    ████████╗ ██████╗  ██████╗ ██╗      ███████╗
 ██╔════╝╚══██╔══╝██╔════╝       ██╔══╝██╔═══██╗██╔═══██╗██║      ██╔════╝
 ██║        ██║   █████╗         ██║   ██║   ██║██║   ██║██║      ███████╗
 ██║        ██║   ██╔══╝         ██║   ██║   ██║██║   ██║██║      ╚════██║
 ╚██████╗   ██║   ██║            ██║   ╚██████╔╝╚██████╔╝███████╗ ███████║
  ╚═════╝   ╚═╝   ╚═╝            ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝ ╚══════╝
\033[0m\033[1m  A growing collection of CTF automation tools\033[0m
"""


def list_tools():
    print(BANNER)
    print("\033[96m  Available tools:\033[0m\n")
    for name, meta in TOOLS.items():
        print(f"  \033[92m{name:<12}\033[0m {meta['description']}")
    print()
    print("  Run \033[1mpython3 ctf.py <tool> --help\033[0m for usage details.")
    print()


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "list"):
        list_tools()
        sys.exit(0)

    tool_name = sys.argv[1].lower()

    if tool_name not in TOOLS:
        print(f"\033[91m[-]\033[0m Unknown tool: '{tool_name}'")
        print(f"    Run \033[1mpython3 ctf.py list\033[0m to see available tools.")
        sys.exit(1)

    # Hand off remaining args to the tool
    TOOLS[tool_name]["run"](sys.argv[2:])


if __name__ == "__main__":
    main()