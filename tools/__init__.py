"""
Tool registry – add new tools here.

Each entry:
    "name": {
        "description": "Short description shown in ctf.py list",
        "run":         function that receives a list of CLI args
    }
"""

from tools.recon import run as recon_run

TOOLS = {
    "recon": {
        "description": "Nmap scan → auto gobuster/ffuf on HTTP ports",
        "run": recon_run,
    },
}