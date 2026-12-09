#!/usr/bin/env python3
"""Prahari - find every device on your LAN, then show who is using the internet.

    python prahari.py                 scan, then serve the dashboard
    python prahari.py --help          every option
(The program itself is netscan/cli.py.)"""
import os
import sys

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from netscan.cli import main
    sys.exit(main())
