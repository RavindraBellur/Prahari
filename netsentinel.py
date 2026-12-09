#!/usr/bin/env python3
"""Old name of prahari.py, kept so Prahari copies from before 1.39 can still update themselves.
Use prahari.py."""
import os
import sys

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from netscan.cli import main
    sys.exit(main())
