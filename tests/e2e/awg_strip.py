#!/usr/bin/env python3
"""Equivalent of `awg-quick strip`: drop wg-quick-only keys so `awg setconf` accepts the file."""
import sys

QUICK_ONLY = {"address", "dns", "mtu", "table", "preup", "postup", "predown", "postdown", "saveconfig"}
for line in open(sys.argv[1]):
    key = line.split("=", 1)[0].strip().lower()
    if "=" in line and key in QUICK_ONLY:
        continue
    sys.stdout.write(line)
