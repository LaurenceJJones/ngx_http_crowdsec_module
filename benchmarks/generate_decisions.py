#!/usr/bin/env python3
"""Ban the load generator for preflight, then replace the ban with N cache entries."""

import json
import sys


def ban(ip, number):
    return dict(id=number, type="ban", origin="cscli", scope="ip", value=ip,
                duration="24h", scenario="bench")


client = ban(sys.argv[1], 1)
if len(sys.argv) == 2:
    json.dump({"new": [client], "deleted": []}, sys.stdout)
else:
    entries = [ban(f"203.0.{i // 256}.{i % 256}", i + 2) for i in range(int(sys.argv[2]))]
    json.dump({"new": entries, "deleted": [client]}, sys.stdout)
