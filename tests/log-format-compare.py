#!/usr/bin/env python3
"""Compares two `--log-format internal-json` streams of the same build:
the field names of every message and the sequence of actions and types.

    tests/log-format-compare.py NIX_STREAM CRANIX_STREAM

Left out are what depends on the run rather than on the graph: messages,
activities of type 0 (queries) and the repeated progress counters of the
realise, builds and copy-paths activities.
"""
import json
import sys

COUNTERS = {102, 103, 104}


def events(path):
    types, out = {}, []
    for line in open(path):
        if not line.startswith("@nix "):
            continue
        m = json.loads(line[5:])
        a = m["action"]
        if a == "msg":
            continue
        if a == "start":
            types[m["id"]] = m["type"]
            if m["type"] == 0:
                continue
            out.append(("start", m["type"], tuple(sorted(m)), len(m.get("fields", []))))
        elif a == "stop":
            t = types.get(m["id"])
            if t not in (None, 0):
                out.append(("stop", t, tuple(sorted(m))))
        elif a == "result":
            t = types.get(m["id"])
            if t in COUNTERS or t in (None, 0):
                continue
            out.append(("result", t, m["type"], tuple(sorted(m)), len(m["fields"])))
    return out


nix, cranix = events(sys.argv[1]), events(sys.argv[2])
if nix != cranix:
    for i in range(max(len(nix), len(cranix))):
        a = nix[i] if i < len(nix) else None
        b = cranix[i] if i < len(cranix) else None
        print(("   " if a == b else "!! ") + f"nix={a} cranix={b}")
    sys.exit(1)
print(f"{len(nix)} events agree")
