#!/usr/bin/env python3
"""Compares what other tools read in an SBOM of cranix, and what they find, with
`cranix vuln-scan`, as Markdown.

  compare.py findings DIR [--expect FILE]   the documents and reports in DIR
  compare.py vex DIR                        whether a statement removed a finding
  compare.py kernel DIR                     who dismisses which CVE of a kernel
"""

import csv
import json
import os
import sys

NOT_OPEN = {"not_affected", "fixed"}


def load(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return json.load(f)


def cves(*names):
    return {n for n in names if n and n.startswith("CVE-")}


def of_cranix(report):
    """`(component, CVE)` of each open finding."""
    out = set()
    for f in report["findings"]:
        for c in f["components"]:
            out |= {(c["name"].lower(), i) for i in cves(f["id"], *f["aliases"])}
    return out


def of_grype(report):
    out = set()
    for m in report["matches"]:
        ids = cves(m["vulnerability"]["id"], *(r["id"] for r in m.get("relatedVulnerabilities") or []))
        out |= {(m["artifact"]["name"].lower(), i) for i in ids}
    return out


def rows(path):
    with open(path, encoding="utf-8", newline="") as f:
        return [{k.lower(): v for k, v in r.items()} for r in csv.DictReader(f)]


def column(row, *words):
    for k, v in row.items():
        if all(w in k for w in words):
            return v
    raise SystemExit(f"no column {words} among {list(row)}")


def of_check(path):
    """The findings of sbom-cve-check by status."""
    opened, closed = set(), set()
    for r in rows(path):
        key = (column(r, "build").lower(), column(r, "vuln"))
        (closed if column(r, "status") in NOT_OPEN else opened).add(key)
    return opened, closed


def components(doc):
    out = list(doc.get("components") or [])
    for c in out:
        out.extend(c.get("components") or [])
    return [c for c in out if c.get("type") != "file"]


def findings(d, expect):
    sbom = load(d, "sbom.cdx.json")
    ours = of_cranix(load(d, "cranix.json"))
    found = {"cranix vuln-scan": ours}
    read = {"cranix vuln-scan": len(components(sbom))}
    for kind in ("cdx", "spdx", "spdx3"):
        name = f"grype, {kind}"
        try:
            matches, parts = load(d, f"grype-{kind}.json"), load(d, f"syft-{kind}.json")
        except (FileNotFoundError, json.JSONDecodeError):
            print(f"{name}: grype or syft cannot read the document\n")
            continue
        found[name], read[name] = of_grype(matches), len(parts["artifacts"])
    name = "sbom-cve-check, spdx3"
    found[name] = of_check(os.path.join(d, "check-spdx3.csv"))[0]
    read[name] = load(d, "check-spdx3.json")["builds"]
    print("| Tool | Components | With findings | CVEs | Also cranix | Only the tool | Only cranix |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    our_ids = {i for _, i in ours}
    for name, f in found.items():
        ids = {i for _, i in f}
        print(f"| {name} | {read[name]} | {len({n for n, _ in f})} | {len(ids)} "
              f"| {len(ids & our_ids)} | {len(ids - our_ids)} | {len(our_ids - ids)} |")
    for name, f in found.items():
        for title, more in (("only", f - {k for k in f if k[1] in our_ids}),
                            ("not", {k for k in ours if k[1] not in {i for _, i in f}})):
            by_name = {}
            for n, i in sorted(more):
                by_name.setdefault(n, []).append(i)
            if by_name:
                print(f"\n<details><summary>{name}, {title} in it</summary>\n")
                for n, i in by_name.items():
                    print(f"- {n}: {', '.join(i)}")
                print("\n</details>")
    if not expect:
        return 0
    missing = 0
    for name, want in load(expect).items():
        have = {i for _, i in found.get(name, set())}
        for i in want["cves"]:
            if i not in have:
                print(f"\n**{name} does not find {i}**")
                missing += 1
        if read.get(name, 0) < want["components"]:
            print(f"\n**{name} reads {read.get(name, 0)} components, and not {want['components']}**")
            missing += 1
    return 1 if missing else 0


def vex(d):
    s = load(d, "statement.vex.json")["statements"][0]
    cve = s["vulnerability"]["name"]
    found = {
        "grype, cdx": (of_grype(load(d, "grype-cdx.json")), of_grype(load(d, "grype-vex.json"))),
        "sbom-cve-check, spdx3": (of_check(os.path.join(d, "check-spdx3.csv"))[0],
                                  of_check(os.path.join(d, "check-vex.csv"))[0]),
    }
    print(f"\nA statement in the form of cranix that {cve} is `not_affected`:\n")
    bad = 0
    for name, (before, after) in found.items():
        was, now = (any(i == cve for _, i in f) for f in (before, after))
        ok = was and not now
        print(f"- {name}: {'removed' if ok else 'NOT removed' if was else 'NOT found before'}")
        bad += not ok
    return 1 if bad else 0


def kernel(d):
    """`opened` has the files that compilers read, `debug` those that the debug
    information names. cranix scans with the record of the build."""
    def of(kind):
        opened, closed = of_check(os.path.join(d, f"kernel-{kind}.csv"))
        return ({i for n, i in opened if n == "linux"}, {i for n, i in closed if n == "linux"})

    (_, before), (_, opened), (_, debug) = of("plain"), of("opened"), of("debug")
    opened, debug = opened - before, debug - before
    report = load(d, "cranix.json")
    ours = {i["id"] for i in report["notCompiled"]}
    lists = {k: load(d, f"{k}-count.json") for k in ("opened", "debug")}
    print("| Source files from | Files | CVEs that it dismisses |")
    print("|---|---:|---:|")
    print(f"| sbom-cve-check with the files that were opened | {lists['opened']} | {len(opened)} |")
    print(f"| sbom-cve-check with debug information, as Yocto has it | {lists['debug']} | {len(debug)} |")
    print(f"| cranix vuln-scan with the record | {lists['opened']} | {len(ours)} |")
    for title, ids in (
        ("Only with debug information", debug - opened),
        ("Only with the files that were opened", opened - debug),
        ("sbom-cve-check with the files that were opened, and not cranix", opened - ours),
        ("cranix, and not sbom-cve-check with the files that were opened", ours - opened),
    ):
        print(f"\n{title}: {len(ids)}\n")
        print(", ".join(sorted(ids)) or "none")
    # Each has drivers to dismiss that the configuration leaves out.
    empty = [n for n, ids in (("the record", opened), ("debug information", debug), ("cranix", ours)) if not ids]
    for n in empty:
        print(f"\n**{n} dismisses nothing**")
    return 1 if empty else 0


def main():
    what, d = sys.argv[1:3]
    if what == "findings":
        expect = sys.argv[4] if sys.argv[3:4] == ["--expect"] else None
        return findings(d, expect)
    return {"vex": vex, "kernel": kernel}[what](d)


if __name__ == "__main__":
    sys.exit(main())
