#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the labels of the regression corpus without antguard.

    python3 -I testdata/regression/check_labels.py            # offline
    python3 -I testdata/regression/check_labels.py --online   # also asks OSV.dev

Offline, every label is compared with the version ranges that the GitHub
Advisory Database states in data/sources.json, evaluated by the few lines
below. With --online, api.osv.dev is asked which records affect each package
version. It receives the names and versions of the corpus, nothing else. It
does not evaluate GitHub Actions, so those are only checked offline.

Differences are printed and give exit code 1. An online difference can also
mean that the advisories changed since data/ was retrieved: refresh the
records and review the label, see README.md.
"""
import json
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
OSV = {"npm": "npm", "pnpm": "npm", "yarn": "npm", "bun": "npm", "pypi": "PyPI",
       "go": "Go", "cargo": "crates.io", "github-actions": "GitHub Actions"}


def key(version):
    """Order of the plain versions in the corpus; a pre-release comes first."""
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)(.*)", version.strip())
    if not m:
        raise ValueError(f"version {version!r} is not understood")
    numbers = [int(n) for n in m[1].split(".")]
    return numbers + [0] * (4 - len(numbers)), not m[2]


def in_range(version, text):
    v = key(version)
    checks = {"<": lambda b: v < b, "<=": lambda b: v <= b, ">": lambda b: v > b,
              ">=": lambda b: v >= b, "=": lambda b: v == b}
    return all(checks[op](key(bound)) for op, bound in (c.split() for c in text.split(",")))


def query(ecosystem, name, version):
    body, ids = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}, set()
    while True:
        req = urllib.request.Request("https://api.osv.dev/v1/query", json.dumps(body).encode())
        with urllib.request.urlopen(req, timeout=60) as resp:
            page = json.load(resp)
        ids |= {v["id"] for v in page.get("vulns", [])}
        if not page.get("next_page_token"):
            return ids
        body["page_token"] = page["next_page_token"]


def main():
    online = "--online" in sys.argv[1:]
    records = json.loads((ROOT / "data/sources.json").read_text())["records"]
    github = {pathlib.PurePath(r["file"]).stem: r["github"] for r in records if "github" in r}
    problems, compared, answers = [], 0, {}
    for path in sorted(ROOT.glob("cases/*/*/case.json")):
        case, name = json.loads(path.read_text()), "/".join(path.parts[-3:-1])
        eco = OSV.get(case["ecosystem"])
        labelled = {}
        for v in case["vulnerabilities"]:
            affected = v["status"] == "affected"
            labelled.setdefault((v["package"], v["version"]), []).append((v["ids"], affected))
            for i in v["ids"]:
                ranges = [e["range"] for e in github.get(i, {}).get("vulnerabilities", [])
                          if e["package"].lower() == v["package"].lower()]
                if ranges:
                    compared += 1
                    if any(in_range(v["version"], r) for r in ranges) != affected:
                        problems.append(f"{name}: {v['package']} {v['version']} {i}: label {v['status']}, GitHub {ranges}")
        if not online or eco in (None, "GitHub Actions"):
            continue
        unchecked = {n["package"] for n in case.get("not_checked", [])}
        for p in case["packages"]:
            k = (p["name"], p["version"])
            if p["name"] in unchecked:
                continue
            q = (eco, p["name"], p["version"].removeprefix("v") if eco == "Go" else p["version"])
            if q not in answers:
                answers[q] = query(*q)
            left = set(answers[q])
            for ids, affected in labelled.get(k, []):
                compared += 1
                if bool(left & set(ids)) != affected:
                    problems.append(f"{name}: {k[0]} {k[1]} {ids}: label affected={affected}, OSV.dev differs")
                left -= set(ids)
            if left:
                problems.append(f"{name}: {k[0]} {k[1]}: OSV.dev has records without a label: {sorted(left)}")
    print("\n".join(problems + [f"{compared} comparisons, {len(problems)} differences"]))
    return 1 if problems or not compared else 0


if __name__ == "__main__":
    sys.exit(main())
