# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reduce a generated differential corpus to the cases that are committed.

Usage (offline, not part of the Go build or tests):

    python3 reduce.py npm|cargo|pep440 full.json > reduced.json

The generators next to each corpus write thousands of pseudo-random records,
most of which repeat a situation that another record already covers. This
script keeps, for every case class, the shortest records that belong to it
(KEEP of them unless the class asks for fewer) and drops the records that no class needs. Short records come first
because an invalid input that contains a single mistake cannot be rejected
for some other reason. The choice depends only on the input, so the same
full corpus always gives the same reduced corpus; nothing is rewritten
except the ranks in the pep440 order table, which are renumbered.

The case classes are the tuples returned by the *_classes functions below
and are described in README.md.
"""

import collections
import json
import re
import sys

KEEP = 2


def reduce(records, classes, text):
    """Keep records, in input order, until each class has enough of them."""
    count = collections.Counter()
    kept = set()
    order = sorted(range(len(records)), key=lambda i: (len(text(records[i])), i))
    for i in order:
        cs = set(classes(records[i]))
        if any(count[c] < (1 if "once" in c else KEEP) for c in cs):
            kept.add(i)
            count.update(cs)
    return [r for i, r in enumerate(records) if i in kept]


# SemVer based corpora (npm and Cargo).

LIMITS = {"npm": 9007199254740991, "cargo": 18446744073709551615}

COMPONENT = r"(?:\d+|[xX*])"
PARTIAL = re.compile(
    r"(?P<op>[<>=~^]*)(?P<gap>\s*)(?P<prefix>[v=]?\s*)"
    r"(?P<nums>%s(?:\.%s)*)(?P<pre>[-a-z][-0-9A-Za-z.]*)?(?P<build>\+[-0-9A-Za-z.]*)?" % (COMPONENT, COMPONENT)
)


def number_class(s, limit):
    if s in ("x", "X", "*"):
        return s
    if len(s) > 1 and s[0] == "0":
        return "leading-zero"
    n = int(s)
    if n > limit:
        return "overflow"
    if n == limit:
        return "max"
    return "0" if n == 0 else "n"


def shape(nums, limit):
    """Zero and wildcard positions decide how ~, ^ and partials expand."""
    return tuple(number_class(n, limit) for n in nums.split("."))


def partial_classes(m, limit):
    """Classes of one version or comparator inside a longer text."""
    nums = shape(m["nums"], limit)
    wild = tuple("*" if c in ("x", "X", "*") else "0" if c == "0" else "n" for c in nums)
    pre = m["pre"] or ""
    build = m["build"] or ""
    yield ("op", m["op"] + m["gap"], m["prefix"])
    yield ("op-shape", m["op"], wild)
    yield ("op-pre", m["op"], pre)
    yield ("pre-build", pre, build)
    for i, c in enumerate(nums):
        yield ("number", len(nums), i, c)


def position(m, version):
    """Where a tested version lies relative to the bound in a comparator.

    The first component that differs and its direction, or for equal numbers
    which of the two sides has a pre-release.
    """
    core, _, pre = version.partition("+")[0].partition("-")
    bound = m["nums"].split(".")
    for i, (b, v) in enumerate(zip(bound, core.split("."))):
        if b in ("x", "X", "*"):
            return (len(bound), i, "wildcard")
        if int(b) != int(v):
            return (len(bound), i, "above" if int(v) > int(b) else "below", bool(pre))
    return (len(bound), "equal", bool(m["pre"]), bool(pre))


def range_classes(limit, key, separators):
    def classes(r):
        s = r[key]
        ok = r["want"] is not None
        mode = (r.get("loose"), r.get("includePrerelease"))
        parts = list(PARTIAL.finditer(s))
        out = [("mode", mode), ("count", len(parts))]
        out += [("separator", x) for x in re.findall(separators, s)]
        out += [("lead", s[:1].isspace()), ("trail", s[-1:].isspace() or s[-1:] == ",")]
        if not ok:
            # A rejected text does not say which part was at fault, so only
            # texts with one comparator are classified in detail.
            if len(parts) == 1:
                for c in partial_classes(parts[0], limit):
                    out.append(c)
                    if c[0] in ("op-pre", "number"):
                        out.append(("mode", mode, c))
            return [(ok, c) for c in out]
        for m in parts:
            for c in partial_classes(m, limit):
                out.append(c)
                if c[0] in ("op-shape", "op-pre"):
                    out.append(("mode", mode, c[0], c[1], bool(m["pre"])))
        for v, matches in r["tests"]:
            pre = "-" in v
            out.append(("match", mode, pre, matches))
            for m in parts:
                out.append(("match-op", m["op"], pre, matches, len(parts) == 1))
                out.append(("match-position", m["op"], position(m, v), matches))
        return [(ok, c) for c in out]

    return classes


def semver_classes(limit):
    def classes(r):
        s = r["version"]
        ok = r["want"] is not None
        out = [("loose", r.get("loose"))]
        m = PARTIAL.search(s)
        if m is None:
            return [(ok, "other", s)]
        rest = (s[: m.start()], s[m.end():])
        out += [("around", rest), ("ident", m["prefix"], m["op"])]
        out += [("pre", r.get("loose"), m["pre"]), ("build", r.get("loose"), m["build"])]
        out += [("number", len(shape(m["nums"], limit)), i, c, r.get("loose")) for i, c in enumerate(shape(m["nums"], limit))]
        return [(ok, c) for c in out]

    return classes


def compare_classes(limit):
    def classes(r):
        a, b = PARTIAL.search(r["a"]), PARTIAL.search(r["b"])
        na, nb = a["nums"].split("."), b["nums"].split(".")
        for i in range(3):
            if int(na[i]) != int(nb[i]):
                pair = (number_class(na[i], limit), number_class(nb[i], limit))
                return [("decided-by", i, r["want"]), ("numbers", i, pair)]
        # Same major.minor.patch: every pair of pre-releases is a class.
        return [
            ("pre", a["pre"], b["pre"], r["want"]),
            ("build", bool(a["build"]), bool(b["build"]), r["want"]),
        ]

    return classes


def reduce_semver(kind, d):
    limit = LIMITS[kind]
    if kind == "npm":
        ranges, key, separators = "ranges", "range", r"\s*\|\|\s*|\s+-\s*|\s*,\s*|\s{2,}|\t"
    else:
        ranges, key, separators = "reqs", "req", r"\s*\|\|\s*|\s*,\s*|(?<=[\w*])\s+(?=[\w<>=~^*])"
    d[ranges] = reduce(d[ranges], range_classes(limit, key, separators), lambda r: r[key])
    d["versions"] = reduce(d["versions"], semver_classes(limit), lambda r: r["version"])
    d["compares"] = reduce(d["compares"], compare_classes(limit), lambda r: r["a"] + r["b"])


# PEP 440 corpus.

TOKEN = re.compile(r"\d+|[A-Za-z]+|[-_.]|\s+|.", re.DOTALL)


def pep440_token(t):
    if t.isdigit() and t.isascii():
        if len(t) > 19:
            return "long"
        if len(t) > 1 and t[0] == "0":
            return "leading-zero"
        return "0" if t == "0" else "n"
    return repr(t) if t.isspace() else t


def pep440_classes(r):
    """Spelling classes of the input and structure classes of the result.

    Spelling: each pair of neighbouring tokens (number, word, separator,
    other) after the release, for accepted inputs also each run of three
    (one record is enough), and the length of the release.
    Structure: which of epoch, pre, post, dev and local are present.
    """
    s = r["in"]
    ok = "norm" in r
    release = re.match(r"\s*[vV]?(?:\d+!)?\d+(?:\.\d+)*", s)
    head = release.group() if release else ""
    tokens = [pep440_token(t) for t in TOKEN.findall(s[len(head):])]
    out = [("release", re.sub(r"\d+", lambda m: pep440_token(m.group()), head) if ok else bool(head))]
    padded = ["^"] + tokens + ["$"]
    out += [("spelling", pair) for pair in zip(padded, padded[1:])]
    if ok:
        norm = re.sub(r"\d+", "n", r["norm"][len(r["base"]):].split("+")[0])
        local = re.sub(r"[a-z]+", "a", re.sub(r"\d+", "n", r["norm"].partition("+")[2]))
        out += [("structure", "!" in r["norm"], norm, bool(local)), ("local", local), ("flags", r["flags"])]
        once = [("once", ok, t) for t in zip(padded, padded[1:], padded[2:])]
        return [(ok, c) for c in out] + once
    return [(ok, c) for c in out]


def reduce_pep440(d):
    d["versions"] = reduce(d["versions"], pep440_classes, lambda r: r["in"])
    kept = {r["in"] for r in d["versions"]}
    order, ranks = [], {}
    for s, rank in d["order"]:
        if s in kept:
            order.append([s, ranks.setdefault(rank, len(ranks))])
    d["order"] = order


def wrap(rows, width=160):
    """Join rows with commas, starting a new line before WIDTH is exceeded."""
    lines, line = [], ""
    for row in rows:
        if line and len(line) + 1 + len(row) > width:
            lines.append(line + ",")
            line = row
        else:
            line = line + "," + row if line else row
    return "\n".join(lines + [line])


def main():
    kind, path = sys.argv[1:]
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    before = {k: len(v) for k, v in d.items() if isinstance(v, list)}
    if kind == "pep440":
        reduce_pep440(d)
    else:
        reduce_semver(kind, d)
    for k, n in before.items():
        print("%s: %d of %d records kept" % (k, len(d[k]), n), file=sys.stderr)
    # One record per line keeps the file reviewable in diffs; plain values
    # and pairs share a line.
    parts = []
    for k, v in d.items():
        value = json.dumps(v, ensure_ascii=False)
        if isinstance(v, list):
            rows = [json.dumps(x, ensure_ascii=False, separators=(",", ":")) for x in v]
            value = "[\n" + (",\n".join(rows) if isinstance(v[0], dict) else wrap(rows)) + "\n]"
        parts.append(json.dumps(k) + ": " + value)
    sys.stdout.write("{\n" + ",\n".join(parts) + "\n}\n")


if __name__ == "__main__":
    main()
