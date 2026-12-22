# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate differential.json from the Python "packaging" library.

Usage (offline, not part of the Go build or tests):

    python3 gen_differential.py pypa_vectors.json > differential.json

The output records what packaging.version.Version and
packaging.specifiers.Specifier/SpecifierSet answer for a corpus of version
and specifier strings: the upstream test inputs plus systematically and
pseudo-randomly (fixed seed) generated variants. The Go tests replay the
table, so the Go implementation is checked against the reference
implementation without needing Python at test time.
"""

import itertools
import json
import random
import sys

import packaging
from packaging.specifiers import InvalidSpecifier, Specifier, SpecifierSet
from packaging.version import InvalidVersion, Version


def ascii_only(s):
    # Non-ASCII letters are deliberately rejected by the Go implementation
    # (see package documentation); keep only inputs whose non-ASCII
    # characters are whitespace.
    return all(ord(c) < 128 or c.isspace() for c in s)


def version_corpus(upstream):
    out = []
    mods = upstream["modules"]
    out += mods["test_version"]["constants"]["VERSIONS"]
    for tests in (mods["test_version"]["tests"], mods["test_specifiers"]["tests"]):
        for sets in tests.values():
            for s in sets:
                for row in s["values"]:
                    row = row if isinstance(row, list) else [row]
                    for x in row:
                        if isinstance(x, str) and x[:1].isdigit() or isinstance(x, str) and x[:1] in "vV ":
                            out.append(x)
                        elif isinstance(x, list):
                            out += [y for y in x if isinstance(y, str)]

    seps = ["", ".", "-", "_"]
    pres = ["a", "b", "c", "rc", "alpha", "beta", "pre", "preview", "A", "RC", "Alpha"]
    posts = ["post", "rev", "r", "POST", "Rev"]
    for rel in ["1.0", "0.0.0", "1.2.3.4.5"]:
        out.append(rel)
        for s1, p, s2, n in itertools.product(seps, pres, seps, ["", "1", "01"]):
            out.append(rel + s1 + p + s2 + n)
        for s1, p, s2, n in itertools.product(seps, posts, seps, ["", "0", "2"]):
            out.append(rel + s1 + p + s2 + n)
        for s1, s2, n in itertools.product(seps, seps, ["", "0", "3"]):
            out.append(rel + s1 + "dev" + s2 + n)
        out += [rel + "-1", rel + "-0", rel + "-", rel + "--1", rel + "a-1", rel + "a--1",
                rel + "a.-1", rel + "post-1", rel + "-post1", rel + "a1-1", rel + "a1-1.dev2"]
    for loc in ["", "+abc", "+ABC", "+1", "+01", "+0", "+abc.1", "+1.abc", "+abc-1_2",
                "+a.b.c", "+1.2.3", "+0123abc", "+abc.", "+.abc", "+a..b", "+", "+abc+1",
                "+a_b", "+zz", "+z.0", "+z.00", "+deadbeef.0"]:
        for base in ["1.0", "1.0.0", "1.0a1", "1.0.post1", "1.0.dev1", "1!1.0"]:
            out.append(base + loc)
    out += [
        "v1.0", "V1.0", "vv1.0", "1.0v", " 1.0", "1.0 ", "\t1.0\n", "\x1c1.0\x1f",
        "\u00a01.0\u3000", "\u20281.0", "1 .0", "1. 0", "", " ", "v", "1!", "!1",
        "1!v1.0", "v1!1.0", "01!01.01", "1.0.", ".1.0", "1..0", "1.0a1a2",
        "1.0post1post2", "1.0dev1dev2", "1.0.dev1.post1", "1.0a1.dev1.post1",
        "1.0-r1", "1.0_r1", "1.0pre-1", "1.0preview_3", "1.0c", "1.0rc", "1.0r",
        "1.0rev", "1.0x", "1.0+1.0+1", "1.0ab", "1.0apost", "1.0-dev-1",
        "99999999999999999999999999.0", "1.99999999999999999999999999",
        "1.0a99999999999999999999", "1.0.post000000000000000000001",
        "1.0+99999999999999999999999", "1.0+000000000000000000000000",
        "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1", "1.0.0.0.0.0.0.0.0.0.0.0",
        "1.0+\u00e9", "1.0\u00e9", "\u0661.0",
    ]

    rnd = random.Random(440)
    atoms = ["1", "0", "2", "10", "01", ".", "-", "_", "!", "+", "a", "b", "c", "rc",
             "alpha", "pre", "post", "r", "rev", "dev", "v", "x", "AB", "*", " "]
    for _ in range(600):
        out.append("".join(rnd.choice(atoms) for _ in range(rnd.randint(1, 9))))
    for _ in range(600):
        e = rnd.choice(["", "", "", "1!", "2!", "0!"])
        rel = ".".join(str(rnd.choice([0, 0, 1, 2, 3, 10])) for _ in range(rnd.randint(1, 4)))
        pre = rnd.choice(["", "", "a1", "b2", "rc1", "c3", "a0", "b"])
        post = rnd.choice(["", "", ".post1", ".post0", "-2", ".post"])
        dev = rnd.choice(["", "", ".dev0", ".dev1", ".dev"])
        loc = rnd.choice(["", "", "", "+1", "+a", "+a.1", "+1.a", "+0"])
        out.append(e + rel + pre + post + dev + loc)

    seen, res = set(), []
    for v in out:
        if v not in seen and ascii_only(v):
            seen.add(v)
            res.append(v)
    return res


def describe_version(s):
    # Invalid: {"in": s}. Valid: normalized form, base version, public form
    # (only when it differs from the normalized form) and flags: "r" for
    # is_prerelease, "p" for is_postrelease, "d" for is_devrelease.
    try:
        v = Version(s)
    except InvalidVersion:
        return {"in": s}
    d = {"in": s, "norm": str(v), "base": v.base_version}
    if v.public != str(v):
        d["public"] = v.public
    d["flags"] = "".join(
        c for c, on in (("r", v.is_prerelease), ("p", v.is_postrelease), ("d", v.is_devrelease)) if on
    )
    return d


def order(valid):
    vs = sorted(valid, key=Version)
    ranks, rank, prev = {}, -1, None
    for s in vs:
        v = Version(s)
        if prev is None or v != prev:
            rank += 1
            prev = v
        ranks[s] = rank
    return [[s, ranks[s]] for s in vs]


def spec_corpus():
    vers = ["1", "1.0", "1.0.0", "2.0", "1.4.5", "1.0a1", "1.0rc1", "1.0.dev1",
            "1.0.post1", "1.0a1.post1.dev2", "1!1.0", "0!1.0", "1.0+local",
            "1.0+1.2", "2.0.post1", "2.0b2", "1.0.0.0", "v1.0", "V1.0", "1.0-1",
            "1.0C1", "1.0.RC1", "1.0rc1.dev1", "1.0.0rc1", "0.0", "01.02"]
    ops = ["~=", "==", "!=", "<=", ">=", "<", ">", "==="]
    out = []
    for op, v in itertools.product(ops, vers):
        out.append(op + v)
    for v in ["1", "1.0", "1.0.0", "2", "2!1", "0!1.0", "v1", "1.0a1", "1.0+a", "1.0.post1"]:
        out += ["==" + v + ".*", "!=" + v + ".*"]
    out += [
        "~=v1.0", "~=1.0.RC1", "~=1.0.rc1", "~=1.0-1", "~=1.0_post1", "~=1.0.0-a1",
        "~=1.0alpha1", "~=1.0.0preview1", "~=01!1.0", "~=1!1.0.post1.dev1", "~=1",
        "== 1.0", "==\u00a01.0", " >= 1.0 ", "===foobar", "===", "===1.0+K",
        "===1.0;", "=== 1.0", "===lolwat", "==1.0.*.5",
        "==1.0.*+5", ">=1.0.*", "<1.0+1", "=>1.0", "1.0", "==", "<<1.0",
        "~=1.0+1", ">1.0.post1", ">1.0+abc", "<1.0.dev0", "<1.0a1",
        "<=1.0+abc", "==1.0+ABC", "!=1.0+abc", "==1.0.0+abc.0", ">=2!0",
    ]
    seen, res = set(), []
    for s in out:
        if s not in seen:
            seen.add(s)
            res.append(s)
    return res


def contains_vector(spec_obj, versions, prereleases, installed=None):
    chars = []
    for v in versions:
        try:
            kw = {}
            if prereleases is not None:
                kw["prereleases"] = prereleases
            if installed is not None:
                kw["installed"] = installed
            chars.append("T" if spec_obj.contains(v, **kw) else "F")
        except InvalidVersion:
            chars.append("E")
    return "".join(chars)


def spec_targets():
    out = []
    for base in ["0.9", "1", "1.0", "1.0.0", "1.0.1", "1.1", "1.4", "1.4.5", "1.4.6",
                 "1.5", "2", "2.0", "2.0.1", "3.0", "1!1.0", "2!1.0"]:
        out.append(base)
    for base in ["1.0", "1.0.0", "1.4.5", "2.0"]:
        for suf in ["a1", "b2", "rc1", ".dev0", ".dev1", "a1.dev1", ".post1",
                    ".post1.dev1", "a1.post1", "+local", "+1.2", ".post1+abc",
                    "rc1+abc", ".0", ".0.post1", "-1"]:
            out.append(base + suf)
    out += ["0!1.0", "1!1.0a1", "1.0+K", "1.0+k", "1.0+abc", "1.0+ABC", "1.0+abc.0"]
    seen, res = set(), []
    for s in out:
        if s not in seen:
            seen.add(s)
            res.append(s)
    return res


def mask(selected, versions):
    # filter() keeps the input order and returns a subset of the targets,
    # so membership is recorded as one T/F character per target.
    keep = {str(x) for x in selected}
    return "".join("T" if str(v) in keep else "F" for v in versions)


def describe_spec(s, targets):
    try:
        sp = Specifier(s)
    except InvalidSpecifier:
        return {"in": s, "ok": False}
    d = {"in": s, "ok": True, "str": str(sp), "op": sp.operator, "version": sp.version}
    try:
        d["pre"] = sp.prereleases
    except InvalidVersion:
        d["pre"] = None
    vs = [Version(t) for t in targets]
    d["auto"] = contains_vector(sp, vs, None)
    d["allow"] = contains_vector(sp, vs, True)
    d["deny"] = contains_vector(sp, vs, False)
    try:
        d["filter"] = mask(sp.filter(vs), vs)
    except InvalidVersion:
        d["filter"] = None
    return d


def set_corpus(specs):
    rnd = random.Random(4400)
    valid = []
    for s in specs:
        try:
            Specifier(s)
        except InvalidSpecifier:
            continue
        # "===" with an invalid operand makes packaging's result depend on
        # frozenset iteration order; keep those out of combined sets.
        try:
            Specifier(s).prereleases
        except InvalidVersion:
            continue
        valid.append(s)
    out = ["", ",", " , ", ">=1.0,<2.0", ">=1.0, !=1.4.*, <2.0", "~=1.4.5,!=1.4.6",
           "==1.0,==1.0.0", "==1.0.0,==1.0", ">=1.0.dev1", ">=1.0,<=2.0a1", "<2,>1.0.post1",
           ">=1.0,,<2", ">=1.0,foo", "~=1.0,~=1.0.0"]
    for _ in range(150):
        out.append(",".join(rnd.choice(valid) for _ in range(rnd.randint(1, 3))))
    seen, res = set(), []
    for s in out:
        if s not in seen:
            seen.add(s)
            res.append(s)
    return res


def describe_set(s, targets):
    try:
        ss = SpecifierSet(s)
    except InvalidSpecifier:
        return {"in": s, "ok": False}
    vs = [Version(t) for t in targets]
    d = {"in": s, "ok": True, "str": str(ss), "len": len(ss), "pre": ss.prereleases}
    d["auto"] = contains_vector(ss, vs, None)
    d["allow"] = contains_vector(ss, vs, True)
    d["deny"] = contains_vector(ss, vs, False)
    d["installed"] = contains_vector(ss, vs, None, installed=True)
    d["filter"] = mask(ss.filter(vs), vs)
    d["filter_allow"] = mask(ss.filter(vs, prereleases=True), vs)
    d["filter_deny"] = mask(ss.filter(vs, prereleases=False), vs)
    return d


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        upstream = json.load(f)
    versions = [describe_version(s) for s in version_corpus(upstream)]
    valid = [v["in"] for v in versions if "norm" in v]
    targets = spec_targets()
    specs = spec_corpus()
    out = {
        "generator": "gen_differential.py",
        "packaging_version": packaging.__version__,
        "python_version": sys.version.split()[0],
        "versions": versions,
        "order": order(valid),
        "spec_targets": targets,
        "specifiers": [describe_spec(s, targets) for s in specs],
        "sets": [describe_set(s, targets) for s in set_corpus(specs)],
    }
    # One record per line keeps the file reviewable in diffs.
    w = sys.stdout.write
    w("{\n")
    keys = list(out)
    for i, k in enumerate(keys):
        w(json.dumps(k) + ": ")
        v = out[k]
        if isinstance(v, list):
            w("[\n")
            for j, item in enumerate(v):
                w(json.dumps(item, ensure_ascii=False, separators=(",", ":")))
                w(",\n" if j < len(v) - 1 else "\n")
            w("]")
        else:
            w(json.dumps(v, ensure_ascii=False))
        w(",\n" if i < len(keys) - 1 else "\n")
    w("}\n")


if __name__ == "__main__":
    main()
