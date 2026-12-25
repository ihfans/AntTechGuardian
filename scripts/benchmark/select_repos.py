#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Choose the repositories of the second set by a rule that sees no results.

    python3 -I scripts/benchmark/select_repos.py --notes FILE > scripts/benchmark/fresh/selection.json

The rule, for each of the 12 kinds of project in KINDS:

1. Two repositories: one from the band "large" (5000 stars or more) and one
   from the band "small" (at most 500 stars). In each band the candidates are
   the first 1000 results of the GitHub search for the languages of the kind,
   by stars, without forks and archived repositories.
2. A candidate has the file of the kind in its root directory.
3. Left out: repositories of the first set (repos.json), repositories whose
   owner/name occurs in a tracked file, in a commit message or in the notes
   of the maintainers (--notes), repositories whose name occurs as a word in
   the notes or in the path of a test fixture, owners that already have a
   repository in the list, and repositories above 1 GB on GitHub.
4. The candidates are put in the order of SHA-256(seed + ":" + owner/name),
   and the first one is taken. Nobody chooses between them.
5. One of the two is taken at the newest commit, the other one at the last
   commit before CUTOFF, because current projects have few known
   vulnerabilities. Which band gets the old state alternates from kind to
   kind. At the old state the file has to be there too.
6. A band without a candidate gives its place to the other band.

GitHub answers differently every day, so the output records what was passed over
and why. The search returns the repositories with the most stars of a band, so
"small" means close to 500 stars, not a few.
The script needs the GitHub CLI, and reads only names and file lists.
"""
import argparse
import concurrent.futures
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SEED, CUTOFF, LIMIT_KB = "20261226", "2025-07-01T00:00:00Z", 1_000_000
BANDS = {"large": "stars:>=5000", "small": "stars:<=500"}
SCRIPTS = ["language:TypeScript", "language:JavaScript"]
KINDS = [
    ("npm", "package-lock.json", SCRIPTS),
    ("pnpm", "pnpm-lock.yaml", SCRIPTS),
    ("Yarn", "yarn.lock", SCRIPTS),
    ("Bun", "bun.lock", SCRIPTS),
    ("pip", "requirements.txt", ["language:Python"]),
    ("Poetry", "poetry.lock", ["language:Python"]),
    ("uv", "uv.lock", ["language:Python"]),
    ("PDM", "pdm.lock", ["language:Python"]),
    ("Pipenv", "Pipfile.lock", ["language:Python"]),
    ("Go", "go.mod", ["language:Go"]),
    ("Cargo", "Cargo.lock", ["language:Rust"]),
    ("GitHub Actions", ".github/workflows", ["topic:github-actions"]),
]
FILES = [k[1] for k in KINDS]
# The search asks only for names: with the files in it, GitHub answers 502.
SEARCH = """query($q:String!,$after:String){search(query:$q,type:REPOSITORY,first:100,after:$after){
  pageInfo{hasNextPage endCursor} nodes{... on Repository{id nameWithOwner stargazerCount diskUsage}}}}"""
CHECK = """query($ids:[ID!]!){nodes(ids:$ids){... on Repository{nameWithOwner defaultBranchRef{target{oid}} %s}}}""" % " ".join(
    f'f{i}:object(expression:"HEAD:{f}"){{oid}}' for i, f in enumerate(FILES))
BATCH = 25
OLD = """query($o:String!,$n:String!,$until:GitTimestamp!){repository(owner:$o,name:$n){defaultBranchRef{target{
  ... on Commit{history(first:1,until:$until){nodes{oid committedDate}}}}}}}"""
FILE = "query($o:String!,$n:String!,$e:String!){repository(owner:$o,name:$n){object(expression:$e){oid}}}"


def graphql(query, **variables):
    args = [x for k, v in variables.items() if v for x in (
        [y for i in v for y in ("-f", f"{k}[]={i}")] if isinstance(v, list) else ("-f", f"{k}={v}"))]
    for attempt in range(6):
        r = subprocess.run(["gh", "api", "graphql", "-f", "query=" + query, *args], capture_output=True, text=True)
        if r.returncode == 0:
            return json.loads(r.stdout)["data"]
        time.sleep(5 * 2 ** attempt)
    sys.exit(r.stderr)


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=True).stdout.decode(errors="replace")


def excluded(notes):
    """The names that were seen before, and the words of the notes and fixture paths."""
    text = git("log", "--all", "--format=%B") + notes
    paths = git("ls-files").splitlines()
    for path in paths:
        file = ROOT / path
        if file.is_file() and not path.startswith("scripts/benchmark/fresh/"):
            text += "\n" + file.read_text(encoding="utf-8", errors="replace")
    pairs = {m.lower().removesuffix(".git") for m in re.findall(r"(?=(?<![\w.-])([\w.-]+/[\w.-]+))", text)}
    words = set(re.findall(r"[\w.-]+", notes.lower()))
    for path in paths:
        if "testdata" in path:
            for part in path.lower().split("/"):
                pieces = re.split(r"[-_.]", part)
                words |= {"-".join(pieces[i:j]) for i in range(len(pieces)) for j in range(i + 1, len(pieces) + 1)}
    return pairs, words


def search(term, band):
    found, after = {}, ""
    while True:
        page = graphql(SEARCH, q=f"{term} {BANDS[band]} archived:false fork:false sort:stars-desc", after=after)["search"]
        found.update((n["nameWithOwner"], n) for n in page["nodes"] if n)
        after = page["pageInfo"]["endCursor"]
        if not page["pageInfo"]["hasNextPage"]:
            print("searched", term, band, len(found), file=sys.stderr, flush=True)
            return found


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--notes", required=True, help="file with the notes of the maintainers")
    args = p.parse_args()
    pairs, words = excluded(pathlib.Path(args.notes).read_text(encoding="utf-8"))
    checked, owners, taken, out = {}, set(), set(), []
    # A few searches at a time: GitHub refuses many at once.
    searches = sorted({(t, band) for _, _, terms in KINDS for t in terms for band in BANDS})
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        results = dict(zip(searches, pool.map(lambda x: search(*x), searches)))

    def with_file(found, order, index):
        """The candidates that have the file, in the given order; asks GitHub only as far as needed."""
        for start in range(0, len(order), BATCH):
            part = order[start:start + BATCH]
            if ids := [found[n]["id"] for n in part if n not in checked]:
                checked.update(dict.fromkeys(part) | checked)
                for r in graphql(CHECK, ids=ids)["nodes"]:
                    if r and r["defaultBranchRef"]:
                        checked[r["nameWithOwner"]] = r
            for n in part:
                if checked[n] and checked[n][f"f{index}"]:
                    yield n

    def pick(kind, file, terms, band, old):
        found = {n: r for t in terms for n, r in results[t, band].items()}
        order = sorted(found, key=lambda n: hashlib.sha256(f"{SEED}:{n}".encode()).hexdigest())
        entry = {"kind": kind, "file": file, "band": band, "state": "before " + CUTOFF[:10] if old else "newest",
                 "searched": len(found), "stars_searched": [min(r["stargazerCount"] for r in found.values()),
                                                            max(r["stargazerCount"] for r in found.values())],
                 "skipped": []}
        for name in with_file(found, order, FILES.index(file)):
            entry["place_in_order"] = order.index(name) + 1
            owner, repo = name.split("/")
            r = found[name]
            why = ("already in the list" if name in taken else "owner already in the list" if owner in owners else
                   "owner/name mentioned in the project" if name.lower() in pairs else
                   "name mentioned in the notes or a fixture path" if repo.lower() in words else
                   "above 1 GB" if r["diskUsage"] > LIMIT_KB else "")
            commit, date = checked[name]["defaultBranchRef"]["target"]["oid"], None
            if not why and old:
                ref = graphql(OLD, o=owner, n=repo, until=CUTOFF)["repository"]["defaultBranchRef"]
                nodes = ref["target"]["history"]["nodes"]
                if not nodes:
                    why = "no commit before the date"
                else:
                    commit, date = nodes[0]["oid"], nodes[0]["committedDate"]
                    if not graphql(FILE, o=owner, n=repo, e=f"{commit}:{file}")["repository"]["object"]:
                        why = "file missing at the old state"
            if why:
                entry["skipped"].append(f"{name}: {why}")
                continue
            owners.add(owner)
            taken.add(name)
            entry |= {"name": name, "commit": commit, "stars": r["stargazerCount"], "size_kb": r["diskUsage"]}
            if date:
                entry["committed"] = date
            return entry
        return entry

    for i, (kind, file, terms) in enumerate(KINDS):
        for band in BANDS:
            old = (band == "large") == (i % 2 == 0)
            entry = pick(kind, file, terms, band, old)
            if "name" not in entry:
                out.append(entry)
                entry = pick(kind, file, terms, "small" if band == "large" else "large", old)
                entry["instead_of"] = band
            out.append(entry)
            print(kind, band, entry.get("name"), file=sys.stderr, flush=True)
    json.dump({"seed": SEED, "cutoff": CUTOFF, "excluded_names": len(pairs), "places": out}, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
