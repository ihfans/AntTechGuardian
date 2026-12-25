#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Measure antguard on the regression corpus and on public repositories.

    python3 -I scripts/benchmark/benchmark.py --workdir DIR

Runs every step and rewrites the generated part of docs/benchmarks/phase1.md
and docs/benchmarks/phase1.json. The method and the analysis are described
in docs/benchmarks/phase1.md. DIR must be outside of the repository; it gets
the clones, the advisory data and the raw reports (about 6 GB).

--set fresh measures the repositories of fresh/repos.json instead, which were
never used to fix antguard (docs/benchmarks/fresh-repositories.md). Use another
DIR for it. To measure both sets with the same advisories, copy osv.sqlite,
ghsa.sqlite, data.json and exports/ from one DIR to the other and leave out the
step data.

Nothing of the cloned repositories is executed, built or installed. Network
access: github.com (clones, the osv-scanner release), storage.googleapis.com
(advisories), www.cisa.gov (KEV) and codeload.github.com (GitHub advisories)
through antguard, and api.osv.dev, which receives the names and versions of
the packages in the public repositories of repos.json.

--steps limits the run, for example --steps compare,render after a change of
verdicts.json. Only the Python standard library is used.
"""
import argparse
import base64
import collections
import concurrent.futures
import datetime
import hashlib
import json
import os
import pathlib
import platform
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# The directory of the inputs, and the published page without its extension.
SETS = {"phase1": (HERE, ROOT / "docs/benchmarks/phase1"), "fresh": (HERE / "fresh", ROOT / "docs/benchmarks/fresh-repositories")}
BEGIN, END = "<!-- generated: begin -->", "<!-- generated: end -->"
ECOSYSTEMS = ["Go", "npm", "PyPI", "crates.io", "GitHub Actions"]
COMPARED = ["Go", "npm", "PyPI", "crates.io"]  # what osv-scanner and api.osv.dev can judge
BUCKET = "https://storage.googleapis.com/osv-vulnerabilities/"
STEPS = ["corpus", "tools", "data", "clone", "scan", "api", "compare", "render"]
SAMPLE_SIZE, SAMPLE_SEED = 40, 20261225
EXACT = re.compile(r"v?\d[\w.+!-]*$")
# Files that declare or lock dependencies, whether antguard supports them or
# not. A scan should read them or say that it did not.
MANIFESTS = re.compile(r"""(^|/)(?:
    package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|bower\.json|deno\.lock|
    go\.(?:mod|work)|Cargo\.(?:toml|lock)|[^/]*requirements[^/]*\.(?:txt|in)|requirements/[^/]+\.(?:txt|in)|
    pylock(?:\.[^/.]+)?\.toml|pyproject\.toml|poetry\.lock|uv\.lock|pdm\.lock|Pipfile(?:\.lock)?|setup\.(?:py|cfg)|
    environment\.ya?ml|Gemfile(?:\.lock)?|[^/]+\.gemspec|composer\.(?:json|lock)|pom\.xml|build\.gradle(?:\.kts)?|
    gradle\.lockfile|libs\.versions\.toml|[^/]+\.(?:cs|fs|vb)proj|packages\.(?:config|lock\.json)|
    Package\.(?:swift|resolved)|Podfile(?:\.lock)?|pubspec\.(?:yaml|lock)|mix\.(?:exs|lock)|flake\.lock|
    \.terraform\.lock\.hcl|Chart\.(?:yaml|lock)|vcpkg\.json|MODULE\.bazel|\.gitmodules|\.pre-commit-config\.yaml
    )$""", re.X)
PIN = re.compile(r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*==\s*([\w.+!-]+)\s*(?:[;#\\].*|--hash.*)?$")
CLASSES = ["agreed", "false_positive", "missed_silent", "missed_disclosed", "undecided", "reference_error",
           "out_of_scope", "unclassified"]


def log(*args):
    print(time.strftime("%H:%M:%S"), *args, file=sys.stderr, flush=True)


def load(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def save(path, value):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch(url, data=None, method=None, tries=4):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, data, method=method)
            return urllib.request.urlopen(req, timeout=120)
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429 or i == tries - 1:
                raise
        except OSError:
            if i == tries - 1:
                raise
        time.sleep(2 ** i)


class Benchmark:
    def __init__(self, args):
        self.args = args
        self.work = pathlib.Path(args.workdir).resolve()
        if self.work == ROOT or ROOT in self.work.parents:
            sys.exit("--workdir must be outside of the repository")
        self.work.mkdir(parents=True, exist_ok=True)
        self.inputs, page = SETS[args.set]
        self.doc, self.published = page.with_suffix(".md"), page.with_suffix(".json")
        self.config = load(HERE / "repos.json")  # the version of osv-scanner is the same for every set
        self.repos = load(self.inputs / "repos.json")["repositories"]
        self.steps = [s for s in STEPS if s != "corpus" or args.set == "phase1"]
        exe = ".exe" if os.name == "nt" else ""
        self.antguard = pathlib.Path(args.antguard).resolve() if args.antguard else self.work / ("antguard" + exe)
        self.reference = self.work / ("osv-scanner" + exe)
        # Two databases: with the data that the reference has, and with the
        # GitHub Advisory Database next to it.
        self.db = {"osv": self.work / "osv.sqlite", "ghsa": self.work / "ghsa.sqlite"}
        self.out = self.work / "reports"
        # A home directory of its own: no configuration, cache or database of
        # the user is read or written.
        home = self.work / "home"
        home.mkdir(exist_ok=True)
        keep = {k: v for k, v in os.environ.items() if not k.startswith(("ANTGUARD_", "OSV_SCANNER_", "GIT_"))}
        self.go_env = dict(keep)
        self.env = dict(keep, HOME=str(home), USERPROFILE=str(home), XDG_CACHE_HOME=str(home / "cache"), LANG="C",
                        CI="false", GIT_CONFIG_NOSYSTEM="1", GIT_LFS_SKIP_SMUDGE="1", GIT_TERMINAL_PROMPT="0",
                        OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(self.work / "exports"))

    def run(self, *cmd, ok=(0,), env=None, cwd=None, stdout=subprocess.PIPE):
        r = subprocess.run([str(c) for c in cmd], env=env or self.env, cwd=cwd or self.work, stdout=stdout,
                           stderr=subprocess.PIPE)
        if r.returncode not in ok:
            sys.exit(f"{' '.join(map(str, cmd))}: exit {r.returncode}\n{r.stderr.decode(errors='replace')[-2000:]}")
        return r

    def slug(self, repo):
        return repo["name"].replace("/", "__")

    # Steps ---------------------------------------------------------------

    def corpus(self):
        """Regression corpus, through regression.Load and Corpus.Compare."""
        target = self.work / "corpus.json"
        target.unlink(missing_ok=True)
        r = subprocess.run(["go", "test", "./cmd/antguard", "-run", "^TestRegressionCorpus$", "-count=1"], cwd=ROOT,
                           env=dict(self.go_env, ANTGUARD_REGRESSION_REPORT=str(target)), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT)
        if not target.exists():
            sys.exit(r.stdout.decode(errors="replace"))
        result = load(target)
        result["test_passed"] = r.returncode == 0
        save(target, result)

    def tools(self):
        if not self.args.antguard:
            self.run("go", "build", "-trimpath", "-o", self.antguard, "./cmd/antguard", env=self.go_env, cwd=ROOT)
        system = {"darwin": "darwin", "linux": "linux", "win32": "windows"}[sys.platform]
        arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[platform.machine().lower()]
        save(self.work / "tools.json", self.version())
        spec = self.config["osv_scanner"]
        name = f"osv-scanner_{system}_{arch}" + (".exe" if system == "windows" else "")
        if not self.reference.exists():
            url = spec["url"].format(version=spec["version"], file=name)
            tmp = self.reference.with_suffix(".download")
            tmp.write_bytes(fetch(url).read())
            tmp.replace(self.reference)
        if hashlib.sha256(self.reference.read_bytes()).hexdigest() != spec["sha256"][name]:
            self.reference.unlink()
            sys.exit(f"{name}: the checksum differs from repos.json")
        self.reference.chmod(0o755)

    def version(self):
        dirty = self.run("git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no", "--", "cmd", "internal",
                         "locales", "go.mod", "go.sum", "testdata").stdout.strip()
        return {"commit": self.run("git", "-C", ROOT, "rev-parse", "HEAD").stdout.decode().strip(), "dirty": bool(dirty)}

    def exports(self):
        state = {}
        for eco in ECOSYSTEMS:
            with fetch(BUCKET + urllib.parse.quote(eco) + "/all.zip", method="HEAD") as r:
                md5 = next(h[4:] for h in r.headers.get_all("x-goog-hash") if h.startswith("md5="))
                modified = datetime.datetime.strptime(r.headers["Last-Modified"], "%a, %d %b %Y %H:%M:%S GMT")
                state[eco] = {"generation": r.headers["x-goog-generation"], "md5": md5,
                              "modified": modified.strftime("%Y-%m-%dT%H:%M:%SZ")}
        return state

    def data(self):
        """One snapshot of the OSV exports for antguard, osv-scanner and the comparison."""
        for attempt in range(4):
            before = self.exports()
            for eco in ECOSYSTEMS:
                path = self.work / "exports/osv-scalibr" / eco / "all.zip"
                path.parent.mkdir(parents=True, exist_ok=True)
                have = base64.b64encode(hashlib.md5(path.read_bytes()).digest()).decode() if path.exists() else ""
                if have != before[eco]["md5"]:
                    log("download", eco)
                    path.write_bytes(fetch(BUCKET + urllib.parse.quote(eco) + "/all.zip").read())
            log("antguard db update")
            for old in self.work.glob("*.sqlite*"):  # a new version may store more
                old.unlink()
            args = [a for eco in ECOSYSTEMS for a in ("--ecosystem", eco)]
            self.run(self.antguard, "db", "update", "--db-path", self.db["osv"], "--source", "osv-direct", *args)
            hashes = {eco: base64.b64encode(hashlib.md5((self.work / "exports/osv-scalibr" / eco / "all.zip")
                                                        .read_bytes()).digest()).decode() for eco in ECOSYSTEMS}
            after = self.exports()
            changed = [e for e in ECOSYSTEMS if before[e] != after[e] or hashes[e] != after[e]["md5"]]
            if not changed:
                break
            log("changed during the download, trying again:", ", ".join(changed))
        self.run(self.antguard, "db", "update", "--db-path", self.db["osv"], "--source", "cisa-kev")
        shutil.copyfile(self.db["osv"], self.db["ghsa"])
        log("antguard db update --source ghsa")
        self.run(self.antguard, "db", "update", "--db-path", self.db["ghsa"], "--source", "ghsa")
        status = json.loads(self.run(self.antguard, "db", "status", "--db-path", self.db["ghsa"], "-o", "json").stdout)
        save(self.work / "data.json", {
            "exports": after, "identical_snapshot": not changed, "changed_exports": changed,
            "sources": {s["source"]: {"fetched_at": s["fetched_at"], "modified": s["upstream_modified"]}
                        for s in status["sources"]},
            "kev_catalog": status["kev"]["catalog"]["version"], "kev_entries": status["kev"]["catalog"]["entries"]})

    def clone(self):
        """Fetch every repository at its commit. One that cannot be fetched is recorded, never replaced."""
        def one(repo):
            path = self.work / "repos" / self.slug(repo)
            git = ["git", "-c", "core.hooksPath=" + os.devnull, "-C", path]
            if not path.exists():
                log("clone", repo["name"])
                part = path.with_name(path.name + ".part")
                shutil.rmtree(part, ignore_errors=True)
                part.mkdir(parents=True)
                there = [*git[:-1], part]
                for cmd in (["init", "-q"],
                            ["fetch", "-q", "--depth", "1", "https://github.com/" + repo["name"], repo["commit"]],
                            ["checkout", "-q", "--detach", "FETCH_HEAD"]):
                    r = subprocess.run([str(c) for c in there + cmd], env=self.env, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE)
                    if r.returncode:
                        log("not cloned", repo["name"])
                        return f"git {cmd[0]}: " + r.stderr.decode(errors="replace").strip()[-500:]
                part.rename(path)
            head = self.run(*git, "rev-parse", "HEAD").stdout.decode().strip()
            if head != repo["commit"]:
                sys.exit(f"{path} is at {head}, not at the commit of repos.json; remove it")
            return None
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            failed = {repo["name"]: why for repo, why in zip(self.repos, pool.map(one, self.repos)) if why}
        save(self.work / "clone.json", failed)

    def cloned(self):
        """The repositories to measure: those of the list that could be fetched."""
        path = self.work / "clone.json"
        self.not_cloned = load(path) if path.exists() else {}
        return [r for r in self.repos if r["name"] not in self.not_cloned]

    def scan(self):
        (self.out).mkdir(exist_ok=True)
        empty = self.work / "empty.toml"  # no ignore list of a repository is applied
        empty.write_text("")

        def one(repo):
            slug, path = self.slug(repo), self.work / "repos" / self.slug(repo)
            info = {}
            log("scan", repo["name"])
            for name, db in self.db.items():
                start = time.monotonic()
                r = self.run(self.antguard, "scan", path, "--db-path", db, "-o", "json", ok=(0, 1, 3))
                info["seconds_" + name] = round(time.monotonic() - start, 1)
                (self.out / f"{slug}.antguard-{name}.json").write_bytes(r.stdout)
                info["exit_" + name] = r.returncode
                if not r.stdout:
                    sys.exit(f"{repo['name']}: antguard wrote no report: {r.stderr.decode(errors='replace').strip()}")
                broken = [x["code"] for x in json.loads(r.stdout)["exit"]["reasons"]
                          if x["code"].startswith("DB_") or x["code"] in ("INTERNAL_ERROR", "INTERRUPTED")]
                if broken:
                    sys.exit(f"{repo['name']}: {', '.join(broken)}: run the step data, and look at the report in {self.out}")
            start = time.monotonic()
            r = self.run(self.reference, "scan", "source", "-r", "--offline", "--no-resolve", "--no-ignore",
                         "--all-packages", "--all-vulns", "--config", empty, "--format", "json", path,
                         ok=(0, 1, 127, 128))
            info["seconds_reference"], info["exit_reference"] = round(time.monotonic() - start, 1), r.returncode
            (self.out / f"{slug}.reference.json").write_bytes(r.stdout or b"{}")
            (self.out / f"{slug}.reference.log").write_bytes(r.stderr)
            return info
        # Two at a time: one scan already uses several cores.
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            repos = self.cloned()
            runs = dict(zip([r["name"] for r in repos], pool.map(one, repos)))
        save(self.work / "runs.json", runs)

    def api(self):
        """Ask api.osv.dev, a third implementation, about every package version."""
        wanted = set()
        for repo in self.cloned():
            ours, theirs = self.reports(repo)
            for key in [*ours["packages"], *theirs["packages"], *self.pins(repo)]:
                if key[1] in COMPARED and EXACT.match(key[3]):
                    wanted.add(key[1:])
        queue = [(k, None) for k in sorted(wanted)]
        answers, requests = {k: set() for k in wanted}, 0
        while queue:
            part, queue = queue[:1000], queue[1000:]
            body = {"queries": [dict({"package": {"ecosystem": e, "name": n}, "version": v},
                                     **({"page_token": t} if t else {})) for (e, n, v), t in part]}
            with fetch("https://api.osv.dev/v1/querybatch", json.dumps(body).encode()) as r:
                results = json.load(r)["results"]
            requests += 1
            for (key, _), res in zip(part, results):
                answers[key] |= {v["id"] for v in res.get("vulns", [])}
                if res.get("next_page_token"):
                    queue.append((key, res["next_page_token"]))
        log(f"api.osv.dev: {len(wanted)} package versions, {requests} requests")
        save(self.work / "api.json", {"asked_at": now(), "answers": [
            {"ecosystem": e, "name": n, "version": v, "ids": sorted(ids)} for (e, n, v), ids in sorted(answers.items())]})

    # Comparison ----------------------------------------------------------

    @staticmethod
    def key(path, eco, name, version):
        if eco == "PyPI":
            name = re.sub(r"[-_.]+", "-", name).lower()
        if eco == "Go":
            version = version[1:] if version.startswith("v") else version
        return path, eco, name, version

    def reports(self, repo, db="osv"):
        """The reports of both tools in one form, by (path, ecosystem, name, version)."""
        slug, root = self.slug(repo), str(self.work / "repos" / self.slug(repo)) + os.sep
        rep = load(self.out / f"{slug}.antguard-{db}.json")
        ours = {"packages": {}, "affected": collections.defaultdict(list), "undetermined": collections.defaultdict(list),
                "open": collections.defaultdict(set), "issues": set(), "report": rep}
        for p in rep["packages"]:
            for loc in p["locations"]:
                ours["packages"][self.key(loc["path"], p["ecosystem"], p["name"], p["version"])] = p["compared"]
        for f in rep["findings"]:
            if f["check"] == "advisory":
                p = f["package"]
                ours["affected"][self.key(f["location"]["path"], p["ecosystem"], p["name"], p["version"])].append(
                    {f["advisory_id"], *f.get("aliases", [])})
        for u in rep["undetermined"]:
            p = u["package"]
            for k in ours["packages"]:
                if k[1:] == self.key("", p["ecosystem"], p["name"], p["version"])[1:]:
                    ours["undetermined"][k].append({u["advisory_id"], *u.get("aliases", [])})
                    ours["issues"] |= {(u["advisory_id"], i.split(": ")[2]) for i in u["issues"] if i.count(": ") > 1}
        for n in rep["not_checked"]:
            ours["open"][self.key(n["path"], n["ecosystem"], n["name"], "")[:3]] |= set(n["advisories"])
        theirs = {"packages": {}, "affected": collections.defaultdict(list)}
        for src in load(self.out / f"{slug}.reference.json").get("results") or []:
            path = src["source"]["path"]
            path = path[len(root):].replace(os.sep, "/") if path.startswith(root) else path
            for p in src["packages"]:
                k = self.key(path, p["package"]["ecosystem"], p["package"]["name"], p["package"]["version"])
                theirs["packages"][k] = True
                for g in p.get("groups") or []:
                    theirs["affected"][k].append(set(g["ids"]) | set(g.get("aliases") or []))
        return ours, theirs

    def pins(self, repo):
        """Exact pins in requirements files, whatever their name, found without either tool."""
        found = {}
        for path, file in self.tracked(repo).items():
            if not path.endswith((".txt", ".in")) or file.stat().st_size > 4 << 20:
                continue
            lines = [x.strip() for x in file.read_text(encoding="utf-8", errors="replace").splitlines()]
            lines = [x for x in lines if x and not x.startswith(("#", "-"))]
            pins = [m for x in lines if (m := PIN.match(x))]
            if pins and len(pins) * 2 >= len(lines):
                for m in pins:
                    found[self.key(path, "PyPI", m[1], m[2])] = True
        return found

    def records(self):
        """Aliases and withdrawal of every record in the snapshot, and the packages it names."""
        aliases, withdrawn, self.named = {}, set(), collections.defaultdict(set)
        self.notices = set()  # records about unmaintained packages and the like
        for eco in COMPARED:
            with zipfile.ZipFile(self.work / "exports/osv-scalibr" / eco / "all.zip") as z:
                for name in z.namelist():
                    if name.startswith("MAL-") and eco == "npm" and name[:-5] not in self.wanted_ids:
                        continue
                    rec = json.loads(z.read(name))
                    aliases[rec["id"]] = set(rec.get("aliases") or [])
                    if rec.get("withdrawn"):
                        withdrawn.add(rec["id"])
                        continue
                    if any((a.get("database_specific") or {}).get("informational") for a in rec.get("affected", [])):
                        self.notices.add(rec["id"])
                    for a in rec.get("affected", []):
                        if "package" in a:
                            k = self.key("", a["package"]["ecosystem"], a["package"]["name"], "")
                            self.named[k[1:3]].add(rec["id"])
        return aliases, withdrawn

    def compare(self):
        api = load(self.work / "api.json")
        answers = {(a["ecosystem"], a["name"], a["version"]): a["ids"] for a in api["answers"]}
        self.wanted_ids = {i for ids in answers.values() for i in ids}
        log("read the records of the snapshot")
        aliases, withdrawn = self.records()
        rules = load(self.inputs / "verdicts.json")
        used = set()

        def judge(kind, entry):
            for r in rules[kind]:
                if self.matches(r["match"], entry):
                    used.add(r["id"])
                    return r["id"], r["class"]
            return "unclassified", "unclassified"

        units, files, versions, summary, actions, images, silent = [], [], [], [], [], [], []
        for repo in self.cloned():
            ours, theirs = self.reports(repo)
            rep = ours["report"]
            unread = {f["path"] for f in rep["coverage"]["files"] if f["status"] != "scanned"}
            listed = {f["path"] for f in rep["coverage"]["files"]}
            # Inventory, per file.
            by_file = collections.defaultdict(lambda: (set(), set()))
            for side, r in enumerate((ours, theirs)):
                for k in r["packages"]:
                    if k[1] in COMPARED:
                        by_file[k[:2]][side].add(k[2:])
            for (path, eco), (a, b) in sorted(by_file.items()):
                files.append({"repo": repo["name"], "path": path, "ecosystem": eco, "antguard": len(a), "reference": len(b),
                              "both": len(a & b), "status": "not read" if path in unread else
                              "read" if path in listed else "not reported"})
                if a and b:
                    for who, only in (("antguard", a - b), ("reference", b - a)):
                        for n, v in sorted(only):
                            e = {"repo": repo["name"], "path": path, "ecosystem": eco, "name": n, "version": v, "only": who}
                            e["verdict"], e["class"] = judge("inventory", e)
                            versions.append(e)
            # Verdicts, per repository: the tools attribute included
            # requirements files to different paths.
            claims, where = collections.defaultdict(list), collections.defaultdict(lambda: (set(), set(), set()))
            for k in self.pins(repo):
                where[k[1:]][2].add(k[0])
            for side, r in enumerate((ours, theirs)):
                for k in r["packages"]:
                    if k[1] in COMPARED:
                        where[k[1:]][side].add(k[0])
                for k, groups in r["affected"].items():
                    claims[k[1:]] += [(("antguard", "reference")[side], ids) for ids in groups]
            for k, groups in ours["undetermined"].items():
                claims[k[1:]] += [("undetermined", ids) for ids in groups]
            issues = dict(ours["issues"])
            for k, (a, b, c) in sorted(where.items()):
                compared = any(ours["packages"][(p, *k)] for p in a)
                found = claims[k] + [("api", {i}) for i in answers.get(k, []) if i not in withdrawn]
                for ids, who in self.join(found, aliases):
                    unit = {"repo": repo["name"], "paths": sorted(a | b or c), "ecosystem": k[0], "name": k[1], "version": k[2],
                            "ids": sorted(ids),
                            "antguard": "affected" if "antguard" in who else "undetermined" if "undetermined" in who else
                            "not affected" if compared else "not compared" if a else
                            "file not read" if b and b <= unread else "not listed",
                            "reference": "affected" if "reference" in who else "not affected" if b else "not listed",
                            "api": "affected" if "api" in who else "not affected"}
                    if unit["antguard"] == "undetermined":
                        unit["issue"] = next((issues[i] for i in unit["ids"] if i in issues), "")
                    if unit["api"] == "affected" and not any(i in aliases for i in ids):
                        unit["newer"] = True  # published after the snapshot
                    # Records of the same vulnerability that name the package
                    # but, by themselves, do not include the version.
                    if unit["api"] == "affected":
                        against = sorted((ids & self.named[k[:2]]) - set(answers.get(k, [])))
                        if against:
                            unit["records_against"] = against
                    if ids & self.notices and not any(i.startswith("CVE-") for i in ids):
                        unit["notice"] = True
                    if unit["antguard"] == unit["reference"] == unit["api"]:
                        unit["verdict"] = unit["class"] = "agreed"
                    else:
                        unit["verdict"], unit["class"] = judge("vulnerabilities", unit)
                    units.append(unit)
            skipped = tuple(x["path"] + "/" for x in rep["skipped"])
            silent += [{"repo": repo["name"], "path": p} for p in self.tracked(repo)
                       if MANIFESTS.search(p) and p not in listed and not p.startswith(skipped)
                       and not any(k[0] == p for k in ours["packages"])]
            actions.append(self.actions(repo, rep))
            images.append(self.images(repo, rep))
            ghsa = self.reports(repo, "ghsa")[0]["report"]
            ids = [{(f["package"]["purl"], f["advisory_id"], f["location"]["path"]) for f in r["findings"]
                    if f["check"] == "advisory"} for r in (rep, ghsa)]
            summary.append({
                "repo": repo["name"], "exit": rep["exit"]["code"], "exit_ghsa": ghsa["exit"]["code"],
                "ghsa_added": len(ids[1] - ids[0]), "ghsa_removed": len(ids[0] - ids[1]),
                "reasons": dict(collections.Counter(r["code"] for r in rep["exit"]["reasons"])),
                "incomplete": sorted({r["code"] for r in rep["exit"]["reasons"] if r["exit_code"] == 3}),
                "exit_without_undetermined": max([r["exit_code"] for r in rep["exit"]["reasons"]
                                                  if r["code"] != "MATCH_INCOMPLETE"], default=0),
                "summary": rep["summary"],
                "gaps": [{k: f[k] for k in ("path", "status", "detail") if k in f} for f in rep["coverage"]["files"]
                         if f["status"] != "scanned"],
                "rules": dict(collections.Counter(f["rule_id"] for f in rep["findings"] if f.get("rule_id"))),
                # Files with an unrated or high finding fail the scan.
                "failing": dict(collections.Counter(r for f in rep["findings"] if f["policy"]["action"] == "fail"
                                                    for r in f["policy"]["rules"])),
                "not_checked": dict(collections.Counter(
                    f"{n['ecosystem']}: {n.get('source_kind') or n.get('ref_kind') or 'version not known'}"
                    for n in rep["not_checked"])),
                "reference_ecosystems": dict(collections.Counter(k[1] for k in theirs["packages"]))})
        stale = [r["id"] for kind in ("vulnerabilities", "inventory") for r in rules[kind] if r["id"] not in used]
        unique = {(u["ecosystem"], u["name"], u["version"], tuple(u["ids"])) for u in units if u["class"] == "agreed"}
        draw = random.Random(SAMPLE_SEED).sample(sorted(unique), min(SAMPLE_SIZE, len(unique)))
        save(self.work / "compare.json", {
            "units": units, "files": files, "versions": versions, "summary": summary, "actions": actions, "images": images, "silent": silent,
            "stale_verdicts": stale, "agreed_unique": len(unique),
            "sample": [dict(zip(("ecosystem", "name", "version", "ids"), s)) for s in draw]})
        log(len(units), "units,", sum(u["class"] == "unclassified" for u in units), "unclassified,",
            sum(v["class"] == "unclassified" for v in versions), "inventory differences unclassified")

    def tracked(self, repo):
        out = self.run("git", "-C", self.work / "repos" / self.slug(repo), "ls-files", "-z").stdout.decode()
        root = self.work / "repos" / self.slug(repo)
        return {p: root / p for p in out.split("\0") if p and (root / p).is_file() and not (root / p).is_symlink()}

    def actions(self, repo, rep):
        """Compare the used actions, and their advisories, with a text search."""
        pattern = re.compile(r"""^\s*(?:-\s+)?["']?uses["']?\s*:\s*["']?([^"'\s#]+)""")
        used, movable, tracked = set(), set(), self.tracked(repo)
        for path, file in tracked.items():
            if re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$|(^|/)action\.ya?ml$", path):
                for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
                    if (m := pattern.match(line)) and "@" in m[1] and not m[1].startswith(("./", "docker:")):
                        target, ref = m[1].rsplit("@", 1)
                        name = "/".join(target.split("/")[:2]).lower()
                        used.add((name, ref))
                        if not re.fullmatch(r"[0-9a-f]{40}", ref):
                            movable.add((path, name, ref))
        ours = {(p["name"].lower(), p["version"]) for p in rep["packages"] if p["ecosystem"] == "GitHub Actions"}
        # A full version is compared with the ranges of the snapshot, in a
        # second small implementation.
        if not hasattr(self, "action_advisories"):
            self.action_advisories = []
            with zipfile.ZipFile(self.work / "exports/osv-scalibr/GitHub Actions/all.zip") as z:
                for name in z.namelist():
                    r = json.loads(z.read(name))
                    if not r.get("withdrawn"):
                        self.action_advisories += [(r["id"], "/".join(a["package"]["name"].split("/")[:2]).lower(), a)
                                                   for a in r["affected"]]
        expected = set()
        for name, ref in used:
            if not re.fullmatch(r"v?\d+\.\d+\.\d+", ref):
                continue
            version = tuple(int(n) for n in ref.lstrip("v").split("."))
            for i, package, affected in self.action_advisories:
                if package == name and self.within(version, affected):
                    expected.add((name, ref, i))
        found = {(f["package"]["name"].lower(), f["package"]["version"], f["advisory_id"]) for f in rep["findings"]
                 if f["check"] == "advisory" and f["package"]["ecosystem"] == "GitHub Actions"}
        unpinned = {(f["location"]["path"], f["package"]["name"].lower(), f["package"]["version"])
                    for f in rep["findings"] if f.get("rule_id") == "AG-CI-001"}
        kinds = collections.Counter(p.get("ref_kind", "") for p in rep["packages"] if p["ecosystem"] == "GitHub Actions")
        return {"repo": repo["name"], "antguard": len(ours), "text_search": len(used), "both": len(ours & used),
                "only_antguard": sorted(ours - used), "only_text_search": sorted(used - ours), "ref_kinds": dict(kinds),
                "full_versions": sum(bool(re.fullmatch(r"v?\d+\.\d+\.\d+", ref)) for _, ref in used),
                "actions_lock": ".github/workflows/actions.lock" in tracked,
                "unpinned": len(unpinned), "unpinned_text_search": len(movable), "unpinned_both": len(unpinned & movable),
                "affected_antguard": sorted(found), "affected_expected": sorted(expected)}

    @staticmethod
    def within(version, affected):
        def parse(v):
            numbers = [int(n) for n in re.findall(r"\d+", v.split("-")[0])[:3]]
            return tuple(numbers + [0] * (3 - len(numbers)))
        for r in affected.get("ranges", []):
            inside = False
            for e in r["events"] if r["type"] != "GIT" else []:
                if "introduced" in e and version >= parse(e["introduced"]):
                    inside = True
                if "fixed" in e and version >= parse(e["fixed"]):
                    inside = False
                if "last_affected" in e and version > parse(e["last_affected"]):
                    inside = False
            if inside:
                return True
        return False

    def images(self, repo, rep):
        """Compare the image references with a text search of FROM and image lines."""
        def norm(image):
            image = image.split("@")[0]
            tag = image.rsplit(":", 1)[1] if ":" in image.split("/")[-1] else "latest"
            name = image[:-len(tag) - 1] if image.endswith(":" + tag) else image
            first = name.split("/")[0]
            if name.count("/") == 1 and first == "docker.io":
                name = "docker.io/library/" + name.split("/")[1]
            elif "/" not in name:
                name = "docker.io/library/" + name
            elif "." not in first and ":" not in first and first != "localhost":
                name = "docker.io/" + name
            return name, tag
        files, used, variable = set(), set(), 0
        for path, file in self.tracked(repo).items():
            base = path.split("/")[-1].lower()
            docker = re.fullmatch(r"(docker|container)file(\.[\w.-]+)?|.+\.(docker|container)file", base) and \
                not base.endswith((".go", ".md", ".dockerignore", ".js", ".ts", ".tsx", ".tmpl", ".template"))
            compose = re.fullmatch(r"(docker-)?compose([.-].*)?\.ya?ml", base)
            if not docker and not compose:
                continue
            files.add(path)
            stages = {"scratch"}
            for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", line, re.I) if docker else \
                    re.match(r"""\s*image:\s*["']?([^"'\s#]+)""", line)
                if not m:
                    continue
                if "$" in m[1]:
                    variable += 1
                elif m[1].lower() not in stages:
                    used.add(norm(m[1]))
                if docker and m[2]:
                    stages.add(m[2].lower())
        ours = {(p["name"], p["version"]) for p in rep["packages"] if p["ecosystem"] == "container-image"
                and any(loc["path"] in files for loc in p["locations"])}
        return {"repo": repo["name"], "antguard": len(ours), "text_search": len(used), "both": len(ours & used),
                "only_antguard": sorted(ours - used), "only_text_search": sorted(used - ours), "with_variable": variable}

    @staticmethod
    def join(claims, aliases):
        """Join the claims about one package version that share an identifier."""
        groups = []
        for who, ids in claims:
            ids = set(ids).union(*(aliases.get(i, ()) for i in ids))
            names = {who}
            rest = []
            for g_ids, g_names in groups:
                if g_ids & ids:
                    ids, names = ids | g_ids, names | g_names
                else:
                    rest.append((g_ids, g_names))
            groups = rest + [(ids, names)]
        return groups

    @staticmethod
    def matches(match, unit):
        for field, want in match.items():
            want = want if isinstance(want, list) else [want]
            if field == "ids":
                if not set(want) & set(unit["ids"]):
                    return False
            elif field == "paths":  # every file, as regular expressions
                if not all(any(re.search(w, p) for w in want) for p in unit["paths"]):
                    return False
            elif field in ("name", "version", "path"):
                if not any(re.fullmatch(w, unit[field]) for w in want):
                    return False
            elif unit.get(field) not in want:
                return False
        return True

    # Report --------------------------------------------------------------

    def render(self):
        def optional(path):
            return load(path) if path.exists() else None

        cmp, data = load(self.work / "compare.json"), load(self.work / "data.json")
        corpus = load(self.work / "corpus.json") if "corpus" in self.steps else None
        rules, checks = load(self.inputs / "verdicts.json"), optional(self.inputs / "sample.json")
        earlier = optional(self.inputs / "earlier-runs.json") or []
        api_time = load(self.work / "api.json")["asked_at"]
        units, summary = cmp["units"], cmp["summary"]
        version = optional(self.work / "tools.json") or self.version()  # what was measured, not what is checked out
        commit, dirty = version["commit"], version["dirty"]
        out = []

        def table(head, rows):
            out.append("| " + " | ".join(head) + " |")
            out.append("|" + " --- |" * len(head))
            out.extend("| " + " | ".join(str(c) for c in r) + " |" for r in rows)
            out.append("")

        def share(part, whole):
            return f"{100 * part / whole:.1f}% ({part} of {whole})" if whole else "none"

        def total(rows, first="Total"):
            return [first] + [sum(r[i] for r in rows) for i in range(1, len(rows[0]))]

        out += ["This part is written by `scripts/benchmark/benchmark.py`. Do not edit it.", "", "### Run", ""]
        table(["Input", "Version"], [
            ["antguard", f"commit `{commit[:12]}`" + (" with local changes" if dirty else "")],
            ["osv-scanner", self.config["osv_scanner"]["version"] + ", offline, with the exports below"],
            *[[f"OSV export {eco}", f"published {e['modified']}, generation {e['generation']}"]
              for eco, e in data["exports"].items()],
            ["CISA KEV catalog", f"{data['kev_catalog']}, {data['kev_entries']} entries"],
            ["GitHub Advisory Database (second database)", f"state of {data['sources']['ghsa']['modified']}"],
            ["Database built", data["sources"]["osv-direct/npm"]["fetched_at"][:19] + "Z"],
            ["api.osv.dev asked", api_time]])
        out += ["antguard and osv-scanner used the same exports." if data["identical_snapshot"] else
                "**These exports changed during the download, so the tools may have used different data: "
                + ", ".join(data["changed_exports"]) + ".**", ""]

        if corpus:
            out += ["### Regression corpus", "",
                    f"{corpus['cases']} cases, {corpus['records']} advisory records. One unit is a package version and a "
                    f"vulnerability. The known differences are counted like all others. {corpus['unexplained']} differences "
                    "are not explained in the corpus.", ""]
            fields = ["true_positive", "false_positive", "false_negative", "true_negative", "undecided"]
            rows = [[k, v["cases"], *(v["vulnerabilities"][f] for f in fields), v["not_checked"], v["wrong_exit"]]
                    for k, v in sorted(corpus["ecosystems"].items())]
            table(["Vulnerabilities", "Cases", "True positive", "False positive", "False negative", "True negative",
                   "Undecided", "Not checked", "Wrong exit"], rows + [total(rows)])
            rows = [[k, *(v[f] for f in fields[:4])] for k, v in sorted(corpus["rules"].items())]
            table(["Rule", "True positive", "False positive", "False negative", "True negative"], rows + [total(rows)])
            out += ["All differences from the labels:", ""]
            grouped = collections.Counter((d["case"], d["kind"], d.get("reason", "**not explained**")) for d in corpus["differences"])
            if grouped:
                table(["Case", "Difference", "Count", "Reason"], [[f"`{c}`", k, n, r] for (c, k, r), n in sorted(grouped.items())])
            else:
                out += ["None.", ""]

        out += ["### Public repositories: result of the scan", "",
                "Exit code 3 means that the scan did not deliver a complete answer, also when it lists findings. "
                "The last column is the exit code if undecided advisories were left out.", ""]
        self.cloned()
        for name, why in self.not_cloned.items():
            out += [f"**Not measured:** {name} could not be fetched (`{why.splitlines()[-1]}`).", ""]
        pins = {r["name"]: r for r in self.repos}
        rows = []
        for s in summary:
            x = s["summary"]
            r = pins[s["repo"]]
            rows.append([f"[{s['repo']}](https://github.com/{s['repo']}/tree/{r['commit']}) {r['ref']}", x["packages"],
                         x["compared"], x["vulnerabilities"] or 0, x["malicious"] or 0, x["undetermined"], x["not_checked"],
                         x["unsupported"], x["parse_errors"], f"**{s['exit']}**", s["exit_without_undetermined"]])
        table(["Repository", "Packages", "Compared", "Vulnerabilities", "Malicious", "Undecided", "Not checked",
               "Unsupported files", "Parse errors", "Exit", "Exit without undecided"], rows)
        exits = collections.Counter(s["exit"] for s in summary)
        reasons = collections.Counter(r for s in summary for r in s["reasons"])
        out += [f"- Exit codes: " + ", ".join(f"{n} x {c}" for c, n in sorted(exits.items())) + f" ({len(summary)} repositories).",
                "- Repositories per reason: " + ", ".join(f"`{r}` {n}" for r, n in reasons.most_common()) + ".",
                "- Reason for exit 3 is only `MATCH_INCOMPLETE`: "
                + (", ".join(s["repo"] for s in summary if s["exit"] == 3 and s["exit_without_undetermined"] != 3) or "none") + ".",
                f"- With the GitHub Advisory Database as a second source: {sum(s['ghsa_added'] for s in summary)} findings "
                f"added, {sum(s['ghsa_removed'] for s in summary)} removed, "
                f"{sum(s['exit'] != s['exit_ghsa'] for s in summary)} exit codes changed.",
                f"- Advisories decided by their ranges of releases, with a git range that was not evaluated: "
                f"{sum(s['summary'].get('git_ranges_set_aside', 0) for s in summary)}, in "
                f"{sum(s['summary'].get('git_ranges_set_aside', 0) > 0 for s in summary)} repositories.", ""]
        if earlier:
            runs = [r["repositories"] for r in earlier] + [
                {s["repo"]: {"exit": s["exit"], "undetermined": s["summary"]["undetermined"],
                             "vulnerabilities": s["summary"]["vulnerabilities"] or 0} for s in summary}]
            out += ["The same repositories in every run, the oldest first and this one last ("
                    + ", ".join(f"`{c[:12]}`" for c in [*(r["antguard_commit"] for r in earlier), commit]) + "):", ""]
            table(["Repository", "Exit", "Undecided", "Vulnerabilities"],
                  [[s["repo"], *(", ".join(str(r[s["repo"]][f]) if s["repo"] in r else "-" for r in runs)
                                 for f in ("exit", "undetermined", "vulnerabilities"))] for s in summary])

        def gap(g):
            detail = g.get("detail", "")
            return g["status"], (re.sub(r"^.*?: (?=no adapter)|^\S+: ", "", detail) if g["status"] == "parse_error"
                                 else detail.split(":")[0]).replace("\n", " ")

        # Which causes keep a scan from being complete, and which do it alone.
        causes_of = {}
        for s in summary:
            if s["exit"] == 3:
                kinds = {f"{k.replace('_', ' ')}: {d}" if k == "unsupported" else k.replace("_", " ")
                         for k, d in map(gap, s["gaps"])}
                causes_of[s["repo"]] = kinds | {f"`{c}`" for c in s["incomplete"]
                                                if c not in ("COVERAGE_UNSUPPORTED", "PARSE_ERROR")}
        if causes_of:
            out += ["Why scans end with exit code 3. A repository can have several causes; the last column counts those where "
                    "the scan would be complete without this one:", ""]
            count = collections.Counter(c for x in causes_of.values() for c in x)
            table(["Cause", "Repositories", "Only cause"],
                  [[c.replace("|", "\\|"), n, sum(x == {c} for x in causes_of.values())]
                   for c, n in sorted(count.items(), key=lambda x: (-x[1], x[0]))])
        gaps = collections.Counter(gap(g) for s in summary for g in s["gaps"])
        table(["Coverage gap", "Detail", "Files"], [[k, d.replace("|", "\\|"), n] for (k, d), n in gaps.most_common()])
        checked = collections.Counter()
        for s in summary:
            checked.update(s["not_checked"])
        table(["Not checked, by reason", "Entries"], checked.most_common())
        found = collections.Counter()
        for s in summary:
            found.update(s["rules"])
        table(["Findings of rules (not compared with a reference)", "Findings", "Repositories"],
              [[r, n, sum(r in s["rules"] for s in summary)] for r, n in sorted(found.items())])

        out += ["### Public repositories: vulnerabilities compared", "",
                "One unit is a package version in a repository and a vulnerability, with all its identifiers. "
                "The classes are described under [method](#classes).", ""]
        ecosystems = [e for e in COMPARED if any(u["ecosystem"] == e for u in units)]
        count = collections.Counter((u["ecosystem"], u["class"]) for u in units)
        rows = [[e, *(count[e, c] for c in CLASSES)] for e in ecosystems]
        table(["Ecosystem", *(c.replace("_", " ").capitalize() for c in CLASSES)], rows + [total(rows)])
        rates = []
        for e in [*ecosystems, None]:
            mine = [u for u in units if e in (None, u["ecosystem"])]
            reported = [u for u in mine if u["antguard"] == "affected"]
            wrong = sum(u["class"] == "false_positive" for u in reported)
            silent, disclosed = (sum(u["class"] == c for u in mine) for c in ("missed_silent", "missed_disclosed"))
            right = sum(u["class"] not in ("false_positive", "unclassified") for u in reported)
            rates.append([e or "**All**", share(right, len(reported)), wrong, share(right, right + silent + disclosed),
                          disclosed, silent, sum(u["antguard"] == "undetermined" for u in mine)])
        table(["Ecosystem", "Reported and not refuted", "Refuted", "Found, of all known here", "Missed, scan said so",
               "Missed silently", "Undecided"], rates)
        contradicted = [u for u in units if u["antguard"] == "affected" and u.get("records_against")]
        several = sum(sum(i.startswith("CVE-") for i in u["ids"]) > 1 for u in units if u["class"] == "agreed")
        out += [f"- {cmp['agreed_unique']} different package versions and vulnerabilities are behind the agreed units.",
                f"- {len(contradicted)} reported units rest on records that contradict each other: another record of the same "
                "vulnerability names the package, but not this version.",
                f"- {sum(bool(u.get('notice')) for u in units if u['antguard'] == 'affected')} reported units are notices about "
                "unmaintained or unsound packages (`informational` records of RustSec without a CVE).",
                f"- {several} agreed units join more than one CVE, because the records name each other as aliases. If a tool "
                "missed one of them, this comparison would not show it.",
                f"- Published after the snapshot and therefore known only to api.osv.dev: {sum(u.get('newer', False) for u in units)}.", ""]
        out += ["Every difference, by cause:", ""]

        def causes(kind, entries):
            rows = []
            for r in rules[kind]:
                hit = [u for u in entries if u["verdict"] == r["id"]]
                if hit:
                    repos = collections.Counter(u["repo"] for u in hit)
                    rows.append([f"`{r['id']}`", r["class"].replace("_", " "), len(hit),
                                 ", ".join(f"{n} ({c})" for n, c in repos.most_common()), r["reason"]])
            unknown = sum(u["class"] == "unclassified" for u in entries)
            if unknown:
                rows.append(["**unclassified**", "**not examined yet**", unknown, "", f"See docs/benchmarks/{self.published.name}."])
            table(["Cause", "Class", "Units", "Repositories", "Explanation"], rows)

        causes("vulnerabilities", units)
        if cmp["stale_verdicts"]:
            out += ["Causes in `verdicts.json` that no longer occur: " + ", ".join(f"`{i}`" for i in cmp["stale_verdicts"]) + ".", ""]

        out += ["### Public repositories: packages and files compared", ""]
        rows = []
        for e in ecosystems:
            f = [x for x in cmp["files"] if x["ecosystem"] == e]
            both = [x for x in f if x["antguard"] and x["reference"]]
            rows.append([e, len(both), sum(x["both"] for x in both), sum(x["antguard"] - x["both"] for x in both),
                         sum(x["reference"] - x["both"] for x in both), sum(not x["reference"] for x in f),
                         sum(not x["antguard"] for x in f)])
        table(["Ecosystem", "Files with packages in both", "Packages in both", "Only antguard", "Only osv-scanner",
               "Files only antguard", "Files only osv-scanner"], rows + [total(rows)])
        causes("inventory", cmp["versions"])
        table(["Files with packages only for osv-scanner", "Packages", "antguard"],
              [[f"`{f['repo']}` {f['path']}", f["reference"], f["status"]] for f in cmp["files"] if not f["antguard"]])
        kinds = collections.defaultdict(list)
        for s in cmp["silent"]:
            base = s["path"].split("/")[-1]
            base = "requirements/*." + base.split(".")[-1] if re.search(r"(^|/)requirements/[^/]+$", s["path"]) else base
            kinds[base].append(s["repo"])
        out += ["Files that declare or lock dependencies and that the antguard report does not mention at all:", ""]
        table(["File", "Count", "Repositories"], [[f"`{k}`", len(v), ", ".join(sorted(set(v)))]
                                                 for k, v in sorted(kinds.items(), key=lambda x: (-len(x[1]), x[0]))])

        out += ["### GitHub Actions and container images", ""]
        for kind, text in (("actions", "Used actions (repository and ref)"), ("images", "Image references")):
            rows = cmp[kind]
            out.append(f"- {text}: antguard {sum(r['antguard'] for r in rows)}, text search "
                       f"{sum(r['text_search'] for r in rows)}, in both {sum(r['both'] for r in rows)}.")
            for side in ("only_antguard", "only_text_search"):
                only = [f"{r['repo']}: {n}@{v}" for r in rows for n, v in r[side]]
                if only:
                    out.append(f"  - {side.replace('_', ' ').capitalize()}: " + ", ".join(f"`{x}`" for x in only) + ".")
        refs = collections.Counter()
        for r in cmp["actions"]:
            refs.update(r["ref_kinds"])
        locked = [r for r in cmp["actions"] if r["actions_lock"]]
        plain = [r for r in cmp["actions"] if not r["actions_lock"]]
        out += [f"- AG-CI-001 (action not pinned to a commit), per file and action: antguard {sum(r['unpinned'] for r in plain)}, "
                f"text search {sum(r['unpinned_text_search'] for r in plain)}, in both {sum(r['unpinned_both'] for r in plain)}. "
                "Left out because an actions.lock pins their actions: "
                + (", ".join(f"{r['repo']} (antguard {r['unpinned']}, text search {r['unpinned_text_search']})" for r in locked)
                   or "none") + ".",
                "- Refs of actions: " + ", ".join(f"{k or 'none'} {n}" for k, n in refs.most_common()) + ".",
                f"- Actions used by a full version: {sum(r['full_versions'] for r in cmp['actions'])}. Of them affected by an advisory: antguard {sum(len(r['affected_antguard']) for r in cmp['actions'])}, "
                f"second implementation {sum(len(r['affected_expected']) for r in cmp['actions'])}.",
                f"- Image lines with a variable, left out of the text search: {sum(r['with_variable'] for r in cmp['images'])}.", ""]

        if checks:
            out += ["### Sample of agreed findings checked by hand", "",
                    f"{checks['size']} drawn from {checks['population']} on {checks['drawn']} with seed {checks['seed']}. "
                    + ", ".join(f"{n} {k}" for k, n in collections.Counter(c["result"] for c in checks["checks"]).most_common())
                    + ".", ""]
            reported = {(u["name"], u["version"], i) for u in units if u["antguard"] == "affected" for i in u["ids"]}
            table(["Package", "Vulnerability", "Result", "Evidence", "Still reported"],
                  [[f"{c['name']} {c['version']}", c["id"], c["result"], c["evidence"],
                    "yes" if (c["name"], c["version"], c["id"]) in reported else "**no**"] for c in checks["checks"]])

        text = "\n".join(out).rstrip() + "\n"
        doc = self.doc.read_text(encoding="utf-8")
        head, rest = doc.split(BEGIN, 1)
        self.doc.write_text(head + BEGIN + "\n\n" + text + "\n" + END + rest.split(END, 1)[1], encoding="utf-8")

        def line(u):
            return f"{u['repo']}: {u['name']} {u['version']} {' '.join(u['ids'])} [{', '.join(u['paths'])}]"
        grouped = collections.defaultdict(list)
        for u in units:
            if u["class"] != "agreed":
                grouped[u["verdict"]].append(line(u))
        save(self.published, {
            "generated_by": "scripts/benchmark/benchmark.py", "antguard_commit": commit, "data": data, "api_asked_at": api_time,
            **({"corpus": {k: v for k, v in corpus.items() if k != "differences"}} if corpus else {}),
            "vulnerability_differences": grouped,
            "contradicting_records": sorted({f"{u['name']} {u['version']} {' '.join(u['ids'])}: not in "
                                             + " ".join(u["records_against"]) for u in contradicted}),
            "inventory_differences": {
                k: sorted(f"{v['repo']}: {v['name']} {v['version']} only {v['only']} [{v['path']}]" for v in cmp["versions"]
                          if v["verdict"] == k) for k in sorted({v["verdict"] for v in cmp["versions"]})},
            "coverage_gaps": {s["repo"]: s["gaps"] for s in summary if s["gaps"]},
            "files_not_mentioned": [f"{s['repo']}: {s['path']}" for s in cmp["silent"]],
            "scans": {s["repo"]: {k: s[k] for k in ("exit", "reasons", "summary")} for s in summary},
            **({"earlier_runs": earlier} if earlier else {})})
        if any(u["class"] == "unclassified" for u in [*units, *cmp["versions"]]) or cmp["stale_verdicts"]:
            log("differences changed: review", self.inputs / "verdicts.json", "and the analysis in", self.doc.name)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--workdir", required=True)
    p.add_argument("--set", choices=SETS, default="phase1", help="the repositories to measure")
    p.add_argument("--antguard", help="use this binary instead of building one")
    p.add_argument("--steps", help="comma separated: " + ", ".join(STEPS))
    args = p.parse_args()
    b = Benchmark(args)
    steps = args.steps.split(",") if args.steps else b.steps
    if set(steps) - set(b.steps):
        p.error("unknown step, or a step that this set does not have")
    for step in b.steps:
        if step in steps:
            log("step", step)
            getattr(b, step)()


if __name__ == "__main__":
    main()
