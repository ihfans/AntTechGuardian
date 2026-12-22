# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extract the parametrized test vectors of pypa/packaging into JSON.

Usage (offline, not part of the Go build or tests):

    python3 extract_pypa_vectors.py UPSTREAM_TESTS_DIR > pypa_vectors.json

UPSTREAM_TESTS_DIR is the "tests" directory of a pypa/packaging checkout
(see README.md for the release used). The upstream test modules are
executed with a minimal stand-in for pytest that records the arguments of
every @pytest.mark.parametrize decorator; the "packaging" library itself is
needed only because the modules import it. Expected values come from the
upstream tests, not from running packaging.
"""

import json
import operator
import os
import sys
import types

# Parameter sets that are pure combinations of a module-level list. They are
# rebuilt from that list by the Go tests instead of being stored expanded.
SKIP = {
    "test_version:TestVersion.test_comparison_true",
    "test_version:TestVersion.test_comparison_false",
}

recorded = {}


def make_stub_pytest():
    pytest = types.ModuleType("pytest")

    class Mark:
        @staticmethod
        def parametrize(names, values):
            values = list(values)

            def deco(fn):
                recorded.setdefault(fn.__qualname__, []).append((names, values))
                return fn

            return deco

    pytest.mark = Mark()
    pytest.raises = lambda *a, **k: None
    return pytest


def to_json(obj):
    if isinstance(obj, (list, tuple)):
        return [to_json(o) for o in obj]
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if callable(obj) and getattr(obj, "__module__", None) in ("_operator", "operator"):
        return obj.__name__
    # packaging Version objects and similar: their string form.
    return str(obj)


def load(path, name, extra_globals=None):
    with open(path, encoding="utf-8") as f:
        src = f.read()
    src = src.replace("from .test_version import", "from test_version import")
    mod = types.ModuleType(name)
    if extra_globals:
        mod.__dict__.update(extra_globals)
    sys.modules[name] = mod
    exec(compile(src, path, "exec"), mod.__dict__)
    return mod


def main():
    tests_dir = sys.argv[1]
    sys.modules["pytest"] = make_stub_pytest()
    sys.modules["pretend"] = types.ModuleType("pretend")
    out = {"modules": {}}
    for name in ("test_version", "test_specifiers"):
        recorded.clear()
        mod = load(os.path.join(tests_dir, name + ".py"), name)
        consts = {
            k: to_json(v)
            for k, v in vars(mod).items()
            if k.isupper() and isinstance(v, list)
        }
        tests = {}
        for qual, sets in sorted(recorded.items()):
            if name + ":" + qual in SKIP:
                continue
            tests[qual] = [
                {
                    "names": list(n) if isinstance(n, (list, tuple)) else [n],
                    "values": to_json(vals),
                }
                for n, vals in sets
            ]
        out["modules"][name] = {"constants": consts, "tests": tests}
    json.dump(out, sys.stdout, indent=1, ensure_ascii=False, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
