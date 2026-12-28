#!/usr/bin/env python3
"""Stress what a change touches, to catch races and timing assumptions before CI.

Changed packages run once with -shuffle=on; added or edited tests run --count
times. Both under -race with -cpu=1,4. Packages that do not build on this
system, and testdata, are left out, as they are by `go test ./...`.
"""
import argparse
import os
import re
import subprocess
import sys

TEST = re.compile(r"^func (Test\w+)\(\w+ \*testing\.T\)")
HUNK = re.compile(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def buildable(mod):
    """Directories that `./...` matches in the module."""
    out = subprocess.run(["go", "list", "-f", "{{.Dir}}", "./..."], cwd=mod,
                         stdout=subprocess.PIPE, text=True, check=True).stdout
    return {os.path.realpath(d) for d in out.splitlines()}


def touched_tests(base, path):
    lines = set()
    for line in git("diff", "-U0", base, "--", path).splitlines():
        m = HUNK.match(line)
        if m:
            start = int(m.group(1))
            lines.update(range(start, start + int(m.group(2) or 1)))
    names, name, start = set(), None, 0
    with open(path, encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            m = TEST.match(line)
            if m:
                name, start = m.group(1), no
            if name and (line.startswith("}") or (m and line.rstrip().endswith("}"))):
                if lines.intersection(range(start, no + 1)):
                    names.add(name)
                name = None
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--dir", default=".")
    ap.add_argument("--count", type=int, default=30)
    a = ap.parse_args()

    os.chdir(git("rev-parse", "--show-toplevel").strip())
    mod = os.path.normpath(a.dir)
    files = [f for f in git("diff", "--name-only", a.base).splitlines()
             if f.endswith(".go") and os.path.exists(f)
             and (mod == "." or f.startswith(mod + os.sep))]
    known = buildable(mod) if files else set()
    pkgs, tests = set(), {}
    for f in files:
        if os.path.realpath(os.path.dirname(f) or ".") not in known:
            continue
        pkg = "./" + os.path.relpath(os.path.dirname(f) or ".", mod)
        pkgs.add(pkg)
        if f.endswith("_test.go"):
            names = touched_tests(a.base, f)
            if names:
                tests.setdefault(pkg, set()).update(names)
    if not pkgs:
        return 0

    env = {**os.environ, "CGO_ENABLED": "1"}
    base_cmd = ["go", "test", "-race", "-cpu=1,4"]
    runs = [base_cmd + ["-shuffle=on", "-count=1", *sorted(pkgs)]]
    runs += [base_cmd + [f"-count={a.count}", "-run", "^(" + "|".join(sorted(n)) + ")$", p]
             for p, n in sorted(tests.items())]
    failed = False
    for cmd in runs:
        print("+ " + " ".join(cmd), flush=True)
        failed |= subprocess.run(cmd, cwd=mod, env=env).returncode != 0
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
