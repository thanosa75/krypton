#!/bin/sh
# Every tracked Go module and npm project must be listed in dev/gate.env, and every
# Go file must belong to a listed module. Otherwise the gate would pass without checking it.
set -eu
cd "$(dirname "$0")/.."
. dev/gate.env
bad=0
err() { echo "projects: $1" >&2; bad=1; }
listed() { case " $2 " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
tracked() { git ls-files -- "$1" "*/$1" | grep -vE '(^|/)(testdata|node_modules)/' || true; }

for f in $(tracked go.mod); do
    d=$(dirname "$f")
    listed "$d" "$GO_DIRS" || err "$f: add '$d' to GO_DIRS in dev/gate.env"
done
for f in $(tracked package.json); do
    d=$(dirname "$f")
    listed "$d" "$WEB_DIRS" || err "$f: add '$d' to WEB_DIRS in dev/gate.env"
done
for d in $GO_DIRS; do [ -f "$d/go.mod" ] || err "GO_DIRS names '$d', which has no go.mod"; done
for d in $WEB_DIRS; do [ -f "$d/package.json" ] || err "WEB_DIRS names '$d', which has no package.json"; done
for f in $(git ls-files '*.go' | grep -vE '(^|/)testdata/' || true); do
    found=0
    for d in $GO_DIRS; do
        case $d in .) found=1 ;; *) case $f in "$d"/*) found=1 ;; esac ;; esac
    done
    [ $found = 1 ] || err "$f is outside every module in GO_DIRS"
done
[ -n "$GO_DIRS" ] || [ $bad = 1 ] || echo "projects: no Go module in this repository yet; Go checks have nothing to do"
exit $bad
