#!/bin/sh
# One Go version: the `go` line of every go.mod in GO_DIRS. Every golang: image must carry it.
#   dev/go-version.sh [check | print | bump X.Y.Z]
set -eu
cd "$(dirname "$0")/.."
. dev/gate.env
ver() { sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' "$1/go.mod"; }
first() { for d in $GO_DIRS; do ver "$d"; break; done; }
files() { git ls-files | grep -E '(^|/)(Dockerfile[^/]*|[^/]*\.Dockerfile|\.gitlab-ci\.yml)$|^\.github/workflows/.*\.ya?ml$' || true; }
check() {
    want=$(first)
    bad=0
    for d in $GO_DIRS; do
        have=$(ver "$d")
        [ -n "$have" ] || { echo "go-version: no 'go X.Y.Z' line in $d/go.mod" >&2; exit 2; }
        [ "$have" = "$want" ] || { echo "go-version: $d/go.mod has $have, ${GO_DIRS%% *}/go.mod has $want" >&2; bad=1; }
    done
    for f in $(files); do
        for tag in $(grep -oE 'golang:[0-9][0-9A-Za-z.-]*' "$f" | sed 's/^golang://'); do
            [ "${tag%%-*}" = "$want" ] || { echo "go-version: $f has golang:$tag, go.mod has ${want:-no version}" >&2; bad=1; }
        done
    done
    return $bad
}
case ${1:-check} in
check) check ;;
print) first ;;
bump)
    echo "${2:-}" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "usage: $0 bump X.Y.Z" >&2; exit 2; }
    for d in $GO_DIRS; do (cd "$d" && go mod edit -go="$2"); done
    for f in $(files); do
        sed -E "s/golang:[0-9]+\.[0-9]+(\.[0-9]+)?/golang:$2/g" "$f" >"$f.tmp" && cat "$f.tmp" >"$f" && rm "$f.tmp"
    done
    check
    ;;
*) echo "usage: $0 [check | print | bump X.Y.Z]" >&2; exit 2 ;;
esac
