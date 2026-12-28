#!/bin/sh
# Checks one library module (LIB-07, VD-13). For each target of LIB_TARGETS it builds
# the module with CGO_ENABLED=0, then fails when the module depends on a package that
# matches LIB_FORBIDDEN_RE (directly, indirectly or from tests), or when a package other
# than peer imports tailscale.com.
#   sh dev/lib-check.sh DIR   (DIR relative to the current directory, or absolute)
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/dev/gate.env"
[ $# -eq 1 ] || { echo "usage: $0 DIR" >&2; exit 2; }
cd "$1"

peer="$(go list -m)/peer"
# One line per import: the package that imports, then the import.
tmpl='{{range .Imports}}{{$.ImportPath}} {{.}}{{"\n"}}{{end}}{{range .TestImports}}{{$.ImportPath}} {{.}}{{"\n"}}{{end}}{{range .XTestImports}}{{$.ImportPath}} {{.}}{{"\n"}}{{end}}'
bad=0
for target in $LIB_TARGETS; do
    export GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0
    printf '%s: %s/%s without C\n' "$1" "$GOOS" "$GOARCH"
    go build -trimpath ./...

    # Dependencies of the packages and their tests, for this target only.
    deps=$(go list -tags=integration -deps -test ./...)
    hits=$(printf '%s\n' "$deps" | grep -E "$LIB_FORBIDDEN_RE" || true)
    if [ -n "$hits" ]; then
        printf '%s\n' "$hits" | while IFS= read -r path; do
            echo "lib-check: $1 ($target) depends on $path" >&2
        done
        bad=1
    fi

    # Direct imports, including tests. Only peer may import tailscale.com.
    imports=$(go list -tags=integration -f "$tmpl" ./...)
    found=$(printf '%s\n' "$imports" | awk -v peer="$peer" '
        NF == 2 && $1 != peer && ($2 == "tailscale.com" || index($2, "tailscale.com/") == 1) {
            print "lib-check: " $1 " imports " $2 "; only peer may"
        }')
    if [ -n "$found" ]; then
        printf '%s\n' "$found" >&2
        bad=1
    fi
done
exit $bad
