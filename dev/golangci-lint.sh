#!/bin/sh
# golangci-lint at the pinned version, built with the Go of the go.mod in the
# current directory, cached outside the repo.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
. "$root/dev/gate.env"
gover=$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' go.mod)
dir=${XDG_CACHE_HOME:-$HOME/.cache}/go-tools/golangci-lint-$GOLANGCI_LINT_VERSION-go$gover
if [ ! -x "$dir/golangci-lint" ]; then
    mkdir -p "$dir"
    GOTOOLCHAIN=go$gover GOBIN=$dir GOFLAGS= go install "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v$GOLANGCI_LINT_VERSION" >&2
fi
exec "$dir/golangci-lint" "$@"
