#!/bin/sh
# The gate for the commit checked out in the current tree. $1 = the remote's old
# sha (all zeros for a new branch). Run through pre-push or `make prepush`.
set -eu
cd "$(git rev-parse --show-toplevel)"
. dev/gate.env
remote_sha=${1:-0000000000000000000000000000000000000000}
fail() { echo "gate: $1" >&2; exit 1; }

git fetch -q origin 2>/dev/null || echo "gate: fetch failed; using local refs" >&2

# What does this push change? Unknown means run everything.
base=$(git merge-base HEAD "origin/$BASE_BRANCH" 2>/dev/null || true)
if [ -z "$base" ] || [ "$base" = "$(git rev-parse HEAD)" ]; then
    case $remote_sha in
    *[!0]*) base=$(git merge-base HEAD "$remote_sha" 2>/dev/null || true) ;;
    *) base="" ;;
    esac
fi
changed=""
[ -z "$base" ] || changed=$(git diff --name-only "$base" HEAD)
# Only prose and diagrams count as documentation: doc/ may also hold code or test vectors.
if [ -n "$changed" ] && ! printf '%s\n' "$changed" | grep -qvE '(\.md$|^doc/.*\.(mmd|png|svg)$)'; then
    echo "gate: documentation only; code gates skipped"
    exit 0
fi

for tool in go make python3; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing tool: $tool"
done
[ -z "$WEB_DIRS" ] || command -v npm >/dev/null 2>&1 || fail "missing tool: npm"

step() {
    echo "gate: $1"
    shift
    "$@" || fail "failed: $*"
}
step "projects listed in dev/gate.env" sh dev/projects.sh
step "go version pins" sh dev/go-version.sh check
step "go.mod tidy" make -s tidy-check
step "format" make -s fmt-check
step "vet" make -s vet
step "lint" make -s lint
step "known vulnerabilities" make -s vuln
step "library dependencies and builds without C" make -s lib-check
step "tests, race detector, coverage" make -s cover-check RACE=-race
if [ -n "$WEB_DIRS" ]; then
    step "web typecheck, lint, tests" make -s web-check
    step "web dependency audit" make -s web-audit
fi
if [ -n "$INTEGRATION_RE" ] && { [ -z "$changed" ] || printf '%s\n' "$changed" | grep -qE "$INTEGRATION_RE"; }; then
    step "integration tests" make -s test-integration
fi
if [ -n "$base" ]; then
    for dir in $GO_DIRS; do
        step "stress changed tests in $dir" python3 dev/test_changed.py --base "$base" --dir "$dir" --count "$STRESS_COUNT"
    done
fi
echo "gate: passed"
