cfg = $(shell . ./dev/gate.env && printf '%s' "$$$(1)")
GO_DIRS := $(call cfg,GO_DIRS)
LIB_DIRS := $(call cfg,LIB_DIRS)
COVER_MIN := $(call cfg,COVER_MIN)
WEB_DIRS := $(call cfg,WEB_DIRS)
GOVULNCHECK_VERSION := $(call cfg,GOVULNCHECK_VERSION)
RACE ?=
# Add code generation and web builds here as prerequisites of GEN: the gate runs
# on a clean checkout, where ignored build outputs do not exist.
GEN :=

# Runs $(1) in every Go module; stops at the first failure.
each = @for d in $(GO_DIRS); do echo "$$d: $(strip $(1))"; (cd "$$d" && $(1)) || exit 1; done

.PHONY: help build test test-race cover cover-check vet fmt fmt-check lint vuln tidy-check lib-check projects go-version web-check web-audit test-integration ci hooks prepush go-bump

help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' Makefile | awk 'BEGIN {FS = ":.*?## "} {printf "  %-16s %s\n", $$1, $$2}'
build: $(GEN) ## Static binaries
	$(call each,CGO_ENABLED=0 go build -trimpath ./...)
test: $(GEN) ## Unit tests
	$(call each,go test ./... -count=1)
test-race: $(GEN) ## Unit tests with the race detector
	$(call each,CGO_ENABLED=1 go test -race ./... -count=1)
cover: $(GEN) ## Coverage profile and total, per module
	$(call each,go test $(RACE) ./... -count=1 -covermode=atomic -coverprofile=coverage.out)
cover-check: cover ## Fail when a module is below COVER_MIN
	@for d in $(GO_DIRS); do (cd "$$d" && go tool cover -func=coverage.out) | awk -v dir="$$d" -v min=$(COVER_MIN) '/^total:/ {t=$$3+0; print dir ": coverage " t "% (min " min "%)"; found=1; if (t < min) exit 1} END {if (!found) exit 1}' || exit 1; done
vet: $(GEN) ## go vet, integration-tagged files included
	$(call each,go vet -tags=integration ./...)
fmt: ## Format
	@files=$$(git ls-files -co --exclude-standard '*.go' | grep -vxF -e "$$(git ls-files -d '*.go')"); [ -z "$$files" ] || gofmt -w $$files
fmt-check: ## Fail on unformatted files
	@files=$$(git ls-files -co --exclude-standard '*.go' | grep -vxF -e "$$(git ls-files -d '*.go')"); [ -n "$$files" ] || exit 0; out=$$(gofmt -l $$files) || exit 1; [ -z "$$out" ] || { echo "gofmt needed:"; echo "$$out"; exit 1; }
lint: $(GEN) ## Pinned golangci-lint; waits for another run on this machine
	$(call each,sh "$(CURDIR)/dev/golangci-lint.sh" run --allow-serial-runners --max-same-issues 0 --max-issues-per-linter 0)
vuln: $(GEN) ## Pinned govulncheck: fails on reachable vulnerabilities
	$(call each,go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...)
tidy-check: $(GEN) ## Fail when go.mod or go.sum is not tidy
	$(call each,go mod tidy -diff)
lib-check: $(GEN) ## Library modules: forbidden dependencies, builds without C
	python3 dev/test_lib_check.py
	@set -e; for d in $(LIB_DIRS); do sh dev/lib-check.sh "$$d"; done
projects: ## Fail on Go or npm projects missing from dev/gate.env
	sh dev/projects.sh
go-version: ## Fail when modules or golang: images disagree on the Go version
	sh dev/go-version.sh check
web-check: ## Typecheck, lint, test every npm project
	@set -e; for d in $(WEB_DIRS); do npm --prefix $$d ci --no-audit --no-fund; npm --prefix $$d run typecheck; npm --prefix $$d run lint; npm --prefix $$d test; done
web-audit: ## Fail on high or critical npm advisories
	@set -e; for d in $(WEB_DIRS); do (cd $$d && npm audit --audit-level=high); done
test-integration: $(GEN) ## Build-tagged integration tests
	$(call each,go test -tags=integration -p 1 ./... -count=1)
ci: RACE = -race
ci: projects go-version tidy-check fmt-check vet lint vuln lib-check cover-check web-check web-audit ## Every check that CI runs on a pull request
hooks: ## Install the git hooks
	git config core.hooksPath dev/githooks
prepush: ## Run the gate on HEAD without pushing
	sh dev/githooks/pre-push </dev/null
go-bump: ## make go-bump V=X.Y.Z
	sh dev/go-version.sh bump $(V)
