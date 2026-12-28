# Remaining work: push gate and CI, 2026-12-29

The push gate and CI are in place, but they have no code to check yet, and GitHub does not yet require CI before a merge. Close an item by removing it here in the change that completes it.

## For the owner

| No. | Item | Needed before |
|---|---|---|
| 1 | Require the checks `lint`, `test`, `web` and `integration` on `main` and `develop` (GitHub, Settings, Branches). Pull requests are already required and administrators are included, but a red pull request can still be merged. GitHub offers the check names after CI has run once | First Go code |
| 2 | Bring `ci.yml` to `main`. GitHub starts the nightly job only from the default branch | First Go code |
| 3 | Decide whether the trials of phase 0 must pass the full gate. As it stands, each `trials/<name>/go.mod` must be in `GO_DIRS` and needs 80% coverage. KR-001 also needs a Wails build, which the Linux job may not support (NOT VERIFIED), and KR-008 says its trial never runs in CI | KR-001 |

## With the first code

| No. | Item | Story |
|---|---|---|
| 5 | Add to `make ci`: the check that `go.mod` is tidy, the forbidden dependencies, and the builds for macOS and Windows with `CGO_ENABLED=0` | KR-026 |
| 6 | Run vet, lint and tests on macOS and Windows. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 9 | Fill `INTEGRATION_RE` with the first integration test | First such test |

## Not tested

- The workflow has not run on GitHub. `actionlint` reports no error.
- The web and integration steps have not run against a real project, because none exists.
- The hooks were tested on Linux only.
