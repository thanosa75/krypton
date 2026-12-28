# Remaining work: push gate and CI, 2026-12-29

The push gate and CI are in place, but they have no code to check yet. Close an item by removing it here in the change that completes it.

## For the owner

| No. | Item | Needed before |
|---|---|---|
| 3 | Decide whether the trials of phase 0 must pass the full gate. As it stands, each `trials/<name>/go.mod` must be in `GO_DIRS` and needs 80% coverage. KR-001 also needs a Wails build, which the Linux job may not support (NOT VERIFIED), and KR-008 says its trial never runs in CI | KR-001 |

## With the first code

| No. | Item | Story |
|---|---|---|
| 5 | Add to `make ci`: the check that `go.mod` is tidy, the forbidden dependencies, and the builds for macOS and Windows with `CGO_ENABLED=0` | KR-026 |
| 6 | Run vet, lint and tests on macOS and Windows. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 9 | Fill `INTEGRATION_RE` with the first integration test | First such test |

## Dark factory

| No. | Item | Needed before |
|---|---|---|
| 10 | Run one real story, for example KR-026, and correct what it shows | Several stories at once |
| 11 | Decide whether CI runs `.claude/skills/dark-factory/test_factory.py`. It is run by hand today | Changes to the factory by others |

## Not tested

- The nightly job has not run yet.
- The web and integration steps have not run against a real project, because none exists.
- The hooks were tested on Linux only.
- The dark factory has not sent a nudge through a real tmux, has not merged on GitHub, and has run on Linux only.
