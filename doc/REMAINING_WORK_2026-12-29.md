# Remaining work: push gate and CI, 2026-12-29

The push gate and CI are in place. The Go module `sync/` and the vector generator in `doc/vectors` are checked now. The package `sync/peer` has its code; the app and the package `replica` do not exist yet. Close an item by removing it here in the change that completes it.

## For the owner

| No. | Item | Needed before |
|---|---|---|
| 3 | Decide whether the trials of phase 0 must pass the full gate. As it stands, each `trials/<name>/go.mod` must be in `GO_DIRS` and needs 80% coverage. KR-001 also needs a Wails build, which the Linux job may not support (NOT VERIFIED), and KR-008 says its trial never runs in CI | KR-001 |
| 19 | Add the check `desktop (windows-2025)`, and `desktop (macos-15)` once it is back (item 6), to the branch protection of `develop` and `main`. Until then a failure there does not block a merge | KR-066 |

## With the first code

| No. | Item | Story |
|---|---|---|
| 6 | The tests of `sync` run on Windows in the CI job `desktop`. They have not run on macOS: GitHub twice had no free `macos-15` machine within 15 minutes, so the owner had it left out for now. Add it to the job again; KR-028 asks for it. Vet, lint, the race detector, windows-11-arm and the app are still open. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 9 | Fill `INTEGRATION_RE` with the first integration test | First such test |
| 14 | Reword KR-038 criterion 2 or change the specification. The criterion says a removed device is sent the signed removal first. [PEER_SPEC.md](PEER_SPEC.md) (P-27, P-32) sends the first `PROOF` before it, as KR-030 criterion 4 requires | KR-038 |
| 16 | After all remaining devices have confirmed a new key, a removed device can no longer get the notice, so its app does not learn that it should delete its data. KR-038 criterion 2 needs this limit in its text, or the group must keep a notice address longer than Q-24 allows. [PEER_SPEC.md](PEER_SPEC.md) P-40 names the limit | KR-038 |
| 17 | Check the list of requests to the control server, the discovery key and the use of several regions against the pinned `tsnet` version. [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md) was written without reading that source | KR-143 |
| 18 | Change the criteria of KR-071 (4), KR-072 (1) and KR-073 (1), which name only the transport key and the session part as available while locked. The network key and receiving key 1 belong there too (VD-49). The interface `Store` is declared in `peer` and implemented by the core. Also run the tests of the store in memory of KR-027 against each implementation | KR-071, KR-072, KR-073 |
| 20 | Run the session tests over a real `tsnet` connection. [PEER_SPEC.md](PEER_SPEC.md) and VD-51 name this as not verified | KR-143 or KR-043, whichever comes first with both parts |

## Dark factory

| No. | Item | Needed before |
|---|---|---|
| 10 | Correct what the first real run, phase 2, shows | Later phases |
| 11 | Decide whether CI runs `.claude/skills/dark-factory/test_factory.py`. It is run by hand today | Changes to the factory by others |

## Not tested

- The nightly job has not run yet.
- The web and integration steps have not run against a real project, because none exists.
- The hooks were tested on Linux only.
- The dark factory has not sent a nudge through a real tmux, has not yet merged on GitHub, and has run on Linux only.
