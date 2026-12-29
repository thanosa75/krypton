# Remaining work: push gate and CI, 2026-12-29

The push gate and CI are in place. The first module, `sync/`, holds the identity and key code of `peer` and the network node of each group (KR-143). The vector generator in `doc/vectors` is checked too. No app code exists yet. Close an item by removing it here in the change that completes it.

## For the owner

| No. | Item | Needed before |
|---|---|---|
| 3 | Decide whether the trials of phase 0 must pass the full gate. As it stands, each `trials/<name>/go.mod` must be in `GO_DIRS` and needs 80% coverage. KR-001 also needs a Wails build, which the Linux job may not support (NOT VERIFIED), and KR-008 says its trial never runs in CI | KR-001 |
| 4 | Decide whether the check `desktop` (macOS and Windows, in `.github/workflows/ci.yml`) becomes a required check in the branch protection of `main` and `develop`. It is not one today, so a pull request can be merged without it. The change is a GitHub setting, and AGENTS.md section 3 names the required checks | KR-066 |

## With the first code

| No. | Item | Story |
|---|---|---|
| 6 | Run vet, lint and tests on macOS and Windows. The job `desktop` in `ci.yml` runs the integration tests of the node on both systems; it is set up and has not run. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 14 | Reword KR-038 criterion 2 or change the specification. The criterion says a removed device is sent the signed removal first. [PEER_SPEC.md](PEER_SPEC.md) (P-27, P-32) sends the first `PROOF` before it, as KR-030 criterion 4 requires | KR-038 |
| 16 | After all remaining devices have confirmed a new key, a removed device can no longer get the notice, so its app does not learn that it should delete its data. KR-038 criterion 2 needs this limit in its text, or the group must keep a notice address longer than Q-24 allows. [PEER_SPEC.md](PEER_SPEC.md) P-40 names the limit | KR-038 |
| 17 | Check the list of requests to the control server, the discovery key and the use of several regions against the pinned `tsnet` version. [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md) was written without reading that source | KR-143 |
| 18 | Change the criteria of KR-071 (4), KR-072 (1) and KR-073 (1), which name only the transport key and the session part as available while locked. The network key and receiving key 1 belong there too (VD-49). The interface `Store` is declared in `peer` and implemented by the core. Also run the tests of the store in memory of KR-027 against each implementation | KR-071, KR-072, KR-073 |
| 19 | Check the 50 s keep-alive that `tsnet` sends to the control server, which the tests did not reach, and logout at close. Both are open in the notes of `sync/peer/engine.go` (B-03) | none |
| 20 | Check whether a connection between two nodes goes direct or through a relay. `TestNodesConnectThroughRelay` does not record the path (B-04) | none |
| 21 | Check that `tsnet` opens no IPv4 address. The tests show only the IPv6 address of N-03 (B-05) | none |
| 22 | Test more than one region and relay: the order of the regions and the home region of another device are not tested (B-06) | none |
| 23 | Confirm on macOS and Windows that DERP, WireGuard and UDP connections do not reach the network through the destination hook. The `tsnet` doc comment says they do not use it, and no UDP hook was found (B-07, not confirmed) | none |
| 24 | Check port mapping (UPnP, NAT-PMP, PCP) and proxy environment variables for `tsnet`. No setting turns port mapping off in `peer` | none |
| 25 | Check name lookups of `tsnet` for the other addresses. The control address is a literal IP, so the control connection makes no name lookup | none |

## Dark factory

| No. | Item | Needed before |
|---|---|---|
| 10 | Correct what the first real run, phase 2, shows | Later phases |
| 11 | Decide whether CI runs `.claude/skills/dark-factory/test_factory.py`. It is run by hand today | Changes to the factory by others |

## Not tested

- The nightly job has not run yet.
- The web step has not run, because no npm project exists.
- The integration tests of `sync/peer` ran on Linux (amd64) only, on the author's machine. The job `integration` and the job `desktop` have not run in CI yet.
- The hooks were tested on Linux only.
- The dark factory has not sent a nudge through a real tmux, has not yet merged on GitHub, and has run on Linux only.
