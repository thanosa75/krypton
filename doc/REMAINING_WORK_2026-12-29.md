# Remaining work: push gate and CI, 2026-12-29

The push gate and CI are in place. The first module, `sync/`, holds `peer`, with its code for keys, joining, groups, the member list, the relay list and the network node of each group (KR-143). The vector generator in `doc/vectors` is checked too. No app code exists yet. Close an item by removing it here in the change that completes it.

## For the owner

| No. | Item | Needed before |
|---|---|---|
| 3 | Decide whether the trials of phase 0 must pass the full gate. As it stands, each `trials/<name>/go.mod` must be in `GO_DIRS` and needs 80% coverage. KR-001 also needs a Wails build, which the Linux job may not support (NOT VERIFIED), and KR-008 says its trial never runs in CI | KR-001 |
| 4 | Decide whether the check `desktop` (macOS and Windows, in `.github/workflows/ci.yml`) becomes a required check in the branch protection of `main` and `develop`. It is not one today, so a pull request can be merged without it. The change is a GitHub setting, and AGENTS.md section 3 names the required checks | KR-066 |

## With the first code

| No. | Item | Story |
|---|---|---|
| 6 | Run vet, lint and tests on macOS and Windows. The job `desktop` in `ci.yml` is set up to run the integration tests of `peer` on both systems; it has not run, so no result exists. The rest is open: vet and lint on both systems, and the gate on them. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 14 | Reword KR-038 criterion 2 or change the specification. The criterion says a removed device is sent the signed removal first. [PEER_SPEC.md](PEER_SPEC.md) (P-27, P-32) sends the first `PROOF` before it, as KR-030 criterion 4 requires | KR-038 |
| 16 | After all remaining devices have confirmed a new key, a removed device can no longer get the notice, so its app does not learn that it should delete its data. KR-038 criterion 2 needs this limit in its text, or the group must keep a notice address longer than Q-24 allows. [PEER_SPEC.md](PEER_SPEC.md) P-40 names the limit | KR-038 |
| 18 | Change the criteria of KR-071 (4), KR-072 (1) and KR-073 (1), which name only the transport key and the session part as available while locked. The network key and receiving key 1 belong there too (VD-49). The interface `Store` is declared in `peer` and implemented by the core. Also run the tests of the store in memory of KR-027 against each implementation. The store implementations must also provide `Delete` (S-8) and `Replace` (S-9, VD-53), keep the group key, the group signing seed and the recovery secret readable only while open, and report an absent item as not found also while locked (VD-51) | KR-071, KR-072, KR-073 |
| 20 | `LoadGroup` now reads any base under the create link and the stored changes. What remains is loading on joined devices (KR-035) and after a handover or recovery (KR-040, KR-042) | KR-035, KR-040, KR-042 |
| 22 | Pass the one function of N-42 as the dial function of the relay list (`RelayListsConfig.Dial` in `sync/peer`). Until then the refresh uses an ordinary connection. KR-143 built the function, `netPolicy.dial`, which is not exported, and did not connect it to the relay list | none |
| 23 | Download the built-in copy of the relay list again (`sync/peer/relaylist_default.json`) and change its date in `relaylist.go`, so that the release does not start with an old list | First release, phase 5 |
| 24 | Check the 50 s keep-alive that `tsnet` sends to the control server, which the tests did not reach, and logout at close. Both are open in the notes of `sync/peer/engine.go` (B-03) | none |
| 25 | Check whether a connection between two nodes goes direct or through a relay. `TestNodesConnectThroughRelay` does not record the path (B-04) | none |
| 26 | Check that `tsnet` opens no IPv4 address. The tests show only the IPv6 address of N-03 (B-05) | none |
| 27 | Test more than one region and relay: the order of the regions and the home region of another device are not tested (B-06) | none |
| 28 | Confirm on macOS and Windows that DERP, WireGuard and UDP connections do not reach the network through the destination hook. The `tsnet` doc comment says they do not use it, and no UDP hook was found (B-07, not confirmed) | none |
| 29 | Check port mapping (UPnP, NAT-PMP, PCP) and proxy environment variables for `tsnet`. No setting turns port mapping off in `peer` | none |
| 30 | Check name lookups of `tsnet` for the other addresses. The control address is a literal IP, so the control connection makes no name lookup | none |
| 31 | Pass the relay list and the member list to the network node, or merge the types. The node takes `[]NetRelayRegion` and `[]NetDevice`, while the relay list gives `RelayList.Regions` (`[]RelayRegion`) and the member list gives `[]Device`. No code converts one into the other. `NetRelay` has no field for `STUNOnly`. `Device` has no discovery key and no access, and can name several relay regions where `NetDevice` takes one | none |
| 32 | Closing a `*Conn` of a device with `AccessRecovery` removes the device from the node at once, so bytes written just before `Close` may be lost. The side that answers a recovery session must wait for the peer to close first, or the node needs a grace period. This is not decided (`sync/peer/node.go`, comment on `Close`) | KR-028 |

## Dark factory

| No. | Item | Needed before |
|---|---|---|
| 10 | Correct what the first real run, phase 2, shows | Later phases |
| 11 | Decide whether CI runs `.claude/skills/dark-factory/test_factory.py`. It is run by hand today | Changes to the factory by others |

## Not tested

- The nightly job has not run yet.
- The web step has not run, because no npm project exists.
- The integration tests of `sync/peer` ran on Linux (amd64) only, on the author's machine. The job `integration` has run on GitHub and failed once. No passing run of it in CI, and no run of the job `desktop`, is recorded.
- The hooks were tested on Linux only.
- The dark factory has not sent a nudge through a real tmux, has not yet merged on GitHub, and has run on Linux only.
