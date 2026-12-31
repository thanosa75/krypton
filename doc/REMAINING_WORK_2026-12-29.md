# Remaining work: push gate and CI, 2026-12-29

The push gate and CI are in place. The Go module `sync/` and the vector generator in `doc/vectors` are checked now. The package `sync/peer` has its code, with the network node of each group (KR-143) and local discovery (KR-048); the app and the package `replica` do not exist yet. Close an item by removing it here in the change that completes it.

## For the owner

| No. | Item | Needed before |
|---|---|---|
| 3 | Decide whether the trials of phase 0 must pass the full gate. As it stands, each `trials/<name>/go.mod` must be in `GO_DIRS` and needs 80% coverage. KR-001 also needs a Wails build, which the Linux job may not support (NOT VERIFIED), and KR-008 says its trial never runs in CI | KR-001 |
| 19 | Add the check `desktop (windows-2025)`, and `desktop (macos-15)` once it is back (item 6), to the branch protection of `develop` and `main`. Until then a failure there does not block a merge | KR-066 |

## With the first code

| No. | Item | Story |
|---|---|---|
| 6 | The CI job `desktop` is set up to run, on Windows only, the unit tests of `sync` and the integration tests of `peer` (build tag `integration`, KR-143). No run of the integration tests on Windows or macOS is recorded. Adding macOS back to the job is open, and KR-028 asks for it. GitHub twice had no free `macos-15` machine within 15 minutes, so the owner had it left out for now. Vet, lint, the race detector, windows-11-arm and the app are still open. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 14 | Reword KR-038 criterion 2 or change the specification. The criterion says a removed device is sent the signed removal first. [PEER_SPEC.md](PEER_SPEC.md) (P-27, P-32) sends the first `PROOF` before it, as KR-030 criterion 4 requires | KR-038 |
| 16 | After all remaining devices have confirmed a new key, a removed device can no longer get the notice, so its app does not learn that it should delete its data. KR-038 criterion 2 needs this limit in its text, or the group must keep a notice address longer than Q-24 allows. [PEER_SPEC.md](PEER_SPEC.md) P-40 names the limit | KR-038 |
| 18 | Change the criteria of KR-071 (4), KR-072 (1) and KR-073 (1), which name only the transport key and the session part as available while locked. The network key and receiving key 1 belong there too (VD-49). The interface `Store` is declared in `peer` and implemented by the core. Also run the tests of the store in memory of KR-027 against each implementation. The store implementations must also provide `Delete` (S-8) and `Replace` (S-9, VD-53), keep the group key, the group signing seed and the recovery secret readable only while open, and report an absent item as not found also while locked (VD-51) | KR-071, KR-072, KR-073 |
| 20 | `LoadGroup` now reads any base under the create link and the stored changes, and loads on a joined device that is listed in the member list in force (KR-035). What remains is loading after a handover or recovery (KR-040, KR-042) | KR-040, KR-042 |
| 22 | Pass the one function of N-42 as the dial function of the relay list (`RelayListsConfig.Dial` in `sync/peer`). Until then the refresh uses an ordinary connection. KR-143 built the function, `netPolicy.dial`, which is not exported, and did not connect it to the relay list | none |
| 23 | Download the built-in copy of the relay list again (`sync/peer/relaylist_default.json`) and change its date in `relaylist.go`, so that the release does not start with an old list | First release, phase 5 |
| 24 | Run the session tests over `tsnet` on macOS and Windows. The CI job `desktop` runs the integration tests of `sync/peer` on Windows; its results are not recorded here. KR-043 runs the relay tests of `relay_session_integration_test.go` over `tsnet` nodes through a test relay, on Linux only: transfer of 1 MiB, marker text, packet faults and four refusal cases. The other session tests of `session_test.go` have not run over `tsnet`. Nothing has run on macOS, on Windows or between a Mac and a PC ([PEER_SPEC.md](PEER_SPEC.md) A-02, VD-55) | KR-043 |
| 25 | Check the 50 s keep-alive that `tsnet` sends to the control server, which the tests did not reach, and logout at close. Both are open in the notes of `sync/peer/engine.go` (B-03) | none |
| 26 | Check which path a connection between two nodes takes when the addresses are known, direct or through a relay. Not recorded yet. With the addresses left out, KR-043 shows the relay path (`TestRelaySessionMiB`). `TestNodesConnectThroughRelay` does not record the path (B-04) | none |
| 27 | Check that `tsnet` opens no IPv4 address. The tests show only the IPv6 address of N-03 (B-05) | none |
| 28 | Test more than one region and relay: the order of the regions and the home region of another device are not tested (B-06) | none |
| 29 | Confirm on macOS and Windows that DERP, WireGuard and UDP connections do not reach the network through the destination hook. The `tsnet` doc comment says they do not use it, and no UDP hook was found (B-07, not confirmed) | none |
| 30 | Check port mapping (UPnP, NAT-PMP, PCP) and proxy environment variables for `tsnet`. No setting turns port mapping off in `peer` | none |
| 31 | Check name lookups of `tsnet` for the other addresses. The control address is a literal IP, so the control connection makes no name lookup | none |
| 32 | Pass the relay list and the member list to the network node, or merge the types. The node takes `[]NetRelayRegion` and `[]NetDevice`, while the relay list gives `RelayList.Regions` (`[]RelayRegion`) and the member list gives `[]Device`. No code converts one into the other. `NetRelay` has no field for `STUNOnly`. `Device` has no discovery key and no access, and can name several relay regions where `NetDevice` takes one | none |
| 33 | Closing a `*Conn` of a device with `AccessRecovery` removes the device from the node at once, so bytes written just before `Close` may be lost. The side that answers a recovery session must wait for the peer to close first, or the node needs a grace period. This is not decided (`sync/peer/node.go`, comment on `Close`) | KR-042 |
| 34 | Build the `old-key` session: the rules of Table 7 of [PEER_SPEC.md](PEER_SPEC.md) for a lower and a higher key number, and the second `PROOF`. `sync/peer/proof.go` refuses every other key number until then (VD-56) | KR-039 |
| 35 | Accept `REMOVAL_NOTICE` after the first `PROOF` of the other side (P-35). Stages 1 and 2 and the clock stage refuse it as out of order until then | KR-038 |
| 37 | Manual check of local discovery between an Apple Silicon Mac and a Windows PC, with all relays off, as the ticket's manual checks describe: both find each other within 10 s and open a session; refused permission on the Mac; blocked multicast on the PC. Not done. In `sync/`, on one machine: `KRYPTON_LOCAL_CHECK=a go test -tags=integration -count=1 -v -timeout 10m -run TestDiscoveryTwoMachines ./peer`. On the other: `KRYPTON_LOCAL_CHECK=b go test -tags=integration -count=1 -v -run TestDiscoveryTwoMachines ./peer`. For the permission and blocked-multicast checks, use `state` in place of `b`. For the typed address, add `KRYPTON_LOCAL_ADDRESS=ip:port` to role `b`, with an address that role `a` logs | KR-048 |
| 38 | Announce and recognise an invitation: `k=j` and its tag from the joining code (N-39, Table 4). `peer` ignores invitations until the joining exchange sends and matches them | KR-047 |
| 39 | Local discovery on networks with IPv6 only. Discovery uses IPv4 multicast only (`sync/peer/mdnssocket.go`) | KR-048 or later |
| 40 | The macOS app needs `NSLocalNetworkUsageDescription`, and the service type under `NSBonjourServices`, in its `Info.plist`, or the system refuses the local network. This comes from Apple's general rules (TN3179, see [doc/README.md](README.md), sources A1 and A2). It was not tried on a Mac | KR-065 or later |
| 41 | Until KR-144, a change of addresses reaches other devices only when the caller transports the signed record and calls `Apply` | KR-144 |
| 42 | Removing a device that did not complete a join (`RemoveNotCompleted`) keeps the group key. A device that had received the package still holds the group key and its vault keys until KR-038 and KR-039 change them. Other devices refuse its sessions once they hold the new base | KR-038, KR-039 |
| 43 | The join over a relay is not built. `RequestJoin` and `ServeJoin` take a connection that the caller supplies, and the announcement of the invitation on the local network is open (item 38). A new device cannot yet join from another network | KR-047 |
| 44 | No API creates a shared vault or stores its key yet. Vault keys in a join are tested with a base that the test makes and signs | KR-099, KR-079 |
| 45 | `TestJoinOverNodes` has not run on a Mac. CI runs it on Windows in the job `desktop`. CI has no macOS machine until KR-066, so the run on a Mac is a manual check | KR-066 |
| 46 | A join between two real computers is not verified. No run between two machines is recorded. Open: manual check | open |
| 47 | Gaps of the join session (`sync/peer/joinsession.go`): a new device with a wrong code gets the error of the closed connection, not `WRONG_CODE`; `Approve` does not return `JOIN_NOT_COMPLETED` when the connection is lost after the device is stored (`NotCompleted` still lists it); `JoinGroup` sets no time limit of its own on the wait for the decision or for the package; after the approval, the inviting side sets no time limit on the wait for `JOIN_READY` or `JOIN_DONE` | KR-035 |

## Dark factory

| No. | Item | Needed before |
|---|---|---|
| 10 | Correct what the first real run, phase 2, shows | Later phases |
| 11 | Decide whether CI runs `.claude/skills/dark-factory/test_factory.py`. It is run by hand today | Changes to the factory by others |

## Not tested

- The nightly job has not run yet.
- The web step has not run, because no npm project exists.
- The integration tests of `sync/peer` ran on Linux (amd64) only, on the author's machine. The job `integration` has run on GitHub and failed once. No passing run of them in CI is recorded, in the job `integration` or in the job `desktop`.
- The hooks were tested on Linux only.
- The dark factory has not sent a nudge through a real tmux, has not yet merged on GitHub, and has run on Linux only.
