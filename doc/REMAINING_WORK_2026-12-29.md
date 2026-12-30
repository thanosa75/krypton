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
| 6 | The CI job `desktop` is set up to run, on Windows only, the unit tests of `sync` and the integration tests of `peer` (build tag `integration`, KR-143). The integration step passed on Windows in five recorded runs without the relay gate (2026-12-29 and 2026-12-30) and failed in the one recorded run with it (item 43). No run on macOS is recorded. Adding macOS back to the job is open, and KR-028 asks for it. GitHub twice had no free `macos-15` machine within 15 minutes, so the owner had it left out for now. Vet, lint, the race detector, windows-11-arm and the app are still open. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 14 | Reword KR-038 criterion 2 or change the specification. The criterion says a removed device is sent the signed removal first. [PEER_SPEC.md](PEER_SPEC.md) (P-27, P-32) sends the first `PROOF` before it, as KR-030 criterion 4 requires | KR-038 |
| 16 | After all remaining devices have confirmed a new key, a removed device can no longer get the notice, so its app does not learn that it should delete its data. KR-038 criterion 2 needs this limit in its text, or the group must keep a notice address longer than Q-24 allows. [PEER_SPEC.md](PEER_SPEC.md) P-40 names the limit | KR-038 |
| 18 | Change the criteria of KR-071 (4), KR-072 (1) and KR-073 (1), which name only the transport key and the session part as available while locked. The network key and receiving key 1 belong there too (VD-49). The interface `Store` is declared in `peer` and implemented by the core. Also run the tests of the store in memory of KR-027 against each implementation. The store implementations must also provide `Delete` (S-8) and `Replace` (S-9, VD-53), keep the group key, the group signing seed and the recovery secret readable only while open, and report an absent item as not found also while locked (VD-51) | KR-071, KR-072, KR-073 |
| 20 | `LoadGroup` now reads any base under the create link and the stored changes. What remains is loading on joined devices (KR-035) and after a handover or recovery (KR-040, KR-042) | KR-035, KR-040, KR-042 |
| 22 | Pass the one function of N-42 as the dial function of the relay list (`RelayListsConfig.Dial` in `sync/peer`). Until then the refresh uses an ordinary connection. KR-143 built the function, `netPolicy.dial`, which is not exported, and did not connect it to the relay list | none |
| 23 | Download the built-in copy of the relay list again (`sync/peer/relaylist_default.json`) and change its date in `relaylist.go`, so that the release does not start with an old list | First release, phase 5 |
| 24 | Run the session tests over `tsnet` on macOS and Windows. KR-043 runs the relay tests of `relay_session_integration_test.go` over `tsnet` nodes through a test relay, on Linux only: transfer of 1 MiB, marker text, packet faults and four refusal cases. The other session tests of `session_test.go` have not run over `tsnet`. Nothing has run on macOS, on Windows or between a Mac and a PC ([PEER_SPEC.md](PEER_SPEC.md) A-02, VD-55) | KR-043 |
| 25 | Check the 50 s keep-alive that `tsnet` sends to the control server, which the tests did not reach, and logout at close. Both are open in the notes of `sync/peer/engine.go` (B-03) | none |
| 26 | Check which path a connection between two nodes takes when the addresses are known, direct or through a relay. Not recorded yet. With the addresses left out, KR-043 shows the relay path (`TestRelaySessionMiB`). `TestNodesConnectThroughRelay` does not record the path (B-04) | none |
| 27 | Check that `tsnet` opens no IPv4 address. The tests show only the IPv6 address of N-03 (B-05) | none |
| 28 | Test more than one region and relay: the order of the regions and the home region of another device are not tested (B-06) | none |
| 29 | Confirm on macOS and Windows that the UDP connections of `tsnet` (WireGuard and STUN) reach only the destinations that N-42 allows, and that STUN probes stay within the rules of N-42. The `tsnet` doc comment says WireGuard does not use the hook, and no UDP hook was found. DERP connections pass the relay gate of KR-044, whose integration tests have passed on Linux only (item 42). WireGuard and STUN are outside the gate and the traffic limit (B-07, not confirmed) | none |
| 30 | Check port mapping (UPnP, NAT-PMP, PCP) for `tsnet`. No setting turns port mapping off in `peer`. Proxy environment variables that `derphttp` reads make relay connections bypass the relay gate and its limits (N-47, N-49): `derphttp` chooses the proxy by the relay's host name, not by the loopback address of the gate (`derp/derphttp/derphttp_client.go`, `dialNode`). Whether `tsnet` offers a supported way to exempt loopback is not checked (KR-044) | none |
| 31 | Check name lookups of `tsnet` for the other addresses. The control address is a literal IP, so the control connection makes no name lookup | none |
| 32 | Pass the relay list and the member list to the network node, or merge the types. The node takes `[]NetRelayRegion` and `[]NetDevice`, while the relay list gives `RelayList.Regions` (`[]RelayRegion`) and the member list gives `[]Device`. No code converts one into the other. `NetRelay` has no field for `STUNOnly`. `Device` has no discovery key and no access, and can name several relay regions where `NetDevice` takes one | none |
| 33 | Closing a `*Conn` of a device with `AccessRecovery` removes the device from the node at once, so bytes written just before `Close` may be lost. The side that answers a recovery session must wait for the peer to close first, or the node needs a grace period. This is not decided (`sync/peer/node.go`, comment on `Close`) | KR-042 |
| 34 | Build the `old-key` session: the rules of Table 7 of [PEER_SPEC.md](PEER_SPEC.md) for a lower and a higher key number, and the second `PROOF`. `sync/peer/proof.go` refuses every other key number until then (VD-56) | KR-039 |
| 35 | Accept `REMOVAL_NOTICE` after the first `PROOF` of the other side (P-35). Stages 1 and 2 and the clock stage refuse it as out of order until then | KR-038 |
| 36 | The contact-address connection of each group has no slot of its own in the relay gate. It must get one per region with the same limiter, so that both group connections share one traffic budget (N-47, N-49, KR-144) | KR-144 |
| 37 | Manual check of local discovery between an Apple Silicon Mac and a Windows PC, with all relays off, as the ticket's manual checks describe: both find each other within 10 s and open a session; refused permission on the Mac; blocked multicast on the PC. Not done. In `sync/`, on one machine: `KRYPTON_LOCAL_CHECK=a go test -tags=integration -count=1 -v -timeout 10m -run TestDiscoveryTwoMachines ./peer`. On the other: `KRYPTON_LOCAL_CHECK=b go test -tags=integration -count=1 -v -run TestDiscoveryTwoMachines ./peer`. For the permission and blocked-multicast checks, use `state` in place of `b`. For the typed address, add `KRYPTON_LOCAL_ADDRESS=ip:port` to role `b`, with an address that role `a` logs | KR-048 |
| 38 | Announce and recognise an invitation: `k=j` and its tag from the joining code (N-39, Table 4). `peer` ignores invitations until the joining exchange sends and matches them | KR-047 |
| 39 | Local discovery on networks with IPv6 only. Discovery uses IPv4 multicast only (`sync/peer/mdnssocket.go`) | KR-048 or later |
| 40 | The macOS app needs `NSLocalNetworkUsageDescription`, and the service type under `NSBonjourServices`, in its `Info.plist`, or the system refuses the local network. This comes from Apple's general rules (TN3179, see [doc/README.md](README.md), sources A1 and A2). It was not tried on a Mac | KR-065 or later |
| 41 | Until KR-144, a change of addresses reaches other devices only when the caller transports the signed record and calls `Apply` | KR-144 |
| 42 | The integration tests with the relay gate have passed on Linux only. One run of the CI job `desktop` on Windows with the gate is recorded (run 52719457132, commit 0497b9c): the unit tests passed and the integration step failed (item 43). The job is not a required check (items 6 and 19), and macOS is not in it. The traced destination test `TestOrdinaryNetworkDestinations` is Linux amd64 only (N-42). No run on macOS is recorded | KR-066 |
| 43 | Bug, not corrected: a rebind of the node cuts its connection to the relay gate, and N-46 counts that as a refusal. When `tsnet` v1.106.8 binds its UDP sockets again, it closes DERP connections whose local address is not on the interface of the default route, and connections to the gate are on 127.0.0.1. `tsnet` also rebinds when its last network check could not send IPv4 UDP. On such a network the waits grow up to 5 min, and the relay cannot be used during them. A temporary test on Linux with a relay without STUN failed through the gate and passed with the gate bypassed. It is not in the repository, because it fails today. **Windows:** the integration step of the job `desktop` hung in run 52719457132 (2026-12-30). It failed after 608 s, just over the 10-minute default limit of `go test`; the five runs without the gate passed in 127 to 199 s. The cause is not confirmed: the rebind is an assumption, and the job log has not been read. Open: (a) the owner decides whether such a connection counts (VD-61); (b) correct the gate and add the test with a relay without STUN; (c) find in the log the name of the test and the lines `last netcheck reported send error. Rebinding.` and `rebind-default-route-change`, and get a passing run on Windows | KR-044 |

## Dark factory

| No. | Item | Needed before |
|---|---|---|
| 10 | Correct what the first real run, phase 2, shows | Later phases |
| 11 | Decide whether CI runs `.claude/skills/dark-factory/test_factory.py`. It is run by hand today | Changes to the factory by others |

## Not tested

- The nightly job has not run yet.
- The web step has not run, because no npm project exists.
- With the relay gate, the integration tests of `sync/peer` have passed on Linux (amd64) only, on the author's machine and in the CI job `integration` (run 52719457132, commit 0497b9c). In the same run they failed on Windows, in the job `desktop` (item 43). They have not run on macOS.
- The hooks were tested on Linux only.
- The dark factory has not sent a nudge through a real tmux, has not yet merged on GitHub, and has run on Linux only.
