# Remaining work: push gate and CI, 2026-12-29

The push gate and CI are in place. The first module, `sync/`, and the vector generator in `doc/vectors` are checked now; the rest of the code does not exist yet. Close an item by removing it here in the change that completes it.

## For the owner

| No. | Item | Needed before |
|---|---|---|
| 3 | Decide whether the trials of phase 0 must pass the full gate. As it stands, each `trials/<name>/go.mod` must be in `GO_DIRS` and needs 80% coverage. KR-001 also needs a Wails build, which the Linux job may not support (NOT VERIFIED), and KR-008 says its trial never runs in CI | KR-001 |
| 21 | Add the creation of a group to the description of `peer` in section 1 of [AGENTS.md](../AGENTS.md), in the overview text and in the `sync/` row. KR-029 adds that code, but the file is unchanged because the factory's protected-file check refuses the edit | The next change of `AGENTS.md` |

## With the first code

| No. | Item | Story |
|---|---|---|
| 6 | Run vet, lint and tests on macOS and Windows. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 9 | Fill `INTEGRATION_RE` with the first integration test | First such test |
| 14 | Reword KR-038 criterion 2 or change the specification. The criterion says a removed device is sent the signed removal first. [PEER_SPEC.md](PEER_SPEC.md) (P-27, P-32) sends the first `PROOF` before it, as KR-030 criterion 4 requires | KR-038 |
| 16 | After all remaining devices have confirmed a new key, a removed device can no longer get the notice, so its app does not learn that it should delete its data. KR-038 criterion 2 needs this limit in its text, or the group must keep a notice address longer than Q-24 allows. [PEER_SPEC.md](PEER_SPEC.md) P-40 names the limit | KR-038 |
| 17 | Check the list of requests to the control server, the discovery key and the use of several regions against the pinned `tsnet` version. [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md) was written without reading that source | KR-143 |
| 18 | Change the criteria of KR-071 (4), KR-072 (1) and KR-073 (1), which name only the transport key and the session part as available while locked. The network key and receiving key 1 belong there too (VD-49). The interface `Store` is declared in `peer` and implemented by the core. Also run the tests of the store in memory of KR-027 against each implementation. The store implementations must also provide `Delete` (S-8), keep the group key, the group signing seed and the recovery secret readable only while open, and report an absent item as not found also while locked (VD-51) | KR-071, KR-072, KR-073 |
| 19 | Decide how later links and bases are named in the Store. CreateGroup stores one link and one base under fixed names, and `Put` never replaces an item (S-3), so a new base needs a version in its name or a new rule | KR-031 |
| 20 | `LoadGroup` accepts only a group that this device created, with one create link. Extend it to joined devices, handover and recovery | KR-031, KR-035, KR-040, KR-042 |
| 22 | Pass the one function of N-42 as the dial function of the relay list (`RelayListsConfig.Dial` in `sync/peer`). Until then the refresh uses an ordinary connection | KR-143 |
| 23 | Download the built-in copy of the relay list again (`sync/peer/relaylist_default.json`) and change its date in `relaylist.go`, so that the release does not start with an old list | First release, phase 5 |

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
