# Remaining work: push gate and CI, 2026-12-29

The push gate and CI are in place. The first module, `sync/`, and the vector generator in `doc/vectors` are checked now; the rest of the code does not exist yet. Close an item by removing it here in the change that completes it.

## For the owner

| No. | Item | Needed before |
|---|---|---|
| 3 | Decide whether the trials of phase 0 must pass the full gate. As it stands, each `trials/<name>/go.mod` must be in `GO_DIRS` and needs 80% coverage. KR-001 also needs a Wails build, which the Linux job may not support (NOT VERIFIED), and KR-008 says its trial never runs in CI | KR-001 |

## With the first code

| No. | Item | Story |
|---|---|---|
| 6 | Run vet, lint and tests on macOS and Windows. The gate runs for the system it is started on, so on Linux it does not check files such as `*_windows.go` | KR-066 |
| 7 | Set the version constant and its rule | KR-065 |
| 8 | Fill `WEB_DIRS`, and add the web build to `GEN` in the Makefile if Go embeds its output | KR-065 |
| 9 | Fill `INTEGRATION_RE` with the first integration test | First such test |
| 12 | Draw both receiving key pairs (Q-30) and the two parts of the group key in `doc/diagrams/vault-keys.mmd`, and render the PNG again. [PEER_SPEC.md](PEER_SPEC.md) already has two pairs | KR-027 |
| 14 | Reword KR-038 criterion 2 or change the specification. The criterion says a removed device is sent the signed removal first. [PEER_SPEC.md](PEER_SPEC.md) (P-27, P-32) sends the first `PROOF` before it, as KR-030 criterion 4 requires | KR-038 |
| 16 | After all remaining devices have confirmed a new key, a removed device can no longer get the notice, so its app does not learn that it should delete its data. KR-038 criterion 2 needs this limit in its text, or the group must keep a notice address longer than Q-24 allows. [PEER_SPEC.md](PEER_SPEC.md) P-40 names the limit | KR-038 |
| 17 | Check the list of requests to the control server, the discovery key and the use of several regions against the pinned `tsnet` version. [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md) was written without reading that source | KR-143 |
| 18 | Decide whether NET-15 names the local router (port mapping) and multicast (local discovery) as allowed destinations. Its text allows only the group and the relay list | KR-025 |
| 19 | KR-049 criterion 1 expects a time in the specification within which a direct path must answer. [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md) gives none, because `tsnet` chooses the path (N-40). Decide at the review of KR-025 whether to add a value or reword the criterion | KR-049 |
| 20 | Decide the open points handed to KR-025, in this order. First, a replaced recovery kit can still start a competing recovery (G-11), so the rule for destroying it is open. Second, a recovery by a device that did not know of a removal can list the removed device again (G-40). [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md) section 20 lists all 17 points | KR-025 |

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
