# Changelog

Changes that a user can notice, in the format of [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).
Versions will follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Nothing has been released.

## [Unreleased]

### Added

- Skill `dark-factory`: runs up to 5 independent stories in parallel, from the story to the merged pull request, with a web page for each.
- `dark-factory` runs whole phases for hours: it starts each story when its dependencies are complete, sets its status on the project board, pauses at usage
  limits, and leaves the issue open when a person must still check something.
- `dark-factory` agents can search and read the web, also with Claude in Chrome, and implementers can download files with `curl`.
- Checks before each push and on each pull request, and the working rules in [AGENTS.md](AGENTS.md).
- Specification of device identities, sessions and keys, [doc/PEER_SPEC.md](doc/PEER_SPEC.md), version 2, with test vectors. Reviewed in KR-025.
- Specification of joining, membership, removal and recovery of groups, [doc/PEER_GROUPS_SPEC.md](doc/PEER_GROUPS_SPEC.md), version 2, with test vectors in `doc/vectors/groups.json`. Reviewed in KR-025.
- Specification of how devices find and reach each other, [doc/PEER_NETWORK_SPEC.md](doc/PEER_NETWORK_SPEC.md), version 3, with test vectors. Version 2 was reviewed in KR-025; the changes of version 3 come from KR-143 and are not reviewed.
- Review record of the three `peer` specifications, [doc/PEER_REVIEW.md](doc/PEER_REVIEW.md), and a second program, [doc/recheck](doc/recheck/README.md), that recalculates the vectors from the text. The second program reports no difference for the three vector files.
- Go module `github.com/thanosa75/krypton/sync` with the packages `peer` and `replica`, not yet published. `make ci` checks
  its dependencies and its builds for macOS and Windows.
- Encrypted sessions in `peer` between two devices that know each other's identifier. The session uses TLS 1.3 with hybrid key exchange (X25519MLKEM768) and works over any connection that the caller provides. A wrong device, a peer that offers only classical key exchange, an unknown version, and a changed or cut stream are refused with a code. Both devices prove in every session that they hold the group key, so a copied device key alone gives no access. A different group key, a repeated proof and a peer that sends no proof within 10 seconds are refused with a code. The proof works while the group is locked. Devices that missed a key change are not handled yet (KR-039).
- `peer` compares the clocks of two devices each time a session opens, reports the difference and the device, and warns above 2 minutes, or above 30 seconds on a device that shows one-time codes. It changes no clock and no record, and the session continues. No app shows the warning yet.
- CI runs the tests of `sync` on a hosted Windows machine, in the job `desktop`.
- Package `peer` holds a copy of Tailscale's default relay list, refreshes it at most once in 24 hours, keeps the last valid list when a refresh fails, and accepts another https address for each group. No app uses it yet.
- Package `peer` creates and reads joining codes. An invitation ends after one use, 10 minutes (proposed, Q-08), 5 failed proofs or cancelling, and names the reason.
- Package `peer` lets the device of a new person join a group over an encrypted connection, after the approval of the administrator. The two devices first exchange their device records on the local network. Nothing of the group is sent before the approval. The administrator must state that both devices show the same number; `peer` does not compute the number yet. The group key, the member list and the keys of the chosen vaults are stored on the new device in one write. A device whose join was cut off after the administrator stored it is listed as not completed, and the administrator can remove it. No app uses the join yet (KR-035).
- `peer` in the Go module creates and loads the keys that identify a device in a group, signs with the record signing key, and keeps secrets in a store that the caller provides.
- `peer` runs a network node for each group, without a Tailscale account, with a control server inside the app. The control connection stays in memory, and the node uses only the relays that the caller gives it.
- `peer` creates a group in one call, with its shared secrets, its signed first member list and the text of the recovery kit, and erases the recovery secret once the kit text was entered correctly.
- `peer` keeps a signed list of members and devices. It reads each signed object within fixed size limits, gives the same list whatever order the objects arrive in, and stores the list with the group.
- Devices of a group exchange the signed list of members and devices before any other data in every session. The caller gets the session only after both devices have stored and confirmed the same list. Each device signs a confirmation of its list, and `peer` shows for each device the list version it last confirmed. A device that has been removed is refused. A repeated session between two devices whose lists and confirmations have not changed writes nothing. The clock comparison (KR-033) runs after the list exchange. Removal and leave notices (KR-038), key messages (KR-039), handover and recovery links (KR-040 to KR-042), and the introduction of an unknown device with its addresses (KR-144) are not built yet either.
- `peer` finds the devices of a group on the local network without a relay, reports refused permission and blocked multicast as separate states, and opens a session to a found, last known or typed address.
- `peer` carries a session through a relay. The tests run the relay inside the test process and count the packets it sees, and the relay sees only encrypted packets. `NewNetworkKey` gives a device a new network key, which is its address at the relay. Announcing the new key to other devices follows with KR-039.
