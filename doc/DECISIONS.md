# Decisions

Status: **no question blocks the start of work**, 2026-12-28. The user stories rest on assumptions that the owner has not confirmed (section 6). Section 0 holds the owner's decisions. Sections 1 and 3 hold working
defaults, adopted on 2026-12-28 (VD-45 to VD-47 on 2026-12-29, VD-48 from the review of KR-025 on the same day, VD-49 from KR-027 on 2026-12-29, VD-50 from KR-143 on 2026-12-29) because the owner asked for the gaps to be closed. The owner has not confirmed each one and can change any of them by number.
Section 2 lists what only the owner can do.
In all documents, "v1" means the first release (Mac and Windows) and the second release (iPhone and iPad) together.

## 0. Settled by the owner

VD-13, VD-16, VD-35 to VD-37, VD-39, VD-40, VD-42 and VD-43 were settled on 2026-12-28, as were VD-02 and VD-25. VD-44 was settled on 2026-12-29. VD-31 to VD-34 were settled on 2026-12-27, the others on 2026-12-23.

| ID | Decision |
|---|---|
| VD-01 | The vault gets its own, more granular sync (`peer`, `replica`). The other half of this decision, a library made from the transfer engine, belongs to esync. |
| VD-13 | Krypton has its own public repository, `github.com/thanosa75/krypton`, and does not depend on esync. This replaces the earlier default of one repository for both. |
| VD-43 | Devices connect through `tsnet`, the Go package of Tailscale, **without a Tailscale account**. The joining code, as a QR code or as text, carries what two devices need to pair. How this is done is proposed in README section 4: a control server inside the app, a relay region and a secret in the code. Consequence: Krypton must follow changes in `tsnet` (GAP-38, GAP-55). |
| VD-44 | The trials of phase 0 (KR-001 to KR-009) are deferred, and later phases start without them. Consequence: what only a trial can show stays unverified: Wails, the system key stores, Touch ID, Windows Hello, the clipboard, local discovery, a session between a Mac and a PC, and the behaviour of Tailscale's public relays. Stories that depend on a trial use the working defaults and record the assumption. A trial that later fails can require changes to finished work. |
| VD-04 | Sync works between different networks in v1, through a relay that cannot read the content, with direct connections where possible. |
| VD-28 | A device can join from any network in v1. Joining is not limited to the local network. |
| VD-20 | Sync is multi-way among 6 to 20 devices, which are not all connected to each other at all times. |
| VD-21 | Each device uses its own key pairs and a shared key. |
| VD-22 | Records carry timestamps, and devices check their clocks against each other. |
| VD-31 | The interface follows design option A, the native list. Options B and C are dropped. |
| VD-32 | The Mac layout, modelled on macOS 26, is the same on all supported macOS versions (macOS 13 and later). |
| VD-33 | An entry can hold an optional time-based one-time code in v1. |
| VD-34 | One app holds several separate groups, such as Home and Office. |
| VD-16 | The app is called Krypton, from the Greek κρυπτόν, "hidden". The name is not cleared for use yet (GAP-52). |
| VD-35 | Each group has its own master password. The earlier proposal, one password for all groups, is withdrawn. Consequence: more to remember (GAP-53). The plan reads this as one password for each group on each device, so a person may choose a different one on each device. |
| VD-36 | Each group has its own recovery kit and its own backup file. The user must store several kits (GAP-50). |
| VD-37 | An entry can only be copied to another group, after a warning. The two copies can drift apart (GAP-48). |
| VD-39 | The logo and icon use orange `#FF3600`, the nearest standard screen colour to the 605.8 nm line of krypton. Buttons and links use teal `#00797C`, so that red buttons are left for actions such as Delete. |
| VD-40 | The Mac and Windows apps are built and released first. The iPhone and iPad apps come later. Consequence: until then, only people with a Mac or a PC can take part, and problems with iOS are found late. |
| VD-02 | The licence is BSD-3-Clause. It has no explicit patent grant. The module paths `github.com/thanosa75/krypton/sync` and `github.com/thanosa75/krypton/app` are working defaults that the owner has not confirmed. |
| VD-25 | The relays are chosen from Tailscale's public list, <https://controlplane.tailscale.com/derpmap/default>. The project runs no relay. Consequence: sync between networks depends on a service that gives this project no guarantee, and permission is still to be obtained (GAP-36). |
| VD-42 | The canvas [Krypton app designs](https://claude.ai/artifact/P2TSqFk4GARYvpNumXEBKh#page-decea906bdea) is the approved screen design. The apps are built and checked against it. Its Checklist page lists all 54 screens, and [SCREENS.md](SCREENS.md) has the same list with the requirements. Where it differs from a written rule, see Q-31 in section 6. |

## 1. Main working defaults

| ID | Question | Adopted | Alternative and its consequence | Needed in phase |
|---|---|---|---|---|
| VD-03 | What if Wails fails the iPhone trial? | Keep Wails on macOS and Windows; write a SwiftUI shell over the same Go core | Wait for a later Wails release that fixes the fault, with no known date. Or build all shells natively and drop Wails. | 6 |
| VD-05 | What does "link entries" mean? | Move an entry into a shared vault | Share individual entries with chosen people. This needs a key and member list per entry and a more complex interface. | 3 |
| VD-06 | Is iOS AutoFill required for the first iPhone release? | No, but it is the first item after it, and storage is prepared for it | Yes: adds a Swift extension to phase 6. Better adoption, larger iOS work. | 6 |
| VD-07 | Who manages a shared vault? | One administering device adds people, removes people or devices, and changes the key. It is transferable and has a printed recovery kit. Members add their own further devices from a device they already have. All other edits and sync work without it. | Several administrators. Requires rules for conflicting offline membership changes. | 3 |
| VD-41 | How does the recovery kit prevail over a lost administering device? | The kit holds a separate recovery key that no device keeps. Only this key can raise the recovery number of the member list, and the higher number always wins (WALKTHROUGH section 9) | The kit holds a copy of the group signing key. The lost device could then sign competing changes with equal authority. | 2 |

## 2. Actions for the owner

These do not prevent user stories from being written. Each is needed before the work named in the last column.

| No. | Action | Needed before |
|---|---|---|
| 1 | Ask Tailscale for written permission to use the relays in its default list for Krypton (GAP-36). If it is refused, name another list | First release, phase 5. Best asked before phase 2 |
| 2 | Provide an Apple Silicon Mac and a Windows PC for tests. Tests on Windows arm64 need such a device or a virtual machine. The layout check needs macOS 13 and macOS 26, each on a machine or in a virtual machine, because GitHub offers no hosted macOS 13 machine | Phase 0 |
| 3 | Have the name Krypton checked for trademarks, app stores and domains (GAP-52) | Identifiers are registered, at the latest in phase 5 |
| 4 | Join the Apple Developer Program and obtain a Windows code signing certificate (GAP-19). Its key must be held in hardware or by a cloud signing service | Phase 5. The Apple membership is needed before phase 4 if phase 0 finds that Touch ID or the Mac key store requires it (Q-37) |
| 5 | Appoint an independent security reviewer (GAP-20). The specifications of `peer` and `replica` also need a reviewer other than their author | Phase 5. Specifications: phases 2 and 3 |
| 6 | Provide an iPhone and an iPad (GAP-22) | Phase 6 |

## 3. Other working defaults

| ID | Question | Adopted | Reason |
|---|---|---|---|
| VD-08 | Session protocol | Standard TLS 1.3 with pinned ML-DSA-65 certificates, over a TCP connection of `tsnet` | One protocol for local, direct and relayed paths, without custom handshake code. `tsnet` replaces QUIC, which the plan used up to version 0.14. TLS stays, because the network keys of `tsnet` prove identity without post-quantum signatures. The session cipher may be AES-128-GCM, but entries inside use AES-256-GCM (GAP-16). |
| VD-09 | Signatures | ML-DSA-65 alone, with a version field | Hybrid Ed25519 + ML-DSA-65 protects against a flaw in the newer algorithm at the cost of 64 bytes and more code. A reviewer may prefer it. |
| VD-10 | Local storage | SQLite through `modernc.org/sqlite` in the vault module only | Tested crash recovery without a separate C library. Its behaviour on macOS and Windows is checked in phase 0, on iOS in phase 6. |
| VD-14 | Interface technology | TypeScript with Svelte | Small output and an existing Wails template. React is equally possible if preferred. |
| VD-15 | Distribution | Mac and Windows: signed downloads outside the stores. iPhone and iPad: TestFlight during testing, App Store decided in phase 6 | Avoids store review during development. |
| VD-17 | May a device carry vaults its owner cannot open? | Not in v1; only devices of a vault's members carry it | Simpler, and hides activity in personal vaults. Consequence: a person with only a phone and tablet must open both to sync a personal vault. |
| VD-18 | When is old history deleted? | Not in the first release. If phase 6 needs it on iPhone, an absent device stops holding back the cleanup after 90 days. On return it receives a fresh copy, and its unsent edits are merged | At the capacity target, signatures need about 165 MB, which a Mac or PC can store. Deletion rules add risk to the sync code. |
| VD-19 | How do devices get a new group key after a removal? | Automatically, with an optional new scan | Scanning up to 20 devices after each removal is laborious. A scan adds protection that does not depend on public-key algorithms. |
| VD-23 | What does the joining code contain? | Version, relay region, 128-bit single-use secret and checksum: 21 bytes, 28 characters in base58, as QR and text | The secret is sufficient for a single-use code. Addresses and network keys are exchanged afterwards, protected by keys derived from it, so the code stays short and holds no private key. A longer word-based code would be easier to read aloud but adds a word list and no needed strength. |
| VD-24 | Which value is current after independent edits to one field? | The latest timestamp; the others are kept and flagged | Discarding older values is simpler, but a wrong clock could then lose a valid password. |
| VD-26 | When are direct connections built? | They come with `tsnet` in phase 2. No release depends on a direct path opening | The relay is needed in every case, because hole punching does not always succeed. Records are small. |
| VD-27 | Should the relay store records for offline devices? | Not in v1 | One Mac or PC left on gives the same result. Storage adds quotas, deletion rules and more metadata on the server. |
| VD-29 | Relay technology | DERP, not TURN | One service provides both contact and forwarding, over HTTPS, with a Go implementation, and `tsnet` uses it. TURN is a formal standard but needs a second service for contact. |
| VD-30 | Is there a group key pair as well as the shared group key? | Yes, for administration only, held by the administering device | It proves who may change the group. The recovery kit has its own key (VD-41). |
| VD-38 | What is a set of people called? | "Group", with a name chosen by the user | "Family" does not fit an office. "Vault" is already the name of a container inside it. |
| VD-45 | Formats, limits and key labels of `peer` | Those of [PEER_SPEC.md](PEER_SPEC.md), version 2, reviewed in KR-025 (record: [PEER_REVIEW.md](PEER_REVIEW.md)). Among them: messages of at most 65,536 bytes; certificates of at most 8,192 bytes; 10 s for the handshake and 10 s for the proofs; the session part of the group key as input for everything that a locked device must derive; a second proof under the older key number when one device missed a key change (Q-24); and a signed removal that is sent to a removed device without evaluating its group key proof, because the old key may already be erased. | No document gave these values and rules; they are proposed. Not verified, because the trials are deferred (VD-44): that the system key stores return 32-byte secrets while a group is locked (KR-002), and that the session works between a Mac and a PC over `tsnet` (KR-007). Storage and connection are behind interfaces of the caller, so either can change. |
| VD-46 | How do devices find and reach each other? | The formats and values of [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md), version 3. Version 2 was reviewed in KR-025 (record: [PEER_REVIEW.md](PEER_REVIEW.md)); the changes of version 3 come from KR-143 and are not reviewed. Among them: a random network key for each group and key number, with a second node during a key change; one sealed message format for device records through the relay and on the local network; service type `_krypton-peer._tcp` with a random host name; three regions for each device, filled up in an order derived from the session part; a wait after a refusal of 1 s doubled to 5 min, plus 0% to 20%; 256 KiB/s in any 10 s; no app name; the list <https://tailcat.dev/derpmap.json> as the named alternative if the relays refuse the app, never switched to automatically; a removed device gets its notice only through the contact address of the old key. | No document gave these; they are proposed. Not verified, because the trials are deferred (VD-44): local discovery (KR-006), the requests of `tsnet` to its control server (KR-007; KR-143 tests the node only with its own control server), the behaviour of the public relays (KR-008). The choices are behind settings or the interface around `tsnet`. |
| VD-47 | Joining, membership, removal and recovery of groups in `peer` | Those of [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), version 2, reviewed in KR-025 (record: [PEER_REVIEW.md](PEER_REVIEW.md)). Among them: a chain of links, where a create link is signed with its own group signing key, a handover link with the group signing key of the previous link, and a recovery link with the recovery signing key of the previous link; the choice between two chains by the higher recovery number and then the lower digest, never by confirmations; a separate recovery session for devices that no longer share a group key, also for a recovering device that the others do not know yet; additions signed only by devices in the base, and void once their signer is removed, unless the base already holds the added device; a last accepted record number for each device, also when a person loses access to one vault only; a group key number after a recovery that is the last number, plus 1, plus the first 3 bytes of the link digest; after a handover, shared vault key messages under a link since the last recovery stay valid, and so do messages that a device signed for another device of the same person, while the new administrator writes the session-part and group-key messages again; a fixed message order of a handover, in which at most one device can sign at any moment; and an invitation that ends once an opening was sent. | No document gave these rules; they are proposed. The external security review (SEC-V13, phase 5) and the trials of VD-44 are not done. The points of its section 20 were answered in the review ([PEER_REVIEW.md](PEER_REVIEW.md), section 5). The working defaults of the review are in VD-48. |
| VD-48 | Working defaults of the review of KR-025 ([PEER_REVIEW.md](PEER_REVIEW.md)) | Changed: a key number ceiling of 2^31 + r × 2^25 for recovery number r (R-01, R-24); two personal vault keys with one number: the lowest SHA-256 of the 32 key bytes is used for writing (R-05); a relay list address in the base (R-06); contact bytes empty (R-08); one exception for a competing recovery in N-25 (R-09, R-25). Also changed: a take-over names the last recovery link or the create link, as does a kit replacement from 32 links on; at most 63 recoveries; the base version starts again at 1 under a new link only after version 2^64 − 1 (R-02); the first base of a recovery may drop removed entries down to 192 and cut-offs down to 448, in a fixed order (R-23); a create link with a non-zero last key number is `MALFORMED_OBJECT` (R-31). Accepted: a replaced kit may compete up to recovery number 63 (R-03); a postponed kit check keeps the recovery secret on the device (R-04); the trials of VD-44 are not done, so their assumptions stay unverified (R-20). | Not confirmed by the owner. The owner can change any of them by number. A change of one needs a new entry in the review record. |
| VD-49 | How does `peer` keep the keys of a device (KR-027)? | `peer` declares a small interface `Store`. The caller implements it: in the app, the core (KR-071). One store holds the items of one group. `Put` stores all items or none, and never replaces an item. Each item is marked public, available while locked, or only while open. Available while locked: the transport key, the network key, receiving key 1 and the session part of the group key. Only while open: the record signing key and receiving key 2. A secret is a 32-byte value. The public half is stored beside it, so that a pair that does not match is refused (P-05). A pair marked only while open is checked when it is used, if the group was locked at loading. The store reports the locked state by an error. The error codes for locked, missing, existing, failing and mismatched keys are constants in `sync/peer/error.go`. They are local and never sent. They are separate from Table 10 of [PEER_SPEC.md](PEER_SPEC.md), so the specification stays at version 2. | Q-03 names only the transport key and the session part. A locked device also needs the network key to run its node, and receiving key 1 to receive a new session part (Q-30, Table 1 of [PEER_SPEC.md](PEER_SPEC.md)). Consequence: the key stores of KR-072 and KR-073 hold four kinds of secret instead of two. Not verified, because KR-002 is deferred (VD-44): that the system key stores return these values while a group is locked. |
| VD-50 | How does `peer` run a network node for each group (KR-143)? | `StartNode` starts one node for each group. The node takes the network secret from the store, through the identity, and clears it after the start. The control server of the node is in memory: the node reaches it through a `net.Pipe` that `tsnet` opens with `SystemDial`, with no socket. The server accepts one machine key, the one that the engine expects. Its limits: 1 MiB for a body, 16 MiB for a frame, 64 KiB for headers, 10 s to read the headers, 10 s for the Noise handshake, 16 connections and 32 streams; a panic gives HTTP 500. The destination hook allows only the relay path; tunnel addresses are refused everywhere. Tests with real nodes carry the build tag `integration` (TestNodesConnect, TestEnginesConnect, TestRemovedDevice and others). | Not verified: that the relays of Tailscale accept the app (KR-008); whether each connection goes direct or through a relay; B-06 (one region only); B-07 (DERP, WireGuard and UDP do not use the hook; not confirmed on macOS or Windows); the real control server of Tailscale (KR-007). The integration tests ran here on Linux amd64 only; the CI job `desktop` is set up and has not run. |

## 4. What stays in esync

The file-transfer library was goal 1 of the plan up to version 0.14 and phase 1 of its phases. The following parts moved to the
[esync repository](https://github.com/thanosa75/esync) with it. Their numbers are not used again here.

- Decisions VD-11 (Windows support of `transfer`) and VD-12 (post-quantum handshake of the CLI).
- Requirement LIB-06, and gaps GAP-01 to GAP-08.
- Stories KR-010 to KR-021.

## 5. Next steps

1. Confirm or change the assumptions in section 6. The user stories are written ([stories/README.md](stories/README.md)).
2. Run phase 0 and add its results here.
3. Write the detailed `peer` and `replica` specifications (message formats, key schedule, test vectors) for review before coding them. The specifications for `peer` are [PEER_SPEC.md](PEER_SPEC.md) and [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), and the network part (addresses, relay regions, paths and relays) is [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). The first two are at version 2, and the network specification is at version 3 (KR-143). Their review record is [PEER_REVIEW.md](PEER_REVIEW.md), which covers version 2.

## 6. Assumptions that wait for the owner

The stories use 41 assumptions, Q-01 to Q-41. All of them are in [stories/README.md](stories/README.md), section 5, with the stories that depend on each one.
None is an owner decision. The table lists those that add a rule to the design or concern a contradiction in the documents.

| No. | Question | Assumption used in the stories | Best decided before |
|---|---|---|---|
| Q-24 | How does a device that was offline receive new keys after a removal? | The old group key, network keys and contact addresses stay until all remaining devices have confirmed the new key. A session under the old key carries only the member list and wrapped keys. A removed device receives only the notice of its removal | Specification in phase 2 |
| Q-26 | What if the same recovery kit is used on two devices at the same time? | The change with the lower SHA-256 hash wins, and the other device is told | Specification in phase 2 |
| Q-27 | Which records of a removed device remain valid? | Those up to the last record number named in the signed removal | Specification in phase 2 |
| Q-30 | How does a locked device receive new keys? | Each device has two receiving key pairs. One works while the group is locked and receives only the new session part | Specification in phase 2 |
| Q-40 | Who replaces the key of a personal vault after a device of that person is removed? | Another device of the same person. Without one, the key is not replaced | Specification in phase 2 |
| Q-41 | Who confirms the six-digit number when a member adds a further device? SEC-V17 names the administrator | The member, on the device that shows the code | Specification in phase 2 |
| Q-34 | Is there one administering device for each group or for each shared vault? VD-07 and earlier text of GAP-14 say "shared vault" | One for each group | Specification in phase 2 |
| Q-39 | After management has moved, may the group kit open older backups that hold the personal vault of the former administrator? VLT-19 says no | Yes, because files saved earlier cannot be changed. The app says so before the move | Phase 4 |
| Q-31 | Are deleted entries removed after 30 days? The approved design says so on screens 2.9 and 2.11. VD-18 deletes nothing in the first release | They are kept until restored, and the texts of the two screens change. Other values that only the design gives are used as drawn | Phase 4 |
