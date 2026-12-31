# Gaps between the plan and a working product

Status: **every gap has a rule; none is implemented completely, except that the network node of KR-143 builds GAP-55 and part of GAP-38 and GAP-57, the relay tests of KR-043 build part of GAP-12 and GAP-37, KR-046 builds part of GAP-12 (the choice of relay regions), the relay gate of KR-044 builds part of GAP-12, GAP-36 and GAP-57, local discovery of KR-048 builds part of GAP-11, the exchange of the member list of KR-032 builds part of GAP-30 and GAP-31, the chain rules of KR-041 build part of GAP-41, the signed removal of KR-038 builds part of GAP-31 (new keys are KR-039), the join of KR-035 builds part of GAP-10, GAP-30 and GAP-35, the number of KR-036 builds part of GAP-35, and the further device of KR-037 builds part of GAP-30**, 2026-12-30. Krypton has no application code yet.
Size compares scope only: **S** a contained change, **M** several files, **L** a new subsystem.

## 0. State of every gap

All 49 gaps have a rule and, where work is needed, a phase. 37 are planned work, 7 are limits that the design accepts, and
5 also need an action by the owner ([DECISIONS.md](DECISIONS.md), section 2). The planned work is not done.
GAP-01 to GAP-08 concern the file-transfer library and moved to esync.
The phases are those of [README.md](README.md), section 6. The stories for each gap are listed in [stories/README.md](stories/README.md), section 8.

| Gap | State | Phase |
|---|---|---|
| GAP-09 | Rule fixed, work planned | 3 |
| GAP-10 | Rule fixed, built in part (KR-035) | 2 |
| GAP-11 | Rule fixed, part built, work planned | 2 |
| GAP-12 | Rule fixed, built in part (KR-043, KR-046) | 2 |
| GAP-13 | Rule fixed, work planned | 3 measure, 6 decide on cleanup |
| GAP-14 | Rule fixed, work planned | 2 |
| GAP-15 | Rule fixed, work planned | 2 |
| GAP-16 | Accepted limit | None (VD-08) |
| GAP-17 | Accepted limit | 2 and 4 reduce it |
| GAP-18 | Rule fixed, work planned | 2 and 4 |
| GAP-19 | Needs an owner action | 5 |
| GAP-20 | Needs an owner action | 5 |
| GAP-21 | Rule fixed, work planned | 6 |
| GAP-22 | Needs an owner action | 6 |
| GAP-23 | Rule fixed, work planned | 6 |
| GAP-24 | Rule fixed, work planned | 6 |
| GAP-25 | Rule fixed, work planned | 8 |
| GAP-26 | Rule fixed, work planned | 6 |
| GAP-27 | Rule fixed, work planned | 6 |
| GAP-28 | Rule fixed, work planned | 0 trial, 4 desktop, 6 iOS |
| GAP-29 | Rule fixed, work planned | 4 |
| GAP-30 | Rule fixed, built in part (KR-032, KR-035, KR-037): one join is enough for sessions with the devices that have learned the new list; a member can add a further device of its own (KR-037). The introduction of an unknown device follows with KR-144 | 2 |
| GAP-31 | Rule fixed, built in part (KR-032, KR-038) | 2 rule, 4 display |
| GAP-32 | Rule fixed, work planned | 3 |
| GAP-33 | Rule fixed, work planned | 3 |
| GAP-34 | Rule fixed, work planned | 2 |
| GAP-35 | Rule fixed, built in part (KR-034, KR-035, KR-036): single use, expiry, approval and the six-digit number; not the QR display or scanning | 2 limits, 4 display, 6 scanning |
| GAP-36 | Needs an owner action; built for the node's relay connections (KR-044) | 0 trial, before 5 permission |
| GAP-37 | Rule fixed, built in part (KR-043) | 2 |
| GAP-38 | Rule fixed, built in part (KR-143) | 0 check, 2 |
| GAP-39 | Rule fixed, work planned | 2, 6 check on iOS |
| GAP-40 | Rule fixed, work planned | 2 |
| GAP-41 | Rule fixed, built in part (KR-041) | 2 |
| GAP-42 | Rule fixed, work planned | 0 trial, 4 |
| GAP-43 | Rule fixed, work planned | 4 pasted key, 6 camera |
| GAP-44 | Accepted limit | 4 states it |
| GAP-45 | Rule fixed, work planned | 4 |
| GAP-46 | Rule fixed, work planned | 4 |
| GAP-47 | Rule fixed, work planned | 3 and 4 |
| GAP-48 | Accepted limit | 4 states it |
| GAP-49 | Accepted limit | 4 states it and allows separate relay lists |
| GAP-50 | Rule fixed, work planned | 4 |
| GAP-51 | Accepted limit | 4 states it and lists passwords |
| GAP-52 | Needs an owner action | Before 5 |
| GAP-53 | Accepted limit | 4 states it |
| GAP-54 | Rule fixed, work planned | 4 |
| GAP-55 | Rule fixed, built (KR-143) | 0 trial, 2 |
| GAP-56 | Rule fixed, work planned | 2 |
| GAP-57 | Rule fixed, built in part (KR-143, KR-044) | 2 |

## 1. Library gaps

None remain here. They belong to esync.

## 2. Sync gaps

| ID | Finding | Needed | Size |
|---|---|---|---|
| GAP-09 | No sync among many devices exists. The esync engine copies one way, between one sender and one receiver. | New `replica` package with its own specification | L |
| GAP-10 | Nothing gives a device a lasting identity in a group. The network keys of `tsnet` identify a node, but prove identity with X25519 only. | New `peer` package with ML-DSA-65 device keys. Specification: [PEER_SPEC.md](PEER_SPEC.md). Built in part (KR-035): the device keys identify a device in the join. | L |
| GAP-11 | A device cannot be found again after its address changes. `tsnet` needs a relay or a known address for the first contact. | Built in KR-048: local discovery on the local network, and a typed or last known address that the caller gives to `Discovery.OpenAddress`. Open: storing the last known address, and giving the addresses to `tsnet` (KR-049). Specification: [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). | M |
| GAP-12 | Devices on different networks cannot connect without help from outside. | `tsnet` with DERP relays from Tailscale's list, and direct connections where the networks allow them (README section 4). Sessions through a test relay are tested on one Linux computer (KR-043). KR-046 builds the choice of the three regions of a group: the order (N-30), the measurement (N-53), the checks and the home region (N-54, N-55), and the meeting region (N-32). These are tested with loopback relays. KR-044 builds the waits after a refusal (N-46) for the node's relay connections. Not built: the contact address exchange (KR-144). Not yet tested between real networks. Specification: [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). | L |
| GAP-13 | An immutable record history grows without limit, and ML-DSA-65 adds 3,309 bytes to each record. | Keep the full history in the first release and measure it at the capacity target. Decide on cleanup for iPhone in phase 6 (VD-18) | S |
| GAP-14 | Two administering devices could change membership at the same time while offline. | One administering device in v1, transferable and recoverable (VD-07). The stories assume one for each group (Q-34). Specification: [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), section 5 | M |
| GAP-30 | Pairing is between two machines. Pairing every pair among 20 devices would take 190 codes. | Signed member list that spreads with the records; each device pairs once. Specification: [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), sections 3.3 and 11. Built in KR-032: the member list is exchanged in every session, so each device pairs once and the others learn of it through the list. Built in part (KR-035): a new person's device joins once, and it can then open sessions with the devices that have learned the new list. Built in part (KR-037): a member can add a further device of its own person without the administrator. The introduction of an unknown device follows with KR-144. | M |
| GAP-31 | With many devices, a removal reaches some of them late. Until then they still accept the removed device. | Exchange the member list before records in every session; show which devices have not yet confirmed a removal. Specification: [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), section 6. Built in KR-032: the list is exchanged before any other data in every session, and `Members()` shows the list version that each device last confirmed. Showing it in the app is phase 4. Built in KR-038: an informed device sends the removed device the signed removal and ends the session with it, and `RemovalUnconfirmed` lists the devices that have not confirmed a removal. New keys (KR-039) are not built, so a removed device still holds the old keys. | M |
| GAP-32 | Many phones and PCs could all connect to each other at once. | Limit concurrent sessions and prefer devices that are switched on; measure with 25 simulated devices | S |
| GAP-33 | Records need trustworthy times, but devices work offline and their clocks can be wrong. | Timestamps plus links to replaced versions; clock comparison at each sync | S |
| GAP-36 | The relays belong to Tailscale. Its documentation describes them for Tailscale clients and does not say whether other apps may use them. Its terms forbid commercial exploitation of the services; whether they bind a user without an account is NOT VERIFIED. For people without an account, Tailscale runs four separate, rate-limited relays for its tool `tailcat`, which it may withdraw at any time [T2]. | Trial in phase 0; written permission before the first release; list address configurable, so that the `tailcat` list or own relays can replace it. The relay protocol lets a client send an app name, but `tsnet` v1.106.8 has no setting for it, so the request to Tailscale should ask how the app is to identify itself. Built in part (KR-044): the node's relay connections carry no app name, are limited to 256 KiB/s on average over any 10 s window, wait after a refusal, and hold one connection per region (N-45 to N-49). The short connections that measure and check the regions (N-53, N-54) are outside these limits. The permission of Tailscale is still open | M |
| GAP-37 | A public relay cannot be told which devices to admit. With default settings a DERP server accepts any client [T1], so a stranger who learns a relay address can send packets to it. | `tsnet` ignores unknown network keys, and the contact address accepts only messages sealed with a key of the group or an open invitation (NET-06). Addresses are known only to the group and the relay operator, and change with the group key (NET-08). Built in part: through a test relay, packets from a stranger's key open no connection and give no data (KR-043). The contact address belongs to KR-144. Specification: [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). | S |
| GAP-38 | `tsnet` brings about 350 packages outside the standard library. The module `sync/` counts 352 for `peer` (`go list -deps`, KR-143); the earlier figure of 366 is not reproduced. The size added to a program is NOT VERIFIED. v1.106.8 needs Go 1.27.4. API stability for outside users is NOT VERIFIED. | Module `sync/` for `peer`, with `tsnet` only inside `peer`. The version is pinned at v1.106.8 in `sync/go.mod`. In `peer`, `tailscale.com` is imported by `control.go`, `nodestate.go` and `engine.go` (KR-143); the node sits behind the small interface `engine` in `engine.go`. Built in part; the size and the API stability are still open | M |
| GAP-39 | A router port can be opened by UPnP, NAT-PMP or PCP. UPnP discovery uses multicast, which needs an Apple entitlement on iOS [A2]. It also has no use on mobile data. | Use what `tsnet` does on Mac and PC. In phase 6, check its behaviour on iOS and switch UPnP off there if needed. One reachable side is sufficient for a direct connection | S |
| GAP-40 | The new device does not know the region of the group, and `tsnet` cannot open a connection before both sides know each other's network key. | The code names the region. The temporary address and the keys that protect the exchange of device records are derived from its secret (README section 4). The inviting device listens for a limited time (NET-10). Specification: [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). | M |
| GAP-55 | A `tsnet` node expects a control server. The one used in the trial is a test component of the Tailscale source, and the control protocol can change with each release. | Built in KR-143: a control server in `peer` that answers only the requests the node makes, in memory, with no socket (`control.go`). Tests with real nodes carry the build tag `integration`, and the check `integration` runs them for each change under `sync/`. The version is pinned at v1.106.8 in `sync/go.mod`. Still open: the job `desktop` is set up for Windows only (macOS is left out for now), no run of the integration tests in it is recorded, it is not a required check, and the 50 s keep-alive and the logout at close are not checked (B-03). Specification: [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). | M |
| GAP-56 | `tsnet` ignores a device that it has not learned of. A device that joined through A cannot connect to B until B has the new member list. | Contact address at each device, where the newcomer leaves the signed addition to the member list (NET-16). Specification: [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). | M |
| GAP-57 | `tsnet` uploads logs to Tailscale by default, and a connection to an address that is not a known peer is tried on the ordinary network instead. The trial showed both attempts. | Log upload off, through `logtail.Disable`, a process-wide switch (KR-143, `engine.go`). Built in part: one hook (`SystemDial`) passes only the relay path; device, list, multicast and router dials and tunnel addresses are refused there. Since KR-044, DERP reaches the relays through the same function, by the relay gate. WireGuard, UDP and STUN use neither route, so connections to the ordinary network are not all checked (B-07 not confirmed). The download of the relay list (KR-045) does not use the function of N-42 yet. Dial only after the peer is loaded (NET-15). Specification: [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). | S |
| GAP-41 | A lost administering device still holds the private group signing key. A person who unlocks it could sign changes that compete with those of the replacement device. | A separate recovery key exists only in the kit, and a change signed with it always prevails (VD-41, SEC-V19). The external review examines the rule. Specification: [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), sections 4 and 10. A replaced recovery kit can still start a competing recovery, so it must be destroyed (G-11). A recovery by a device unaware of a removal can relist the removed device, so the app shows which removals to repeat (G-40). | M |
| GAP-47 | The design up to version 0.9 assumed one group for each app: one store, one member list and one set of keys. | Give every record, key, session and setting a group identifier, and run a separate `replica` for each group | M |
| GAP-48 | An entry copied to another group is not linked to the original. After a password change, the copy is out of date without notice. | Accept in v1, and say so when copying. A local reminder on devices that hold both groups can follow later | S |

## 3. Security gaps

| ID | Finding | Needed | Size |
|---|---|---|---|
| GAP-15 | WireGuard in `tsnet` proves identity with X25519, and its hybrid key exchange depends on the version at both ends. | `peer` adds TLS 1.3 with a hybrid key exchange and ML-DSA-65 identity inside the connection (VD-08). Specification: [PEER_SPEC.md](PEER_SPEC.md). | M |
| GAP-16 | Go does not let a program choose the TLS 1.3 cipher. The trial negotiated AES-128-GCM. | Accept: entries inside are already encrypted with AES-256-GCM. If a 256-bit session cipher is mandatory, a separate record layer is required (VD-08) | S |
| GAP-17 | Derived keys are not fully wiped from memory after use. Go and JavaScript strings cannot be wiped reliably. | Keep secrets in byte slices, shorten their lifetime, state the limit honestly | M |
| GAP-18 | There is no storage for long-lived secrets. | Transport key in the OS key store, usable while locked; vault and record-signing keys wrapped under Argon2id | M |
| GAP-19 | Releases are unsigned. For a password manager, a replaced binary defeats every other control. | Signing identities, protected release process, verified updates | M |
| GAP-44 | An entry that holds both the password and the one-time code setup gives access to the website by itself. Two-step sign-in then no longer protects against a compromised vault. | State this in the setup help; advise a separate authenticator for critical accounts such as banks and the main email account | S |
| GAP-45 | A one-time code depends on the device clock. RFC 6238 uses 30-second steps and recommends that websites allow at most one step for delay [R1], so the 2-minute clock warning is too coarse. | Warn from 30 seconds on devices that show codes (SYN-13) | S |
| GAP-46 | Some websites use SHA-256, SHA-512, 8 digits or another step length. RFC 6238 permits the longer hashes [R1]. | Read these values from the `otpauth://` link; use SHA-1, 6 digits and 30 seconds for a bare key. Test against the RFC vectors. Counter-based codes (HOTP) are outside v1 | S |
| GAP-49 | A relay used by two groups can link them by IP address and connection times, although the relay addresses differ (NET-11). | State the limit; allow a separate relay list for each group | S |
| GAP-50 | Several groups mean several recovery kits. If the administrator of a group loses both the device and the kit, nobody can add or remove people any more. | Print the group's name on each kit, check each kit at creation, and show in the settings when it was last checked | S |
| GAP-51 | Deletion on a removed device depends on an unmodified app and on that device connecting again. | Replace the keys at removal and list the passwords to change (VLT-06); do not present the deletion as certain | S |
| GAP-52 | A phone-based authenticator by krypt.co was also called Krypton. Its iOS code repository is archived and marked as deprecated [K1]. Who holds rights to the name is NOT VERIFIED. | Check trademarks, app stores and domains before identifiers are registered; keep the name in one place in the code | S |
| GAP-53 | With a master password for each group, users may forget one or use the same one everywhere. If the passwords are the same, knowing one opens every group on the device. | Say so when the password is chosen; offer unlock by face or fingerprint for each group. The app cannot compare the passwords without all groups being open, and does not try | S |
| GAP-54 | A member who forgets the master password on their only device loses their personal vault. The administrator can let them join again, but cannot open that vault and must not be able to. | Offer members a recovery kit of their own, which opens the backup of their personal vault (VLT-19). After a device is removed, another device of the same person replaces the key of a personal vault; if there is none, the key is not replaced (Q-40, not confirmed by the owner) | S |
| GAP-20 | Nobody independent has reviewed the design. | External review before real use | L |
| GAP-34 | There is no shared group key. Go's TLS and HPKE packages expose no mode for adding an external shared key. | Mix it in above them with HMAC and HKDF from the standard library; include this in the external review. Specification: [PEER_SPEC.md](PEER_SPEC.md), version 2, reviewed in KR-025. | M |
| GAP-35 | A joining code that is seen by others or stays valid could admit a stranger. | QR display and scanning; single use, expiry and approval in `peer`. Specification: [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), section 12. Built in part (KR-034, KR-035, KR-036): single use, expiry, approval and the six-digit number. Open: QR display and scanning. | M |

## 4. Platform gaps

| ID | Finding | Needed | Size |
|---|---|---|---|
| GAP-21 | Wails has supported iOS only since v3.2.0 [W1]. This project has not tested it on an iPhone. | Trial at the start of phase 6 and native fallback (VD-03) | M |
| GAP-22 | iOS builds need a Mac with full Xcode [W1]. The current development machine runs Linux, so the iOS build of the reusable packages is **NOT VERIFIED**. `go vet` for `ios/arm64` failed on Linux without cgo on 2026-12-28, so the compile check in CI (PLT-08) also needs a macOS machine. | A Mac, an iPhone and Apple Developer Program membership | S |
| GAP-23 | On iOS, sending or receiving UDP multicast needs an entitlement from Apple; ordinary Bonjour with a declared service type does not [A1]. The simulator does not reproduce the permission behaviour [A1]. | Use the system Bonjour interface instead of a Go multicast library; declare the usage reason and service type | M |
| GAP-24 | iOS suspends apps, so an iPhone cannot be relied on to accept connections. | iPhone connects outwards when opened | S |
| GAP-25 | AutoFill on iOS is a separate native extension and cannot be a Wails window. Its memory is limited; Bitwarden users reported failures with Argon2id near 64 MB [B1]. The often quoted 120 MB limit was not found in Apple documentation. | Swift extension that reads a shared container and unlocks through the Keychain without running Argon2id | L |
| GAP-26 | Wails stores iOS data in the app's own directory, which an AutoFill extension cannot read. | Use a shared app-group container from the first iOS build | S |
| GAP-27 | Save dialogs return an error on iOS [W1]. | Backup and recovery kit use the share sheet | S |
| GAP-28 | The Wails clipboard documentation does not mention expiry or local-only options. | Small native helper for each platform | S |
| GAP-29 | Wails documents that native web view libraries limit cross-compilation. | macOS and Windows build machines in CI | M |
| GAP-42 | On macOS, the Wails `UseToolbar` option creates an empty toolbar [W1]. Showing window glass behind the web view needs the `private_mac_apis` build tag [W1], which is a risk for App Store review. | Draw the toolbar and sidebar in Svelte with opaque surfaces; avoid the build tag. The layout is then the same from macOS 13 to 26 (VD-32); window corners, window buttons, menus and system dialogs still follow the installed version | M |
| GAP-43 | Setup by camera needs QR reading. On a Mac or PC the QR code is usually on the same screen as the app, so a camera does not help. | Camera on iPhone and iPad; pasted key or `otpauth://` link elsewhere. Reading a QR code from an image file can follow later | S |

References [W1], [A1], [A2], [B1], [T1], [R1] and [K1] are listed in [README.md](README.md), section 8.
