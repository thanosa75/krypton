# Krypton: security bulletin for external reviewers

| | |
|---|---|
| Status | **Design only.** No application code exists. Nobody independent has reviewed the design (GAP-20). |
| Date | 2026-12-29 |
| Based on | Plan version 0.15 (2026-12-28), commit `70c707f` |
| Audience | External security reviewer who has not seen the project |
| Sources | [README.md](README.md) (plan) · [WALKTHROUGH.md](WALKTHROUGH.md) · [REQUIREMENTS.md](REQUIREMENTS.md) · [DECISIONS.md](DECISIONS.md) · [GAPS.md](GAPS.md) · [stories](stories/README.md) |

## Executive summary

Krypton is a planned password vault that syncs entries directly between the devices of a group. It needs no account and no project server.
The design is ready for a design review. It is not ready for real passwords, which must wait for an independent review (SEC-V13).

The security design rests on four choices:

- Every session uses TLS 1.3 with hybrid post-quantum key exchange and pinned ML-DSA-65 device keys, whichever network path carries it (VD-08).
- A session needs an enrolled device key and the group key. Reading an entry needs its vault key and the group key (SEC-V14).
- One administering device per group signs new people and removals. A recovery key, intended to exist only on paper, outranks it (SEC-V16, SEC-V19).
- A new device joins with a single-use 128-bit code, a six-digit comparison and an approval (SEC-V06, SEC-V17).

The points that most need the reviewer's attention are these:

1. The design adds a shared group key above TLS and HPKE with its own HMAC and HKDF construction (GAP-34).
2. A removed device is still accepted by every device that has not yet learned of the removal (GAP-31).
3. The documents do not say what happens to the old group key if a remaining device never returns (section 9, item 1).
4. The algorithm of the recovery key and the nonce construction for entries are not specified (section 9, items 2 and 3).
5. Recovery does not replace the key of a vault that the recovering device cannot open (section 9, item 4).

## 1. Status and scope

The text describes planned behaviour throughout. Table 1 gives the labels that show how firm each statement is.

Table 1. Labels used in this bulletin.

| Label | Meaning |
|---|---|
| Settled | Decided by the owner ([DECISIONS.md](DECISIONS.md), section 0) |
| Default | Working default, valid until the owner decides otherwise (DECISIONS.md, sections 1 and 3) |
| Assumed | Assumption with a Q number ([stories/README.md](stories/README.md), section 5) |
| NOT VERIFIED | The documents say that the fact has not been confirmed |

IDs have these prefixes: VD for decisions; SEC-V, NET, SYN, VLT and PLT for requirements; GAP for gaps; Q for assumptions; KR for user stories; OA for owner actions.

**In scope:** the packages `peer` (identity, joining, sessions, membership) and `replica` (signed records, sync), and the Mac and Windows app of the first release, with its local store, backup and release process.

**Out of scope for the first release:** iPhone and iPad (phase 6), several administering devices (VD-07), storage of records on a relay (VD-27), the optional new scan after a removal (Q-22), and automatic updates (KR-140).

**Evidence so far.** Trials on 2026-12-23 and 2026-12-28 used throwaway code on one Linux amd64 computer (plan, section 5). Two `tsnet` nodes paired from one string without a Tailscale account. TLS 1.3 with X25519MLKEM768 and pinned ML-DSA-65 certificates worked inside that connection, directly and through a relay. An unexpected device key and a changed secret were refused.

**Not tested:** two real computers, macOS, Windows, iOS, real routers, mobile networks, Tailscale's public relays, the contact address, and joining locally without a relay.

## 2. System, assets and trust boundaries

A **group** is a set of people and their devices, such as Home or Office. It contains one personal vault per person and any number of shared vaults. One app can hold several groups, which share no keys (VD-34, SEC-V18). The design targets 6 to 20 devices per group (VD-20) and is tested with 25 simulated devices (KR-062).

![Components of the app and the connection between two devices](diagrams/vault-components.png)

Figure 1. Planned components. Only `peer` uses `tsnet`, the package of Tailscale that puts a network node inside a program.

Table 2. Assets and the main control for each.

| Asset | Main control | IDs |
|---|---|---|
| Entries: passwords, titles, URLs, notes, one-time code setup keys | AES-256-GCM under a key derived from vault key and group key | SEC-V03, KR-074 |
| Group key and vault keys | Wrapped locally; delivered by HPKE to enrolled devices only | SEC-V14, KR-071, KR-079 |
| Authority over membership | Group signing key on one device; recovery key above it | SEC-V16, SEC-V19 |
| Device identity | ML-DSA-65 key pair that never leaves the device | SEC-V02, KR-027 |
| Completeness and order of records | Signature, sequence number and link to the author's previous record | SYN-06, KR-050 |
| Metadata: who syncs with whom, and when | Partly protected; see section 6 | NET-08, NET-11, GAP-49 |

The design has these trust boundaries:

- Between the app and the network. Local networks, routers and relays are untrusted. An address is never an identity (NET-01).
- Between a member device and the rest of the group. Each device checks signatures, roles and record numbers itself, including on records passed on by others (SYN-09, KR-058).
- Between the open and the locked state of a group. Session keys stay usable while locked. Entry keys do not (SEC-V15).
- Between the Go core and the web view. The interface receives a password only when the user reveals it (SEC-V10).
- Between groups on one device. Keys and stores are separate, but malware on the device crosses this boundary (GAP-47, plan section 5).

## 3. Adversaries

Table 3. What each adversary can and cannot do according to the documents.

| Adversary | Can | Cannot | IDs |
|---|---|---|---|
| Relay operator | See IP addresses, network keys, relay addresses, times and volumes; delay or block traffic; link two groups on one device by IP address and time | Read or alter records undetected; join a group | NET-03, GAP-49 |
| Network attacker, also recording traffic for a later quantum computer | Block traffic; observe the local presence announcement | Read sessions or impersonate a device, as long as X25519 or ML-KEM-768 holds for secrecy and ML-DSA-65 holds for identity | SEC-V01, SEC-V02, VD-08 |
| Interceptor during joining who has the code | Attempt to stand between the two devices | Pass the number comparison, except with a chance of about 1 in 1,000,000 per attempt, if the users compare the numbers | SEC-V17, KR-036 |
| Stranger who knows a contact address | Send packets, which consume some processing | Have a message accepted, or receive a reply | NET-06, GAP-37, KR-144 |
| Reader of a shared vault | Read and copy all its entries; create a record that other devices refuse | Have a change accepted. This rests on refusal by the other devices, because a reader holds the vault key | Q-06, KR-058 |
| Removed member or device | Keep passwords copied earlier; keep a copy of the data if the app is modified or stays offline; sync with devices that have not learned of the removal | Read records written under the new keys; open a session with a device that knows of the removal | GAP-31, GAP-51, SEC-V07 |
| Thief of a locked device | Guess the master password offline against Argon2id, without lockout. See section 9, item 5, for the keys that stay usable | Read entries without the master password or an enrolled face or finger | Q-09, Q-10, SEC-V15 |
| Holder of an unlocked device, or malware on it | Read everything in the open groups; add further devices in the name of the same member (section 9, item 6) | Admit a new person, unless it is the administering device | GAP-17, SEC-V16, KR-037, KR-128 |
| Holder of a lost administering device who can unlock it | Sign membership changes that compete with the group's until recovery; still be accepted by devices that have not learned of the recovery | Prevail over a change signed with the recovery key | GAP-41, VD-41, KR-042 |
| Holder of the recovery kit | Manage the group and open its backups, given a device of the group or a backup file | Open personal vaults of other members or any other group | KR-111, VLT-19, SEC-V18 |

**Stated as not protected** (plan, section 5): malware on an unlocked device; a member who copies passwords before removal; groups on one device against malware there. Anyone enrolled in Touch ID or Windows Hello on a device can open the groups where it is switched on.

## 4. Security decisions

Table 4. Main decisions, with the alternatives that the documents record.

| Decision | Status | Reason | Rejected alternative | ID |
|---|---|---|---|---|
| Connect through `tsnet` without a Tailscale account | Settled; the method is proposed (plan, section 4) | The joining code can carry what two devices need. The app must follow changes in `tsnet` | Not recorded | VD-43 |
| Own device key pairs plus a shared group key | Settled | Entries stay protected if public-key algorithms are broken later | Not recorded | VD-21 |
| Standard TLS 1.3 with pinned ML-DSA-65 certificates inside the `tsnet` connection | Default | One protocol on all paths, no custom handshake; `tsnet` proves identity with X25519 only | QUIC, used up to plan version 0.14 | VD-08 |
| ML-DSA-65 alone, with a version field | Default | Less code, 64 bytes less per signature | Hybrid with Ed25519, which protects against a flaw in the newer algorithm. "A reviewer may prefer it" | VD-09 |
| One administering device per group (Q-34), transferable | Default | Avoids conflicting membership changes made offline | Several administrators | VD-07 |
| Separate group signing key pair | Default | Proves who may change the group | Not recorded; sharing the key would let any stolen device admit others | VD-30 |
| Recovery key separate from the group signing key | Default | A change signed with it always prevails | A copy of the signing key in the kit; the lost device would then have equal authority | VD-41 |
| 128-bit single-use secret in a code of about 28 characters | Default | Short, and holds neither a private key nor the group key | A word-based code: easier to read aloud, but needs a word list | VD-23 |
| Joining from any network | Settled | Joining is not limited to the local network | Local joining only | VD-28 |
| New group key delivered automatically after a removal | Default | Scanning on up to 20 devices is laborious | A new scan on each device, independent of public-key algorithms; kept as an option | VD-19 |
| Latest timestamp is current; other values are kept and flagged | Default | A wrong clock must not lose a password | Discard older values | VD-24 |
| Only devices of a vault's members carry the vault | Default | Hides activity in personal vaults | Any device may carry vaults that it cannot open | VD-17 |
| Relay does not store records | Default | One computer left on has the same effect | Storage on the relay: quotas, deletion rules, more metadata | VD-27 |
| Relays from Tailscale's public list, DERP protocol | Settled (list), default (DERP) | The project runs no relay; `tsnet` uses DERP | TURN, which needs a second service for contact | VD-25, VD-29 |
| One master password per group and device | Settled | Groups open separately | One password for all groups | VD-35 |
| One recovery kit and backup per group | Settled | A kit gives no access to another group | Not recorded | VD-36 |
| Entries may be copied to another group, after a warning | Settled | The user sees who can read the copy. The copies can drift apart (GAP-48) | Not recorded | VD-37 |

## 5. Cryptography and keys

### 5.1 Algorithms

Table 5. Planned algorithms and parameters. Symmetric content keys have 256 bits, and all public-key operations of `peer` are post-quantum or hybrid.

| Purpose | Mechanism | IDs |
|---|---|---|
| Session | TLS 1.3, X25519MLKEM768 only, both sides pinned to ML-DSA-65 certificates. A classical-only peer is refused. Go may select AES-128-GCM and the app cannot change this | SEC-V01, KR-028, GAP-16, Q-05 |
| Proof of the group key | HMAC-SHA-256 over the TLS exporter value, with one label per direction and constant-time comparison | KR-022, KR-030, GAP-34 |
| Key delivery | HPKE with MLKEM768-X25519; 1,168 bytes per key and device, 29,200 bytes for 25 devices | KR-039, KR-079 |
| Entry encryption | AES-256-GCM. HKDF derives the key from the vault key and the entry part of the group key. Entry, vault and group identifiers and the version are authenticated | SEC-V03, KR-074 |
| Signatures | ML-DSA-65, 3,309 bytes each | SEC-V02, VD-09 |
| Master password | Argon2id wraps random keys, with a separate salt per group. Assumed minimum: 3 passes, 64 MiB, 4 lanes; at least 12 characters | SEC-V05, KR-071, Q-09, Q-31 |
| Exchange of device records | "Authenticated encryption" with keys derived by HKDF from the code secret (joining) or the group key (contact address). The cipher is not named | KR-035, KR-144 |
| Device identifier | SHA-256 of the public identity key | KR-022 |

Every record and session carries an algorithm version, and an unknown version is refused (SEC-V04). WireGuard inside `tsnet` is an additional outer layer on which the guarantees do not rely (GAP-15).

### 5.2 Key inventory

![Keys of a device and of the group](diagrams/vault-keys.png)

Figure 2. Keys on a device. The figure shows both receiving key pairs (Q-30) and the two parts of the group key.

Table 6. Keys, holders and lifetime. All keys are separate for each group (SEC-V18).

| Key | Purpose | Held by and stored | Usable while locked | Replaced |
|---|---|---|---|---|
| Transport key pair, ML-DSA-65 | Identity in sessions | One device, OS key store | Yes | Not described |
| Record-signing key pair, ML-DSA-65 | Signs records | One device, wrapped under Argon2id (GAP-18) | No | Not described |
| Receiving key pair 1, HPKE | Receives the new session part | One device | Yes (Q-30) | Not described |
| Receiving key pair 2, HPKE | Receives the group key and vault keys | One device | No (Q-30) | Not described |
| Network key of `tsnet` | Address and WireGuard identity | One device | Yes (KR-027) | With the group key; the device signs the new one (KR-039) |
| Group key, session part | Proof in each session | All devices of the group, OS key store | Yes (SEC-V15, Q-03) | When a device or person is removed, and at recovery |
| Group key, entry part | Input to entry keys | All devices of the group, wrapped | No | With the session part |
| Vault key, one per vault | Input to entry keys | Devices of the vault's members, wrapped | No | Removal from the vault or group, and recovery. Older keys are kept to read older entries (KR-039) |
| Group signing key, ML-DSA-65, private | Signs new people, removals, handover | Administering device only, never unprotected in the key store (KR-072, KR-073) | No | At handover and recovery |
| Recovery key | Appoints a new administering device; opens the group backup | Secret in the printed kit; public half on every device (Q-02) | Not on a device after the kit check | At recovery, or after a handover by entering the old kit (KR-123) |
| Member's own kit | Opens the backup of that member's personal vault only | The member (VLT-19, Q-16) | Not applicable | Not described |
| Joining secret, 128 bits | Authenticates a join | Two devices, in memory only (KR-034) | Not applicable | After one use or 10 minutes (Q-08) |

With Touch ID or Windows Hello switched on for a group, the OS key store also holds a key that opens the group. The system releases it only after a successful check (KR-116, KR-117). A missing key store item produces an error and never a silent new identity (KR-072, KR-073).

Changing the master password wraps the keys again on that device. It neither encrypts entries again nor affects other devices (KR-118).

## 6. Protocols

### 6.1 Creating a group

Sources: WALKTHROUGH section 2, KR-029, KR-076, KR-111, KR-113. Diagram: [new group](diagrams/vault-new-group.png).

1. The user chooses a group name and a master password.
2. The device creates its key pairs, the group key, the group signing key pair, the recovery secret and the vault keys.
3. The device signs the first member list. It names the administering device and the public group signing and recovery keys.
4. The app prints the recovery kit. The user types it back, and the app opens a small test backup with it.
5. After a successful check, the app erases the recovery secret from the device.

**Failure behaviour.** A mistyped kit is refused, the key is kept and the user can try again. The check may be postponed; the recovery key then stays on the device, wrapped under the master password (Q-32). A crash leaves a complete group or none.

### 6.2 Joining as a new person

Sources: plan section 4, WALKTHROUGH section 3, KR-034 to KR-036, KR-047, KR-081, KR-085, KR-086.

The code has 21 bytes: version (1), relay region (2), secret (16) and checksum (2). It is shown as a QR code and as base58 text. It works once, for 10 minutes (Q-08), and ends after 5 failed proofs, on cancel, or when the app closes.

![Joining of a new person's device](diagrams/vault-new-member.png)

Figure 3. Joining of a new person.

Table 7. Messages and checks when a new person joins.

| Step | Who sends what | What is verified |
|---|---|---|
| 1 | Both devices derive a temporary relay address, a local tag and encryption keys from the secret. The inviting device waits there | Checksum of the typed code |
| 2 | Each device sends its device record: network key, group address, region, internet addresses | Encryption and authentication under keys from the secret |
| 3 | `tsnet` connects the devices; TLS 1.3 starts inside | The newcomer can reach the joining service only |
| 4 | Each side proves that it knows the secret, bound to the TLS session | Failed proofs are counted |
| 5 | Each side commits to its device key and then opens it. Both show six digits derived from both keys | A key that differs from the commitment is refused. The administrator compares the digits (SEC-V17) |
| 6 | The administrator approves | Before approval, the newcomer receives no group key, member list or names |
| 7 | The newcomer sets a master password. The administering device signs the member list and sends the group key, member list, and keys and entries of the chosen shared vaults | The group key is additionally encrypted under a key from the secret. Personal vaults of other people are not sent |

The comparison is mandatory through the relay (SEC-V17) and assumed for local joins (Q-07).

Table 8. Failure behaviour when joining.

| Event | Planned result |
|---|---|
| Code mistyped | The checksum refuses at least 9,990 of 10,000 mistyped codes; the proof of the secret fails for the others |
| Code expired or used | Refused; the user asks for a new code |
| Numbers differ, or approval is refused | The invitation ends, both sides are told, the member list is unchanged |
| Stranger at the temporary address | Refused, and learns nothing. The inviting device leaves the address within 5 s of the end of the invitation |
| Connection lost before approval | KR-047 and KR-085 disagree (section 9, item 8) |
| Connection lost after approval | The device completes the join after reconnecting, or is shown as not completed and can be removed |
| App closed before a password is set | The new device keeps no keys and is listed as unfinished |

### 6.3 Adding a further device of a member

Sources: WALKTHROUGH section 4, KR-037. Diagram: [further device](diagrams/vault-further-device.png).

An existing device of the member creates the code, and the member compares the digits there (Q-41). That device signs the addition itself, without the administrator (VD-07). The other devices accept it only for the same person and refuse an addition for another person or a role change. No private key of the first device is sent.

### 6.4 Session establishment and exchange of records

Sources: KR-028, KR-030, KR-032, KR-033, KR-054 to KR-060, KR-062.

![Sync between two devices](diagrams/vault-sync.png)

Figure 4. One sync session.

1. One device connects through `tsnet`, on a local, direct or relayed path.
2. TLS 1.3 authenticates both device keys against the member list.
3. Each side proves possession of the session part of the group key. This must be the first message and arrive within 10 s.
4. The devices exchange the member list before any record. A device that the list removes is refused.
5. The devices compare clocks. The app warns above 2 minutes, or 30 s on a device that shows one-time codes (SYN-13). It never adjusts a clock.
6. Each side states the last record number that it holds per author, and the other sends the missing records from any author.
7. The receiver checks each record before storing it or passing it on.

A record names its group, vault, author device, sequence number, link to the author's previous record, replaced versions, UTC time, key number and payload, and is signed (KR-050). A session carries records of one group only (SEC-V18). At most 3 sessions run per group (Q-28).

**Member list.** The list is a base signed with the group signing key, plus additions signed by members' own devices. The result does not depend on the order of arrival. An addition that a device signed after its own removal is void, and an older list is ignored (KR-023, KR-031).

Table 9. Failure behaviour during sync.

| Event | Planned result |
|---|---|
| Wrong device key, wrong group key, classical-only peer, unknown version | Session refused with a specific error code (KR-022) |
| Altered record, unknown author, no write right, wrong group or vault | Record refused, neither stored nor passed on |
| Same author and number with different content | Both records are reported (KR-056). Their treatment is left to the planned `doc/REPLICA_SPEC.md` |
| Own store restored from an old copy, so that a number would be used again | Detected before the new record is written (KR-053) |
| Gap in an author's sequence | Reported to the user (SYN-06, KR-125) |
| Newest records withheld by a peer | **Undetectable** by the protocol; visible only as an old sync time (SYN-06, SYN-07) |
| Record after a removed device's last accepted number | Refused (Q-27) |
| Connection lost | Sync resumes without loss or duplication (SYN-05); an unresponsive partner is dropped after 60 s |

### 6.5 Introduction to a device that was offline

Sources: NET-16, GAP-56, KR-144.

A device that joined through device A is unknown to device B until B has the new member list, and `tsnet` ignores unknown devices. Each device therefore has a contact address, derived from the session part of the group key and its device identifier.

1. The newcomer leaves the signed addition and its own device record at B's contact address, sealed with a key derived from the group key.
2. B checks the seal and the signature, adds the newcomer to its list and connects.
3. A damaged, oversized, wrongly sealed or unsigned message is discarded without a reply.

The contact address changes with the group key. The old address stays in use until all remaining devices confirm the new key (Q-24). This mechanism has not been tested; phase 2 covers it.

### 6.6 Conflicts

Sources: VD-24, SYN-03, SYN-04, SYN-14, KR-057, KR-096, KR-097. Diagram: [conflict](diagrams/vault-conflict.png).

- An edit made with knowledge of another replaces it, even if the clock is wrong.
- Independent edits to different fields are combined.
- For independent edits to one field, the latest timestamp is current, and the higher device identifier decides a tie. The other values are kept and flagged.
- If one device deletes an entry while another edits it, the entry remains with the edit.

A member with a clock set to the future can make their value current in an independent conflict. The competing value stays visible.

### 6.7 Removal and key replacement

Sources: WALKTHROUGH section 8, KR-038, KR-039, KR-059, KR-079, KR-102, KR-103.

![Removal of a member](diagrams/vault-remove-member.png)

Figure 5. Removal of a member.

1. The administering device signs the removal. It names the last accepted record number of each removed device (Q-27).
2. It creates a new group key and new keys for the shared vaults concerned, wrapped for each remaining device with HPKE.
3. Remaining devices receive the change at their next sync. From then on they refuse the removed device and do not write under the old key.
4. A remaining device that still has the old key may open a session that carries only the member list and wrapped keys (Q-24).
5. The removed device receives only the signed removal. Its app then deletes the group's data, also while locked (VLT-16, KR-126).
6. When all remaining devices have confirmed, they erase the old session keys, network keys and contact addresses.
7. The app lists every entry that the removed person or device could read, so that the passwords can be changed at the websites (VLT-06).

Removing a person from one shared vault replaces only the key of that vault (Q-04). For a personal vault, another device of the same person replaces the key at its next sync. If there is none, the key is not replaced (Q-40).

**Limits.** Until a device learns of the removal, it accepts the removed device and may write under the old key (GAP-31, SEC-V07). The screen shows which devices have not confirmed. Delivery of the new key relies on hybrid HPKE alone (VD-19). Records written before the removal stay readable to anyone who kept the old keys.

### 6.8 Leaving

Sources: KR-038, KR-126, Q-23, Q-38.

1. The member confirms. The app deletes the records, keys, key store items and settings of the group from the device at once. Other groups are unaffected.
2. The device tries for 10 s to send a signed notice.
3. The administrator confirms the removal, and the key replacement of section 6.7 follows.

Without a connection the member must tell the administrator directly. Until the administrator confirms, the member list and the keys do not change. The administering device cannot leave before it hands over administration. An interrupted deletion is completed at the next start.

### 6.9 Handing over administration

Sources: KR-040, KR-123.

The new device creates its own group signing key pair. The old device signs the new public key and then erases its own private key, so no private key is transferred. After an interruption, exactly one device administers the group. An offline target leaves the administration where it was until the target accepts.

The recovery kit stays valid until the new administrator enters it and prints a new one. The old kit still opens older group backups, which contain the former administrator's personal vault (Q-39).

### 6.10 Recovery with the kit

Sources: WALKTHROUGH section 9, KR-041, KR-042, KR-121.

![Recovery after the loss of the administering device](diagrams/vault-lost-admin.png)

Figure 6. Recovery after the loss of the administering device.

1. The user enters the kit on another device and sets a master password.
2. A device inside the group fetches the latest member list. A device outside it also needs the backup file (Q-25).
3. The user removes the lost device and any device that they do not recognise.
4. The device creates a new group signing key pair, recovery key and group key, and new keys for the vaults that it can open.
5. It raises the recovery number by 1 and signs the change with the old recovery key.
6. The user prints and checks a new kit. Devices that know the change refuse the old one.

The higher recovery number always wins. If two recoveries have the same number, the change with the lower SHA-256 value wins (Q-26). A raised number signed with a group signing key is refused. Later changes signed with the old group signing key are ignored.

**Failure behaviour.** A mistyped or foreign kit is refused without any change. A crash before the change is stored leaves the group as it was. Devices that have not learned of the recovery still accept the lost device. If the kit and the administering device are both lost, administration cannot be repaired (KR-121). A lost kit cannot be replaced, and the way out is a new group (Q-35).

## 7. Data exposure and local protection

### 7.1 Network metadata

![Local, direct and relayed paths](diagrams/vault-network-paths.png)

Figure 7. Network paths. The session protection is the same on all three.

Table 10. Data visible outside the group.

| Observer | Visible | Reduced by |
|---|---|---|
| Relay operator | IP addresses, network keys, relay and contact addresses, times, volumes, and the app name if it is sent | Addresses that differ per group and change with the group key (NET-08, NET-11); a separate relay list, or no relay, per group (KR-115) |
| Local network | That the app is present; traffic times and volumes | The announcement contains no device identifier, group name or personal name in clear (KR-024, KR-048) |
| Host of the relay list | A download over HTTPS, at most once a day | A copy in the app; the last valid copy is kept (NET-12, KR-045) |

The app must not register with an outside control server, upload logs, or connect to an address outside the group and its relay list (NET-15, GAP-57). In the trial, `tsnet` attempted log upload and connections on the ordinary network by default. The app must block both.

### 7.2 Local data

- **Store.** SQLite, in a folder readable by the current user only. Someone who copies the store sees device and vault identifiers, record counts, sizes and causal order. Titles and URLs are encrypted (KR-070).
- **Locking.** The app starts locked. All groups lock after inactivity (first value 5 minutes), on sleep, on screen lock and on request (SEC-V08, KR-078, KR-110).
- **Wrong password.** A message appears. There is no lockout or erasure (Q-10).
- **Memory.** Secrets are kept in byte slices and zeroed on lock. Complete wiping is not possible in Go or JavaScript (GAP-17).
- **Clipboard.** A copied secret is cleared after 60 s (Q-08) if the clipboard still holds it, and when the app closes. It is marked as concealed on the Mac and excluded from history and cloud clipboard on Windows (KR-082, KR-083). Other software can read the clipboard before it is cleared.
- **Logs.** Secrets must not appear in logs, crash reports or window titles. The app sends no reports by itself (SEC-V09, KR-128). The app cannot prevent a memory dump by the operating system.
- **Web view.** Built-in content only, strict content security policy, no inline script or `eval`, inspector off in production (SEC-V12, KR-068). One-time codes are computed in the Go core (KR-093).
- **CSV import.** The source file is in clear text. The app advises the user to delete it (KR-124).

### 7.3 Backup and recovery kit

A group backup is one encrypted file, opened with the kit of that group (VLT-17). A device that holds only the public half of the recovery key can write it (KR-112). It is assumed to contain the member list, all shared vaults and the administrator's personal vault (Q-33). Personal vaults of other members are excluded. Group name, titles and URLs do not appear in clear. Restoring never replaces a newer value.

The kit is a bearer secret: whoever holds it can manage the group and open its backups, and the printed page says so (KR-111). The kit may be saved as a PDF, in which case the app tells the user to print and delete the file (Q-32).

## 8. Limits, open points and supply chain

### 8.1 Accepted limits and owner actions

[GAPS.md](GAPS.md) lists 49 gaps: 37 have a rule and planned work, 7 are accepted limits and 5 need an action by the owner.

Table 11. Accepted limits and gaps that need the owner.

| ID | Type | Content |
|---|---|---|
| GAP-16 | Accepted | The session cipher may be AES-128-GCM |
| GAP-17 | Accepted | Secrets cannot be wiped completely from memory |
| GAP-44 | Accepted | An entry with password and one-time code setup defeats two-step sign-in if the vault is compromised |
| GAP-48 | Accepted | An entry copied to another group is not updated with the original |
| GAP-49 | Accepted | A relay can link two groups by IP address and time |
| GAP-51 | Accepted | Deletion on a removed device is not certain |
| GAP-53 | Accepted | A user may choose the same master password for every group |
| GAP-19 | Owner | Signing certificates for releases (OA-4) |
| GAP-20 | Owner | Independent reviewer to be appointed (OA-5) |
| GAP-22 | Owner | Hardware for the iOS phase (OA-6) |
| GAP-36 | Owner | Permission to use Tailscale's relays (OA-1). Whether its terms bind a user without an account is NOT VERIFIED |
| GAP-52 | Owner | Rights to the name Krypton (OA-3), NOT VERIFIED |

### 8.2 Assumptions that affect security

The owner has not confirmed these. A different answer changes the design.

Table 12. Unconfirmed assumptions with a security effect.

| Topic | Assumption | ID |
|---|---|---|
| Locked state | Transport key and session part of the group key stay usable | Q-03 |
| Keys after removal | Group removal: group and vault keys. Removal from one vault: that vault key only | Q-04 |
| Reader role | Enforced by refusing records | Q-06 |
| Number comparison | Also used for local joins; confirmed by the member for their own devices | Q-07, Q-41 |
| Argon2id minimum | 3 passes, 64 MiB, 4 lanes (RFC 9106, second recommended option) | Q-09 |
| Wrong password | No lockout | Q-10 |
| Old keys | Kept until all remaining devices confirm | Q-24 |
| Two recoveries at once | Lower SHA-256 value wins | Q-26 |
| Receiving keys | Two pairs per device | Q-30 |
| Recovery kit | Check may be postponed; a PDF is allowed | Q-32 |
| Personal vault key | Replaced only by another device of the same person | Q-40 |

### 8.3 Dependencies and release controls

Table 13. Dependencies with a security effect.

| Dependency | Risk | Control |
|---|---|---|
| `tailscale.com` v1.106.8 (`tsnet`) | 366 packages, about 20 MB; API stability for outside users NOT VERIFIED (GAP-38) | Pinned version, used only inside `peer` |
| Control server inside the app | The control protocol can change with each release (GAP-55) | Answers only the requests that the node makes; tests with real nodes before every update |
| Go 1.27.4 standard library | Provides TLS, ML-DSA, HPKE, AES-GCM and HKDF | No custom cryptographic primitive; GAP-34 describes the custom combination |
| `golang.org/x/crypto/argon2`, `modernc.org/sqlite` | Outside the standard library | SQLite behaviour is checked in phase 0 (VD-10, KR-009) |
| Wails v3.2.0, Svelte | Host and content of the web view | Limits in section 7.2 |
| Tailscale's public relays | No guarantee of service (VD-25) | Configurable list; local sync works without a relay (NET-07) |

The planned release controls are:

- A person other than the author reviews the specifications of `peer` and `replica` before coding (KR-025, KR-051).
- The external review covers a tagged commit. Findings of the two highest severities must be corrected (KR-132 to KR-134).
- The release process uses a protected environment, pinned actions, attestation and SHA-256 sums (KR-137).
- Mac builds are signed and notarised, and Windows builds are signed (PLT-05, KR-138, KR-139).
- Updates are manual, and the project runs no update server (KR-140).
- A recovery drill and a release gate precede publication (KR-141, KR-142).

## 9. Contradictions and silences in the documents

These points were found while this bulletin was written. The source documents have not been changed.

Table 14. Points that the documents leave open or answer differently, in order of estimated security effect.

| No. | Type | Point | Sources |
|---|---|---|---|
| 1 | Silent | Old group keys, network keys and contact addresses stay until all remaining devices confirm. No rule covers a device that never returns, so the old key could stay in use without limit | Q-24, KR-039 |
| 2 | Silent | The recovery key has a public half that verifies signatures and also lets a device write a backup. Its algorithms, and how one printed secret serves both uses, are not specified | Q-02, KR-041, KR-112 |
| 3 | Silent | The nonce construction for entries, the cipher that wraps keys under Argon2id, and the cipher for device records are not named. The only stated check is a test that finds no repeated nonce in 100,000 entries | KR-071, KR-074, KR-144 |
| 4 | Contradiction | The walkthrough and KR-121 say that recovery creates new vault keys. KR-042 leaves the keys of vaults that the recovering device cannot open, although the lost device may hold them | WALKTHROUGH section 9, KR-042, KR-121 |
| 5 | Silent | The documents do not state what a thief with access to the operating system account gains from a locked device. The transport key and the session part are usable there, so sessions and the contact address may be too | SEC-V15, Q-03, SYN-08 |
| 6 | Silent | No limit is given for the further devices that a stolen, unlocked member device can add. The key that signs such an addition is not named | VD-07, KR-037 |
| 7 | Contradiction | SEC-V19 limits the recovery key to paper after the kit check, and VD-41 says that no device keeps it. Q-32 allows an indefinite delay of the check, with the key on the administering device, and a PDF copy | SEC-V19, VD-41, Q-32, KR-113 |
| 8 | Contradiction | If the relay is lost before approval, KR-047 lets the same code be used again until it expires. If the connection is lost while the numbers are compared, KR-085 requires a new code | KR-047, KR-085 |
| 9 | Contradiction | KR-027 keeps the network key and one receiving pair usable while locked. KR-071 to KR-073 name only the transport key and the session part. VD-49 settles the rule; the texts of KR-071 to KR-073 are still to be changed | KR-027, KR-071, KR-072, KR-073, Q-30 |
| 10 | Silent | KR-071 does not name the group signing key among the keys wrapped under the master password. KR-072 and KR-073 only forbid storing it unprotected | KR-071, KR-072, KR-073 |
| 11 | Silent | The documents do not say which part of the group key seals messages at the contact address. This decides whether a locked device can process them | NET-16, KR-144 |
| 12 | Silent | SEC-V07 does not say who replaces the key of a personal vault. The assumption Q-40 leaves that key unchanged if the person has no other device | SEC-V07, Q-40 |
| 13 | Contradiction | SEC-V17 names the administrator as the person who confirms the digits. For further devices, Q-41 names the member | SEC-V17, Q-41 |
| 14 | Contradiction | VLT-19 forbids the group kit from opening personal vaults of other members. After a handover, the kit still opens older backups that contain the former administrator's vault | VLT-19, Q-39 |
| 15 | Silent | Whether a new member of a shared vault receives the earlier passwords of its entries is not stated | KR-086, KR-100 |
| 16 | Contradiction | KR-115 expects the app to give its name to a relay. `tsnet` v1.106.8 has no setting for this | KR-115, NET-14, GAP-36 |
| 17 | Unclear | KR-081 accepts a code typed in lower case, but base58 distinguishes upper and lower case | KR-081, VD-23 |

The project already records items 12, 13 and 14 as assumptions.

## 10. Questions for the reviewer

KR-132 requires the review package to ask questions 1 to 4. Questions 5 to 8 follow KR-025, and the others follow from section 9.

1. Is the group key mixed in above TLS and HPKE in a sound way, in particular the HMAC over the TLS exporter and the HKDF input for entry keys (GAP-34)?
2. Does the recovery rule always end the authority of the lost administering device (VD-41)?
3. Is ML-DSA-65 alone acceptable, or should signatures be hybrid with Ed25519 (VD-09)?
4. Is AES-128-GCM acceptable as the session cipher (GAP-16)?
5. Can a removed device read new records or rejoin, including through a device that has not learned of the removal (GAP-31)?
6. Can a proof of the group key or of the joining secret be replayed or reflected (KR-022, KR-035)?
7. Can a relay operator join a group or influence the six-digit comparison (SEC-V17)?
8. Is each secret unavailable when it should be, especially while the group is locked (SEC-V15)?
9. Which rule should end the use of an old group key when a remaining device never returns (Q-24)?
10. Which algorithms and derivations should the recovery secret use for signing and for backup encryption (Q-02)?
11. Which nonce construction should entry encryption use, given independent devices that write under the same vault key (KR-074)?
12. Are the Argon2id minimum and the 12-character limit sufficient without a lockout (Q-09, Q-10, Q-31)?
13. Should the administrator approve further devices of a member, or should their number be limited (VD-07)?

## 11. Traceability

Table 15. Topics of this bulletin and their sources. The complete coverage tables are in [stories/README.md](stories/README.md), sections 7 and 8.

| Topic | Section | Requirements | Decisions and assumptions | Gaps | Stories |
|---|---|---|---|---|---|
| Sessions | 5.1, 6.4 | SEC-V01, SEC-V02, SEC-V04, SEC-V14, NET-01 | VD-08, VD-09, Q-05 | GAP-10, GAP-15, GAP-16, GAP-34 | KR-022, KR-027, KR-028, KR-030 |
| Key storage and locking | 5.2, 7.2 | SEC-V05, SEC-V08, SEC-V15 | VD-35, Q-03, Q-09, Q-10, Q-30 | GAP-17, GAP-18, GAP-53 | KR-071, KR-072, KR-073, KR-078, KR-110, KR-116, KR-117, KR-118 |
| Entry encryption | 5.1 | SEC-V03 | VD-21 | GAP-34 | KR-070, KR-074 |
| Creating a group | 6.1 | SEC-V16, SEC-V19 | VD-30, VD-41, Q-02, Q-32 | GAP-14, GAP-50 | KR-029, KR-076, KR-111, KR-113 |
| Joining | 6.2, 6.3 | SEC-V06, SEC-V17, NET-09, NET-10, SYN-10 | VD-23, VD-28, Q-07, Q-08, Q-41 | GAP-30, GAP-35, GAP-40 | KR-034, KR-035, KR-036, KR-037, KR-047, KR-081, KR-085, KR-086, KR-100 |
| Contact address | 6.5 | NET-06, NET-08, NET-16 | Q-24 | GAP-37, GAP-56 | KR-144 |
| Sync and records | 6.4 | SYN-01, SYN-05, SYN-06, SYN-07, SYN-09, SYN-13 | VD-20, VD-22, Q-27, Q-28 | GAP-32, GAP-33 | KR-050, KR-053, KR-054, KR-056, KR-058, KR-062 |
| Conflicts | 6.6 | SYN-03, SYN-04, SYN-14 | VD-24 | GAP-33 | KR-057, KR-096, KR-097 |
| Removal and leaving | 6.7, 6.8 | SEC-V07, VLT-06, VLT-16 | VD-19, Q-04, Q-23, Q-24, Q-27, Q-38, Q-40 | GAP-31, GAP-51 | KR-038, KR-039, KR-059, KR-079, KR-102, KR-103, KR-126 |
| Handover and recovery | 6.9, 6.10 | SEC-V16, SEC-V19, VLT-09 | VD-07, VD-41, Q-25, Q-26, Q-35, Q-39 | GAP-14, GAP-41 | KR-040, KR-041, KR-042, KR-121, KR-123 |
| Roles | 3 | VLT-05 | Q-06, Q-34 | GAP-14 | KR-058, KR-099, KR-101 |
| Separate groups | 2, 5.2 | SEC-V18, NET-11, VLT-15, VLT-18 | VD-34, VD-36, VD-37 | GAP-47, GAP-48, GAP-49 | KR-061, KR-105, KR-106, KR-107, KR-109, KR-130 |
| Relays and metadata | 7.1 | NET-03, NET-07, NET-12, NET-14, NET-15 | VD-25, VD-29, VD-43, Q-20, Q-36 | GAP-36, GAP-49, GAP-55, GAP-57 | KR-024, KR-043, KR-044, KR-045, KR-115, KR-143 |
| Interface, clipboard, logs | 7.2 | SEC-V09, SEC-V10, SEC-V11, SEC-V12 | Q-08 | GAP-17, GAP-44 | KR-068, KR-082, KR-083, KR-093, KR-128 |
| Backup | 7.3 | VLT-17, VLT-19 | VD-36, Q-16, Q-33 | GAP-54 | KR-112, KR-119, KR-120, KR-122 |
| Review and release | 8.3 | SEC-V13, PLT-05 | OA-1, OA-4, OA-5 | GAP-19, GAP-20, GAP-38 | KR-025, KR-051, KR-132, KR-133, KR-134, KR-137, KR-138, KR-139, KR-140, KR-141, KR-142 |
