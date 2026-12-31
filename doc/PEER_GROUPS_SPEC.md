# Specification of group membership, removal and recovery

| | |
|---|---|
| Status | **reviewed in KR-025**, see [PEER_REVIEW.md](PEER_REVIEW.md). The change of version 3 comes from KR-046 and is not reviewed. The external security review (SEC-V13) follows in phase 5 |
| Specification version | 3 |
| Date | 2026-12-30 |
| Story | KR-023; version 3 from KR-046 |
| Test vectors | `doc/vectors/groups.json`, made by `cd doc/vectors && go run .` |
| Not included | Screens; record formats (KR-050); code text format, temporary address and contact address ([PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md)); kit text (VD-51 in [DECISIONS.md](DECISIONS.md)); backup file (KR-112) |

Of this specification, `sync/peer` implements the invitation of G-55 and the newcomer's proof of G-51 (KR-034). It also implements the create link, the first base, the recovery key (G-06) and the kit check (G-07) (KR-029), without the wrapping under the master password, which is phase 4. Under KR-031, it also implements the formats of section 3 that the member list needs and the order rules G-12, G-13 and G-15. Under KR-032, it also implements the exchange of the member list, G-48 to G-50, and the confirmation of G-16. Under KR-041, it also checks handover and recovery links (G-04), chooses between competing chains (G-10), refuses a replaced recovery key (G-11), and applies a recovery to the member list: a recovery link with a base under it replaces the present list whatever its version, and changes signed by the replaced group signing key are ignored. A rejected competing recovery is reported with `LOST_FORK`. A link applies only when a base under it is present. Working defaults VD-41 and Q-26, not confirmed by the owner. This works on constructed member lists only. `Group.Apply` refuses links with an error, and no link reaches a group's member list, so a group does not apply a recovery yet: the base under the recovery link is `STALE_LINK`, and the exchange ends with `LIST_DIFFERS`. Once links are passed in, a real recovery base, which has a new key number, gives `KEYS_MISSING` until the new keys are built. Under KR-038, it also implements the removal of a device or a person in part of G-17: the new base, the removed entries and one removal notice for each device (G-19), and the list of devices that have not confirmed a removal (G-16). The new group key and the new vault keys of G-17 are not built (KR-039). Not implemented yet: leave notices (G-20, REMAINING_WORK item 47), key messages of other changes (KR-039), storing and sending handover and recovery links, the new keys of a recovery and the entering of a kit (KR-039, KR-040, KR-042), and the introduction of an unknown device and the transport of device records (KR-144). Under KR-035, `sync/peer` also implements the join session of section 12 for a new person, the key messages of section 3.5 for a new person (signer kind 1), the steps that add a person and store a joined group, and loading on a device that is not the administrator. Under KR-036, `sync/peer` also implements the number of G-53 and the answer `NUMBERS_DIFFER` on both sides. Under KR-037, a member's device also approves a further device of its own person in the same join session: the member stores a signed addition (G-03, G-13), the key messages are signed with the member's record-signing key (signer kind 2, G-31), and the administering device stores a new base instead. Other devices refuse an addition for another person, and a device that an addition added cannot add devices until a base lists it (G-13). The rest is planned. The package `peer` in `sync/` also has the device keys and the session of [PEER_SPEC.md](PEER_SPEC.md). All numeric limits are proposed. The assumptions Q-02, Q-04, Q-07, Q-22 to Q-27 are not confirmed by the owner. The sections name each one where it is used.

The sessions, the transport and the key derivation are those of [PEER_SPEC.md](PEER_SPEC.md). This document refers to them by their obligation numbers (P-nn) and does not repeat them.

## 0 Conventions

- Obligations are numbered `G-01` to `G-56`. Section 17 names the vectors that check the objects. The other obligations are checked by reading the trace in G-39 and by the review of KR-025. Refusal names are in the table under `### Refusal rules`.
- Integers are unsigned and big-endian. Sizes are in bytes. Numbers of 1,000 or more have a thousands separator.
- Names of frames, labels, refusals and fields are in backticks.
- "Remaining device" means a device of the evaluated list that is not removed. "Administering device" or "administrator" means the device named by the admin device identifier of the link in force.
- "Chain in force" is the chain that wins under G-10. "Base in force" is the base with the highest version under the last link of that chain, under G-12.
- Tables marked "valid" or "invalid" in the test vectors name the vector and the rule it checks.

## 1 Purpose and scope

A group is a set of devices of one or more persons that share vaults. This document states the formats of the objects that describe a group, and the rules by which each device decides which objects are in force. It covers creation, joining with a code, the member list, further devices, removal, key change, handover of the administering role and recovery from a lost administering device.

Terms:

| Term | Meaning |
|---|---|
| Link | A signed object that starts or continues the chain. Kinds: create, handover and recovery. |
| Chain | The links of one group, each one naming the one before. |
| Base | A signed list of the people, devices, shared vaults, removed devices and cut-offs. It is signed by the group signing key of the link it names. |
| Addition | A signed object by which a device of a member adds a device of the same person. |
| Key number | The number of the group key. It rises at each key change. |
| Old-key session | A session in which one side holds a group key with a lower number than the other side. |
| Cut-off | The last record number accepted in one vault from a device whose person lost access to that vault or became a reader of it, with an optional resume number (G-18). The device stays in the group. A device that leaves the group gets a removed entry instead. |

## 2 Encoding and signed objects

**G-01 Encoding.** Integers are unsigned and big-endian. `text` is the length (2) followed by UTF-8 bytes. `list` is the count (2) followed by its elements. Lists are sorted ascending by their key, compared as bytes, and contain no duplicates. The exception is `relay regions` of a base, which keeps the order in which the administering device gave it, and which contains no duplicates. There are no trailing bytes. An unused field is all zero. Every object body starts with `format` (1), which is 1.

**G-02 Signed objects.** A signed object is the body followed by an ML-DSA-65 signature of 3,309 bytes. The signature has an empty context. It signs the message `krypton/v1/` || label || 0x00 || body, where the label is given in G-03. The digest of an object is the SHA-256 of its signed message, without the signature, because ML-DSA signatures may be randomised. "The SHA-256 of the signed change" (Q-26) means this digest.

**G-03 Signing labels.** The signing key and size of each object are:

| Object | Label | Signed with | Signed size (bytes) |
|---|---|---|---|
| Link | `sign-link` | Create: its own new group signing key. Handover: group signing key of the previous link. Recovery: recovery signing key of the previous link. | 8,539 |
| Base | `sign-base` | Group signing key of the link it names | at most 2,097,152 |
| Addition | `sign-addition` | Record-signing key of the signer device | at most 9,860 |
| Device update | `sign-update` | Transport key of the device | at most 4,442 |
| Confirmation | `sign-confirmation` | Transport key of the device | 3,450 |
| Key message | `sign-key` | Signer kind 1: group signing key of the link it names. Signer kind 2: record-signing key of the signer device. | 4,628 |
| Removal notice | `sign-removal` | Group signing key of the link it names | 3,422 |
| Leave notice | `sign-leave` | Transport key of the leaving device | 3,382 |
| Handover accept | `sign-handover-accept` | Transport key of the target | 5,358 |

Keys are derived as in [PEER_SPEC.md](PEER_SPEC.md) P-42. `derive(secret, label, context)` is that function.

## 3 Bodies

Each table gives the fields in order. The total is the body size. The signed size adds 3,309 bytes.

### 3.1 Link (5,230; signed 8,539)

| Field | Bytes |
|---|---|
| `format` | 1 |
| `kind`: 1 create, 2 handover, 3 recovery | 1 |
| `group identifier` (zero in create) | 32 |
| `previous link digest` (zero in create) | 32 |
| `serial` (create 1, then plus 1) | 4 |
| `recovery number` (create 0, handover unchanged, recovery plus 1) | 4 |
| `last key number` (newest group key number known to the signer; zero in create, where any other value gives `MALFORMED_OBJECT`) | 4 |
| `admin device identifier` | 32 |
| `group signing public key` | 1,952 |
| `recovery signing public key` | 1,952 |
| `recovery receiving public key` | 1,216 |

The last two fields are the public half of the recovery key (G-06).

**G-04 Link rules.** The group identifier is the digest of the create link. A chain has at most 64 links.

- A handover keeps both recovery public keys. It changes the admin device identifier and the group signing key. A handover that keeps the group signing key or the admin device gives `BROKEN_CHAIN`. A handover with other recovery public keys gives `RECOVERY_KEY_CHANGED`.
- A recovery changes both recovery public keys. A recovery that keeps one of them gives `RECOVERY_KEY_REUSED`.
- A recovery with a new administering device (a take-over, R-02) names the last recovery link of the chain, or the create link if the chain has no recovery. It skips any later handover link, and it always makes a new group signing key. Its serial is the serial of the named link plus 1.
- A recovery by which the present administrator replaces the kit names the last link of the chain, while the chain has fewer than 32 links. From 32 links on, such a recovery follows the take-over rule.
- A chain holds at most 63 recoveries. A recovery that would be the 64th gives `LIMIT_EXCEEDED`. A group that has used them is created anew, and the old kit is destroyed (R-03).
- A recovery may keep the group signing key only when the present administrator replaces the kit, so that the admin device identifier equals that of the previous link. A correctly signed recovery that names another administering device and keeps the group signing key gives `BROKEN_CHAIN`. Example: the previous link names device B as administrator, the recovery names device C and carries the group signing public key of the previous link. The receiver refuses it, because the device that lost the kit (B) still holds that key and could sign links with it.

**Key number ceiling (R-01, R-24).** Let `ceiling(r) = 2^31 + r × 2^25`, where r is a recovery number. Under a last link with recovery number r:

- the group key number of a base is at most ceiling(r), and each shared vault key number of that base is at most ceiling(r);
- the last key number of a create or handover link with recovery number r is at most ceiling(r), and the last key number of a recovery link is at most ceiling(r − 1).

A larger number gives `LIMIT_EXCEEDED`, and the chain closes. The ceiling leaves room for the 2^24 that each recovery adds to the key number (G-21). A recovery number is at most 63 (G-04), so the largest ceiling is ceiling(63) = 4,261,412,864, which is below 2^32 and fits the field. The check of a base comes after its signature, the admin device and the removed device checks, and before `KEY_NUMBER_TOO_LOW` (section 14). The check of a link comes after its signature and before the rules that keep or change a key (section 14). Personal vaults (G-17) have no ceiling.

### 3.2 Device entry (6,386 plus the name)

| Field | Bytes |
|---|---|
| `device identifier` (must be the SHA-256 of the transport public key) | 32 |
| `person` | 16 |
| `device name`, a text of 0 to 100 bytes | 2 + 0 to 100 |
| `transport public key` | 1,952 |
| `record-signing public key` | 1,952 |
| `receiving public key 1` | 1,216 |
| `receiving public key 2` | 1,216 |

### 3.3 Base

| Field | Bytes |
|---|---|
| `format` | 1 |
| `group identifier` | 32 |
| `link digest` (the link it names) | 32 |
| `version` (from 1) | 8 |
| `group key number` (from 1) | 4 |
| `key check` | 32 |
| `group name`, a text of 0 to 200 bytes | 2 + 0 to 200 |
| `relay regions`, a list of at most 16, each 2 bytes, in the order of the group, with no duplicate | 2 + 2 per region |
| `relay list address`, a text of 0 to 200 bytes. Empty means the default list of N-28 of [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). Otherwise it starts with `https://`. Only an administering device changes it | 2 + 0 to 200 |
| `people`, a list of at most 64, key = person: `person` 16, `name`, a text of 0 to 200 bytes | 16 + 2 + 0 to 200 each |
| `device entries`, a list of 1 to 64, key = device identifier (section 3.2) | 6,386 plus name each |
| `shared vaults`, a list of at most 64, key = vault identifier: `vault` 16, `vault key number` 4 (from 1), `key pending` 1 (0 or 1), `access`, a list of at most 64, key = person: `person` 16, `role` 1 (1 reader, 2 editor) | 23 + 17 per access entry |
| `removed devices`, a list of at most 256, key = device identifier: `device identifier` 32, `person` 16, `record-signing public key` 1,952, `last record number` 8 | 2,008 each |
| `vault cut-offs`, a list of at most 512, key = the first three fields: `vault` 16, `device identifier` 32, `last record number` 8, `resume record number` 8 (0 means never; otherwise greater than the last record number) | 64 each |

`key check` is `derive(session part, "key-check", empty)` ([PEER_SPEC.md](PEER_SPEC.md) P-42).

The relay list address is a text of 0 to 200 bytes, so the field takes 2 to 202 bytes. A non-empty address must start with `https://`, else the result is `MALFORMED_OBJECT`. A length above 200 bytes gives `LIMIT_EXCEEDED` (R-06). Only an administering device changes it. The relay regions keep the order in which the administering device gave them, and a repeated region gives `MALFORMED_OBJECT`. The administering device changes the regions with a new base version under G-05. The byte layout is the same as in version 2, and a version 2 base whose regions are ascending stays valid. The largest base has less than 2,097,152 bytes, which is the limit of G-03.

The `removed devices` entry keeps the record-signing key, because records that the device wrote before its removal are still checked with it. A removed person need not be in `people`. Every device entry's person and every access person must be in `people`. Vault names are not in the base. Personal vaults are not in the base. The person of a cut-off's device need not have access any more.

**G-05 Base writing.** Each new base has the next version. Under a new link, the first base has the next version, or version 1 if the replaced base had version 2^64 − 1 (G-12). Each new base keeps every removed entry and every cut-off of the base it replaces, and never lowers a key number. The one exception is the first base under a recovery link, which may drop entries under the rule of section 10 for a recovery (R-23). A receiver does not check this against the base it holds, because the result would then depend on which base arrived first. Limit: an administering device that is restored from an old copy could break this rule. That limit is accepted (R-18).

### 3.4 Addition (6,451 plus the name; signed at most 9,860)

| Field | Bytes |
|---|---|
| `format` | 1 |
| `group identifier` | 32 |
| `signer device identifier` | 32 |
| `device entry` (section 3.2) | 6,386 plus name |

An addition has no number and no time. The signer would choose either, so neither would prove when the addition was signed.

### 3.5 Other bodies

| Object | Fields | Body | Signed |
|---|---|---|---|
| Device update | `format` 1, `group identifier` 32, `device identifier` 32, `counter` 8 (from 1), `network key` 32, `relay region` 2, `contact length` 2 (0 to 1,024; senders write 0), `contact bytes` (receivers ignore the content; the addresses come from the signed device record, N-14 to N-18 of [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md)). The vector `device-update` carries the 13 bytes of `admin contact` as an example for the parser only | 109 plus contact length; at most 1,133 | at most 4,442 |
| Confirmation | `format` 1, `group identifier` 32, `device identifier` 32, `link digest` 32, `base version` 8, `base digest` 32, `group key number` 4 | 141 | 3,450 |
| Key message | `format` 1, `group identifier` 32, `link digest` 32, `kind` 1 (1 session part, 2 group key, 3 vault key), `vault` 16 (zero for kinds 1 and 2), `key number` 4, `recipient device identifier` 32, `signer kind` 1 (1 group signing key, 2 record-signing key of the signer device), `signer device identifier` 32 (for signer kind 1: the admin device of the link), `sealed key` 1,168 | 1,319 | 4,628 |
| Removal notice | `format` 1, `group identifier` 32, `link digest` 32, `base version` 8, `device identifier` 32, `last record number` 8 | 113 | 3,422 |
| Leave notice | `format` 1, `group identifier` 32, `device identifier` 32, `last record number` 8 | 73 | 3,382 |
| Handover accept | `format` 1, `group identifier` 32, `current link digest` 32, `target device identifier` 32, `new group signing public key` 1,952 | 2,049 | 5,358 |

The sealed key has 1,168 bytes: 1,120 bytes of HPKE encapsulation, 32 bytes of ciphertext and a tag of 16 bytes, as in [PEER_SPEC.md](PEER_SPEC.md) P-50 to P-54. Its labels are `deliver-session-part`, `deliver-group-key` and `deliver-vault-key`.

Only the device itself can change its network key, relay region or contact address. A device update counts for the device that signs it.

## 4 Recovery key and kit

**G-06 Recovery key.** The kit holds a 32-byte random recovery secret. `derive(secret, "recovery-signing-seed")` is the ML-DSA-65 seed of the recovery signing key. `derive(secret, "recovery-receiving-seed")` is the HPKE seed of the recovery receiving pair, the same pair type as the receiving pairs of devices. The receiving pair serves backups (KR-112). A device that holds only the public half can write a backup.

**G-07 Kit and check.** On creation the secret is kept only wrapped under the master password until the check of the printed kit succeeds, and is then erased (SEC-V19). Q-32 allows the check to be postponed. While the check is postponed, the secret stays wrapped under the master password, and the app reminds the user until the check is done (R-04). The printed copy and the PDF copy that Q-32 allows are both copies of the kit.

**G-08 Replaced kit.** Replacing the kit is a recovery link. A recovery therefore gives a new group key (G-21). A handover keeps both recovery public keys and does not replace the kit (G-04).

## 5 Order rules

**G-09 Principle.** The chain, base and additions in force are a function of the set of valid objects that a device has received. They do not depend on the order of arrival, on a clock or on the confirmations the device has seen.

**G-10 Chain (order rule 1).** A link must follow its previous link (digest, serial, recovery number and group identifier) and carry the right signature. Between two valid chains:

- (a) The higher recovery number wins.
- (b) With the same number, the lower digest of the last recovery link wins (Q-26).
- (c) With the same last recovery link, or with none, the longer chain wins if one contains the other. Otherwise, at the first differing handover link, the lower digest wins.

The caller is told that another chain was rejected. The order is total because any two different valid chains differ in one of these keys: either their recovery numbers differ, or their last recovery links differ (and then their digests differ), or one contains the other, or they differ at a handover link with different digests. A chain is applied only together with a base signed under its last link. Until then the old chain and base stay in force, and the new links are kept and passed on.

No exception depends on local state. A chain that all listed devices have already confirmed still loses to a chain that wins under (a) to (c). Example: X and Y both use the kit. X's recovery removes Y. Y's recovery has the same number and a lower digest. Every device ends with Y's recovery, including X and the devices that had confirmed X's recovery. The removals made only in the losing recovery have no effect, so the app tells the user to repeat them.

**G-11 Replaced recovery key.** A recovery link that names a previous link, but is signed with a recovery signing key of an earlier link of the same chain instead of the one that the previous link names, is refused with `REPLACED_RECOVERY_KEY`. This is checked from the chain alone. A signature by no such key, for example by the group signing key, is `BAD_SIGNATURE`.

Limit, stated plainly: whoever holds a replaced kit can still start a competing chain at the point where that kit was valid. With the same recovery number it wins if its digest is lower, and the signer can try many links. With further links of its own it can reach a higher number. Refusing it by local state would split the group. Therefore the old kit must be destroyed, and the app reports each competing recovery. The limit is accepted (R-03). A chain can reach recovery number 63. The holder of a present kit may not outrank it at that point, and the group must then be created anew. The old kit is destroyed in that case as well.

**G-12 Base (order rule 3).** Only a base under the last link counts. Versions are compared only under the same last link. The higher version wins. With the same version and different digests, the lower digest wins and the caller is told.

**G-13 Additions (order rule 4).** Additions are evaluated as a set against the base, never one by one in arrival order. For each addition, in this order:

1. Its device is in the base: it is already taken in, so there is no effect and no refusal. The entry in the base counts.
2. Its device is among the removed: `REMOVED_DEVICE`.
3. Its signer is among the removed: void, `ADDITION_BY_REMOVED_DEVICE`, whatever its content.
4. Its signer is not in the base: `UNKNOWN_SIGNER`. It is kept aside without effect. At most 256 are kept, those with the lowest digests. A dropped one comes again in a later session.
5. Its signature is valid, else `BAD_SIGNATURE`.
6. Its person is the person of the signer, else `OTHER_PERSON`.

The rest are taken in ascending digest order. Each one whose device identifier is not yet in the list is taken, up to 64 devices in total. A later addition for the same device with other content is `ADDITION_CONFLICT`. An addition beyond 64 devices is `LIMIT_EXCEEDED`, which has no effect. The result is the same for any order, because the set and the digests do not depend on arrival.

A device that came in by an addition can sign additions only after the administrator has taken it into a base. This is a limit.

**G-14 Additions and removal.** Every base that the administrator or a recovering device writes takes in all additions that are valid at that moment and known to it. Before a removal, the app shows which devices the removed device added, because the administrator may want to remove them too. After the removal base, an addition signed by the removed device counts only if its device is already in the base. So a removed or stolen device, and the lost administering device after a recovery (KR-041 criterion 2), cannot add anything, also not with an older-looking or changed addition.

The price: a genuine addition that the administrator did not know at the removal is void too. That device joins again with new keys. Its app shows this, and records that it wrote are not accepted under the old identity.

**G-15 Updates.** The highest counter per device wins. With the same counter, the lower digest wins. An update counts only for a device of the evaluated list.

**G-16 Confirmations.** Per device, under the current link, the highest base version wins, then the lower digest. Confirmations decide only when old keys are erased (G-25), which key messages may be dropped (G-37), and what the app shows. They never decide which chain or base is in force. A confirmation of a losing link does not count for the winner.

## 6 Removal and cut-offs

**G-17 Three cases.** The table compares them.

| | Device or person leaves the group | Person loses access to one shared vault | Editor becomes reader |
|---|---|---|---|
| Base | New base, version plus 1, without the devices | New base, version plus 1 | New base, version plus 1 |
| Removed entry | One for each device, naming its last accepted record number (Q-27) | None | None |
| Group key | New key, number plus 1 | Same key and number | Same key and number |
| Vault keys | New keys of the shared vaults the devices could use. Personal vaults: see below | New key of that vault only | None, because a reader may read |
| Cut-off | None | One for each device of the person | One for each device of the person |
| Removal notice | One for each device | None, because the devices stay in the group | None, because the devices stay in the group |

Device or person leaves the group: the administrator writes a new base without the devices, with a removed entry for each device, a new group key, new keys of the shared vaults the devices could use, and a removal notice for each device. The administrator cannot remove itself.

Personal vaults after a removal (Q-40, SEC-V07): the administering device does not hold the key of another person's personal vault and does not replace it. Another device of the same person does so at its next sync, for each personal vault that the removed device could use:

- The device has applied the base with the removed entry, and its group is open.
- It makes a new vault key. The vault key number is the highest number it knows for that vault, plus 1.
- It seals the new key for each other remaining device of that person, as key messages of signer kind 2 (G-31). It stores the new key and these messages in one transaction, then sends them.
- A device that already holds a valid message with a new key made after that removal makes no further key.
- The old key stays, wrapped, to read old entries (G-25). A device that holds the new key does not write under the old one.

If the person has no other device in the list, the key is not replaced. A device removed by the base of a recovery counts as removed here too. Two devices of the person that sync at the same time can each make a key with the same number. Of the keys with the highest number of one personal vault, the device writes with the key whose SHA-256 of its 32 bytes is lowest, compared as bytes. The other keys stay for reading, and a reader tries each key of the number that an entry names. The order of the keys does not change the choice (R-05). A personal vault has no ceiling on its key number. When the highest known number is 2^32 − 1, the device creates a new personal vault with a new identifier and key number 1, writes its readable entries into it, and keeps the old vault for reading. If two devices do this at the same time, two vaults result.

Person loses access to one shared vault (Q-04, KR-039 criterion 1): the person is taken from the access list of the vault. For each device of that person in the evaluated list, the base gets a cut-off with the last accepted record number in the group's numbering. The vault gets a new key, and the group key and its number stay the same.

Editor becomes reader: the same cut-offs for each device of the person, and no new key, because a reader may read.

**G-18 Cut-offs and records.** Giving editor access again, after either of the last two cases, sets the resume number of the open cut-off of each device to the highest record number that the administrator knows of that device, plus 1. A later loss of access adds a further cut-off, so one device can have several for one vault. A record of a removed device is accepted when its number is at most the last record number of its removed entry. In a vault, a record is refused with `RECORD_AFTER_CUTOFF` when its number is above a cut-off's last record number and, if a resume number is set, below that resume number. What roles permit otherwise, also for devices without a cut-off, is KR-058.

Entries of `removed devices` are kept for the life of the group (answers P-18 of [PEER_SPEC.md](PEER_SPEC.md)). A removed device that returns joins with new keys.

After a handover or a recovery, the administrator signs all removal notices again under the new link.

**G-19 Removal notice and the removed device.** The payload of `REMOVAL_NOTICE` is the signed removal notice (3,422 bytes), followed by the number of links (1 byte, 0 to 7), followed by the most recent signed links in ascending serial. With 7 links it is 3,422 + 1 + 7 × 8,539 = 63,196 bytes.

The removed device checks that the links connect to a link it holds, that the resulting chain is the one it holds or wins against it, that the notice names the last link of that chain, that the signature is valid, and that the identifier is its own.

- If the chain of the notice loses against its own, the device deletes nothing, reports `LOST_FORK` and opens a recovery session (G-45).
- If it cannot check, for example after more than 7 unseen links, it deletes nothing.

The links hold public keys and identifiers but no secret key, no list and no name, so P-36 of [PEER_SPEC.md](PEER_SPEC.md) holds. A removed device that holds a newer list gives it to the receiver, which applies that list and then refuses the device.

**G-20 Leave notice.** A leave notice changes nothing until the administrator signs the removal (Q-23, Q-38). The leaving device deletes its data at once (Q-23). It tries for 10 s to send its signed leave notice to the group (Q-38). The administrator then confirms the removal.

## 7 Rules for a key change

**G-21 Key number.** The new group key number is the old number plus 1. After a recovery it is the last key number, plus 1, plus the first 3 bytes of the recovery link digest read as a number. A base under a recovery link with a lower number is refused with `KEY_NUMBER_TOO_LOW`. So is a base under another link with a number below the maximum of the last key number and 1. A recovery adds at most 2^24 to the number (the plus 1 and the three bytes), which keeps every number under the ceiling of section 3.1 (R-01). This meets P-49 of [PEER_SPEC.md](PEER_SPEC.md) except by chance, about 1 in 16.7 million, and the recovery session covers that case. Replacing the kit is a recovery link too, so it brings a new group key. A handover alone does not change the group key.

**G-22 Key change steps.** The administrator writes the base and the key messages (session part, group key and changed vault keys) for every remaining device in one transaction, then sends them. One new key wrapped for 25 devices takes 29,200 bytes (25 × 1,168). As signed key messages it takes 115,700 bytes (25 × 4,628).

A remaining device with an old group key gets an old-key session. Such a session carries `LIST_STATE` to `CONFIRM` and the `LIST_PART` objects of kinds 1 to 8, and removal notices where Table 3 of [PEER_SPEC.md](PEER_SPEC.md) allows them. A removed device gets only its notice (G-19).

**G-23 Keys missing.** A base whose key check differs from that of the session part a device holds is applied only when the session part and the group key for this device are there too. Otherwise the result is `KEYS_MISSING`, the new list is not applied and the old state stays. A device that already holds the session part and group key of that key check needs no new message, for example after a handover. A missing vault key does not block. The vault is shown as waiting (KR-121).

A locked device follows P-55 of [PEER_SPEC.md](PEER_SPEC.md). When the group is opened, step 6 of P-55 and the `key check` are tested. If the test fails, the result is `KEY_CHECK_FAILED`, which refuses the key and is reported.

**G-24 Old-key sessions and removed devices.** An old-key session carries 0x11 to 0x14 and, where Table 3 of [PEER_SPEC.md](PEER_SPEC.md) allows it, `REMOVAL_NOTICE` (0x10). Frames 0x15 and 0x16 are out of order in it. Table 3 of [PEER_SPEC.md](PEER_SPEC.md) lists the same session kind.

**G-25 Erasing old keys.** When all devices of the evaluated list have confirmed the current link and key number, each device erases its old session parts, its old network keys and its old contact addresses (Q-24). Old group and vault keys stay, wrapped, to read old entries.

No time limit ends the wait for a device that never returns. The app shows who has not confirmed. Removing that device ends the wait. This answers item 1 of section 9 of [SECURITY-BULLETIN.md](SECURITY-BULLETIN.md) (see section 19).

**G-26 Key pending.** At recovery, for a vault whose key the recovering device cannot open, the vault is marked `key pending` and keeps its key number. Members can read its old entries with the old key they hold, but they write nothing new in it, because the lost device may hold that key (SEC-V07). When the administrator has access to the vault, or gives access to themselves, they make a new vault key for new entries and clear the mark.

**G-27 Moving to a competing recovery.** A device that moves from one recovery link to a competing one that wins erases the session parts, and marks as old the group and vault keys, that belong only to the losing link. It erases them only after the storing transaction of the winning chain.

## 8 Which key messages are valid

A device may be offline during several changes. The rules below say which key messages it can use after each change. Section 17 names the vectors that check the objects. The trace in G-39 checks the rest by reading.

**G-28 Obligation 1: link of the chain.** Every key message must name a link of the chain in force, else `STALE_LINK`. Signer kind 1 is verified with the group signing key of the link it names. Signer kind 2 is verified with the record-signing key of the signer device. A key message that names a handover link which the chain in force skips (R-02) gives `STALE_LINK`. The recovering device then writes the new session part, group key and vault keys under its own link, and reseals the older keys (G-35). Its undelivered signer-kind-2 messages are signed again under the new last link (G-31).

**G-29 Obligation 2: current use, signer kind 1.** This rule applies to key messages of signer kind 1. For sessions and writing, a session part and a group key with the current number must name the last link. A shared vault key with the current number of a vault that is not `key pending` may name any link of the chain at or after the last recovery link, or the create link if there was no recovery. Otherwise the result is `STALE_LINK`. A key message of signer kind 2 follows G-31 instead.

**G-30 Obligation 3: read-only use.** A group key or shared vault key with a number below the current one, or with the current number of a `key pending` vault, may name any link of the chain in force, also one before the last recovery. It is marked old and serves only to open old entries, never for sessions or writing. A forged one can only fail to open an entry. An old key is stored with the digest of the link it came under, because competing recoveries can use the same vault key number. This lets a new or returning device read old entries. An undelivered key message of a `key pending` vault that names a skipped link (G-28) is lost. Its recipient reads the old entries only when the administrator has access to the vault and reseals the old key (G-26).

**G-31 Obligation 4: personal keys.** Signer kind 2 is valid only when signer and recipient belong to the same person (a further device or a personal vault), for any link of the chain in force, while the signer is in the evaluated list and not removed. Otherwise the result is `UNKNOWN_SIGNER`, or `NO_ACCESS` for another person. A vault that is not in the base is personal and needs signer kind 2, else `NO_ACCESS`. For a shared vault, the recipient's person needs access in the base, else `NO_ACCESS`.

A current session part, group key or vault key of signer kind 2 may therefore name an earlier link of the chain, and it serves for sessions and writing. The link rule of G-29 does not refuse it. The new key of a personal vault after a removal is delivered in this way (G-17). G-28, G-30 and G-32 apply to both signer kinds. A signer-kind-2 message that names a link skipped by a recovery is signed again under the new last link, and is then valid under this rule (R-02).

**G-32 Obligation 5: wrong number.** `WRONG_KEY_NUMBER` applies to a session part whose number is not the current one, and to a group key or shared vault key whose number is above that of the base.

**G-33 Obligation 6: two messages.** Where two valid messages exist for the same recipient, kind, vault and number, signer kind 1 comes before signer kind 2, then the later link, then the lower digest. If the preferred one does not open or fails the key check, the next one is tried.

**G-34 Obligation 7: new administrator after a handover.** In the transaction that writes its first base, the new administrator writes session part and group key messages for the current number under the new link, for every device of the list from which it holds no confirmation of the current key number under a link at or after the last recovery. It also keeps and passes on the undelivered shared vault key messages of the former administrator, which are valid under obligation 2. It may seal again those vault keys that it holds. A key message of the former administrator that names a link skipped by a recovery gives `STALE_LINK` (G-28). The recovering device's messages replace it.

**G-35 Obligation 8: recovering device and key change.** In its transaction, a recovering device writes the new session part, group key and vault keys for every remaining device. It also writes the older group keys and shared vault keys that it holds, for the devices that have not confirmed them. Older keys go only to devices whose person has access. The same rule applies to an administrator's key change (G-22), so that a device that was offline during a key change gets the older keys as well. This rule extends the recovery rule to key changes and removals. This extension differs from KR-039 criterion 4. The rule stays (R-19).

**G-36 Obligation 9: late additions.** When the administrator learns of a valid addition of a device that has no key messages for the current number, it writes a new base (version plus 1) that takes the device in, with its key messages. A device of the same person writes signer kind 2 messages for its own further device that is not yet in the base.

**G-37 Obligation 10: keeping and dropping.** A base and its key messages are stored in one transaction and sent together, so that whoever holds a base also holds the undelivered messages, and any remaining device can deliver them. A holder notes locally with which base (link and version) a message came. It drops a signer kind 1 message only when the recipient has confirmed that base or a later one of the chain in force (first the position of the link in the chain, then the version), when the recipient has left the list, or when the message is no longer valid under obligations 1 to 5. Signer kind 2 messages stay while recipient and signer are in the list. An undelivered message that names a skipped link is dropped under obligation 1 (G-28), but its signer re-signs a signer-kind-2 message under the new last link, so that the message stays (R-02).

Exception: a newcomer that receives its base in `JOIN_PACKAGE` does not hold the undelivered key messages of other devices until its first normal session (G-56).

**G-38 Obligation 11: long absence.** A device that was offline for two or more changes needs only the newest session part and group key for sessions and writing. It gets the older group and vault keys as well, to read entries written meanwhile.

Limits: a former administrator who kept its signing key against the rule could still sign a shared vault key message under its old link until the next recovery, so a member might write under a key that this person knows. The key of a personal vault that only a removed or lost device held is lost for the others and is shown as waiting (Q-40).

**G-39 Trace of two consecutive changes.** The table below reads a device C that was offline during both of two consecutive changes. The changes are key change (K), removal (R), handover (H) and recovery (Rec). Each row is an ordered pair. C holds the group key k0 under the create link. C is in the list of each change, unless the table says otherwise. Other devices keep the old session part until C confirms, so an old-key session is normal.

| # | First | Second | Session when C returns | Keys C obtains | Obligations |
|---|---|---|---|---|---|
| 1 | K | K | old-key | The second key k2 for writing, and k1 to read entries (G-35) | G-22, G-29, G-35, G-38 |
| 2 | K | R | old-key | The key of the removal (k2), written by the administrator, and k1 to read entries | G-17, G-22, G-35 |
| 3 | K | H | old-key | k1 under the new link, from the first base of the new administrator | G-28, G-34, G-37 |
| 4 | K | Rec | old-key | Key of the recovery (number from G-21), written by the recovering device, and k1 to read entries. k0 is no longer current. It stays valid under the create link to read old entries. | G-10, G-21, G-28, G-30, G-35 |
| 5 | R | K | old-key | k2 from the key change, and the removed entry of the first removal in the base | G-17, G-22, G-35 |
| 6 | R | R | old-key | Key of the second removal; both removed entries in the base | G-17, G-22 |
| 7 | R | H | old-key | Key of the removal under the new link, from the first base of the new administrator | G-12, G-34 |
| 8 | R | Rec | old-key | Key of the recovery. The recovering device did not know of the removal and lists the removed device again. The winning list shows C no sign of the removal, and C cannot report it, because C never held the base of the removal. Only a device that stored that base reports the missing removed entries or cut-offs, and the administrator then repeats the removal. If no such device is left or reachable, the removal is not reported. | G-10, G-14, G-35, G-40 |
| 9 | H | K | old-key | Key of the change, written under the new link | G-22, G-29 |
| 10 | H | H | normal | The group key k0, which is current. The links differ, so the hold-back rule does not apply; C gets the links and the base by `LIST_PART`. | G-12, G-50 |
| 11 | H | R | old-key | Key of the removal, written under the new link | G-17, G-22, G-29 |
| 12 | H | Rec | old-key | Key of the recovery, written by the recovering device. A recovery that did not know of the handover wins by its recovery number, so the handover link is not in the winning chain. Devices that hold that link move to the winning chain, and key messages that name it give `STALE_LINK`. C never held it. k0 stays valid under the create link to read old entries. The recovering device writes the new session part, group key and vault keys under its own link and reseals the older keys (G-35). It re-signs its undelivered signer-kind-2 messages under the new last link. An undelivered message of a `key pending` vault that names the handover link is lost (G-30). | G-10, G-28, G-30, G-31, G-35 |
| 13 | Rec | K | old-key | Key of the key change, and the older keys of the recovery | G-22, G-35, G-38 |
| 14 | Rec | R | old-key | Key of the removal, and the older keys of the recovery | G-17, G-22, G-35 |
| 15 | Rec | H | old-key | Key of the recovery, written by the first base of the new administrator under the new link | G-34 |
| 16 | Rec | Rec | old-key if the meeting device still keeps k0; else `WRONG_GROUP_KEY` and a recovery session | Key of the second recovery, and the older keys the meeting device holds | G-35, G-45, G-46 |

Notes on the rows:

- Each row names the rules that give C its keys and those that refuse or order the chain. C gets the newest session part and group key (G-38), and the older keys to read entries (G-30, G-35).
- Row 16: nothing erases k0 while C is listed and unconfirmed (G-25), so a device that met C keeps k0. `WRONG_GROUP_KEY` arises only when the meeting device no longer keeps C's number, for example a device that recovered from kit and backup (Q-25) or a device that moved to a losing recovery (G-27).
- Row 10: the hold-back rule does not apply, because the link digests differ. Both sides hold k0, so the session is `normal`.
- A removed device C gets only the notice, with up to 7 links (G-19), in any row where C is removed in the first or second change.

**G-40 Limit found by the trace, and its obligation.** After a removal, a recovery by a device that did not know of the removal can list the removed device again and lack its cut-offs. It wins by its recovery number (row 8). Before it writes, the recovering device fetches the newest list from a reachable device when one is available (KR-042 criterion 1). A device whose earlier base has removed entries or cut-offs that the winning base lacks reports them to its caller, and the app shows the administrator which removals to repeat. This is accepted (R-17).

## 9 Handover

**G-41 Conditions.** The administrator A may offer the role to the target T only in a `normal` session, before A's own `LIST_DONE`, when both `LIST_STATE` payloads are equal and A still holds its private signing key. If the payloads differ, the lists are synchronised first and the offer comes in a later session.

**G-42 Order.** The handover runs in this order:

1. A and T send `LIST_STATE`. T holds back its `LIST_DONE` (G-50).
2. A sends `HANDOVER_OFFER`.
3. T, whose group is open, makes the new signing pair, stores it wrapped and sends `HANDOVER_ACCEPT`.
4. A checks the accept, signs the handover link, and in one transaction stores the link and erases its private signing key.
5. A sends the link in `LIST_PART`, then the undelivered key messages of the stage 2 flow that T lacks, then `LIST_DONE`.
6. T checks that the group signing key of the link equals the one in its accept. In one transaction it stores the link, a base (version plus 1) under it, all removal notices under it, and the key messages of obligation 7 (G-34). T then sends its base, its notices and its key messages, then `LIST_DONE`.
7. A stores them in one transaction. Both send `CONFIRM`. Both confirmations name the new link and the new base.

Declined or locked target: T sends `LIST_DONE` instead of `HANDOVER_ACCEPT`. A sends `LIST_DONE`. Both send `CONFIRM`. Nothing changes.

**G-43 Silence.** Each side ends the session after 60 s without a frame, with `REFUSE` 8 (P-30 of [PEER_SPEC.md](PEER_SPEC.md)). Before A has stored the link, nothing has changed, and T keeps its new pair unused. After step 4, A cannot sign any more, must not offer again, and sends the stored link in every later session with any device. T keeps the new pair until a different link becomes the last one. If T receives the link while its group is locked, it stores the link, and signs the base once the group is open. Until then the old chain and base stay in force on every device, and both `CONFIRM` of that session name them.

So at each moment at most one device can sign: A before step 4, and T after it has the link. If T is lost at that point, recovery is the way out.

A caller that is not the administrator gets `NOT_ADMIN`. A target that is not in the list gives `UNKNOWN_SIGNER`. An accept that names another link gives `STALE_LINK`.

**G-44 Handover refusals.** `NOT_ADMIN` refuses the request. `UNKNOWN_SIGNER` and `STALE_LINK` refuse the object as in section 14.

## 10 Recovery

**G-45 Purpose and triggers.** After two recoveries, two devices may have no common group key. The older key may be erased (Q-24), one device may list the other as removed, or the recovering device may be new to the other because it recovered from kit and backup (Q-25). Sessions of [PEER_SPEC.md](PEER_SPEC.md) then cannot carry the winning chain. A device opens a recovery session only:

- (i) after `WRONG_GROUP_KEY` from a device in its list;
- (ii) after a removal notice whose chain loses against its own; or
- (iii) when it is the administering device of the last link, that link is a recovery, and a device of its list refuses it in the handshake because it does not know this device.

The recovery session uses the TLS profile of P-12 of [PEER_SPEC.md](PEER_SPEC.md), except for ALPN `krypton-recovery`. The listener accepts any ML-DSA-65 certificate and sends nothing first. The dialler pins the identifier. There is no group key proof. It is safe because each object is signed or sealed for its recipient, and because TLS proves the device keys. Its limit: somebody who holds only the transport key of a listed device can receive the signed list, but no usable key. P-33 of [PEER_SPEC.md](PEER_SPEC.md) concerns `krypton-peer` sessions and stays unchanged. In a recovery session the listener evaluates only links until order rule 1 (G-10) has decided.

Frames: 0x10 to 0x14 and `REFUSE`. Other frames are out of order. One such session runs at a time for each device. The first frame must arrive within 10 s after the handshake, else the session ends. A session with no frame for 60 s ends.

**G-46 Recovery session flow.**

1. The dialler sends all its links in `LIST_PART`, then `LIST_DONE`. The listener sends nothing before that.
2. The listener checks that the links are a valid chain of its group, else it closes without sending. It then applies order rule 1 (G-10).
   - (a) The dialler's chain wins, and the dialler is in the listener's list, in its `removed devices`, or is the administering device of the last link of the dialler's chain. The listener sends `LIST_DONE`. If the listener is in the dialler's evaluated list, the dialler sends its base, additions, updates, confirmations, notices and the key messages for the listener, then `LIST_DONE`. The listener stores all of it in one transaction and sends `CONFIRM`. If the dialler holds the listener as removed, it sends `REMOVAL_NOTICE` and `REFUSE` 10 instead.
   - (b) The dialler's chain loses, or is the same. If the listener holds the dialler as removed, it sends `REMOVAL_NOTICE` and `REFUSE` 10 and nothing else. If the dialler is in its list, it sends its links, base and the rest as in (a), then `LIST_DONE`. The dialler stores and sends `CONFIRM`.
   - (c) The dialler is in neither set. If its chain loses, the listener sends only its links and `LIST_DONE`, so that the dialler reports `LOST_FORK`, and closes. This shows only public keys and identifiers to somebody who already holds a chain of this group. In every other case not named under (a) to (c), the listener closes without sending.
3. Both close. The next session is a `normal` one.

**Take-over (R-02).** A recovery that names another administering device than the last link is a take-over. It names the last recovery link of the chain, or the create link if the chain has no recovery. It skips any later handover link. Its result wins under G-10 like any other recovery, and it always makes a new group signing key. It is signed by the recovery signing key of the link it names (G-11). A recovery by which the present administrator replaces the kit names the last link while the chain has fewer than 32 links. From 32 links on, it follows the take-over rule. Its serial is the serial of the named link plus 1.

A receiver does not refuse a recovery that names a handover link. G-10 alone decides which chain wins, and the vector `link-recovery` stays valid. A key message that names a handover link skipped by the winning chain gives `STALE_LINK` (G-28). The recovering device then writes the new session part, group key and vault keys under its own link, and reseals the older keys (G-35). A chain holds at most 63 recoveries (G-04).

**G-47 Recovering device.** The base that a recovering device writes names as removed every device it knows and does not keep. Its transaction follows G-35.

The first base under a recovery link may drop entries (R-23). Every other base keeps all removed entries and cut-offs (G-05). The rules of the first base are these:

- An entry of a device that the recovering device lists in the new base is always dropped. The new removed entries of this recovery (at most 64) are never dropped.
- If the list of removed devices has more than 192 entries after this step, old entries are dropped in order until 192 remain: (1) devices that the recovering device knows from no base that listed them, from no addition and from no record; (2) entries of persons without a device in the new list; (3) others. Within each group, the device identifiers are taken in ascending order.
- If there are more than 448 cut-offs, they are dropped in order until 448 remain: (1) cut-offs of devices that are neither in the new list nor in the new removed entries; (2) cut-offs of vaults that are not in the new base; (3) cut-offs with a resume number; (4) others. Within each group, the keys are taken in ascending order.
- A person, a device entry or a shared vault need not be kept. A shared vault may be dropped only when no remaining person has access to it.

The rule leaves 64 free places in each list for the new entries of one recovery. Consequences:

- A dropped device record cannot be checked any more. An old addition could bring a dropped device back, so the app may show dropped entries. G-40 reports them, and the administrator repeats the removal.
- A recovery that replaces the kit is a recovery too, and follows the same rule.
- Receivers do not check this rule, as with G-05.

How two devices reach each other is set out in [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md). A removed device is given to a node only in the exception of N-25 of that document, `Exception for a competing recovery`, which covers the session of ALPN `krypton-recovery` and nothing else. The receiver of that session checks the attachment with the checks of N-25, in the order given there.

## 11 Stage 2 of a session

**G-48 Frames and object kinds.** The frames of stage 2 are:

| Type | Name | Payload |
|---|---|---|
| 0x10 | `REMOVAL_NOTICE` | As in G-19 |
| 0x11 | `LIST_STATE` | Recovery number 4, serial 4, link digest 32, base version 8, base digest 32, list digest 32: exactly 112 |
| 0x12 | `LIST_PART` | Object kind 1, total length 4, offset 4, bytes 1 to 65,000: 10 to 65,009 |
| 0x13 | `LIST_DONE` | Empty |
| 0x14 | `CONFIRM` | Signed confirmation, exactly 3,450 |
| 0x15 | `HANDOVER_OFFER` | Current link digest 32, target device identifier 32: exactly 64 |
| 0x16 | `HANDOVER_ACCEPT` | Signed handover accept, exactly 5,358 |

0x17 to 0x1f stay reserved.

Object kinds: 1 link, 2 base, 3 addition, 4 device update, 5 confirmation, 6 removal notice, 7 leave notice, 8 key message, 9 sealed keys (join sessions only). Parts of one object follow each other. The offset equals the bytes received so far. The total length is checked against the size limit of the kind before memory is reserved. One session accepts at most 33,554,432 bytes.

**List digest.** The list digest is SHA-256(`krypton/v1/` || `list-digest` || 0x00 || count (4) || digests in ascending order). It covers links, base, additions, updates, confirmations, removal notices and leave notices, but not key messages. `LIST_STATE` names the chain and base in force. The list digest also covers links that are held but not yet applied, so that two devices notice them.

**G-49 Stage 2 flow.** Both sides send `LIST_STATE`. Each sends its links first, then the base, then the rest that the other may lack, and the key messages addressed to the other or not yet confirmed. Each then sends `LIST_DONE`. Each side merges and stores in one transaction, then sends `CONFIRM`. Each side sends `CONFIRM` only after it has received the other's `LIST_DONE`.

Stage 2 ends when each side has sent and received `LIST_DONE` and `CONFIRM`, and both confirmations name the same link digest, base digest and key number. Otherwise the result is `LIST_DIFFERS`. The session then closes and no `REFUSE` is sent. `REFUSE` 7 is `MALFORMED_MESSAGE` in P-24 and Table 10 of [PEER_SPEC.md](PEER_SPEC.md), and no message was malformed here (R-18).

With `LIST_DIFFERS`, the objects that a side stored before its `CONFIRM` stay stored, and neither side undoes its transaction. Each object was checked on its own, and the order rules (section 5) decide what is in force. The caller's data does not flow, and the next session repeats the exchange.

The caller's data flows only after the stage ends successfully. If the merged list shows the other side as removed, P-38 of [PEER_SPEC.md](PEER_SPEC.md) applies. A list change during a later stage makes the side close and dial again.

`old-key` sessions carry 0x11 to 0x14, and 0x10 where G-24 requires it. Frames 0x15 and 0x16 are out of order there.

**G-50 Hold-back rule.** Both sides can send at once (P-23 of [PEER_SPEC.md](PEER_SPEC.md)). In a `normal` session in which both `LIST_STATE` name the same link digest, a device that is not the administrator and that is connected to the administrator sends its `LIST_DONE` only after it has received the administrator's `LIST_DONE`, or has accepted and completed, or declined, a `HANDOVER_OFFER`. "Administrator" is judged by the chain in force. The administrator never waits for the other `LIST_DONE` before it sends its own.

If the link digests differ, nobody holds back. Under competing chains both sides could take the other for the administrator and wait for each other. In `old-key` sessions nobody holds back.

## 12 Join session

A separate listener uses the TLS profile of P-12 of [PEER_SPEC.md](PEER_SPEC.md), except for ALPN `krypton-join`. It accepts any ML-DSA-65 certificate (R-16). The newcomer is the TLS client. The exporter label is `EXPORTER-krypton-join-v1`, with an empty context and 32 bytes. The frame header is the same as in other sessions.

| Type | Name | Payload | Sent by |
|---|---|---|---|
| 0x20 | `JOIN_PROOF` | MAC, exactly 32 | Newcomer first, then inviter |
| 0x21 | `JOIN_COMMIT` | Commitment, exactly 32 | Both, after both proofs |
| 0x22 | `JOIN_OPEN` | Opening, 6,370 to 6,470 | Each side only after it has the other commitment |
| 0x23 | `JOIN_DECISION` | 1 byte: 1 approved, 2 numbers differ, 3 rejected, 4 invitation ended | Inviter with any value; newcomer only 2 or 3 |
| 0x24 | `JOIN_READY` | Empty | Newcomer, after the master password is set and its own keys are stored |
| 0x25 | `JOIN_PACKAGE` | Layout of `LIST_PART` with kinds 1 to 7 and 9 | Inviter |
| 0x26 | `JOIN_DONE` | Signed confirmation, exactly 3,450 | Newcomer |

`REFUSE` is allowed at any time. 0x10 to 0x16 are out of order here, and 0x20 to 0x26 are out of order in every other session.

**G-51 Proof.** The code secret is 16 bytes and never appears in logs or error texts (SEC-V09). The proof key is `derive(code secret, "join-proof-key", empty)`. The MAC is HMAC-SHA-256(proof key, `krypton/v1/` || label || 0x00 || exporter 32 || newcomer identifier 32 || inviter identifier 32), with label `join-proof-newcomer` or `join-proof-inviter`. A stranger without the code learns nothing beyond the inviter's certificate.

**G-52 Opening and commitment.** The opening is the nonce 32 (random), followed by the device name (a text of 0 to 100 bytes; always empty for the inviter, because no name is given before approval), the transport public key 1,952, the record-signing public key 1,952, the receiving public key 1 1,216 and the receiving public key 2 1,216. The transport key must be the one of the certificate. The commitment is SHA-256(`krypton/v1/` || label || 0x00 || exporter || opening), with label `join-commit-newcomer` or `join-commit-inviter`.

**G-53 Number.** The number is the first 8 bytes of SHA-256(`krypton/v1/` || `join-number` || 0x00 || newcomer opening || inviter opening), read as an unsigned integer and taken modulo 1,000,000. It is shown as six digits with leading zeros. It covers the openings and not the commitments, because a person in the middle could otherwise try many commitments until one matches. Against the openings, such a person matches by chance about once in 1,000,000. The number is never logged.

The inviter sends `JOIN_DECISION` 1 (approved) only after the person at the inviting device has confirmed that the two numbers match. Without that confirmation, `peer` refuses the approval call and sends no approval. This holds for joins through the relay and for local joins (Q-07). When the person answers that the numbers differ, the device sends `JOIN_DECISION` 2, the result is `NUMBERS_DIFFER`, the invitation ends and the member list stays unchanged.

**G-54 Sealed keys.** The plaintext is the count (2) followed by the signed key messages. It is encrypted with AES-256-GCM. The key is `derive(code secret, "join-delivery-key", exporter)`. The nonce is the first 12 bytes of `derive(code secret, "join-delivery-nonce", exporter)`, and there are no additional data. There is one encryption for each session. The result is at most 1,048,576 bytes with the tag of 16 bytes.

**G-55 Invitation.** An invitation is single use. It lasts 10 minutes (600,000 ms; at 600,000 ms it has expired) and ends after 5 failed proofs, on cancel and when the app closes. A connection whose proof succeeded before the end may finish the comparison within 120 s after its proof. A cancel or the closing of the app also ends such a connection if it has not sent `JOIN_OPEN`; the expiry does not (VD-50).

The local reasons are `INVITATION_USED`, `INVITATION_EXPIRED`, `TOO_MANY_ATTEMPTS` and `INVITATION_CANCELLED`. Nothing of the group (key, list or name) is sent before approval. A connection lost before `JOIN_OPEN` was sent leaves the code valid until it expires. After an opening was sent, the invitation ends. KR-047 criterion 7 allows the code to be used again until an opening was sent. This specification keeps the code valid until `JOIN_OPEN` is sent, and ends the invitation after it. This agrees with KR-047 criterion 7 and with KR-085 (section 19, item 8).

**G-56 After the proof.** After `JOIN_READY`, the inviter stores the new device together with the key messages for the newcomer. When the inviter is the administrator, it stores a new base (for a new person or a further device). When the inviter is another member, it stores an addition (only for a further device of the member's own person, with only the vault keys of that person). The inviter then sends the package. The newcomer stores everything in one transaction and sends `JOIN_DONE`. If the member was removed meanwhile, the addition is refused with `ADDITION_BY_REMOVED_DEVICE`. A member who is not the administrator and adds a new person gets `NOT_ADMIN`.

The newcomer holds the base, but not the undelivered key messages of other devices, until its first normal session. G-37 gives this exception.

Who confirms the number: the administrator for a new person, and the member on the existing device for a further device (Q-41). REQUIREMENTS SEC-V17 gives the same split. Q-41 holds (R-19).

## 13 Format of the vector file

`doc/vectors/groups.json` has the keys `spec`, `version`, `vectors` (each with `name`, `inputs` and `output`) and `invalid` (each with `name`, `rule` and `inputs`). An input has `name` and either `hex`, or `vector`, the name of a vector whose output is the value. All values are public test values. The signatures in the file are deterministic, and real devices may use randomised ones.

A signed object has the inputs `seed` and `body`. `group-identifier` takes `link`, the signed create link; the signature does not enter the digest. `recovery-key-number` takes `last_key_number` (4) and `link_digest` (32), of which only the first 3 bytes count. `list-digest` takes the 32-byte digests of the objects. `base-vault-access` is a base in which one person has lost access to one vault.

## 14 Refusals and check order

Check order for an object: total length, format, structure and counts, group identifier, named link or signer (for a link, also serial and recovery number), signature, then the remaining rules. For a link, the rule on the last key number and the recovery number comes after the signature and before the rules on kept or changed keys, and it applies to create links too. The order for a base and for a key message is given below the table. A create link with a non-zero last key number is refused as `MALFORMED_OBJECT` when it is decoded (section 3.1).

A `REFUSE` carries only a code of Table 10 of [PEER_SPEC.md](PEER_SPEC.md), never a name of the table below. The effects are:

- `closes`: nothing from the exchange is stored, and the session ends with `REFUSE` 7. There is one exception without a `REFUSE`: an invalid chain that the listener of a recovery session receives (G-46, step 2).
- `session closes, stored objects stay`: only for `LIST_DIFFERS` (G-49). The objects already stored in this exchange stay stored, the caller's data does not flow, no `REFUSE` is sent, and the next session repeats the exchange.
- `ignored`: only this object has no effect, and the caller can read the reason.
- `reported`: the caller is told.
- `session ends`: the session ends with the code that Table 10 of [PEER_SPEC.md](PEER_SPEC.md) gives to the name: 5, 6 or 7.

A device that is in `removed` is refused with code 10 after its notice (G-19). This is not an effect of the table.

### Refusal rules

| Name | Condition | Effect | Example in `invalid` |
|---|---|---|---|
| `UNKNOWN_FORMAT` | Format byte not known | closes | `link-unknown-format` |
| `MALFORMED_OBJECT` | Wrong length, trailing bytes, unknown kind or role, bad UTF-8, order or duplicate, identifier not matching its key, unknown person, zero where from 1 is required, non-zero last key number in a create link (section 3.1) | closes | `group-key-with-a-vault`, `base-with-trailing-byte`, `link-create-with-key-number` |
| `LIMIT_EXCEEDED` | Size over the limit of the kind, checked before memory is reserved; a text or a list over its maximum; a key number over the ceiling of the recovery number (section 3.1); a recovery number above 63 (G-04); an addition above 64 devices is only ignored | closes | `addition-over-limit`, `base-key-number-over-limit`, `base-vault-key-number-over-limit` |
| `WRONG_GROUP` | Group identifier differs | closes | `base-of-another-group` |
| `BAD_SIGNATURE` | Signature not valid under the signing key of its label | closes | `base-signed-with-another-key`, `recovery-signed-with-the-group-key`, `removal-signed-by-a-member` |
| `BROKEN_CHAIN` | A link that does not follow its previous link in digest, serial or recovery number; a recovery that names another administering device and keeps the group signing key (G-04); a handover that keeps the group signing key or the admin device | closes | `handover-with-raised-recovery-number`, `handover-keeps-the-signing-key`, `handover-keeps-the-admin`, `recovery-by-another-device-keeps-the-signing-key`, `removal-notice-links-do-not-connect` |
| `RECOVERY_KEY_CHANGED` | Handover with other recovery public keys | closes | `handover-changes-recovery-keys` |
| `RECOVERY_KEY_REUSED` | Recovery that keeps one of the recovery public keys | closes | `recovery-reuses-a-recovery-key` |
| `REPLACED_RECOVERY_KEY` | Recovery signed with a recovery key of an earlier link (G-11) | ignored | `recovery-with-a-replaced-kit` |
| `LOST_FORK` | A chain that loses under order rule 1 (G-10) | ignored, reported | `recovery-with-the-higher-digest` |
| `STALE_LINK` | Base, notice, confirmation or handover accept that names a link that is not the last one; for key messages, the cases of section 8 | ignored | `base-under-the-old-key-after-handover`, `session-part-under-the-link-before-handover`, `group-key-under-the-link-before-handover`, `vault-key-under-the-link-before-recovery` |
| `OLDER_VERSION` | Base with a lower version than the one held | ignored | `base-with-a-lower-version` |
| `SAME_VERSION_LOST` | Base with the same version and a higher digest (G-12) | ignored, reported | `base-with-the-same-version-and-higher-digest` |
| `KEY_NUMBER_TOO_LOW` | Base with a key number below the rule of G-21 | closes | `base-after-recovery-with-a-low-key-number` |
| `ADMIN_MISSING` | The admin device of the link is not in the base | closes | `base-without-the-admin` |
| `REMOVED_DEVICE` | Base that lists a device as both listed and removed: closes. Addition for a removed device: ignored | closes (base); ignored (addition) | `base-lists-a-removed-device`, `addition-of-a-removed-device` |
| `UNKNOWN_SIGNER` | Signer not in the base, kept aside (G-13); a key message under the group signing key that names a device other than the admin device of its link | ignored | `addition-by-an-unknown-signer`, `key-message-of-a-removed-signer` |
| `ADDITION_BY_REMOVED_DEVICE` | Addition signed by a removed device | ignored | `addition-by-a-removed-device`, `addition-by-a-removed-device-with-a-lower-digest` |
| `OTHER_PERSON` | Addition for a person other than the signer's | ignored | `addition-for-another-person` |
| `ADDITION_CONFLICT` | A second addition for the same device with other content | ignored, reported | `two-additions-for-one-device` |
| `OLD_COUNTER` | Device update with a counter that is not the highest | ignored | `update-with-an-old-counter` |
| `WRONG_RECIPIENT` | Key message addressed to another device | ignored | `key-message-for-another-device` |
| `NO_ACCESS` | Key message for a person without access, or a vault not in the base for a signer kind that does not match | ignored | `vault-key-without-access` |
| `WRONG_KEY_NUMBER` | Session part with a number that is not the current one, or a key with a number above that of the base (G-32) | ignored | `session-part-with-another-number` |
| `KEY_NOT_OPENED` | Key message that does not open | ignored | `key-message-opened-with-another-key` |
| `KEY_CHECK_FAILED` | Key that fails the key check | key refused, reported | `session-part-fails-the-key-check` |
| `KEYS_MISSING` | Base whose key check differs, while the session part or group key of this device is missing (G-23) | new list not applied | `new-key-without-messages` |
| `LIST_DIFFERS` | End of stage 2 with differing confirmations (G-49) | session closes, stored objects stay | `confirmations-differ` |
| `RECORD_AFTER_CUTOFF` | Record above a cut-off's last record number and below its resume number, if set (G-18) | record refused | `record-above-the-cut-off`, `record-of-the-other-device-above-the-cut-off`, `record-of-a-removed-device` |
| `NOT_ADMIN` | Request for a change that only the administrator may make | request refused | `handover-offer-by-a-member` |
| `WRONG_CODE` | Proof with a wrong code | join closes; counts as a failed proof | `join-proof-with-a-wrong-code` |
| `COMMITMENT_MISMATCH` | Opening that does not match its commitment | join ends, invitation ends | `opening-does-not-match-commitment` |
| `IDENTITY_MISMATCH` | Opening with a transport key other than that of the certificate | join ends, invitation ends | `opening-with-another-transport-key` |
| `NUMBERS_DIFFER` | Comparison of the six-digit numbers fails | join ends, invitation ends | `numbers-differ` |
| `INVITATION_USED` | Second use of an invitation | join refused | `invitation-used-twice` |
| `INVITATION_EXPIRED` | Use after 10 minutes | join refused | `invitation-after-ten-minutes` |
| `TOO_MANY_ATTEMPTS` | Use after 5 failed proofs (G-55) | join refused | `invitation-after-five-failures` |
| `INVITATION_CANCELLED` | Use after cancel or after the app closes | join refused | `invitation-cancelled` |
| `MESSAGE_TOO_LONG` | Message over its limit (P-24 of [PEER_SPEC.md](PEER_SPEC.md)) | session ends | `frame-over-limit` |
| `MESSAGE_OUT_OF_ORDER` | Frame not allowed in this session or stage (P-24 of [PEER_SPEC.md](PEER_SPEC.md)) | session ends | `handover-offer-in-an-old-key-session`, `join-package-before-approval` |
| `MALFORMED_MESSAGE` | Message that does not parse (P-24 of [PEER_SPEC.md](PEER_SPEC.md)) | session ends | `frame-unknown-type`, `frame-short-header`, `frame-wrong-length`, `frame-header-length` |

When an object breaks several rules, the first one in these orders gives the name:

- Base: size, parsing, group identifier, link digest, signature, admin device, removed device, ceiling of the key numbers, lowest key number.
- Key message: size, parsing, group identifier, link digest, signer, signature, recipient, access, key number, age of the link, opening.
- Invitation: used, cancelled, 5 failed proofs, 10 minutes.

There are 41 names. The last column gives the examples of each name in `invalid`. The three names at the end are those of [PEER_SPEC.md](PEER_SPEC.md), and the table uses them for the new frames.

## 15 Message loss

Each row states what happens if the connection ends before the message is received, and after it is received. No row leaves a half member. A newcomer either has everything stored, or has nothing and is shown as not completed, and can then be removed.

| Message or step | Ends before receipt | Ends after receipt | Repair |
|---|---|---|---|
| 0x10 `REMOVAL_NOTICE` | Removed device keeps its data and tries again | Device checks; stores or reports `LOST_FORK` | Sent again in a later session; the administrator signs notices again under a new link |
| 0x11 `LIST_STATE` | Nothing stored | Nothing stored, because the stage has not ended | Session repeated |
| 0x12 `LIST_PART` | Parts discarded | Parts kept only until `LIST_DONE` and the transaction | Session repeated |
| 0x13 `LIST_DONE` | Nothing stored | Nothing stored | Session repeated |
| 0x14 `CONFIRM` | The sender has stored; the receiver has not | Both stored | Next session; confirmations decide only erasure and display (G-16) |
| 0x15 `HANDOVER_OFFER` | Nothing changed | Nothing changed until the accept | A may offer again in a later session, before step 4 |
| 0x16 `HANDOVER_ACCEPT` | T keeps its new pair unused | A stores nothing before step 4 | A offers again, or the session ends with `REFUSE` 8 |
| 0x20 `JOIN_PROOF` | Nothing stored; code valid until expiry | Counts as a proof | Join repeated with the same code |
| 0x21 `JOIN_COMMIT` | Nothing stored | Nothing stored | Join repeated with the same code |
| 0x22 `JOIN_OPEN` | Invitation ends after the opening was sent | Invitation ends | New invitation |
| 0x23 `JOIN_DECISION` | Newcomer has no decision; invitation ends | Newcomer knows the decision | New invitation if not approved |
| 0x24 `JOIN_READY` | Inviter stores nothing; newcomer's own keys stay on its device | Inviter may store the base and messages | New invitation; the newcomer shows the join as not completed |
| 0x25 `JOIN_PACKAGE` | Newcomer stores nothing; the inviter's base may hold the newcomer, which is then removed | Newcomer stores in one transaction | Newcomer shows not completed; administrator removes the entry; new invitation |
| 0x26 `JOIN_DONE` | Newcomer stored everything; the inviter has not confirmed | Both stored | Confirmation in the first normal session |
| Recovery step 1 (links in `LIST_PART`) | Nothing stored | Nothing stored | Session repeated |
| Recovery step 2 (a), (b), (c) | Nothing stored until `LIST_DONE` and the transaction | Stored in one transaction; `CONFIRM` lost | Session repeated; next session confirms |
| Recovery step 3 (close) | Both keep their state | Both keep their state | Next session is `normal` |
| Handover step 1 (`LIST_STATE`) | Nothing changed | Nothing changed | Session repeated |
| Handover step 2 (`HANDOVER_OFFER`) | Nothing changed | Nothing changed | Offer repeated later |
| Handover step 3 (`HANDOVER_ACCEPT`) | T keeps its pair unused | A stores nothing | Offer repeated |
| Handover step 4 (A stores the link) | A stored the link and erased its signing key | A stored the link | A sends the stored link in every later session |
| Handover step 5 (link to T) | T stores nothing | T stores in step 6 | A repeats the link; T stores in one transaction |
| Handover step 6 (T's base and keys) | T stored; A has nothing | T stored; A stores in step 7 | A gets the base from T in the next session |
| Handover step 7 (`CONFIRM`) | Both stored | Both stored | Next session |
| List transaction | Nothing stored | Nothing partial | Session repeated |
| Key change by the administrator | Base and messages sent together; holders keep the undelivered messages | Remaining devices get the messages | Any holder delivers them (G-37) |
| New key of a personal vault after a removal (G-17) | The device has stored the key and its messages in one transaction, or nothing | The person's other remaining devices have the new key | The device repeats the step at its next sync if nothing was stored. Otherwise any holder delivers the messages (G-37) |
| Undelivered key messages | Kept by every holder | Kept until the rules of G-37 drop them | Delivered by any holder |
| First base of the new administrator, with re-wrapped keys | One transaction; nothing stored | One transaction; stored | Repeated in the next session |
| Erasing old keys | Erasure interrupted | Erasure done | Repeated at the next check |
| Storing the handover link | One transaction with the erasure of the signing key | Stored | Repeated from the link held by A |
| Recovery (link, base, keys and new recovery public half) | One transaction; nothing stored | One transaction; stored | Recovery repeated by the device |
| Recovery that skips a handover link (G-28, G-47) | One transaction; nothing stored | One transaction; stored. Signer-kind-2 messages are signed again under the new link | Undelivered signer-kind-1 messages that name the skipped link are replaced by the recovering device's messages (G-35); `key pending` messages are lost (G-30) |
| Moving to a competing recovery | Both chains kept until the storing finishes | Erasure after the winning chain is stored (G-27) | Repeated |
| Leaving | Data deleted at once; leave notice may be lost | Administrator sees the leave notice | Administrator removes the device |
| Group creation | Complete group or none | Complete group | Creation repeated from nothing |

## 16 Diagrams

The diagrams are Mermaid sources with rendered PNG files.

- [diagrams/groups-invitation.png](diagrams/groups-invitation.png) shows the use of the code, from the proof to membership. Source: [diagrams/groups-invitation.mmd](diagrams/groups-invitation.mmd).
- [diagrams/groups-membership.png](diagrams/groups-membership.png) shows the states of a device: member, further device and removed. Source: [diagrams/groups-membership.mmd](diagrams/groups-membership.mmd).
- [diagrams/groups-key-change.png](diagrams/groups-key-change.png) shows the steps of a key change. Source: [diagrams/groups-key-change.mmd](diagrams/groups-key-change.mmd).
- [diagrams/groups-authority.png](diagrams/groups-authority.png) shows the handover and the recovery. Source: [diagrams/groups-authority.mmd](diagrams/groups-authority.mmd).

## 17 Test vectors

The vectors are in `doc/vectors/groups.json`, whose format is in section 13. The valid vectors, in this order:

| No. | Name | Checks |
|---|---|---|
| 1 | `recovery-signing-public-key` | Public half of the recovery signing seed (G-06) |
| 2 | `recovery-receiving-public-key` | Public half of the recovery receiving seed |
| 3 | `key-check` | Key check of a session part (section 3.3) |
| 4 | `link-create` | Create link (section 3.1) |
| 5 | `group-identifier` | Digest of the create link |
| 6 | `base` | Base |
| 7 | `addition` | Addition |
| 8 | `device-update` | Device update |
| 9 | `confirmation` | Confirmation |
| 10 | `key-message-session-part` | Key message, kind 1 |
| 11 | `key-message-group-key` | Key message, kind 2 |
| 12 | `key-message-vault-key` | Key message, kind 3 |
| 13 | `base-removal` | Base after a removal |
| 14 | `removal-notice` | Removal notice |
| 15 | `base-vault-access` | Base after loss of access to one vault |
| 16 | `leave-notice` | Leave notice |
| 17 | `handover-accept` | Handover accept |
| 18 | `link-handover` | Handover link |
| 19 | `link-recovery` | Recovery link |
| 20 | `recovery-key-number` | Key number after a recovery (G-21) |
| 21 | `list-digest` | List digest (section 11) |
| 22 | `message-removal-notice` | `REMOVAL_NOTICE` payload |
| 23 | `message-list-state` | `LIST_STATE` |
| 24 | `message-list-part` | `LIST_PART` |
| 25 | `message-list-done` | `LIST_DONE` |
| 26 | `message-confirm` | `CONFIRM` |
| 27 | `message-handover-offer` | `HANDOVER_OFFER` |
| 28 | `message-handover-accept` | `HANDOVER_ACCEPT` |
| 29 | `join-proof-key` | Proof key |
| 30 | `join-proof-newcomer` | MAC of the newcomer |
| 31 | `join-proof-inviter` | MAC of the inviter |
| 32 | `join-opening-newcomer` | Opening of the newcomer |
| 33 | `join-opening-inviter` | Opening of the inviter |
| 34 | `join-commit-newcomer` | Commitment of the newcomer |
| 35 | `join-commit-inviter` | Commitment of the inviter |
| 36 | `join-number` | Six-digit number, as 6 ASCII digits |
| 37 | `join-delivery-key` | Key of the sealed keys |
| 38 | `join-delivery-nonce` | Nonce of the sealed keys |
| 39 | `join-sealed-keys` | Sealed keys |
| 40 | `message-join-proof` | `JOIN_PROOF` |
| 41 | `message-join-commit` | `JOIN_COMMIT` |
| 42 | `message-join-open` | `JOIN_OPEN` |
| 43 | `message-join-decision` | `JOIN_DECISION` |
| 44 | `message-join-ready` | `JOIN_READY` |
| 45 | `message-join-package` | `JOIN_PACKAGE` |
| 46 | `message-join-done` | `JOIN_DONE` |

**Invalid vectors.** Each of the 41 names of section 14 has at least one example in `invalid`. An example has a `name`, the `rule` that refuses it and its `inputs`. The `invalid` section holds the example of `BROKEN_CHAIN` given in G-04.

**Changed bytes.** A signed object with a changed byte is refused. A change in the signature gives `BAD_SIGNATURE`. A change in the body gives the rule of the first check that fails in the order of section 14, for example `UNKNOWN_FORMAT` for the format byte. A second test changes bytes of each input of each valid vector and expects another output, with two exceptions:

- `group-identifier` covers the body of the create link only, so a changed signature byte of its input leaves the output unchanged.
- `recovery-key-number` reads bytes 0 to 2 of the link digest only, so a change in bytes 3 to 31 leaves the output unchanged.

## 18 What is not protected

The gaps are those of [GAPS.md](GAPS.md) that this specification addresses.

| Gap | Subject | Addressed in | What remains |
|---|---|---|---|
| GAP-14 | Two administering devices change the membership at the same time while offline | Sections 3.1, 5 and 9: one administering device for each link, a handover in which at most one device can sign (G-43), and the order rules G-10 and G-12 | Two people can use the kit at the same time. One recovery then loses, and changes made only in it must be repeated |
| GAP-30 | Pairing every pair among 20 devices takes 190 codes | Sections 5, 11 and 12: one join for each device, and a signed list that spreads in stage 2 of each session | A device that came in by an addition can add further devices only after a base lists it (G-13) |
| GAP-31 | A removal reaches some devices late | Sections 6 and 11: the list is exchanged before any data (G-49), with removal notices (G-19) and cut-offs (G-17, G-18) | A device that has not received the new base still accepts the removed device |
| GAP-35 | A joining code is seen by others or stays valid | Section 12: single use, 10 minutes and 5 failed proofs (G-55), the six-digit number (G-53), and approval before anything of the group is sent | Somebody who sees a valid code can use it first. The comparison of the numbers and the approval then depend on the people who do them |
| GAP-41 | A lost administering device still holds the group signing key | Sections 4, 5, 7 and 10: a recovery needs the kit, wins by its recovery number (G-10) and changes the keys (G-04, G-21) | A recovery that did not know of a removal can list the removed device again (G-40). A replaced kit in the wrong hands can start a competing chain (G-11). A `key pending` vault cannot be written (G-26) |

Other limits belong to none of these gaps:

- A member who copies data before a removal keeps that copy.
- An administering device restored from an old copy could break the rule of G-05.
- A former administrator that kept its signing key against the rule can sign a shared vault key message until the next recovery (G-38).
- A recovery drops removed entries and cut-offs when its base is full (G-47). A dropped device record cannot be checked any more, and an old addition could bring the device back until the administrator repeats the removal (G-40).
- An undelivered key message of a `key pending` vault that names a handover link skipped by a recovery is lost (G-30).
- The limits named in sections 5 to 10 remain: the additions of a device that was not yet in a base, the void addition at a removal, and the key of a personal vault that only a removed or lost device held.

## 19 Answers to items of the security bulletin

The items are those of section 9 of [SECURITY-BULLETIN.md](SECURITY-BULLETIN.md). This document does not edit that file.

- **Item 1 (old keys until all confirm).** Old session parts, old network keys and old contact addresses stay until every listed device has confirmed the current link and key number (G-25). No time limit ends the wait. The app shows who has not confirmed. Removing that device ends the wait. A device that never returns therefore keeps its old session part until it is removed. There is no time limit (R-18).
- **Item 2 (recovery key).** The recovery key is a 32-byte random secret. Two seeds are derived from it with `derive`: the ML-DSA-65 seed of the recovery signing key, which verifies signatures in the chain, and the HPKE seed of the recovery receiving pair, which serves backups (KR-112). The link holds both public halves: 1,952 bytes and 1,216 bytes (G-06). One printed secret serves both uses because both seeds derive from it, and the printed kit holds that secret. The algorithms are the ML-DSA-65 and the HPKE of PEER_SPEC P-50 to P-54.
- **Item 4 (recovery and vaults that the recovering device cannot open).** This specification does not create new vault keys for such vaults. The vault is marked `key pending` and keeps its key number (G-26). WALKTHROUGH section 9 and KR-121 state the same rule: the vault is shown as waiting, and the administrator makes a new key once it has access (G-23, G-26).
- **Item 6 (further devices).** A stolen member device with its app open can add a further device only by an addition signed with its record-signing key. The addition is valid until the administrator removes the signing device, and after that removal it is void (G-14). The base holds at most 64 device entries (G-13). Before a removal, the app shows the additions of the device, so that the administrator can remove the added devices too. The rule that a base holds at most 64 devices is the only count limit here, and it stays (R-19).
- **Item 7 (SEC-V19 and Q-32).** SEC-V19 keeps the recovery key on paper after the kit check. Q-32 allows the check to be postponed, with the secret wrapped under the master password, and allows a PDF copy. This specification follows Q-32 for the postponed check (G-07). The PDF copy that Q-32 allows stays (R-19).
- **Item 8 (relay lost before approval).** KR-047 criterion 7 allows the same code to be used again until an opening was sent. KR-085 requires a new code when the connection is lost while the numbers are compared. This specification keeps the code valid until `JOIN_OPEN` is sent, and ends the invitation after it (G-55). The comparison comes after the openings, so a loss during the comparison ends the invitation, as KR-085 requires. The rule stays (R-19).

## 20 Points resolved in the review (KR-025)

The review of KR-025 gave an outcome for each point. The R-numbers name the review findings in [PEER_REVIEW.md](PEER_REVIEW.md).

1. **Replaced kit.** Accepted. A holder of a replaced kit can still start a competing chain. The old kit is destroyed, and the app reports each competing recovery (G-11, R-03).
2. **Recovery session without group key proof.** Accepted. Any certificate may connect in a recovery session, and every object in it is signed or sealed (R-16).
3. **A recovery that did not know of a removal.** Accepted. G-40 reports it, and the app shows the administrator which removals to repeat (R-17).
4. **Void additions unknown at a removal.** Accepted: that device joins again (R-18). Reason: the administrator cannot tell a void addition from a genuine one that it did not know, so no addition after a removal can be trusted (G-14).
5. **A `key pending` vault that cannot be written.** The rule stays: a vault marked `key pending` can be read but not written until the administrator has access (G-26, R-19).
6. **Vault key messages under a former administrator's link.** Accepted: such messages stay valid under obligation 2 (G-29, R-18).
7. **An administering device restored from an old copy.** Accepted (R-18). Reason: a receiver cannot detect the old copy from its content, and the other devices keep the highest base version in force (G-12), so the damage is limited to the base that the restored device writes.
8. **Joins with [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md).** Changed: R-06 (relay list address in the base), R-07, R-08 (contact bytes) and R-09 (removed device given to a node only in the exception of N-25).
9. **Q-41 and SEC-V17.** The rule stays: Q-41 holds (R-19).
10. **Names with no code in PEER_SPEC.** Accepted: these names have no code of their own (R-18).
11. **Older keys after a long absence.** The rule stays: older keys are delivered for reading (R-19).
12. **Personal vault keys.** Changed (R-05): of the keys with the highest number of one personal vault, the device writes with the key whose SHA-256 is lowest. The other keys stay for reading (G-17).
13. **Passing on undelivered messages.** The rule stays (R-18). Reason: a holder passes on a message only under G-37, so that no message is lost while a remaining device still lacks it.
14. **Time limit for a device that never returns.** Accepted: there is no time limit (R-18). Reason: a time limit would delete the keys of a device that is still listed, so the device could no longer read or write. Removing the device ends the wait (G-25).
15. **SEC-V19 and the PDF copy.** The rule stays: Q-32 holds (R-19).
16. **Relay lost before approval.** The rule stays: G-55 (R-19).
17. **Count limit of additions.** The rule stays: 64 devices is the only limit (R-19).

## 21 Assumptions

The owner has not confirmed these. The sections name each one where it is used.

- Q-02: the kit holds the secret, and devices know the public half (G-06).
- Q-04: removing a person or device removes the vault and group keys, and removing a person from one vault changes only that vault key (G-17).
- Q-07: the six-digit check applies also to local joins (G-53).
- Q-22: no optional scan in the first release.
- Q-23: leaving deletes the data at once; the member list and keys change when the administering device signs the removal (G-20).
- Q-24: old keys stay until all remaining devices confirm (G-25).
- Q-25: a device outside the group uses the kit only with the backup file (G-45).
- Q-26: the lower SHA-256 wins (G-10).
- Q-27: records up to the last number named are accepted (G-17).
- Q-40: a personal vault key is replaced by another device of the same person; if there is none, it is not replaced (G-17).
- Q-41: a member confirms the number for a further device (G-56).
- Numeric limits in this document are proposed. Among them: 64 devices, 64 people, 64 links, 63 recoveries, 256 removed devices, 512 cut-offs, 192 and 448 kept entries after a recovery (G-47), the threshold of 32 links for the take-over rule (G-04), 100 bytes for a device name, 200 bytes for a group name, 200 bytes for a relay list address, 1,024 bytes for contact, 10 minutes for an invitation, 60 s for silence and 10 s for a session to start.

## 22 Trace of requirements, gaps and criteria

**Requirements.** SEC-V06: G-51, G-53 and G-55. SEC-V07: G-17, G-22, G-26 and G-30. SEC-V09: G-51 and G-53 (the code secret and the number never appear in logs). SEC-V16: G-03, G-12, G-17 and G-42. SEC-V17: G-53 and G-56 (R-19). SEC-V19: G-07 (R-04 and R-19), G-10 and G-11. SYN-10: section 12, G-13 and G-49. SYN-11: G-13, G-37 and G-49. NET-10: section 12 and G-55.

**Gaps.** GAP-14: sections 3.1, 5 and 9. GAP-30: sections 5, 11 and 12. GAP-31: sections 6 and 11. GAP-35: section 12. GAP-41: sections 4, 5, 7 and 10. Section 18 states what remains of each.

**Criteria of KR-023.**

1. Formats, state rules and checks: sections 2 to 15. Done.
2. Base, additions and order: G-12 and G-13. A void addition after removal: G-14.
3. Key change and old keys: G-22 to G-25. Erasing when all confirmed: G-25.
4. Recovery order and the two public keys: G-10 and G-04.
5. Cut-offs and resume numbers: G-17 and G-18.
6. Bytes and the 29,200 bytes: G-22. Connection ends: section 15.
7. Vectors and refusals: section 17 and section 14.

**Checks against KR-029 to KR-042.**

Each line names what this specification gives to the story. Criteria that need only code or tests are not listed.

- KR-029 (create a group): the create link and the first base, with the group signing key, the recovery public keys and the administering device, sections 3.1 and 3.3 and G-04 (criterion 1). The recovery secret and the check of the kit, G-06 and G-07 (criteria 4 and 5). Complete group or none, section 15 (criterion 6). The split of the group key is in section 4 of [PEER_SPEC.md](PEER_SPEC.md) (criterion 2). The text of the kit is in VD-51.
- KR-030 (group key proof): outside this document, in section 5 of [PEER_SPEC.md](PEER_SPEC.md). The recovery session has no group key proof (G-45, R-16).
- KR-031 (signed member list): formats, section 3 (criterion 1). The network key, relay region and contact address are in the device update. The address inside the network of the group belongs to KR-024. Signatures of people, removals and further devices, G-03, G-12 and G-13 (criterion 2). `OTHER_PERSON`, G-13 (criterion 3). One result for any order, G-09 and G-13 (criterion 4). `OLDER_VERSION`, G-12 (criterion 5). Limits checked before memory is reserved, G-48 and section 14 (criterion 6). `SAME_VERSION_LOST`, G-12 (criterion 7).
- KR-032 (list exchange first): message order and one transaction, G-49 (criteria 1 and 6). Lists and additions passed on by any device, G-13 and G-49 (criteria 2 and 3). Refusal of an unknown device, P-16 and P-17 of [PEER_SPEC.md](PEER_SPEC.md) (criterion 4); the introduction itself is KR-144. Confirmations of each device, G-16 (criterion 5). Updates signed by the device itself, G-15 and section 3.5 (criterion 7).
- KR-033 (clock comparison): outside this document, in section 6 of [PEER_SPEC.md](PEER_SPEC.md).
- KR-034 (joining code): single use, 10 minutes, 5 failed proofs, cancel and the reasons, G-55 (criteria 3 to 7). A code is also used up once an opening was sent (G-55, R-19). The text of the code and its checksum are KR-024 (criteria 1 and 2).
- KR-035 (join after approval): proof, approval and package, G-51 to G-56 (criterion 1). Nothing of the group before approval, G-55 (criterion 2). Rejection or end of the invitation, `JOIN_DECISION` 3 and 4 in section 12 (criterion 3). `WRONG_CODE`, section 14 (criterion 4). Sealed keys, G-54 (criterion 5). Loss after approval, rows 0x24 to 0x26 of section 15 (criterion 6). `NOT_ADMIN`, G-56 (criterion 7). The encrypted exchange of device records before the connection is KR-024; KR-035 builds its part on the local network.
- KR-036 (six-digit number): the number, G-53 (criteria 1, 3 and 6). Commitment and opening, G-52, and `COMMITMENT_MISMATCH`, section 14 (criterion 2). No approval without the confirmation that the numbers match, G-53 (criterion 4). `NUMBERS_DIFFER`, G-53 (criterion 5).
- KR-037 (further device of the same person): the same join steps and an addition by the member, G-56 (criterion 1). Acceptance by a third device without the administrator, G-13 (criterion 2). Group key and only the vault keys of that person, G-31 and G-56 (criterion 3). `OTHER_PERSON`, G-13; roles are only in the base, so a member cannot change one (criterion 4). A member removed meanwhile, `ADDITION_BY_REMOVED_DEVICE`, G-13 and G-14 (criterion 5). The opening carries only public keys of the new device, G-52 (criterion 6).
- KR-038 (removal): the removed entry and its last record number, G-17 (criterion 1). Late devices, and a removed device that holds the newer list, G-19 and G-49 (criteria 3 and 4). Who has not confirmed, G-16 and G-25 (criterion 5). `BAD_SIGNATURE`, G-03 and section 14 (criterion 6). The administrator cannot remove itself, G-17 (criterion 7). Criterion 2 (signed removal sent first) is settled by VD-63 in [DECISIONS.md](DECISIONS.md): the removal follows the own `PROOF` that P-27 and P-32 of [PEER_SPEC.md](PEER_SPEC.md) require, and the criterion is reworded in [phase-2.md](stories/phase-2.md).
- KR-039 (new keys after a removal): new keys and loss of access to one vault, G-17; the new key of a personal vault from another device of the same person, G-17, delivered under G-31 (criterion 1). Wrapped keys and 29,200 bytes, G-22 (criterion 2). A removed device gets only its notice, G-22 (criterion 3). Criterion 4 differs from this specification: it says that a device that missed two key changes receives only the list and its newest wrapped keys, while G-35 also sends the older keys for reading (R-19). The locked device of criterion 4 follows G-23. Older keys never serve for writing, G-30 (criterion 5). Format of the announced network key and erasure of the old one, G-15 and G-25 (criterion 6); the rule that each device makes a new network key at a key change is in KR-039 and is not stated here. One transaction, G-22 and section 15 (criterion 7).
- KR-040 (handover): the order and the erased signing key, G-42 (criteria 1 and 2). `STALE_LINK` for a base under the old key, G-12 and section 14 (criterion 3). A lost connection, G-43 and section 15 (criterion 4). Criterion 5 is met by a recovery link of the present administrator that may keep the group signing key (G-04, G-08); without it the old kit stays valid. A wrong kit gives `BAD_SIGNATURE`, G-11 (criterion 6). `NOT_ADMIN` and `UNKNOWN_SIGNER`, G-43 (criterion 7).
- KR-041 (recovery overrules the lost device): the higher recovery number, G-10 (criterion 1). Changes by the replaced signing key, G-12 and G-14 (criterion 2). `BAD_SIGNATURE` for a recovery signed by the group signing key, G-11 (criterion 3). Two recoveries with the same number, G-10 (criterion 4). A replaced recovery key, G-11, in the sense defined there (criterion 5, R-03). A device that has not received the recovery, G-49 (criterion 6).
- KR-042 (take over with the kit): the newest list before a recovery writes, G-40 (criterion 1). New keys, recovery number and removed device, G-04, G-21, G-35 and G-47 (criterion 2). Later changes of the lost device, G-12 and G-14 (criterion 3). The old kit, G-11 (criterion 4). A wrong kit, `BAD_SIGNATURE`, G-11 (criterion 5). Recovery from a backup, G-45 (criterion 6); the backup file is not included. One transaction, section 15 (criterion 7). Vaults that the device cannot open, G-26.
- KR-047 criterion 7: section 19, item 8.
