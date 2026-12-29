# Review record: the `peer` specifications, KR-025

Status: **not closed**, 2026-12-29. The review found 31 items. 28 are resolved in the text, the code or the working defaults. Two (R-02 and R-23) are decided but not yet written into [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md) and the test vectors. One (R-31) is open. Until these close, the three specifications stay in review, and the stories that depend on them (KR-027 and later) do not start.

Reviewer: a coding agent in a separate run that wrote none of the documents of KR-022, KR-023 and KR-024.

Documents reviewed, all at version 2:

| Document | Content | Review state |
|---|---|---|
| [PEER_SPEC.md](PEER_SPEC.md) | Identities, sessions, keys and secrets | In review, not closed |
| [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md) | Joining, membership, removal and recovery | In review, not closed (R-02 and R-23 not in the text; R-31 open) |
| [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md) | Addresses, relay regions, paths and relays | In review, not closed |

## 1. What was reviewed

The review read the three specifications, their test vectors in `doc/vectors` (`peer.json`, `groups.json`, `network.json`), the stories of phase 2 (KR-022 to KR-025, KR-027, KR-029 to KR-049, KR-143, KR-144), the requirements SEC-V01 to SEC-V19, SYN-10, SYN-11 and SYN-13, and NET-01 to NET-16 in [REQUIREMENTS.md](REQUIREMENTS.md), the decisions and gaps they refer to, and the walkthrough.

Limits of this review:

- The corrections to version 2 were made in the same run as this review, by agents of the same kind as the authors. Shared blind spots are possible. The reviewer had no part in writing the specifications, but is not an independent person.
- The external security review (SEC-V13, phase 5) is not replaced by this record.
- The assumptions A-01 to A-06 of `PEER_SPEC.md` and B-01 to B-11 of the other specifications are not verified, because the trials of VD-44 are postponed. They are accepted for now under R-20.
- The owner's assumptions Q-03, Q-05, Q-24 and Q-30 are used as written in the stories. The owner has not confirmed them (VD-48).
- No second source for the IETF drafts that the cryptography follows was read (assumption A-04).
- The requirement rows of section 4 were checked by reading the cited rules. The check did not cover every trace row in full detail.

## 2. The second program

The second program is [doc/recheck](recheck/README.md), a Go module that uses only the standard library. It reads only the three specifications and the JSON files. It does not read any `.go` file in `doc/vectors`, and it recalculates the values from the text.

Run on 2026-12-29 with `go run .` in `doc/recheck`. The full output is in [recheck/result.txt](recheck/result.txt):

| File | Valid vectors | Invalid examples | Differences |
|---|---|---|---|
| `peer.json` | 19 | 0 | 0 |
| `network.json` | 25 | 0 | 0 |
| `groups.json` | 46 | 62 | 0 |

The last line of the output is `differences: 0`. That result does not close the review, because R-31 is open (section 6).

The notes of the program on version 2 are in [recheck/RESOLVED.md](recheck/RESOLVED.md) as R-26 to R-31. Five are resolved. R-26 was a frame example that contradicted P-19, and the text of P-24 was made to match. R-31 is open (section 5). The first run of the program accepted any value up to the ceiling of G-21, which was an error of the program and was corrected in review ([recheck/README.md](recheck/README.md)).

Independence has two limits. The author of the group calculations had seen the first 80 lines of a test helper of the generator before writing them. After the first run, the author read parts of the generator to resolve differences and notes, and then changed both programs where R-26, R-29 and R-30 say so. Both programs use Go's standard cryptography, so an error in that library would appear in both (R-22).

## 3. Answers to the five questions

**Can a lost administering device block a recovery or compete after it?** It can block one, and the review has not closed this. Two ceilings now refuse a key number near 2^32 − 1: the group key number, with ceiling 2^31 + r × 2^25 for recovery number r (R-01, G-21), and the shared vault key number (R-24, G-26). Two findings still lack their text: a full chain of 64 links or a handover sequence can block recovery, and a base version of 2^64 − 1 blocks the next base (R-02); and invented removed entries or cut-offs can fill a full list (R-23). Both are decided, and neither is in the text yet. Against a competing chain, a device prefers the list with the higher recovery number, then the lower digest of the last recovery link, then the longer chain. It ignores later changes signed with the old group signing key (G-10, G-12). Two limits remain accepted. A holder of a replaced recovery kit can start a competing chain, and the app reports each such recovery (G-11, R-03). A kit whose check is postponed keeps the recovery secret on the device, wrapped under the master password, until the check is done (G-07, R-04). A recovering device cannot write into a vault whose key it cannot open, because the vault is marked `key pending` (G-26).

**Can a removed device read, join again or keep its data?** It receives only the signed removal, with up to 7 links of the chain (G-19). It is given to a network node only in the recovery session of N-25, and the exception applies only to a competing recovery (R-09, R-25). It keeps what it already holds. It deletes nothing if it cannot check the removal, and P-36 and P-37 end its session without any other effect. A code that was used does not stop a new invitation, so a removed person can come back by a new join with new keys (G-17). A device that has not learned of the removal still accepts the removed device until it hears of it (P-39, GAP-31). A recovery that did not know of the removal can list the removed device again, until a device that holds the removal reports it (G-40, R-17, accepted). A removed device cannot join with the same code, because an opening that was sent ends the invitation (G-55).

**Can a message be replayed?** A proof is an HMAC-SHA-256 over the TLS 1.3 exporter of the session, a label, the key number and both device identifiers (P-57). The exporter differs in each session, so a proof from one session does not verify in another. A join proof is bound in the same way, with the code secret (G-51). TLS sessions have no resumption and no 0-RTT data (P-13). Exchange messages carry a sequence number and a tag that must verify (N-19). A receiver applies only a higher sequence number, and refuses an equal number with other content (N-15). Each record is signed (N-16). A damaged, unknown or wrongly signed message is dropped without an answer, and an address is limited to 20 messages per second (N-21). A repeated message can still cause a repeated answer, for example another `REMOVAL` message, but it cannot change the state of a device.

**Can a relay operator join, read or change a group?** No. A relay holds neither the code secret nor the session part. It cannot compute the join number or open the sealed keys (N-06, N-19, N-23, G-51, G-53). It sees the IP addresses, network keys, contact and temporary addresses, times and volumes (network specification, section 9; N-06, N-47). A hostile relay cannot forge or change a message (N-16).

**Is each secret unavailable when it should be?** The table below gives, for each secret, where it is kept and when it cannot be used. It is drawn from the tables and rules named in the Source column.

| Secret | Kept where | Usable while the app is locked | Rule |
|---|---|---|---|
| Transport key pair | OS key store | Yes | `PEER_SPEC.md` Table 1 |
| Record-signing key pair | Wrapped under the master password | No | Table 1 |
| Receiving key pair 1 | Wrapped under the master password | Yes | Table 1 |
| Receiving key pair 2 | Wrapped under the master password | No | Table 1 |
| Session part of the group key | Derived per session | Yes | Table 5, P-45 |
| Entry part of the group key | Wrapped | No | Table 5, P-44, P-46 |
| Proof key | Derived per session | Yes | Table 5, P-57 |
| Entry key | Wrapped | No | Table 5 |
| Group key | Wrapped | No | Table 6 |
| Vault key | Wrapped | No | Table 6 |
| Exporter value | Session memory only | Yes, in its session | Table 6, P-56 |
| TLS keys | Session memory only | Yes, in its session | Table 6 |
| Group signing private key | Wrapped; removed from memory at lock | No | Table 6, P-44, R-12 |
| Recovery secret | Wrapped until the kit check; erased after it | No | Table 6, G-07 |
| Join code secret (21 bytes, 10 minutes) | Memory of the two devices | Not applicable | N-07, N-10, N-12 |
| Join proof key | Derived from the code secret | Not applicable | G-51 |

Every secret is kept out of logs, error texts, crash reports and window titles (P-44, P-77, N-12, SEC-V09). Error texts contain no key, MAC, exporter value or payload (P-77).

## 4. Requirements of phase 2

Each requirement of phase 2 has a row below. The row names the rules that answer it and states whether the check was done by reading those rules.

| Requirement | Rules that answer it | Checked by reading |
|---|---|---|
| SEC-V01 | `PEER_SPEC.md` 3.1, P-12, 4.4, section 7 code 1 | Yes |
| SEC-V02 | `PEER_SPEC.md` section 1, section 2 | Yes |
| SEC-V04 | `PEER_SPEC.md` 3.3, P-21, P-24, section 7 code 2 | Yes |
| SEC-V06 | `PEER_GROUPS_SPEC.md` G-51, G-53, G-55 | Yes |
| SEC-V07 | `PEER_GROUPS_SPEC.md` G-17, G-22, G-26, G-30 | Yes |
| SEC-V09 | `PEER_SPEC.md` P-77; `PEER_NETWORK_SPEC.md` N-12; `PEER_GROUPS_SPEC.md` G-53 (row added, R-10) | Yes |
| SEC-V14 | `PEER_SPEC.md` section 1, 3.5, 4.4, section 5 | Yes |
| SEC-V15 | `PEER_SPEC.md` 4.1, P-44 to P-46 | Yes |
| SEC-V16 | `PEER_GROUPS_SPEC.md` G-03, G-12, G-17, G-42 | Yes |
| SEC-V17 | `PEER_GROUPS_SPEC.md` G-53, G-56 | Yes |
| SEC-V18 | `PEER_SPEC.md` P-01, P-14, P-15 | Yes |
| SEC-V19 | `PEER_GROUPS_SPEC.md` G-07, G-10, G-11 | Yes |
| SYN-10 | `PEER_GROUPS_SPEC.md` section 12, G-13, G-49 | Yes |
| SYN-11 | `PEER_GROUPS_SPEC.md` G-13, G-37, G-49 | Yes |
| SYN-13 | `PEER_SPEC.md` section 6 | Yes |
| NET-01 | `PEER_NETWORK_SPEC.md` N-16, P-03, P-08 (row added, R-10) | Yes |
| NET-02 | `PEER_NETWORK_SPEC.md` N-30 to N-33 (row added, R-10) | Yes |
| NET-03 | `PEER_NETWORK_SPEC.md` N-16, N-19, section 9 | Yes |
| NET-04 | `PEER_NETWORK_SPEC.md` N-40, Table 10, Table 12 (row added, R-10) | Yes |
| NET-05 | `PEER_NETWORK_SPEC.md` section 7, N-44 | Yes |
| NET-06 | `PEER_NETWORK_SPEC.md` N-19, N-21, N-23, N-24, N-41 | Yes |
| NET-07 | `PEER_NETWORK_SPEC.md` N-29, N-31, section 6, N-50 | Yes |
| NET-08 | `PEER_NETWORK_SPEC.md` section 1 Table 2, N-02 | Yes |
| NET-09 | `PEER_NETWORK_SPEC.md` N-07 to N-12, N-23 (row added, R-10) | Yes |
| NET-10 | `PEER_NETWORK_SPEC.md` N-23; `PEER_GROUPS_SPEC.md` section 12, G-55 | Yes |
| NET-11 | `PEER_NETWORK_SPEC.md` N-01, N-02, N-29 | Yes |
| NET-12 | `PEER_NETWORK_SPEC.md` N-28 | Yes |
| NET-13 | `PEER_NETWORK_SPEC.md` N-30 to N-35 | Yes; see the limit below |
| NET-14 | `PEER_NETWORK_SPEC.md` N-45 to N-51 | Yes |
| NET-15 | `PEER_NETWORK_SPEC.md` N-42 and Table 12 (NET-15 now names multicast and the local router, R-11) | Yes |
| NET-16 | `PEER_NETWORK_SPEC.md` N-24 | Yes |

Requirements without a row in version 1 were NET-01, NET-02, NET-04, NET-09 and SEC-V09. Their rows were added (R-10).

**A limit that NET-13 does not state.** NET-13 says the devices MUST find each other. N-35 says that members do not meet when none of the three regions of one device can be reached by the other. The specification states the limit, but the requirement does not. This is for the owner to decide, by changing NET-13 or accepting the limit. It is not counted as a finding of this record.

## 5. Findings

Each finding has a number, a severity and a resolution. Severity is the reviewer's judgement. "Changed" means the text, the code or the tests were changed. "Accepted" means the current rule stays, with a reason. "Open" means the decision is made but not yet written into the text.

| No. | Severity | Finding | Resolution | Where |
|---|---|---|---|---|
| R-01 | high | A lost administering device could sign a base or link with a key number near 2^32 − 1, so that recovery is blocked. | Changed. Ceiling 2^31 + r × 2^25 for recovery number r. A larger value is refused with `LIMIT_EXCEEDED`. The helper `keyNumberCeiling` is checked in `checkLink` and `checkBase`. | `PEER_GROUPS_SPEC.md` 3.1, 3.3, 14, G-21; `groups_check.go`; example `base-key-number-over-limit` |
| R-02 | high | A full chain (64 links) or a handover sequence blocks recovery. A base version of 2^64 − 1 blocks the next base. | Open. Decided: a take-over names the last recovery link or the create link, and versions may start at 1 under a new link. Not yet in the text of G-04, G-05 and section 10, and not yet in the test vectors. | `PEER_GROUPS_SPEC.md` G-04, G-05, section 10 |
| R-03 | high | A holder of a replaced kit can start a competing chain. | Accepted. Refusing it by local state would split the group. The old kit is destroyed, and the app reports each competing recovery. Working default: a replaced kit may compete up to recovery number 63 (VD-48). | `PEER_GROUPS_SPEC.md` G-11, section 20 point 1 |
| R-04 | high | While the kit check is postponed, the recovery secret stays on the device, wrapped under the master password. | Accepted. Q-32 allows the postponement. The app reminds the user until the check is done, and the secret is deleted after it. | `PEER_GROUPS_SPEC.md` G-07 |
| R-05 | medium | Two devices of one person can make a personal vault key with the same number. | Changed. Of the keys with the highest number of one personal vault, the device writes with the key whose SHA-256 of its 32 bytes is lowest, compared as bytes. The other keys stay for reading. | `PEER_GROUPS_SPEC.md` G-17, G-33, section 20 point 12 |
| R-06 | medium | The base had no field for a relay list address. | Changed. Field `relay list address`, 0 to 200 bytes, after `relay regions`. Empty means the default list of N-28. Only the administrator changes it. | `PEER_GROUPS_SPEC.md` 3.3, section 20 point 8; `PEER_NETWORK_SPEC.md` N-29 |
| R-07 | medium | The content of the `REMOVAL` message was not stated. | Changed. It carries the removal notice of G-19 with up to 7 links: at most 63,196 bytes, plus 30 bytes of framing, 63,226 bytes in all, below the limit of 65,536. | `PEER_NETWORK_SPEC.md` N-25; `PEER_GROUPS_SPEC.md` G-19 |
| R-08 | low | `contact bytes` were not defined, and it was not stated which network key counts. | Changed. Senders write `contact bytes` with length 0 and receivers ignore the content. Addresses come from the signed device record. | `PEER_NETWORK_SPEC.md` N-17 |
| R-09 | medium | The way a recovery session connects was not stated. | Changed. The session uses TCP port 7410 with ALPN `krypton-recovery`. | `PEER_NETWORK_SPEC.md` N-25 |
| R-10 | low | Trace tables lacked rows for SEC-V09, NET-01, NET-02, NET-04 and NET-09. | Changed. Rows added in Table 13 of `PEER_SPEC.md`, section 22 of `PEER_GROUPS_SPEC.md` and Table 17 of `PEER_NETWORK_SPEC.md`. | the three specifications |
| R-11 | low | NET-15 did not name multicast and port mapping. | Changed. NET-15 names both destinations, as N-42 allows. | [REQUIREMENTS.md](REQUIREMENTS.md) NET-15 |
| R-12 | low | Availability of the group signing private key and the recovery secret was not stated. | Changed. Both are wrapped under the master password, unavailable while locked, removed from memory at lock, and never logged. | `PEER_SPEC.md` Table 6 |
| R-13 | low | P-30 ended a session after 60 s of silence, which contradicts a quiet data stage. | Changed. The 60 s rule applies to the stages before the caller's data. In the data stage, silence is allowed, and a lost path follows N-44 and the `PathLost` event. | `PEER_SPEC.md` P-30 |
| R-14 | low | KR-049 criterion 1 contradicted N-40 and N-44. | Changed. The story text now says that `tsnet` chooses the path and that the connection is ready within the times of N-44. The criterion itself was not weakened. | [stories/phase-2.md](stories/phase-2.md) KR-049 |
| R-15 | low | The wording of Q-24 differed between [DECISIONS.md](DECISIONS.md) and [stories/README.md](stories/README.md). | Changed. Both now say the same. | DECISIONS.md, stories/README.md |
| R-16 | low | Any certificate may connect in a recovery session. | Accepted. Every object in that session is signed or sealed. | `PEER_GROUPS_SPEC.md` section 20 point 2 |
| R-17 | medium | A recovery that did not know of a removal lists the removed device again. | Accepted. G-40 reports it, and the list is corrected when a device that holds the removal reports it. | `PEER_GROUPS_SPEC.md` G-40, section 20 point 3 |
| R-18 | low | Points 4, 6, 7, 10, 13 and 14 of section 20 need one reason each. | Accepted, with these reasons. Point 4: G-14 voids additions by a removed or stolen device, so the cost is that the device joins again. Point 6: G-34 lets the new administrator keep the former one's undelivered shared vault key messages, so members still get their keys. Point 7: G-12 lets a higher version on another device win; section 18 names the limit. Point 10: the names are labels of objects that are already identified, and a device verifies them before writing. Point 13: G-37 lets whoever holds a base also hold the undelivered messages, so any remaining device can deliver them. Point 14: G-25 sets no time limit, because one would erase keys that a returning device still needs; the removal ends the wait. | `PEER_GROUPS_SPEC.md` section 20 |
| R-19 | low | Points 5, 9, 11, 15, 16 and 17 of section 20 were phrased as open. | Accepted: the rules stay, and section 20 states each as decided (G-26, Q-41, G-30, Q-32, G-55, 64 devices). | section 20; [REQUIREMENTS.md](REQUIREMENTS.md) SEC-V17, SEC-V19 |
| R-20 | medium | Assumptions A-01 to A-06 and B-01 to B-11 are not verified, because the trials are postponed (VD-44). | Accepted until the trials are done. A failed trial reopens the affected rule. | `PEER_SPEC.md` section 9; [DECISIONS.md](DECISIONS.md) VD-44, VD-48 |
| R-21 | low | No hybrid signature. | Accepted (VD-09). | [DECISIONS.md](DECISIONS.md) VD-09 |
| R-22 | low | The generator and the second program share Go's standard cryptography. | Accepted. The cause is stated in [doc/recheck/README.md](recheck/README.md), section "What it does not show". | `doc/recheck/README.md` |
| R-23 | high | Invented removed entries or cut-offs can fill a full list. | Open. Decided: the first base of a recovery may drop entries in a fixed order, with the limits of 192 and 448 entries. Not yet in the text, and no `recoveryRemoved`, `recoveryCutoffs` or `checkRecoveryAttachment` exists in `doc/vectors`. | `PEER_GROUPS_SPEC.md` section 10 (to write) |
| R-24 | high | The key number of a shared vault can reach its maximum, and a recovery must then create a key with a higher number. | Changed. The same ceiling as R-01 applies to shared vault keys. A personal vault with an exhausted number gets a new vault. Example `base-vault-key-number-over-limit`. | `PEER_GROUPS_SPEC.md` G-26, G-35, section 14; `groups_check.go` |
| R-25 | medium | N-24 and N-25 forbade the connection that a recovery session needs. P-40 and section 10 of the groups specification conflict with it. | Changed. One exception, written once in N-25 as "Exception for a competing recovery". | `PEER_NETWORK_SPEC.md` N-24, N-25; `PEER_GROUPS_SPEC.md` G-45 |
| R-26 | medium | Two frame examples read the payload length from the bytes received, while P-19 reads it from the header. | Changed. P-24 states that the header value counts. The generator and the examples `frame-over-limit` and `frame-header-length` follow it. | `PEER_SPEC.md` P-24; `groups_check.go`, `groups_invalid.go` |
| R-27 | low | No refusal was named for a text or a list over its maximum. | Changed. `LIMIT_EXCEEDED`. | `PEER_GROUPS_SPEC.md` section 14 |
| R-28 | low | The order of the checks of a base was not stated. | Changed. Order written. | `PEER_GROUPS_SPEC.md` section 14 |
| R-29 | low | The order of the checks of a key message and one refusal were not stated. | Changed. Order written, and `UNKNOWN_SIGNER` for a group-signed key message that names another device. | `PEER_GROUPS_SPEC.md` section 14 |
| R-30 | low | The order of the invitation reasons and the limit at 10 minutes were not stated. | Changed. Order written; expired at 600,000 ms. | `PEER_GROUPS_SPEC.md` section 14, G-55 |
| R-31 | low | Section 3.1 names no refusal for a create link whose last key number is above 0 and within the ceiling. | Open. No rule has been chosen. | `PEER_GROUPS_SPEC.md` section 3.1 |

R-02 and R-23 are decided but not written. Their text and code do not exist yet, so this version of the groups specification does not contain them.

## 6. Result

**Not closed.** Three things keep the review open:

1. R-02 and R-23 are decided but not written into [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), and their code and test vectors do not exist in `doc/vectors`.
2. R-31 is open. A rule must be chosen and written.
3. The owner has not confirmed the working defaults of VD-48, nor the assumptions Q-03, Q-05, Q-24 and Q-30.

Two consequences follow:

- The header of each specification says "reviewed in KR-025". Criterion 5 of KR-025 keeps a document in draft while a finding is open, so that wording is premature. The tests in `doc/vectors` (`peer_test.go`, `groups_test.go`, `network_spec_test.go`) check for the text "reviewed in KR-025", so the header and the tests must change together, by the task that owns those files. This record does not change them.
- The stories that depend on the specifications (KR-027 and later) do not start until this record is closed.

What closes the review: the text of R-02 and R-23 written and tested, a rule for R-31, the second program run again with `differences: 0`, the owner's answers on VD-48, and then the header change to "reviewed" with the version and date, together with the test change.
