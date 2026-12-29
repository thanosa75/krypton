# Review record: the `peer` specifications, KR-025

Status: **not closed**, 2026-12-29. The review found 31 items. 28 are resolved in the text or the working defaults. Two (R-02 and R-23) are decided but not yet written into [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md) and the test vectors. One (R-31) is open. Until these close, the three specifications stay in review, and the stories that depend on them (KR-027 and later) do not start.

Reviewer: reviewer of KR-025, a coding agent in a separate run that wrote none of the documents of KR-022, KR-023 and KR-024.

Documents reviewed, all at version 2:

| Document | Content | Review state |
|---|---|---|
| [PEER_SPEC.md](PEER_SPEC.md) | Identities, sessions, keys and secrets | In review, not closed |
| [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md) | Joining, membership, removal and recovery | In review, not closed (R-02, R-23 missing) |
| [PEER_NETWORK_SPEC.md](PEER_NETWORK_SPEC.md) | Addresses, relay regions, paths and relays | In review, not closed |

## 1. What was reviewed

The review read the three specifications, their test vectors in `doc/vectors` (`peer.json`, `groups.json`, `network.json`), the stories of phase 2 (KR-022 to KR-025, KR-027, KR-029 to KR-049, KR-143, KR-144), the requirements SEC-V01 to SEC-V19, SYN-01 to SYN-14 and NET-01 to NET-16 in [REQUIREMENTS.md](REQUIREMENTS.md), the decisions and gaps they refer to, and the walkthrough.

The review changed the rules below, and each change is listed in section 5:

- the key number ceiling for groups and vault keys, and the order of checks (R-01, R-24);
- the take-over rules for recovery links (R-02, not yet in the text);
- the field `relay list address` in the base (R-06);
- the removed-device rules and the one exception for a competing recovery in N-25 (R-09, R-17, R-25);
- the trace tables and the section 20 points of the groups specification (R-10, section 20).

The header of each specification says version 2 and "reviewed in KR-025", with a link to this record. That wording is premature while findings are open. Section 6 says what must change.

Not reviewed in this run:

- The external security review (SEC-V13). It belongs to phase 5 and is not replaced by this record.
- The assumptions A-01 to A-06 of `PEER_SPEC.md` and B-01 to B-11 of the other specifications. They are not verified, because the trials of VD-44 are postponed. They are accepted for now under R-20.
- The owner's assumptions Q-03, Q-05, Q-24 and Q-30 are used as written in the stories. The owner has not confirmed them (VD-48).
- The text of the IETF drafts that the cryptography follows (assumption A-04). No second source was read.
- Row by row correctness of every trace table. The run checked that each requirement of phase 2 appears in a specification. It did not check that each row names the right rule.

## 2. The second program

The second program is [doc/recheck](recheck/README.md), a Go module that uses only the standard library. It reads only the three specifications and the JSON files. It does not read any `.go` file in `doc/vectors`, and it recalculates the values from the text.

Run on 2026-12-29 with `go run .` in `doc/recheck`. The full output is in [recheck/result.txt](recheck/result.txt):

| File | Valid vectors | Invalid examples | Differences |
|---|---|---|---|
| `peer.json` | 19 | 0 | 0 |
| `network.json` | 25 | 0 | 0 |
| `groups.json` | 46 | 62 | 0 |

The last line of the output is `differences: 0`.

The first run on `groups.json` showed three differences. One was an error of the second program. The other two were frame examples of the generator that contradicted the text (R-26). The answers to all notes are in [recheck/RESOLVED.md](recheck/RESOLVED.md).

Independence has two limits. The author of the group calculations had seen the first 80 lines of a test file of the generator (test helpers) before writing them. After the first run, the author read parts of the generator to resolve the differences and notes, and then changed both programs where R-26, R-29 and R-30 say so.

The program does not share code with the generator. Both use Go's standard cryptography. An error in that library would appear in both (R-22).

## 3. Answers to the five questions

**Can a lost administering device compete after recovery?** Not with a higher recovery number. A device prefers the list with the higher recovery number and ignores later changes signed with the old group signing key (G-10, G-12, G-14). There are two limits. A holder of a replaced recovery kit can start a competing chain, and the app reports each such recovery (G-11, R-03, accepted). A kit whose check is postponed keeps the recovery secret on the device, wrapped under the master password, until the check is done (G-07, R-04, accepted). The recovering device also cannot write into a vault whose key it cannot open, because the vault is marked `key pending` (G-26).

**Can a removed device read or join again?** No, with one exception. It receives only the signed removal, with at most 7 links of the chain (G-19), and it is given to a network node only in the recovery session of N-25 (R-09, R-25). The exception applies only when a recovery that wins by its recovery number needs the device. A recovery that did not know of the removal can list the removed device again, until a device that holds the removal reports it (G-40, R-17, accepted). A device that is removed cannot join with a code, because a code is used once and an opening that was sent ends it (G-55).

**Can a proof be replayed?** A proof is an HMAC over the TLS 1.3 exporter of the session, a label, the key number and both identifiers (P-57). The exporter is different in each session, so a proof from one session does not verify in another. The group key proof of a recovery session is not required (G-45).

**Can a relay operator join?** No. A relay sees only sealed or encrypted bytes. Joining needs the secret of the joining code and the commitment and six-digit number checks (G-52, G-53). A relay does not hold any of them.

**Is each secret unavailable when it should be?** Table 6 of `PEER_SPEC.md` gives, for each secret, whether it is usable while the app is locked. The group signing private key and the recovery secret are stored wrapped under the master password, are unavailable while the app is locked, are removed from memory at lock, and are never logged (R-12). Vault keys are unavailable while locked. The session part and the proof key are usable while locked, as Table 5 and Table 6 say, and the exporter and TLS keys exist only in the session that made them.

## 4. Requirements of phase 2

Each requirement of phase 2 appears in at least one specification. Matching was checked by presence (the ID occurs in a specification), not row by row:

| Requirement | Where in the specifications |
|---|---|
| SEC-V01, SEC-V02, SEC-V04, SEC-V14, SEC-V15, SEC-V18 | `PEER_SPEC.md` Table 13 |
| SEC-V06, SEC-V07, SEC-V16, SEC-V17, SEC-V19, SYN-10, SYN-11 | `PEER_GROUPS_SPEC.md` section 22 |
| SEC-V09 | `PEER_SPEC.md` P-77, `PEER_NETWORK_SPEC.md` N-12, `PEER_GROUPS_SPEC.md` G-53 (row added, R-10) |
| SYN-13 | `PEER_SPEC.md` Table 13 |
| NET-01 to NET-16 | `PEER_NETWORK_SPEC.md` Table 17 (rows added, R-10; NET-15 names multicast and the local router, R-11) |

A requirement without a rule is a finding. The check found none in the phase-2 set. The row-by-row check of the trace tables is listed as not done in section 1.

NET-15 now names two destinations in addition to the group and the relay list: multicast for local discovery, and the local router for port mapping (N-42, Table 12). SEC-V17 and SEC-V19 in [REQUIREMENTS.md](REQUIREMENTS.md) now refer to the rules that answer them (Q-41, G-56, Q-32, G-07).

## 5. Findings

Each finding has a number, a severity and a resolution. Severity is the reviewer's judgement. "Changed" means the text, the code or the tests were changed. "Accepted" means the current rule stays, with a reason. "Open" means the decision is made but not yet written into the text.

| No. | Severity | Finding | Resolution | Where |
|---|---|---|---|---|
| R-01 | high | A lost administering device could sign a base or link with a key number near 2^32 − 1, so that recovery is blocked. | Changed. Ceiling 2^31 + r × 2^25 for recovery number r. A larger value is refused with `LIMIT_EXCEEDED`. The helper `keyNumberCeiling` is checked in `checkLink` and `checkBase`. | `PEER_GROUPS_SPEC.md` 3.1, 3.3, 14, G-21; `groups_check.go`; example `base-key-number-over-limit` |
| R-02 | high | A full chain (64 links) or a handover sequence blocks recovery. A base version of 2^64 − 1 blocks the next base. | Open. Decided: a take-over names the last recovery link or the create link, and versions may start at 1 under a new link. The text of G-04, G-05 and section 10 is not yet changed. | `PEER_GROUPS_SPEC.md` G-04, G-05, section 10 |
| R-03 | high | A holder of a replaced kit can start a competing chain. | Accepted. Refusing it by local state would split the group. The old kit is destroyed, and the app reports each competing recovery. Owner's working default: a replaced kit may compete up to recovery number 63. | `PEER_GROUPS_SPEC.md` G-11, section 20 point 1 |
| R-04 | high | While the kit check is postponed, the recovery secret stays on the device, wrapped under the master password. | Accepted. Q-32 allows the postponement. The app reminds the user until the check is done, and the secret is deleted after it. | `PEER_GROUPS_SPEC.md` G-07 |
| R-05 | medium | Two devices of one person can make a personal vault key with the same number. | Changed. The key whose signer has the lowest device identifier (compared as bytes) is used for writing. Every other key of that number is kept for reading. | `PEER_GROUPS_SPEC.md` G-17, G-33 |
| R-06 | medium | The base had no field for a relay list address. | Changed. Field `relay list address`, 0 to 200 bytes, after `relay regions`. Empty means the default list of N-28. Only the administrator changes it. | `PEER_GROUPS_SPEC.md` 3.3, section 20 point 8; `PEER_NETWORK_SPEC.md` N-29 |
| R-07 | medium | The content of the `REMOVAL` message was not stated. | Changed. It carries the removal notice of G-19 with up to 7 links: at most 63,196 bytes, plus 30 bytes of framing, 63,226 bytes in all, below the limit of 65,536. | `PEER_NETWORK_SPEC.md` N-25; `PEER_GROUPS_SPEC.md` G-19 |
| R-08 | low | `contact bytes` were not defined, and it was not stated which network key counts. | Changed. Senders write `contact bytes` with length 0 and receivers ignore the content. Addresses come from the signed device record. | `PEER_NETWORK_SPEC.md` N-17 |
| R-09 | medium | The way a recovery session connects was not stated. | Changed. The session uses TCP port 7410 with ALPN `krypton-recovery`, after an introduction at the contact address of a key number that both devices keep. | `PEER_NETWORK_SPEC.md` N-25 |
| R-10 | low | Trace tables lacked rows for SEC-V09, NET-01, NET-02, NET-04 and NET-09. | Changed. Rows added in Table 13 of `PEER_SPEC.md`, section 22 of `PEER_GROUPS_SPEC.md` and Table 17 of `PEER_NETWORK_SPEC.md`. | the three specifications |
| R-11 | low | NET-15 did not name multicast and port mapping. | Changed. NET-15 names both destinations, as N-42 allows. | [REQUIREMENTS.md](REQUIREMENTS.md) NET-15 |
| R-12 | low | Availability of the group signing private key and the recovery secret was not stated. | Changed. Both are wrapped under the master password, unavailable while locked, removed from memory at lock, and never logged. | `PEER_SPEC.md` Table 6 |
| R-13 | low | P-30 ended a session after 60 s of silence, which contradicts a quiet data stage. | Changed. The 60 s rule applies to the stages before the caller's data. In the data stage, silence is allowed, and a lost path follows N-44 and the `PathLost` event. | `PEER_SPEC.md` P-30 |
| R-14 | low | KR-049 criterion 1 contradicted N-40 and N-44. | Changed. The criterion now says that `tsnet` chooses the path and that the connection is ready within the times of N-44. The story text was corrected; the criterion itself was not weakened. | [stories/phase-2.md](stories/phase-2.md) KR-049 |
| R-15 | low | The wording of Q-24 differed between [DECISIONS.md](DECISIONS.md) and [stories/README.md](stories/README.md). | Changed. Both now say the same. | DECISIONS.md, stories/README.md |
| R-16 | low | Any certificate may connect in a recovery session. | Accepted. Every object in that session is signed or sealed. | `PEER_GROUPS_SPEC.md` section 20 point 2 |
| R-17 | medium | A recovery that did not know of a removal lists the removed device again. | Accepted. G-40 reports it, and the list is corrected when a device that holds the removal reports it. | `PEER_GROUPS_SPEC.md` G-40, section 20 point 3 |
| R-18 | low | Points 4, 6, 7, 10, 13 and 14 of section 20 need one reason each. | Accepted, with the reason given in section 20. | `PEER_GROUPS_SPEC.md` section 20 |
| R-19 | low | Points 5, 9, 11, 15, 16 and 17 of section 20 were phrased as open. | Changed in the stories and requirements. The rules of the specification hold. | section 20; [REQUIREMENTS.md](REQUIREMENTS.md) SEC-V17, SEC-V19 |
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
| R-31 | low | A create link with a last key number above 0 and within the ceiling has no refusal. Section 3.1 gives the value as 0. | Open. | `PEER_GROUPS_SPEC.md` section 3.1 |

Findings R-02 and R-23 are open. Their text and code do not exist yet, so they are not fixed in this version of the groups specification.

## 6. Result

**Not closed.** Three things keep the review open:

1. R-02 and R-23 are decided but not written into [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md), and the code and the test vectors for them do not exist in `doc/vectors`.
2. R-31 is open.
3. The owner has not confirmed the working defaults of VD-48. Q-03, Q-05, Q-24 and Q-30 are unconfirmed.

Two consequences follow:

- The headers of the three specifications should not say "reviewed" while these items are open. Criterion 5 of KR-025 keeps the documents in draft while a finding is open. The header text was written before the review closed. The task that owns those specifications must set it back to "in review". This record does not change those files.
- The stories that depend on the specifications (KR-027 and later) do not start until this record is closed.

What closes the review: the text of R-02 and R-23 written and tested, a rule for R-31, the second program run again with `differences: 0`, the owner's answers on VD-48, and then the header change to "reviewed" with the version and date.
