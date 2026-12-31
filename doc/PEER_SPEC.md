# Specification of `peer`: identities, sessions and keys

| | |
|---|---|
| Status | **reviewed in KR-025**, see [PEER_REVIEW.md](PEER_REVIEW.md) |
| Specification version | 2 |
| Date | 2026-12-29 |
| Story | KR-022, reviewed under KR-025 |
| Test vectors | `doc/vectors/peer.json`, made by the generator in `doc/vectors`. Command: `cd doc/vectors && go run .`. `go test ./...` compares the generator with the file |
| Not included | Joining, membership, removal and recovery: KR-023, in `PEER_GROUPS_SPEC.md`. Relays and addresses: KR-024, in `PEER_NETWORK_SPEC.md` |

## 0. Scope, status and conventions

This document gives the bytes, limits and rules of `peer` for device keys, sessions and derived keys. The keys and identifiers of section 1 (P-01 to P-05) are implemented in `sync/peer` (KR-027). So is the generation of the receiving key pairs in step 1 of P-54. So is the derivation function `derive` (P-42) (KR-034), and the session part and the entry part of Table 5 (KR-029). Also implemented in `sync/peer` (KR-028) are the certificate (P-06 to P-10), the TLS profile and the pinned identifiers (P-11 to P-13, P-16, P-17), the frames (P-19 to P-24) with `DATA` and `REFUSE`, and closing (P-41). Implemented in KR-030 are the proof key (Table 5), the group key proof for equal key numbers (P-56 to P-58, P-62) and stage 1 with its limit of 10 s (P-27, P-28, P-31), except `REMOVAL_NOTICE`, which KR-038 adds. Implemented in KR-032 is stage 2, the exchange of the member list (`PEER_GROUPS_SPEC.md`, G-48 to G-50), which runs between stage 1 and stage 3. Implemented in KR-033 is stage 3, the clock exchange of section 6 (P-64 to P-71), with P-29 and the 60 s limit of P-30 for that stage. `DATA` follows stage 3. Also not implemented are the `old-key` session and the second `PROOF` of P-59 to P-61 (KR-039): until then, a proof under any other key number is refused at once with `WRONG_GROUP_KEY`. Implemented in KR-038 are the sending and the acceptance of `REMOVAL_NOTICE` in section 3.6 (P-32 to P-38), and the end of an open session with a removed device (P-38). Stage 1 reads only the first `PROOF`, and the notice is read in the stage that follows. Two implementation limits: a dialler reports `HANDSHAKE_FAILED` instead of code 1 when a listener selects a classical group or an older TLS version, because Go gives no typed error for it; and P-21 names both versions only after the handshake (P-22). Under KR-035, `sync/peer` also implements the key messages of P-50 to P-54 for a new person: HPKE sealing and opening with the receiving pairs, and the signature with the group signing key (`keymessage.go`). Under KR-037, a member that adds a further device of its own person signs these messages with its record-signing key instead (signer kind 2, G-31 in [PEER_GROUPS_SPEC.md](PEER_GROUPS_SPEC.md)). The rest is planned behaviour. The external security review (SEC-V13) follows in phase 5.

- Every numeric limit is a proposed value.
- Section 9 lists the assumptions that a trial could overturn. Section 8.1 lists the choices. None is verified, because the trials KR-002 and KR-007 are deferred (VD-44).
- The owner assumptions Q-03, Q-05, Q-24 and Q-30 stand as working assumptions. The review accepts them (R-20) until the owner confirms them (A-06).

Conventions:

- Integers are unsigned and big-endian, except the clock difference in section 6, which is signed.
- `||` joins byte strings.
- Labels, message names, session kinds and error codes are in backticks.
- Obligations are numbered `P-01` and up. Later code pins each obligation with a test.
- A change to any byte format, limit or rule raises the specification version.

## 1. Device keys and identifiers

**P-01** Each device has its own key pairs for each group. Two groups on one device share no key pair, no group key and no identifier (SEC-V18).

Table 1. Key pairs of one device in one group.

| Pair | Algorithm | Private form | Public form | Usable while locked | Usable while open |
|---|---|---|---|---|---|
| Transport | ML-DSA-65 | 32-byte seed | 1,952 bytes | yes | yes |
| Record signing | ML-DSA-65 | 32-byte seed | 1,952 bytes | no | yes |
| Receiving pair 1 | HPKE, MLKEM768-X25519 | 32-byte seed | 1,216 bytes | yes | yes |
| Receiving pair 2 | HPKE, MLKEM768-X25519 | 32-byte seed | 1,216 bytes | no | yes |

Receiving pair 1 works while locked and receives only the new session part. Receiving pair 2 works only while open (Q-30). The network key of `tsnet` is also made for each group, but KR-024 specifies it.

**P-02** Sizes of the primitives:

| Item | Size |
|---|---|
| ML-DSA-65 public key (FIPS 204 encoding) | 1,952 bytes |
| ML-DSA-65 signature | 3,309 bytes |
| ML-KEM-768 encapsulation key | 1,184 bytes |
| ML-KEM-768 ciphertext | 1,088 bytes |
| X25519 key | 32 bytes |
| HPKE public key of MLKEM768-X25519 | 1,216 bytes: ML-KEM-768 key (1,184) `||` X25519 key (32) |

**P-03** The device identifier is the SHA-256 hash of the 1,952-byte transport public key. It is 32 bytes. As text, it is 64 lowercase hexadecimal digits.

**P-04** No prefix and no version is hashed into the identifier. A new key algorithm needs a new specification version.

**P-05** A stored pair whose two halves do not match is refused. The caller gets an error and no key of that pair is used.

## 2. Certificate

**P-06** The TLS certificate of a device is an X.509 version 3 certificate in DER form. The device signs it with its own transport key, so it is self-signed. Its fields:

| Field | Value |
|---|---|
| Signature algorithm | ML-DSA-65, OID `2.16.840.1.101.3.4.3.18`, empty ML-DSA context |
| Serial number | 1 |
| Subject and issuer, common name | `krypton-peer` |
| Not before | `2020-01-01T00:00:00Z` |
| Not after | `9999-12-31T23:59:59Z` |
| Extensions | none |

The DER encoding of these fields is also fixed, because it decides the certificate bytes:

| Element | Encoding |
|---|---|
| Version | explicit tag `[0]`, INTEGER 2 (version 3) |
| Three `AlgorithmIdentifier`s: in the signed part, outside it, and in the public key | SEQUENCE with the OID above only; the parameters are absent, not NULL |
| Issuer and subject | one relative distinguished name with one attribute, `commonName` (OID `2.5.4.3`), as `PrintableString` (tag 0x13) |
| Not before | `UTCTime` (tag 0x17): `200101000000Z` |
| Not after | `GeneralizedTime` (tag 0x18): `99991231235959Z` |
| Public key | BIT STRING with 0 unused bits that holds the 1,952-byte key of FIPS 204 |
| Unique identifiers and extensions | the fields are omitted |

The signature is computed over the DER bytes of the signed part (`tbsCertificate`).

The certificate names no person, group or device.

**P-07** A session sends exactly one certificate. It is at most 8,192 bytes long. A longer certificate is refused with `MESSAGE_TOO_LONG` (section 7).

**P-08** The receiver uses only the public key of the certificate. It checks that the key is ML-DSA-65, computes the device identifier (P-03) and compares it with the identifiers it accepts (P-17). It does not use names, dates or a certificate authority. A wrong clock therefore cannot block a session.

**P-09** A device proves that it holds the private key with the TLS 1.3 `CertificateVerify` message.

**P-10** A device may sign with randomised or deterministic ML-DSA. The certificate bytes then differ between two signings of one key. The identifier does not change, because it hashes only the public key. The test vector uses the deterministic form.

## 3. Session set-up

### 3.1 TLS profile

**P-11** The dialler is the TLS client. The listener is the TLS server.

**P-12** The TLS profile is fixed:

| Setting | Value |
|---|---|
| Version | TLS 1.3 only |
| Key exchange group | `X25519MLKEM768` only |
| Client certificate | required |
| ALPN | `krypton-peer` |
| Server name | not sent |
| Session tickets, resumption and 0-RTT | none |
| Handshake time limit | 10 s |
| Cipher | chosen by Go; may be AES-128-GCM (section 8) |

**P-13** Session tickets, resumption and 0-RTT are off. A resumed session would not present a certificate.

**P-14** A session serves one group only (SEC-V18).

### 3.2 Accepted identifiers

**P-15** For each group, the caller supplies two sets:

- `members`: identifiers in the current member list.
- `removed`: identifiers of devices whose signed removal this device holds. They serve only the notice in section 3.6.

An identifier in both sets counts as `removed`.

**P-16** The listener accepts in the handshake an identifier from either set. The dialler pins the one identifier it dials, which may come from either set. Any other identifier fails with `WRONG_DEVICE_KEY` (code 3).

**P-17** A dialler that is refused in the handshake gets only a TLS alert. It may return from its own handshake call before the alert arrives. It then reports `HANDSHAKE_FAILED` and may introduce itself (KR-032, KR-144).

**P-18** A device keeps `removed` for the life of the group. The rule is in `PEER_GROUPS_SPEC.md`, G-18.

### 3.3 Frames

**P-19** After the handshake, every message is a frame with a 6-byte header:

| Field | Size | Value |
|---|---|---|
| Version | 1 byte | `1` |
| Type | 1 byte | see Table 2 |
| Payload length | 4 bytes | length of the payload |
| Payload | as given by the length | see Table 2 |

Table 2. Message types.

| Type | Name | Payload | Payload limit | Stage (3.5) |
|---|---|---|---|---|
| 0x01 | `PROOF` | key number (4) `||` MAC (32) | exactly 36 bytes | 1 |
| 0x02 | `CLOCK_REQUEST` | echo: 8 random bytes | exactly 8 bytes | 3 |
| 0x03 | `CLOCK_RESPONSE` | echo (8, copied from the request) `||` UTC time in milliseconds since 1970 (8) | exactly 16 bytes | 3 |
| 0x04 | `REFUSE` | error code (2) | exactly 2 bytes | any |
| 0x05 | `DATA` | bytes of the caller | 1 to 65,536 bytes | 4 |
| 0x10 | `REMOVAL_NOTICE` | the signed removal | 1 to 65,536 bytes | any after the first `PROOF` of the other side (P-35) |
| 0x11 to 0x1f | member list and key delivery: 0x11 to 0x16 are defined in `PEER_GROUPS_SPEC.md`, G-48; 0x17 to 0x1f are reserved | as defined there | at most 65,536 bytes; `PEER_GROUPS_SPEC.md` splits longer objects into `LIST_PART` | 2 |

**P-20** The payload length is checked against the limit of the type before memory is reserved for the payload.

**P-21** The header and the `REFUSE` layout stay the same in all future versions. `REFUSE` is accepted with any version byte. A refusal therefore names both versions: the refusing side writes its version in the header, and the refused side knows its own version.

**P-22** Limit: a future version that changes the TLS algorithms can fail in the handshake, before versions are exchanged. The other side then sees only a TLS alert.

**P-23** Both sides may send at the same time. An implementation reads and writes concurrently.

**P-24** Check order for each frame, except `REFUSE`:

1. The version is `1`, else `UNKNOWN_VERSION` (2).
2. The type is known, else `MALFORMED_MESSAGE` (7).
3. The payload length is within the limit of the type, else `MESSAGE_TOO_LONG` (5).
4. The type is allowed in the current stage and session kind (3.4, 3.5), else `MESSAGE_OUT_OF_ORDER` (6).
5. The payload length is exactly the fixed length, or at least the minimum, else `MALFORMED_MESSAGE` (7).
6. The content is valid: key number, echo, time and MAC. Else `MALFORMED_MESSAGE` (7) or `WRONG_GROUP_KEY` (4).

The payload length in steps 3 and 5 is the value of the header. A frame whose bytes do not match that value is `MALFORMED_MESSAGE` (7), checked after step 5.

For a type of fixed length, step 3 gives code 5 for a longer payload, and step 5 gives code 7 for a shorter one.

### 3.4 Session kinds

**P-25** The kind of a session is set as follows. If the identifier of the other side is in `removed`, the kind is `removal-notice` at once, whatever the proofs say. Otherwise the kind follows section 5.2.

Table 3. Session kinds.

| Kind | Condition | May carry |
|---|---|---|
| `normal` | Both sides have the same newest key number, and both proofs are valid | Stages 1 to 4 (3.5) |
| `old-key` | One side has a newer key number, and both sides have proved the older number (5.2) | Stage 1, then `REMOVAL_NOTICE` and types 0x11 to 0x14 only. `CLOCK_REQUEST`, `CLOCK_RESPONSE` and `DATA` are `MESSAGE_OUT_OF_ORDER`. `PEER_GROUPS_SPEC.md` defines the types 0x11 to 0x14 (G-24, G-48) |
| `removal-notice` | The identifier of the other side is in `removed` | Only what section 3.6 says |

**P-26** When an `old-key` exchange ends, both sides close. The device that was behind stores its new keys and opens a new session, which is `normal`. A locked device can do so at once with the new session part (section 4.4).

### 3.5 Stages of a session between members

**P-27** The first message of each side is `PROOF`. Any other first message is `MESSAGE_OUT_OF_ORDER` (6), except `REFUSE`, which is accepted at any time.

Table 4. Stages of a `normal` session.

| Stage | Begins | Types accepted | Ends when |
|---|---|---|---|
| 1. Proof | Both sides send their first `PROOF` at once after the handshake, without waiting | `PROOF` (first, and a second one only as in 5.2); `REFUSE`; `REMOVAL_NOTICE` once the first `PROOF` of the other side has arrived | The side has checked a proof of the other side under the session key number and has sent its own under that number (P-31). The whole stage, including a second `PROOF`, ends within 10 s after the handshake |
| 2. Member list | After stage 1 | Types 0x11 to 0x16 (`PEER_GROUPS_SPEC.md`, G-48), `REFUSE`, `REMOVAL_NOTICE` | Both sides have sent and received `LIST_DONE` and `CONFIRM`, and both confirmations name the same link digest, base digest and key number (G-49) |
| 3. Clock | After stage 2 | `CLOCK_REQUEST`, `CLOCK_RESPONSE`, `REFUSE`, `REMOVAL_NOTICE` | The side has its clock response and has answered the request of the other side (section 6) |
| 4. Data | After stage 3 | `DATA`, `REFUSE`, `REMOVAL_NOTICE` | The session closes (3.7) |

`REFUSE` is accepted in every stage. `REMOVAL_NOTICE` is accepted in every stage once the first `PROOF` of the other side has arrived. In an `old-key` session the stages are 1 and 2 only (Table 3).

**P-28** A side enters stage 2 only after it has checked a proof of the other side under the session key number, and has sent its own proof under that number.

**P-29** In a `normal` session, a side sends `DATA` only after it has received its clock response and has answered the clock request of the other side.

**P-30** In stages 2 and 3, if the other side sends nothing for 60 s, the session ends. The side sends `REFUSE` with `TIMED_OUT` (8) and closes (3.7). In stage 4 (data) silence is allowed. A lost path is handled by `PathLost` (N-44 and Table 13 of `PEER_NETWORK_SPEC.md`), not by this rule.

**P-31** If stage 1 does not complete within 10 s after the handshake, the side sends `REFUSE` with `TIMED_OUT` (8) and closes (3.7).

### 3.6 Removed device

Each rule below applies in both directions of dialling.

**P-32** The informed device is the device that holds the signed removal of the other side. Right after the handshake, it sends in this order:

1. its first `PROOF`, under its newest key number, as in any session;
2. `REMOVAL_NOTICE`;
3. `REFUSE` with `DEVICE_REMOVED` (10).

**P-33** The informed device never sends to that device the member list, a key, a clock message, `DATA` or a second `PROOF`. It reads and discards what arrives from that device, and does not evaluate it.

A device that holds a competing recovery uses the separate recovery session of `PEER_GROUPS_SPEC.md` (G-45), as N-25 of `PEER_NETWORK_SPEC.md` sets out. P-33 itself is unchanged.

**P-34** The removed device sends its first `PROOF` under the newest key number it holds, as in any session. It cannot prove a newer number, because no new key is wrapped for it. The informed device ignores this proof (P-33).

**P-35** The notice does not depend on the proof of the removed device. The informed device may already have erased the old session part (Q-24), and the notice must still arrive (KR-038); P-40 sets the limit that applies after the erasure. TLS keeps the order of messages in one direction, so the notice always arrives after the first `PROOF` of the informed device. The notice is safe to send for three reasons: it is signed by the group signing key, it goes only to the holder of the removed device's transport key, and it reveals only the removal.

**P-36** Obligation for `PEER_GROUPS_SPEC.md` (G-19): the signed removal contains no secret key, no member list and no name. Its links hold public keys and identifiers only. G-19 states how a removed device checks the signature after a handover that it has not seen.

**P-37** `REFUSE` with `DEVICE_REMOVED` without a valid signed removal has no effect except ending the session. In particular, nothing is deleted because of it.

**P-38** If a device learns of a removal during a session, in stage 2 or later, it sends `REMOVAL_NOTICE` and `REFUSE` with `DEVICE_REMOVED` at that point, and ends the session. A removal that arrives through another session while this session is still opening is acted on after the merge of the member list or at the end of the opening, before any `DATA`. The stages of an opening session have one reader and one writer, and no `DATA` flows before the check.

**P-39** If neither device knows of the removal, the session is an ordinary one (GAP-31).

**P-40** A removed device is not given to a `tsnet` node for the session service (KR-143 criterion 3). The one exception is the recovery session of N-25 in `PEER_NETWORK_SPEC.md`. Otherwise the removed device gets the signed removal as the answer to an introduction at the contact address of the old key, as N-25 of that document sets out. This works only while the informed device keeps the old session part (Q-24). Section 3.6 still applies to a session over another connection, or to one that is open when the removal arrives.

### 3.7 Closing

**P-41** After it sends `REFUSE`, a side ends its sending direction with a TLS `close_notify`. It then reads and discards data until the other side closes, or until 2 s have passed. This keeps the last message from being lost to a reset.

## 4. Key schedule

### 4.1 The derivation function

**P-42** `derive(secret, label, context)` is HKDF-SHA-256, extract and expand, with these inputs:

- salt: none; it is equal to 32 zero bytes;
- `info`: `krypton/v1/` `||` label `||` `0x00` `||` context;
- output length: 32 bytes.

Labels contain no zero byte. An empty context makes `info` end with `0x00`.

**P-43** Each label is used for one derivation only. A new derivation takes a new label.

Table 5. Derived keys.

| Key | Secret (input to `derive`) | Label | Context | Length | Held by | Usable while locked |
|---|---|---|---|---|---|---|
| Session part | group key (32 random bytes) | `group-session-part` | empty | 32 | all devices of the group, in the OS key store | yes |
| Entry part | group key | `group-entry-part` | empty | 32 | all devices, wrapped under the master password | no |
| Proof key | session part | `proof-key` | empty | 32 | computed for each session, in memory | yes |
| Entry key | entry part (32) `||` vault key (32) | `entry-key` | empty | 32 | devices of the members of the vault, in memory while open | no |

The entry key needs the vault key and the group key, because the entry part comes from the group key. Its nonce, identifiers and additional data belong to KR-074.

### 4.2 Values that are not derived with HKDF

Table 6. Other secrets.

| Value | Size | Source | Held by | Usable while locked |
|---|---|---|---|---|
| Group key | 32 bytes | random | all devices, wrapped under the master password; in memory while open | no |
| Vault key | 32 bytes, one per vault | random | members of the vault, wrapped | no |
| Exporter value | 32 bytes, one session | TLS exporter (5.1) | in memory, for one session | yes |
| TLS keys | set by TLS 1.3 | TLS stack | in memory, for one connection | yes |
| Group signing private key | 32-byte seed | random | administering device, wrapped under the master password; in memory while open | no |
| Recovery secret | see G-06 and G-07 of `PEER_GROUPS_SPEC.md` | random, printed in the recovery kit | wrapped under the master password until the kit check, then erased (G-07) | no |

**P-44** While the group is locked, neither the group key nor the entry part may be readable. The entry part follows from the group key. The group signing private key and the recovery secret follow the same rule. Each is wrapped under the master password, is unavailable while the group is locked, and is removed from memory at lock. The recovery secret is also erased after the kit check (G-07). Neither value is ever logged (SEC-V09).

**P-45** The session part reveals neither the group key nor the entry part. HKDF is one-way, and the labels differ.

**P-46** Rule for KR-023 and KR-024: every derivation that a locked device needs, such as the contact address and its sealing key, takes the session part as input, uses `derive`, and has a label that Table 5 does not use. This settles item 11 of section 9 of SECURITY-BULLETIN.md. `PEER_GROUPS_SPEC.md` follows it: its `key check` (section 3.3) is derived from the session part.

### 4.3 Key numbers

**P-47** Group key numbers start at 1 and rise with each key change.

**P-48** A device keeps the session parts of older numbers until all remaining devices have confirmed the newest number (Q-24). Then it erases them.

**P-49** Obligation for KR-023: two different group keys of one group never have the same number, also after two recoveries. If this happens, the proofs fail with `WRONG_GROUP_KEY` (4). `PEER_GROUPS_SPEC.md` gives the number rule after a recovery (G-21). Its recovery session (G-45) covers the rest.

### 4.4 Delivery of new keys (Q-30)

**P-50** New keys are delivered with HPKE in base mode. The parameters are:

| Parameter | Value |
|---|---|
| KEM | MLKEM768-X25519, codepoint 0x647a |
| KDF | HKDF-SHA-256, codepoint 0x0001 |
| AEAD | AES-256-GCM, codepoint 0x0002 |
| Mode | base |
| Additional data | empty |
| Info | `krypton/v1/` `||` label `||` `0x00` `||` recipient device identifier (32) `||` key number (4) |
| Plaintext | 32 bytes |
| Result | encapsulated key (1,120) `||` ciphertext (32) `||` tag (16): 1,168 bytes |

**P-51** Each label goes to one receiving pair:

| Label | Receiving pair | Carries |
|---|---|---|
| `deliver-session-part` | receiving pair 1 | the new session part |
| `deliver-group-key` | receiving pair 2 | the new group key |
| `deliver-vault-key` | receiving pair 2 | a new vault key |

**P-52** The info binds each message to its label, its recipient and its key number. A message cannot be opened under another label, by another recipient or for another key number.

**P-53** HPKE base mode does not prove the sender. `PEER_GROUPS_SPEC.md` requires a signature on each key message (G-03, label `sign-key`).

**P-54** The KEM and the key schedule are as follows. Only the first message of a context uses the nonce `base_nonce`.

1. Recipient key pair, from the 32-byte receiving seed, as in the key generation of X-Wing (IETF draft `draft-connolly-cfrg-xwing-kem`):
   - `x` = SHAKE256(seed), 96 bytes of output;
   - the ML-KEM-768 key pair is `ML-KEM.KeyGen_internal(d, z)` of FIPS 203, with `d` = `x[0:32]` and `z` = `x[32:64]`. `pkM` is its encapsulation key (1,184 bytes);
   - the X25519 private key `skX` is `x[64:96]`. `pkX` = X25519(`skX`, base point) (RFC 7748, 32 bytes);
   - the public key is `pk` = `pkM` `||` `pkX` (1,216 bytes).

   The recipient computes `ssM` with the ML-KEM decapsulation key and `ssX` = X25519(`skX`, `ctX`), and then follows steps 4 and 6 to 10.
2. ML-KEM-768 encapsulation with 32 bytes of randomness gives `ssM` and `ctM` (1,088 bytes).
3. Ephemeral X25519 private key `e` (32 bytes). `ctX` is its public key. `ssX` is X25519(`e`, `pkX`).
4. `shared` = SHA3-256(`ssM` `||` `ssX` `||` `ctX` `||` `pkX` `||` `5c2e2f2f5e5c`).
5. `enc` = `ctM` `||` `ctX` (1,120 bytes).
6. `suite_id` = `HPKE` `||` `0x647a` `||` `0x0001` `||` `0x0002`. `LabeledExtract(salt, label, ikm)` = HKDF-Extract(salt, `HPKE-v1` `||` `suite_id` `||` label `||` ikm). `LabeledExpand(prk, label, info, L)` = HKDF-Expand(prk, `L` as 2 bytes `||` `HPKE-v1` `||` `suite_id` `||` label `||` info, L).
7. `psk_id_hash` = LabeledExtract(empty, `psk_id_hash`, empty). `info_hash` = LabeledExtract(empty, `info_hash`, info). `context` = `0x00` `||` `psk_id_hash` `||` `info_hash`.
8. `secret` = LabeledExtract(`shared`, `secret`, empty).
9. `key` = LabeledExpand(`secret`, `key`, `context`, 32). `base_nonce` = LabeledExpand(`secret`, `base_nonce`, `context`, 12).
10. Ciphertext and tag = AES-256-GCM(`key`, `base_nonce`, plaintext, no additional data).
11. Result = `enc` `||` ciphertext `||` tag.

**P-55** Step by step, for a new key that a locked device must receive:

1. A remaining device that holds the new group key derives the new session part with `group-session-part`.
2. It seals the session part to receiving pair 1 of each remaining device, with label `deliver-session-part`.
3. It seals the new group key and the new vault keys to receiving pair 2 of each device that should hold them, with `deliver-group-key` and `deliver-vault-key`.
4. A locked device opens the session part with its receiving pair 1. It uses the session part at once for its proofs.
5. The group key and the vault keys stay sealed, because receiving pair 2 works only while open.
6. When the group is opened, the device derives the session part from the group key with `group-session-part`. The value must equal the session part received in step 4. If it does not, the device refuses the new key.

## 5. Group key proof

### 5.1 Bytes

**P-56** The exporter is the TLS exporter with label `EXPORTER-krypton-peer-v1`, an empty context and 32 bytes of output. It is read after the handshake is complete.

**P-57** The MAC is HMAC-SHA-256. Its key is the proof key of the key number in the message. Its message is:

`krypton/v1/` `||` label `||` `0x00` `||` group key number (4) `||` exporter (32) `||` dialler identifier (32) `||` listener identifier (32)

The label is `proof-dialler` for a proof sent by the dialler, and `proof-listener` for a proof sent by the listener.

**P-58** The MAC is compared in constant time (`crypto/hmac.Equal` or an equal function).

### 5.2 Agreeing on the key number

**P-59** When the session starts, a side fixes two things: its newest key number, `own`, and the older key numbers whose session parts it keeps. The number in the first `PROOF` received is `n`.

Table 7. Rules for `n` and `own`.

| Case | Action | Result |
|---|---|---|
| `n` = `own` | Check the MAC under `n` | Valid: session under `n`, kind `normal`. Wrong: `WRONG_GROUP_KEY` (4) |
| `n` < `own`, and the session part of `n` is kept | Check the MAC under `n` | Valid: send one second `PROOF` under `n`; session under `n`, kind `old-key`. Wrong: `WRONG_GROUP_KEY` (4) |
| `n` < `own`, and the session part of `n` is not kept | None | `WRONG_GROUP_KEY` (4) |
| `n` > `own` | Derive nothing from `n`, store nothing, and report nothing. Wait for a second `PROOF` within the same 10 s of stage 1 | Second `PROOF` with number `own` and a valid MAC: session under `own`, kind `old-key`. Another number, or a wrong MAC: `WRONG_GROUP_KEY` (4). Nothing arrives in time: `TIMED_OUT` (8) |

**P-60** For `n` > `own` the number is only a claim that nobody has proved. The MAC cannot be checked, so nothing is derived from the number, stored, or reported as fact.

**P-61** Each side sends at most two `PROOF` messages. Only the side with the newer key sends a second one. A second `PROOF` in any other case, or a third one, is `MESSAGE_OUT_OF_ORDER` (6).

**P-62** Key number 0 is `MALFORMED_MESSAGE` (7).

Table 8. Worked examples. A is the side with the newest key. B is the other side. "kept" means that B still holds the session part of that number.

| Case | Numbers | Messages | Result |
|---|---|---|---|
| 1 | A 5, B 5, same key | A: `PROOF`(5). B: `PROOF`(5). Both check their own number and the MAC is valid | Both `normal` under 5 |
| 2 | A 5, B 4 kept | A: `PROOF`(5). B: `PROOF`(4). B sees 5 > 4 and waits. A sees 4 < 5, kept, MAC valid, and sends a second `PROOF`(4). B gets the second `PROOF`(4), which equals its own number, MAC valid | Both `old-key` under 4 |
| 3 | A 5, B 3 kept (B was offline during two changes) | A: `PROOF`(5). B: `PROOF`(3). As case 2, with 3 | Both `old-key` under 3 |
| 4 | A 5, B 4 not kept by A (erased) | A: `PROOF`(5). B: `PROOF`(4). A sees 4 < 5 and the number is not kept: sends `REFUSE` with 4 and closes. B waits for a second `PROOF` and gets `REFUSE` with 4 | Both end with `WRONG_GROUP_KEY`. A remaining device should not reach this case, because Q-24 keeps the old part until B confirms 5 |
| 5 | A 5, B 5, different keys | A: `PROOF`(5). B: `PROOF`(5). Both MACs are wrong | Both end with `WRONG_GROUP_KEY` (4) |
| 6 | A 5 (informed), B 4 (removed, the notice of A names B) | A: `PROOF`(5), `REMOVAL_NOTICE`, `REFUSE` with 10. B: `PROOF`(4). A discards B's proof. B waits, takes the notice (it arrives after A's first `PROOF`), and gets `REFUSE` with 10 | A: kind `removal-notice`, nothing derived. B: ends with `DEVICE_REMOVED` (10) if the notice is valid (P-37). Works whether or not A still holds 4 |

### 5.3 Why it holds

**P-63** The rules of 5.2 give these results:

- An attacker with no session part gets nothing. Its first `PROOF` goes to every accepted device anyway, and it is a MAC under a 256-bit key that the attacker does not have.
- A higher claimed number makes the other side wait at most 10 s. It proves nothing.
- A second `PROOF` is sent only after a valid MAC under the older number.
- An attacker in the network cannot force an older number, because the proofs travel inside TLS.
- A device that holds a member's transport key and an old session part reaches only an `old-key` session. It receives the member list and the keys wrapped for that member's receiving pairs. This is the accepted cost of Q-24. It ends when the old part is erased.

**Replay.** Both sides contribute fresh values to the handshake. The exporter therefore differs in each session, and a MAC from one session fails in another.

**Reflection.** Each side checks the label of the other role. A proof sent back to its author carries the author's label, so it fails. This holds for a second `PROOF` too.

**Relay between two sessions.** The exporters differ, so the MAC fails.

**Key numbers.** A MAC under one key number is not valid under another, because the number and the key both differ.

**Identifiers.** The exporter is derived from TLS 1.3 secrets whose transcript ends at the server `Finished` message (RFC 8446, section 7.5). It does not cover the client certificate. The MAC therefore includes both identifiers, which name the keys that took part.

**Status.** This is a combination of standard parts, not a proven protocol. The review of KR-025 examined it (see `PEER_REVIEW.md`). The external review (SEC-V13) must examine it again (GAP-34). Sections 5.2 and 3.6 need the same examination.

## 6. Clock exchange (SYN-13)

**P-64** In every `normal` session, each side sends one `CLOCK_REQUEST` and answers the request of the other side with one `CLOCK_RESPONSE`.

**P-65** The response copies the 8-byte echo of the request. An echo that does not match is `MALFORMED_MESSAGE` (7). The echo prevents an answer that comes before its request.

**P-66** The round trip is measured with a monotonic clock, from sending `CLOCK_REQUEST` to receiving its `CLOCK_RESPONSE`.

**P-67** The difference is:

`difference` = peer time `-` (own time at sending `+` round trip / 2)

It is in signed milliseconds. The division of the round trip by 2 rounds down. A positive difference means that the peer is ahead.

**P-68** A round trip above 10,000 ms gives the result `not measured`. No warning is given.

**P-69** A warning is given when the absolute difference is greater than 120,000 ms. On a device that shows one-time codes, the limit is 30,000 ms (SYN-13, GAP-45).

**P-70** Valid times are from `1577836800000` (2020-01-01T00:00:00Z) up to and including `4102444800000` (2100-01-01T00:00:00Z). A time outside this range is `MALFORMED_MESSAGE` (7).

**P-71** Neither the system clock nor the time of any record changes. The session continues after a warning, and both sides report the warning.

Table 9. Examples. The examples assume a round trip of 0 ms.

| Difference (peer minus own) | Normal device | Device that shows one-time codes |
|---|---|---|
| 119 s | no warning | warning |
| 121 s | warning | warning |
| 29 s | no warning | no warning |
| 31 s | no warning | warning |

## 7. Refusal rules

Table 10. Error codes.

| Code | Name | Condition | Who detects it | What the other side sees |
|---|---|---|---|---|
| 1 | `PEER_CLASSICAL_ONLY` | `X25519MLKEM768` not offered or not selected, or TLS 1.3 not offered or not selected | The side that sees the handshake | TLS alert, then `HANDSHAKE_FAILED` |
| 2 | `UNKNOWN_VERSION` | Frame version is not `1` | The receiving side | `REFUSE` with 2 |
| 3 | `WRONG_DEVICE_KEY` | Identifier in neither set (P-16), not the one dialled, or key not ML-DSA-65 | The side that checks the certificate | TLS alert, then `HANDSHAKE_FAILED` |
| 4 | `WRONG_GROUP_KEY` | A MAC does not match; a lower number is no longer kept; a second `PROOF` under another number than `own`. A higher number in the first `PROOF` is not an error | The side that checks the proof | `REFUSE` with 4 |
| 5 | `MESSAGE_TOO_LONG` | Payload above the limit of its type; certificate above 8,192 bytes | The receiving side | For a certificate: TLS alert. Otherwise `REFUSE` with 5 |
| 6 | `MESSAGE_OUT_OF_ORDER` | Known type in the wrong stage or session kind | The receiving side | `REFUSE` with 6 |
| 7 | `MALFORMED_MESSAGE` | Unknown type; length below the required one; invalid value: key number 0, time out of range, or echo mismatch | The receiving side | `REFUSE` with 7 |
| 8 | `TIMED_OUT` | No answer in time (P-30, P-31, Table 7) | The waiting side | `REFUSE` with 8 |
| 9 | `HANDSHAKE_FAILED` | Any other TLS failure | Local only | Never sent |
| 10 | `DEVICE_REMOVED` | Identifier of the other side is in `removed` | The informed device | `REMOVAL_NOTICE`, then `REFUSE` with 10 |

**P-72** Codes 1, 3 and 9, and code 5 for a certificate, happen in the handshake. The other side then gets only a TLS alert and may report `HANDSHAKE_FAILED`. The side that detects the error reports its exact code.

**P-73** For the other codes, the detecting side sends `REFUSE` with the code and closes as in 3.7. `REFUSE` carries only codes 2, 4, 5, 6, 7, 8 and 10. Another value in `REFUSE` is treated as a refusal with an unknown reason.

**P-74** A `REFUSE` is never answered.

**P-75** For a type of fixed length, a longer payload gives code 5 and a shorter one gives code 7 (P-24).

**P-76** Codes are stable and are never reused.

**P-77** Error texts contain no key, MAC, exporter value or payload (SEC-V09).

## 8. Choices and what is not protected

### 8.1 Choices

- **VD-08. Session protocol.** Standard TLS 1.3 with pinned ML-DSA-65 certificates, over a TCP connection of `tsnet`. The same protocol runs on local, direct and relayed paths, with no custom handshake. The security of a session rests on the TLS stack.
- **VD-09. Signatures.** ML-DSA-65 alone, with a version field. A flaw in ML-DSA-65 breaks device identity. The group key proof (section 5) still stops an outsider who lacks the session part. The review (R-21) keeps ML-DSA-65 alone. A hybrid signature with Ed25519 would need a new specification version.
- **GAP-16. Session cipher.** The session may use AES-128-GCM. Entries inside use AES-256-GCM. Member lists and record metadata have only the session cipher. A 256-bit session needs a separate record layer (Q-05).
- **GAP-17. Memory.** Secrets are held in byte slices and overwritten where the package controls them. Copies made by Go, by TLS or by the garbage collector can remain. Complete wiping is not possible.

### 8.2 Not protected

- Whoever can read the OS key store of a locked device gets the transport key, receiving pair 1 and the session part. That person can open sessions as the device until it is removed. That person cannot decrypt entries.
- A removed device is accepted by devices that have not learned of the removal (GAP-31).
- A member who already holds the keys.
- Malware on an open device.
- Traffic volume and timing.
- A peer that sends nothing, or claims a newer number, can hold a session for up to 10 s. This document sets no rate limit.

### 8.3 Open points and their outcomes

- **Q-24, a device that never returns.** It keeps its old session part until all remaining devices confirm the new key. Outcome: this wait stays. It ends only when the device is removed (`PEER_GROUPS_SPEC.md`, G-25; SECURITY-BULLETIN.md, section 9, item 1).
- **Q-24, a removed device.** After Q-24 erases the old session part, a removed device gets no notice and is not reachable (P-40). Outcome: this limit stands, and VD-63 in `DECISIONS.md` states it for KR-038 criterion 2.
- **Stage 2.** Outcome: stage 2 ends as `PEER_GROUPS_SPEC.md`, G-49 sets out.

## 9. Assumptions not verified

Table 11. Assumptions that have not been verified.

| No. | Assumption | Trial | What changes if it is wrong |
|---|---|---|---|
| A-01 | The system key stores return 32-byte secrets while the group is locked (Q-03) | KR-002, deferred (VD-44) | The storage interface of KR-027 changes. The locked state of section 4 needs another design |
| A-02 | This TLS profile works between a Mac and a PC over `tsnet` | KR-007, deferred (VD-44). A session through a test relay ran on one Linux computer (KR-043); no Mac and PC pair was tested | The profile changes. The session takes any `net.Conn`, so the carrier can change without changing the session code |
| A-03 | Go selects the cipher, which may be AES-128-GCM (Q-05, GAP-16) | KR-007. The result comes from one Linux computer only | A 256-bit session cipher needs a separate record layer (section 8) |
| A-04 | The HPKE codepoints, the seed expansion and the MLKEM768-X25519 combiner of P-50 and P-54 are as written | None | Not checked against the final IETF text. A difference changes the receiving public keys, the key delivery bytes and the vectors |
| A-05 | The numeric limits of this document are right | None | A limit that proves too small raises the specification version |
| A-06 | Owner assumptions Q-03, Q-05, Q-24 and Q-30 hold | None; owner decision | Sections 3.4, 4.2, 4.4 and 8 change |

Both trials, KR-002 and KR-007, are deferred (VD-44). The earlier results in README section 5 come from one Linux amd64 computer only. No result in this document has been checked on a second machine. The review accepts A-01 to A-06 in R-20 until the trials and the owner decisions are done.

## 10. Test vectors

The file `doc/vectors/peer.json` has three top-level keys: `spec`, `version` and `vectors`. Each vector has a `name`, a list of `inputs` (each with a `name` and `hex`), and an `output` in hex. The generator in `doc/vectors` makes the file. Its test compares the output with the committed file and checks that a changed input byte changes the result.

**P-78** The inputs of every vector are public test values. They must never be used as real keys. The inputs of the three deliver vectors include the randomness of the encapsulation, which real code draws at random. The exporter value is a fixed input, because TLS (RFC 8446) defines it.

Table 12. Vectors.

| No. | Name | Inputs | Output |
|---|---|---|---|
| 1 | `transport-public-key` | seed (32) | ML-DSA-65 public key, 1,952 bytes |
| 2 | `device-identifier` | public key (1,952) | identifier, 32 bytes |
| 3 | `certificate` | seed (32) | DER certificate, at most 8,192 bytes |
| 4 | `receiving-public-key` | receiving seed (32) | HPKE public key, 1,216 bytes |
| 5 | `group-session-part` | group key (32) | 32 bytes |
| 6 | `group-entry-part` | group key (32) | 32 bytes |
| 7 | `proof-key` | session part (32) | 32 bytes |
| 8 | `entry-key` | entry part (32), vault key (32) | 32 bytes |
| 9 | `deliver-session-part` | receiving seed (32), ML-KEM randomness (32), X25519 ephemeral private key (32), recipient identifier (32), key number (4), plaintext (32) | 1,168 bytes |
| 10 | `deliver-group-key` | the same inputs as 9 | 1,168 bytes |
| 11 | `deliver-vault-key` | the same inputs as 9 | 1,168 bytes |
| 12 | `proof-dialler` | proof key (32), key number (4), exporter (32), dialler identifier (32), listener identifier (32) | 32 bytes |
| 13 | `proof-listener` | the same inputs as 12 | 32 bytes |
| 14 | `message-proof` | key number (4), MAC (32) | the frame, 42 bytes |
| 15 | `message-clock-request` | echo (8) | the frame, 14 bytes |
| 16 | `message-clock-response` | echo (8), time (8) | the frame, 22 bytes |
| 17 | `message-refuse` | error code (2) | the frame, 8 bytes |
| 18 | `message-data` | content (1 to 65,536 bytes) | the frame, 6 bytes plus the length of the content |
| 19 | `clock-difference` | own time (8), round trip (4), peer time (8) | signed 64-bit two's complement, 8 bytes |

A second `PROOF` has the same format as the first one, with another key number. It therefore needs no vector of its own. The types 0x10 to 0x16 and 0x20 to 0x26 have their vectors in `doc/vectors/groups.json`, which `PEER_GROUPS_SPEC.md` (section 17) defines.

## 11. Trace and checks

Table 13. Trace of the requirements and gaps to sections.

| ID | Sections |
|---|---|
| SEC-V01 | 3.1 and P-12 (only `X25519MLKEM768`); 4.4 (HPKE with MLKEM768-X25519); 7 (code 1) |
| SEC-V02 | 1 (ML-DSA-65 pairs); 2 (certificate) |
| SEC-V04 | 3.3 (version byte, P-21, P-24); 7 (code 2) |
| SEC-V14 | 1; 3.5 (`PROOF` before any data); 4.4; 5 |
| SEC-V15 | 4.1 (Table 5); P-44 to P-46 |
| SEC-V18 | P-01; P-14; P-15 |
| SYN-13 | 6 |
| GAP-10 | 1; 2 |
| GAP-15 | 2; 3.1 |
| GAP-34 | 4.1; 5; 5.3 |
| Q-24 | 3.4 (P-25); 3.6; 4.3; 5.2 (Table 7) |
| SEC-V09 | 7 (P-77) |

Checks against related stories:

- **KR-023 criterion 3.** A remaining device with an older kept key gets an `old-key` session. It receives only the member list and the wrapped keys (P-25, Table 3, Table 7).
- **KR-030 criteria 2 to 4.** Different group keys give `WRONG_GROUP_KEY` (4), which differs from `WRONG_DEVICE_KEY` (3). Replayed proofs fail (5.3). A peer whose first message is not `PROOF` gets `MESSAGE_OUT_OF_ORDER` (6) (P-27). A peer that sends nothing gets `TIMED_OUT` after 10 s (P-31).
- **KR-038 criteria 2 to 4.** A removed device gets the notice even when its old key has been erased elsewhere (P-32, P-34, P-35), as long as the informed device keeps the old session part (P-40). A device that has not learned of the removal accepts it (P-39). After it has met an informed device, it refuses the removed device (`removal-notice`, P-25).
- **KR-039 criterion 4.** A device that was offline during two changes gets an `old-key` session under the number it kept, and receives its new keys (Table 8, case 3). A locked device uses the new session part at once (P-26, P-55).
- **KR-038 criterion 2, order.** The story asks that the signed removal be sent first. P-27 requires that the first message of each side be `PROOF`, so the notice follows the first `PROOF` immediately (P-32). VD-63 in `DECISIONS.md` settles this reading.
