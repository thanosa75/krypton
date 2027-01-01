# Specification of `peer`: addresses, relays and paths

| | |
|---|---|
| Status | version 2 **reviewed in KR-025**, see [PEER_REVIEW.md](PEER_REVIEW.md); the changes of version 3 come from KR-143 and the changes of version 4 from KR-046; neither is reviewed |
| Specification version | 4 |
| Date | 2026-12-30 |
| Story | KR-024, reviewed under KR-025; version 3 from KR-143; version 4 from KR-046 |
| Test vectors | `doc/vectors/network.json`, made by the generator in `doc/vectors`. Command: `cd doc/vectors && go run .`. `go test ./...` compares the generator with the file and checks this document |
| Not included | Keys, sessions and identifiers: `PEER_SPEC.md`. Membership, the signed addition and the signed removal: KR-023, in `PEER_GROUPS_SPEC.md`. The two signed bodies are placeholders in the vectors. The methods with which `tsnet` opens direct paths |

## 0. Scope, status and conventions

This document gives the rules, bytes and limits that `peer` uses to find and reach the devices of a group. The network key pair of a group (N-01) is made, stored and loaded in `sync/peer` (KR-027). The joining code (N-07 to N-09) and its validity (N-10) are implemented there too (KR-034). The tunnel address (N-03, N-04) and the reading and checking of a signed device record (N-13 to N-16) are implemented in KR-031; sending a record is not. The relay list of N-28, and the check and separate storage of its address (N-29), are implemented too (KR-045, working default VD-52). Taking the address from the signed base and the announcement are not. Since KR-143, `sync/peer` also runs the network node of each group, with its control server inside the app (N-41), its packet filter (N-05) and its destination policy (N-42). Since KR-044, the node reaches its relays through a relay gate, which limits their traffic and waits after a refusal (N-45 to N-49). Since KR-048, `sync/peer` also announces each device on the local network and finds the devices of the group there. The local announcement of a device (N-36 to N-38) is implemented in KR-048, without the `INTRODUCTION` that KR-144 adds. Sessions over a connection that the caller provides are implemented (KR-028). Since KR-043, a session also runs over two nodes through a relay, in the test process. Since KR-046, the first device can measure the relay list and keep the three fastest regions in the signed base of the group. Every device checks its three regions and chooses its home region and its meeting region (N-30 to N-32, N-53 to N-55). The contact address exchange (KR-144) is not built. Under KR-035, `sync/peer` also runs the encrypted exchange of device records for a join on the local network (N-19 to N-21 and N-23), over a connection that the caller provides. The joining exchange over a relay and the announcement of an invitation are not built (KR-047). The rest is planned behaviour. The external security review (SEC-V13) follows in phase 5.

- Every number is a proposed value.
- The trials KR-006, KR-007 and KR-008 are deferred (VD-44). They have no results. No value here rests on a trial. Section 10 lists the assumptions that a trial could overturn. Table 15 gives the results of the tests of KR-143 for B-03 to B-07, of KR-043 for B-04, of KR-046 for B-06, and of KR-048 for B-01 and B-02. The other assumptions are not verified.
- The review accepts the working answers to Q-08, Q-20, Q-24, Q-29 and Q-36 that `doc/stories/README.md` records, until the owner confirms them (B-11).

Conventions:

- Integers are unsigned and big-endian.
- `||` joins byte strings.
- `derive` is the function of `PEER_SPEC.md`, P-42: HKDF-SHA-256 with `info` = `krypton/v1/` `||` label `||` `0x00` `||` context. The labels in this document are new and follow P-43.
- Labels, message kinds, setting names, error names and vector names are in backticks.
- Obligations are numbered `N-01` and up. Later code pins each obligation with a test.
- A change to any byte format, limit or rule raises the specification version.

Table 1. Terms.

| Term | Meaning |
|---|---|
| Network key | X25519 key pair of a `tsnet` node. Its public half is also the address of the node at a relay |
| Discovery key | A second X25519 public key. A `tsnet` node makes a new one at each start and sends it in the device record |
| Contact address | The address at which a device listens at a relay for messages from devices that may not know it yet (section 1) |
| Temporary address | The address at which an inviting device waits for a joining device. It is derived from the joining code (section 2) |
| Device record | The description of one device: keys, tunnel address, relay regions and addresses. Outside joining it is signed (section 3) |
| Relay region | A region of the relay list. Each region has one or more relays |
| Exchange message | A sealed message that carries a device record, a removal or an introduction between devices (section 3) |

## 1. Keys and addresses

**N-01** Each group has its own `tsnet` node, with its own network key, its own folder and its own addresses. A device makes the network key pair at random, not by derivation. It makes a new pair for each group and for each new group key number. While an old key number is kept (Q-24), a second node runs under the old network key. That node ends when the old session part is erased. A node belongs to one group and one key number. Two groups on one device share no network key.

**N-02** The contact address of a device is the X25519 public key of the private key `derive(session part, contact-relay-key, device identifier)`. The device listens at this address in each of its three relay regions (section 5). A locked device can compute it, because it needs only the session part (`PEER_SPEC.md`, P-46).

**N-03** The tunnel address of a device is its address inside the network of the group. It has 16 bytes. The first 6 bytes are `fd 7a 11 5c a1 e0`, the prefix of `fd7a:115c:a1e0::/48`. The last 10 bytes are the first 10 bytes of `derive(network public key, tunnel-address, device identifier)`. The node of KR-143 runs with an address of this form, and two nodes exchange data on it in `TestNodesConnect` (B-05). That `tsnet` uses no other address for the node is not verified. The tunnel carries no IPv4 traffic.

**N-04** A received device record whose tunnel address is not the one computed from its network key and identifier is refused.

**N-05** Ports inside the tunnel are fixed. The session service listens on TCP 7410 and serves the ALPN names `krypton-peer` and `krypton-recovery` (N-25). The joining service listens on TCP 7411. The packet filter that `peer` gives to the node lets a member reach only 7410. A device that is not yet approved reaches only 7411.

**N-06** Limit: every holder of a session part can compute the private key of every contact address of that key number. So a member, or a removed device for the old key number only, can occupy a contact address at a relay. This can delay messages. It cannot forge or replace them, because the device records are signed (N-16).

Table 2. Keys and addresses of a device, against criterion 2 of KR-024.

| Value | Made from | Differs from the device identifier because | Differs for each group because | Changes with the group key because |
|---|---|---|---|---|
| Network key | A random 32-byte X25519 private key; the public half is kept | It is random and not a hash of the transport key | Each group makes its own random key | A new key number makes a new random key |
| Contact address | X25519 public key of `derive(session part, contact-relay-key, device identifier)` | It depends on the session part, which the identifier does not hold | The session part differs for each group | The session part changes with the group key |
| Tunnel address | `derive(network public key, tunnel-address, device identifier)`, 16 bytes | It has 16 bytes, not 32, and it comes from the network key | Its network key differs for each group | A new key number gives a new network key, so a new tunnel address |

## 2. Joining code

**N-07** A joining code has 21 bytes, as Table 3 shows. The code carries a secret that works once. The inviting device names the relay region in the code.

Table 3. Bytes of a joining code.

| Bytes | Content | Vector value |
|---|---|---|
| 0 | Version, 1. Future versions keep this byte as the version | `01` |
| 1 to 2 | Relay region, big-endian. Region 0 means the local network only | `000a` (region 10) |
| 3 to 18 | Secret, 16 random bytes (128 bits) | `202122232425262728292a2b2c2d2e2f` |
| 19 to 20 | Checksum: the first 2 bytes of SHA-256 of `info(join-code-checksum, bytes 0 to 18)` | `0466` |

The vector gives the 21 bytes `01000a202122232425262728292a2b2c2d2e2f0466`. The secret is a public test value.

**N-08** The text of a code is the 21 bytes read as one big-endian number, written in base58. The text has exactly 28 characters. The alphabet is `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`. It has no `0`, `O`, `I` or `l`. The canonical text has no separators. The QR code holds the same text.

The length is fixed at 28 for versions 1 to 15. A number of 21 bytes with version 1 is at least 2^160. Since 58^27 is below 2^160, 27 characters cannot hold every such number. Since 16 × 2^160 = 2^164 is below 58^28, 28 characters hold every number with a version byte from 1 to 15.

The vector text is `4ZtbU7EiPYQn52dWwertcR5WoYA1`. It is a public test value and must never be used as a real code.

**N-09** When a code is read, the app first removes spaces, hyphens, tabs and line breaks. It then checks, in this order:

1. the characters, which must be in the alphabet, and the length, which must be 28 (`CODE_MALFORMED`);
2. the size of the number, which must fit in 21 bytes (`CODE_MALFORMED`);
3. the version, which must be 1 (`CODE_UNKNOWN_VERSION`);
4. the checksum (`CODE_CHECKSUM`);
5. whether the region is in the relay list (`REGION_NOT_IN_LIST`). Region 0 skips this check.

An error names its step. An error text never contains the code, the secret or a derived key (N-12).

**N-10** A code is valid for `CodeLifetime`, 10 minutes (Q-08). After that time the inviting device leaves the temporary address, stops announcing the invitation and drops any later `JOIN_REQUEST` without an answer. A new code is then needed.

Table 4. Values derived from the secret. The secret is `202122232425262728292a2b2c2d2e2f` and the salt is `303132333435363738393a3b3c3d3e3f`. Both are public test values.

| Value | Derivation | Vector | Output |
|---|---|---|---|
| Temporary relay private key | `derive(secret, join-relay-key)`, 32 bytes, used as an X25519 private key | 3 | `f7634ff0bc9e4a7b11ae0eabb481030e59ea30a5a081d5816f18f666c274dc67` |
| Temporary relay address | X25519 public key of that private key | 4 | `2aa7e0397fb5bfd17a7f8ed0945d0f367f86c501677f19f7ebe82fb869dfd022` |
| Request key | `derive(secret, join-request-key)`, AES-256 key | 5 | `c6b07d77c341f117fb13843119db19953cbc005c3670a0ad21feb484306056fe` |
| Answer key | `derive(secret, join-answer-key)`, AES-256 key | 6 | `0969ce9ac2c354c307d93f475c321f43888d5d29c2afca0c28fa10bef132a9a4` |
| Local tag of an invitation | First 16 bytes of `derive(secret, join-local-tag, salt)` | 7 | `cb3e234f35d5cacbe2b9a11106f63eef` |

**N-11** The inviting device connects to the relay of the code with the temporary private key. The joining device derives the same temporary address and sends its request there. This is the only address that the code opens. Section 4 gives the steps.

**N-12** The secret, the code and every value derived from them never reach a log, an error text, a crash report or a window title (SEC-V09, KR-128). KR-023 defines the proof of the secret and the additional encryption of the group key with a key from the secret. Both must use labels other than those of this document (`PEER_SPEC.md`, P-43), so that they never repeat a value of Table 4.

## 3. Device records and exchange messages

**N-13** A device record has the fields of Table 5. It has 132 bytes, plus 18 bytes for each address. At most 16 addresses are allowed, so a record has at most 420 bytes.

Table 5. Fields of a device record.

| Offset | Length | Field |
|---|---|---|
| 0 | 1 | Record version, 1 |
| 1 | 32 | Device identifier |
| 33 | 4 | Group key number |
| 37 | 8 | Sequence number. 0 is refused |
| 45 | 32 | Network public key |
| 77 | 32 | Discovery key |
| 109 | 16 | Tunnel address (N-03) |
| 125 | 6 | Three relay regions, 2 bytes each, in order. Region 0 marks an unused slot |
| 131 | 1 | Number of addresses, 0 to 16 |
| 132 | 18 each | Addresses: the 16-byte IPv6 form, then the 2-byte port |

An address is written in IPv6 form. An IPv4 address is written as `::ffff:a.b.c.d`. The vector addresses are 192.0.2.10 and 2001:db8::10, both on port 41641. The vector record has 168 bytes.

**N-14** The three relay slots fill from the start. An unused slot (region 0) comes only after the used ones. A region appears at most once in the slots. The regions are those of the device's three relay regions (section 5) that it can reach now, in order.

**N-15** Key number rules:

- The key number is 0 only in `JOIN_REQUEST` and `JOIN_ANSWER`. In every other record it is at least 1, because group key numbers start at 1 (`PEER_SPEC.md`, P-47).
- The sequence number starts at 1 and rises with each changed record. For one device and one key number, a device applies only a higher sequence number. The same number with other content is refused.
- A message sealed under key number n carries only the network keys of number n.

**N-16** Outside joining, a device record is signed with the transport key of the device. The signature is ML-DSA-65 in deterministic mode, over `info(device-record, record)` with an empty context. The signature has 3,309 bytes. A receiver applies a record only if the signature fits the transport key in the member list, or in a valid signed addition (KR-032 criterion 7, KR-144 criterion 6).

**N-17** A device sends a new record to the members after each start of its node, because the discovery key changes at each start. It also sends one after each change of region or address. In this version a device update of `PEER_GROUPS_SPEC.md` has a `contact length` of 0 and no `contact bytes`. A receiver ignores the content of `contact bytes`. A receiver takes addresses only from the signed device record (N-16). The record of the current key number is the one that the receiver gives to `tsnet`. A network key that comes in a device update serves only until the receiver holds the signed record of that key number.

**N-18** A signed record payload has this form: the record length (2 bytes), the record, the signature (3,309 bytes) and an attachment. The attachment is the signed addition of KR-023 in `INTRODUCTION`, or the recovery attachment of N-25. It is empty in `INTRODUCTION_ANSWER`.

**N-19** An exchange message has this form: version (1 byte, value 1), kind (1 byte), nonce (12 bytes), ciphertext and tag (16 bytes). The cipher is AES-256-GCM. The additional data is the version byte and the kind byte. The overhead is 30 bytes. A message has at most 65,536 bytes. Its payload is never empty. The nonce is random in real code, and a new one is used for each message. A receiver refuses a message whose tag does not verify.

Table 6. Kinds of exchange messages.

| Kind byte | Name | Payload | Sealed with |
|---|---|---|---|
| `0x01` | `JOIN_REQUEST` | Device record, key number 0 | `join-request-key` |
| `0x02` | `JOIN_ANSWER` | Device record, key number 0 | `join-answer-key` |
| `0x03` | `INTRODUCTION` | Signed record payload with the signed addition, or with the recovery attachment (N-25) | `contact-seal-key` of the recipient |
| `0x04` | `INTRODUCTION_ANSWER` | Signed record payload, no attachment | `contact-seal-key` of the recipient |
| `0x05` | `REMOVAL` | Signed removal with its links (G-19 of `PEER_GROUPS_SPEC.md`) | `contact-seal-key` of the recipient |

The key for kinds `0x03` to `0x05` is `derive(session part, contact-seal-key, identifier of the recipient)`, an AES-256 key (vector 17). A receiver therefore opens a message with the key for its own identifier. An answer is sealed for the identifier of the device that asked. The signed addition and the signed removal are defined by KR-023. The vectors use placeholders of 34 and 33 bytes for them. The real `REMOVAL` payload is larger (N-25), so vector 20 is not the real size.

**N-20** Carriers:

- On a relay, one relay packet holds one exchange message.
- On the local network, one TCP connection carries the length of the message (4 bytes) `||` the message. The receiver checks the length against the limit of 65,536 bytes before it reserves memory. At most one message goes in each direction. The connection closes after 10 s at the latest, counted from its opening, also when no complete message has arrived. It closes earlier when the message and its answer are done, or when the message is dropped (N-21).

**N-21** A message that is damaged, too long, of an unknown version or kind, or wrongly signed is dropped without an answer. At most `ExchangeRate`, 20 messages per second, are processed for each address. The others are dropped.

**N-22** KR-023 must keep the signed addition and the signed removal small enough to fit. The room left for the signed addition is 65,536 − 30 (header, nonce and tag) − 2 (length) − 420 (record) − 3,309 (signature) = 61,775 bytes. The recovery attachment of N-25 (at most 61,726 bytes) fits in this room. The signed removal with its links fits too (at most 63,226 bytes, N-25).

Table 7. Sizes of the vectors and of the largest messages, in bytes.

| Message or value | Size | Check |
|---|---|---|
| Device record | 168 | 132 + 2 × 18 |
| `JOIN_REQUEST`, `JOIN_ANSWER` | 198 | 30 + 168 |
| Signature | 3,309 | ML-DSA-65 |
| `INTRODUCTION` | 3,543 | 30 + 2 + 168 + 3,309 + 34 |
| `INTRODUCTION_ANSWER` | 3,509 | 30 + 2 + 168 + 3,309 |
| `REMOVAL`, vector 20 | 63 | 30 + 33 (placeholder) |
| `REMOVAL`, largest | 63,226 | 30 + 3,422 + 1 + 7 × 8,539 (G-19) |
| `INTRODUCTION` with recovery attachment, largest | 65,487 | 30 + 2 + 420 + 3,309 + 61,726 |

## 4. Procedures

**N-23** Joining:

1. The inviting device connects to the relay of the code with the temporary private key. It also announces itself on the local network (section 6).
2. The new device uses a fresh random relay key as its sender key. It sends `JOIN_REQUEST` both by relay and on the local network at the same time. It repeats the request every `ExchangeWait`, 5 s, and takes the first valid `JOIN_ANSWER`.
3. The inviting device answers only a valid request, and only to the sender of that request. It handles one new device at a time. It gives the record of the new device to its node, with the packet filter of the joining service (N-05). The new device gives the record from the answer to its own node.
4. The inviting device leaves the temporary address within 5 s after use, after expiry (N-10), after a rejection, or after cancelling (NET-10).

A person who holds the code can also occupy the temporary address first. The protection against this is the six-digit number that both devices show (SEC-V17, specified in KR-023, built in KR-036). It must match and be confirmed before the approval on the inviting device. The validity of N-10 also limits the window.

**N-24** Introduction (NET-16). A device that joined through one member can introduce itself to a device that has not yet heard of it:

1. The sender connects to the contact address of the receiver, with its own contact relay key.
2. The receiver opens the message with `contact-seal-key` of its own identifier, the recipient (section 3). It tries each session part that it keeps.
3. The receiver checks that the sender's address is the contact address of the identifier in the record. This check applies on a relay only.
4. Then the receiver follows one case:
   - **member** of the group: it checks the signature, applies the record, and answers with `INTRODUCTION_ANSWER`;
   - **unknown** device: it checks the signed addition by the rules of KR-023, then the signature, then it does as for a member. An introduction with a recovery attachment is checked under the exception of N-25 instead;
   - **removed** device: it checks the signature and then handles the device as N-25 sets out. Apart from the exception of N-25, it answers only with `REMOVAL`.
5. Only after the checks of the first two cases does the receiver give the device to its node. A removed device is given to a node only under the exception of N-25.

**N-25** Removed device. A removed device is not given to a node, and its open connections end within `RemovalClose`, 10 s (KR-143 criterion 3), except in the recovery session of the exception below. It learns of the removal through the exchange of steps 1 to 4:

1. It introduces itself at the contact address of the old key number.
2. An informed device first verifies the record signature of the `INTRODUCTION` with the transport key that it holds for the removed device, from the earlier member list or a valid signed addition. If the signature does not fit, or if it holds no such key, it drops the message without an answer (N-21). This check applies on a relay and on the local network. The record is not applied.
3. If the signature fits, an informed device that still keeps the old session part answers with `REMOVAL`, sealed with `contact-seal-key` of the removed device under the old session part. The message holds the signed removal with its links (G-19 of `PEER_GROUPS_SPEC.md`): 3,422 bytes, a count of 1 byte (0 to 7), and the most recent signed links of 8,539 bytes each. It has at most 63,196 bytes, and with the 30 bytes of N-19 at most 63,226 bytes. It holds no secret key, no member list and no name (P-36 of `PEER_SPEC.md`).
4. The answer holds no network key, no region and no address.

The identifier in a record proves nothing until the signature is checked. Without this check, any holder of the old session part could name a removed device on the local network and receive its signed removal. For this check, the informed device keeps that transport key at least as long as it keeps the old session part.

Section 3.6 of `PEER_SPEC.md` still applies to a session that runs over another connection, and to a session that is open when the removal arrives. Rule P-40 of `PEER_SPEC.md` gives the same rule, subject to the exception below.

**Exception for a competing recovery.** Two devices that hold competing recoveries (G-45 of `PEER_GROUPS_SPEC.md`) may meet in a recovery session:

- The session runs inside the tunnel on TCP 7410, with the ALPN name `krypton-recovery`. No other port or ALPN name is used for it. A `krypton-peer` session with a device that the receiver holds as removed is still handled by section 3.6 of `PEER_SPEC.md`.
- Case (i) of G-45 needs nothing special.
- In cases (ii) and (iii) of G-45, the sender introduces itself at the contact address of any key number that both devices keep.
- The `INTRODUCTION` carries a recovery attachment: a count of 1 byte (1 to 7 links), then n × 8,539 bytes of links, then the 1,952-byte transport public key of the sender. Its length is 1 + n × 8,539 + 1,952 bytes, which is 10,492 to 61,726 bytes. A signed addition is 9,760 to 9,860 bytes, so the length tells the two apart. A length that does not match its count is dropped (N-21). The largest such message is 65,487 bytes (N-22).
- The receiver checks, in this order: the SHA-256 hash of the transport key is the identifier in the record (P-03 of `PEER_SPEC.md`); the record signature fits that key; the links connect to a link that it holds and form a valid chain (G-04, G-10); the chain wins against its own chain (G-10); and the sender is in its member list, in `removed devices`, or is the administering device of the last link of that chain.
- If all checks hold, the receiver gives the sender to its node for `krypton-recovery` only, and answers with `INTRODUCTION_ANSWER`. The links are not applied yet. That happens only in the recovery session, together with a base.
- When the recovery session ends, or after `RecoveryWait`, 60 s, without one, the receiver removes the sender from its node, unless the list now in force contains it.
- If a check fails, a removed device whose record signature fits gets `REMOVAL`, as in step 3. Every other sender gets no answer.
- The sender gives the receiver to its own node for this session only, after it has checked the signature of the answer with the transport key that it holds.
- Two devices with no common session part cannot meet this way. Such a device joins again (N-23).
- Limit: a holder of a replaced recovery kit can build a winning chain (R-03 of `PEER_REVIEW.md`).

**N-26** Limit: once all remaining devices have confirmed the new key, the old session part and the old contact address are erased (Q-24). After that the removed device gets no notice. It is then simply not reachable. KR-038 criterion 2 holds over the exchange only while the old session part is kept (VD-63).

**N-27** A device that is behind by a key change reaches the nodes and contact addresses of its old key number. Those exist until it has confirmed the new key.

## 5. Relay list and regions

**N-28** The default relay list is <https://controlplane.tailscale.com/derpmap/default> (VD-25). The app contains a copy of the list. It refreshes the list over HTTPS at most once in `ListRefresh`, 24 hours. A downloaded list has at most 1 MiB (1,048,576 bytes). The app stops reading a larger one at this limit and treats the refresh as failed. When a refresh fails for any reason, the last valid copy stays in use (NET-12) and the caller gets the reason (KR-045 criterion 3).

**N-29** The address of the list is the field `relay list address` of the signed base of the group (Q-36, `PEER_GROUPS_SPEC.md`). The field has 0 to 200 bytes. An empty field means the default list of N-28. Only `https` addresses are accepted. A joining device whose group uses another address enters that address by hand. The first device stores the three nearest regions, in order, in the signed base of the group, which the group signing key signs (`PEER_GROUPS_SPEC.md`). The regions keep that order. Only the administering device changes them, with a new base version. A base that changes them without the group signing key is refused. A region that appears twice is refused.

**N-30** Relay order. Every device computes the same order of regions for a group:

1. The regions of the group that are in the list come first, in the order of the group. At most the first three regions of the group count.
2. The other regions of the list come next, in ascending order of their rank. The rank of a region is 32 bytes: `derive(session part, region-rank, region)`, with the region as 2 bytes. Region 0 has no rank.
3. A device uses the first three regions of the order (`relaySlots`).

This order also fills the places of regions that have left the list. If all three regions of a group are gone, the first three of the order give the replacement. The rank uses the session part, which is derived from the group key (`PEER_SPEC.md`, P-46). A locked device has the session part, so it can compute the order, as N-02 says for the contact address. A device without the session part cannot compute the order. Two lists give the same order for the regions that they share.

The rank of region 4 is `164817a83c02bc2a11ab4f6cf5cd2fa1c2ceedf2f814710ea8338deec9d25b63` (vector 22).

**N-31** Each device keeps its contact address connected in each of its three regions that it can reach. The home region of its node is the first of them. A region that cannot be reached for `RegionTimeout`, 10 s, is skipped. A device that cannot reach any of its three regions reports "no relay" to its caller, and local sessions continue.

**N-32** Meeting region. The meeting region of two devices is the first region of one device's record that is also in the other device's record. Both sides compute the same region, because both follow the one order of N-30. Each side tells its own node that this is the relay region of the other device. Each device then contacts the other in that region: its node sends a ping to the tunnel address of the other device, once the engine has loaded, and then every `PathLost`. Each attempt lasts at most `RegionTimeout`.

**N-33** Not built (KR-144). The planned rule: a device tries the contact address of the other device in each of its own three regions, in order, and waits `ExchangeWait`, 5 s, for an answer in each region. The node of this version contacts the other device only in the meeting region of N-32.

**N-34** A device that has moved to a later region tries the earlier ones of its three regions again every `EarlierRegionRetry`, 10 min. Each such check probes all three regions (N-54). It returns to an earlier region when that region can be reached again.

**N-35** Members do not meet when none of the three regions of one device can be reached by the other. For example, a device whose list holds only region 7 cannot meet a device whose three regions are 10, 4 and 25.

**N-53** Measurement. The first device measures each region of the list once; other devices take the regions from the signed base and do not measure. The device makes one `GET /derp/probe` over HTTPS to each relay of the region, in turn, until one answers. The time of a probe runs from just before the request is written on the ready TLS connection until the header of the answer is read, so the name lookup and the TLS handshake are not counted. A probe fails when the connection, the certificate or the status fails. The certificate is checked as follows: with a pin (`sha256-raw:`) it must have that hash; with another name it must be valid for that name; otherwise it must be valid for the host name. Verification is never skipped, and TLS 1.2 is the least version. The answer must have status 200; any other status, 429 included, fails. The probe reads at most 4 KiB of the body and follows no redirect. A probe ends after `RegionTimeout`. At most 8 regions are measured at the same time. An unreachable region is left out. The device keeps the three fastest regions, the fastest first. Of two equal times, the region with the lower number comes first. The result goes into the signed base (N-29). When no region answers, the measurement fails with `NO_RELAY`.

**N-54** Checks after the start. The home region is the first usable region of the order of N-30. The device checks the home region every `PathLost`, 30 s, and at the request of its caller. A check passes when the region answers within `RegionTimeout`.

- A failed check is repeated after a pause of 1 s. The home region counts as lost when no attempt succeeds for `RegionTimeout`. Then the device probes the other two regions and publishes the new state: the usable regions, in order. The first usable region is the new home region.
- All three regions are probed every `EarlierRegionRetry`, 10 min, while any region answers, also while the home region is the first of the order. So a second or third region that is lost, or that comes back, is seen at that interval. When the home region is not the first region of the order, a region that answers again becomes the home region at once (N-34).
- When no region answers, the device probes all three regions again after a wait. The wait starts at `RegionTimeout` and doubles, up to `EarlierRegionRetry`. A success resets the wait.
- A new list or new group regions start a new choice (`Update`).
- The node uses the usable regions in order. While none answers, it keeps the last usable regions. When it has never had one, it uses all three.

**N-55** Home region. The relay map of a node holds the usable regions of the three, in order. The first of them is the home region of the node. Each later region carries the setting `NoMeasureNoHome`, which stops the network stack from measuring that region or using it as home. The network stack therefore chooses no home region itself (B-07). The node also tells the network stack to prefer the first region, through the debug call `DebugForcePreferDERP`. Without that call the stack can keep a later region as home while traffic arrives from it. Only the first region of the map can become the home region. While the relay gate leaves the first region of the relay list out, that is a later region (N-48). While no region is usable, the node keeps the last map. A device contacts another device in the meeting region of N-32 only when that region is not the home region of its node. Then the node sends a disco ping there at once and every `PathLost`, so that both nodes are connected in that region. Each check of N-54 opens a short connection to a region, which ends with its request.

Worked examples. The group regions are 10, 4 and 25 in examples 1 and 2. The relay list of device A is 1, 2, 4, 5, 7, 10, 12, 15, 18, 21, 25. The values come from the vector `relay-order`.

Table 8. Worked examples of N-30 to N-32.

| Example | Device | List | Order | First three | Result |
|---|---|---|---|---|---|
| 1, they meet | A | 1, 2, 4, 5, 7, 10, 12, 15, 18, 21, 25 | 10, 4, 25, 21, 18, 15, 7, 2, 5, 12, 1 | 10, 4, 25 | The meeting region is 4 |
| 1, they meet | B | The list of A without 10 | 4, 25, 21, 18, 15, 7, 2, 5, 12, 1 | 4, 25, 21 | The meeting region is 4 |
| 2, they do not meet | B | New device. The code names region 10, which its list lacks | Not computed | Not computed | `REGION_NOT_IN_LIST` before any connection. A new code with region 4 works, and so does the local network (region 0) |
| 3, all three gone | A and B | The group regions 10, 4 and 21 are not in the list 1, 2, 5, 7, 12, 15, 18, 25 | 18, 25, 15, 7, 2, 5, 12, 1 | 18, 25, 15 | Both use the replacement regions 18, 25 and 15 (vector `replacement-order`) |

In example 1, B's three regions 4, 25 and 21 share region 4 with A's three regions 10, 4 and 25. Region 10 is not in B's list, so A's first region that B also holds is 4. Both sides compute 4. Example 2 is the case in which the joining fails before any connection. Example 3 uses the group regions 10, 4 and 21, because the vector `replacement-order` uses a list without them.

## 6. Local network

**N-36** On the local network a device announces itself with DNS-SD. The service type is `_krypton-peer._tcp`, in the domain `local.`. The port in the SRV record is the TCP port of the exchange listener, which the system chooses. Table 9 gives the fields.

Table 9. Fields of a local announcement.

| Field | Content |
|---|---|
| Instance name | `k-` followed by 16 lowercase hexadecimal digits, chosen at random |
| Host name | `k-` followed by the same 16 digits, then `.local.`. The host name of the system is never published, because it often holds a person's name |
| TXT `v` | `1` |
| TXT `k` | `d` for a device, `j` for an invitation |
| TXT `s` | The salt: 16 random bytes, written as 32 lowercase hexadecimal digits |
| TXT `t` | The tag: 16 bytes, written as 32 lowercase hexadecimal digits. For a device (`k=d`): the first 16 bytes of `derive(session part, local-device-tag, salt \|\| device identifier)`, with the 16-byte salt first. For an invitation (`k=j`): see Table 4 |

**N-37** A device sends no other TXT key. A receiver ignores keys that it does not know. The instance name, the salt and the tag are new at each start, after each change of address, and every `AnnounceInterval`, 60 s. No device identifier, group name or personal name appears in clear text (SECURITY-BULLETIN.md, section 6).

**N-38** A receiver computes the tag of each member with each session part that it keeps, and compares it with the announced tag. A tag that matches no session part is ignored. A device with a newer key number recognises a device with an older number, so the newer device makes the first contact. After a match, the device sends `INTRODUCTION` to the exchange listener of the announcing device. The signed record in it brings the network key and the UDP addresses for `tsnet`.

**N-39** An invitation announces the local tag of the joining code (Table 4). The joining device computes the same tag from the secret of its code and compares it. Without permission or multicast on the local network, a device uses its last known addresses and the addresses typed by the user (GAP-11).

Example, made from the vectors `local-device-tag` and `join-local-tag`, with the salt of the test vectors `303132333435363738393a3b3c3d3e3f`. The instance name `k-5f0c2a7e91d34b86` is illustrative and not a vector.

- A member device: `_krypton-peer._tcp`, instance `k-5f0c2a7e91d34b86`, TXT `v=1`, `k=d`, `s=303132333435363738393a3b3c3d3e3f`, `t=47a31fdc46fc9b1df34655a4f28a7dd4` (vector 21, under the test session part).
- An invitation: the same service type and fields, with `k=j` and `t=cb3e234f35d5cacbe2b9a11106f63eef` (vector 7).

An observer on the local network still sees that the Krypton service is present, the IP and MAC addresses of the device, and the times and sizes of the announcements (N-37).

Implementation (KR-048, `sync/peer/discovery.go`, `sync/peer/localdevices.go` and `sync/peer/mdns.go`). The packets are multicast DNS over IPv4, written in Go. The same code runs on macOS, Windows and Linux (VD-59); it has been run on Linux only. A device sends its announcement at the start, 1 s later and 3 s later, and then every `AnnounceInterval`. After a change of its own addresses, it sends the announcement at the next check, which comes at least every 5 s, and again 1 s and 3 s later. It answers a query with the stored announcement, at most once per second. The address of a device is the source address of the packet, with the announced port. An address in an A record is never used. Limits:

- A source address may send 5 announcements a second that are checked. At most 64 source addresses are counted in one second; a further one is dropped, unless a device already lists it.
- A device keeps at most 4 addresses. At most 2 of them have the same IP address.
- An address that was not heard for 2 × `AnnounceInterval` is dropped. The device still remembers up to 256 salt and tag pairs.
- The own addresses are compared at each check, at least every 5 s. A change makes a new announcement, with a new instance name, salt and tag (N-37).

A recorded announcement can be replayed by anyone on the link, with any port and from any address, because the tag covers only the salt and the device identifier. Each device therefore remembers, for each salt and tag pair, the first address from which it came. An address is "original" when it is the first address of a pair, or when a new pair came from it. Original addresses are listed first, the newest first. A replay of a known pair never evicts an original address. Only a new pair can do that. The address of the last session is not evicted until a session through it fails. A replay can still add a false address in a free place; dialling it ends in a refused session. One limit remains: an announcement recorded while a device was not listening counts as new to that device, so its address is listed as original. One host can then take only 2 of the 4 places. The same holds for a pair that is older than the last 256.

Discovery reports the states starting, searching, no permission, blocked and stopped. "No permission" means that the system refuses the local network to the app. "Blocked" means that sending fails, or that the own announcement does not come back within 3 s. In a state other than searching, the announcement is sent again at each check. Multicast that an access point drops gives no error. It cannot be told from a network without other devices. On macOS, a unicast dial that fails with EHOSTUNREACH counts as a refused permission only when discovery already is in the state no permission. Otherwise it is a failed connection, because a device that is switched off gives the same error. IPv6-only networks are not covered. Announcements of invitations (`k=j`) are ignored so far. `INTRODUCTION` is not sent (KR-144), so the session goes straight to the announced TCP port until then. `tsnet` does not get the addresses yet (KR-049).

## 7. Paths and the control server

**N-40** `tsnet` and `peer` decide different things. Table 10 divides them. `peer` gives `tsnet` the discovered, last known and typed addresses of each device, and the device's relay region. `peer` does not choose between local, direct and relay paths. `tsnet` makes that choice.

Table 10. Who decides what.

| Decided by `tsnet` | Decided by `peer` |
|---|---|
| Methods of direct paths (not described here) | Which devices exist, with their network keys |
| Choice among the addresses and paths that it was given | Addresses, regions and the packet filter of each device |
| Change of path inside one connection | When a relay may be used, and for how long it is stopped |
| Keep-alives inside a connection | When a session is lost and opened again (`PathLost`) |
| WireGuard, as built into `tsnet` | Order of regions (N-30) and local discovery (section 6) |

**N-41** The control server runs inside the app, in memory. The node reaches it without a network. It answers these requests:

Table 11. Requests of the control server.

| Request | Answer |
|---|---|
| `GET /key` | The public key of the server |
| `POST /ts2021` | Opens the encrypted control connection. The requests below travel inside it |
| `POST /machine/register` | Authorised, with no account and no key expiry |
| `POST /machine/map`, long-running form | The own node; the relay list; the packet filter; the member devices, each with network key, discovery key, tunnel address, addresses and region. Then changes, and a keep-alive every `ControlKeepAlive`, 50 s |
| `POST /machine/map`, single update | The node reports its addresses, discovery key and region. `peer` builds the device record from them. The answer is empty |

Every other request, for example for DNS, certificates, SSH, health, tailnet lock, client update, or log and audit upload, gets HTTP 404. The control server reports the method and the path to the logger of the caller, without content.

Differences from Table 11: none. In `TestEnginesConnect` each node asked only for the four paths of this table, and each path was asked at least once (B-03). That test ends before the keep-alive of 50 s, so the keep-alive as `tsnet` sends it is not verified. Logout at close is not verified.

Implementation (KR-143, `sync/peer/control.go`). The node reaches the server in memory. `tsnet` dials the control address through `SystemDial`, and each dial becomes a `net.Pipe` that the server accepts. No socket is opened, so no other program can reach the server. A control connection whose machine key is not the expected one is refused (`TestControlRefusesWrongMachineKey`). Limits: a request body of 1 MiB; an answer frame of 16 MiB; headers of 64 KiB; 10 s to read the headers; 10 s for the Noise handshake; 16 connections at once; 32 HTTP/2 streams for each connection. A panic in a handler gives status 500 and one log line without its values.

The list is complete by rule. A request that is missing from it gets HTTP 404 and is logged, so a test of real nodes shows it. The list comes from general knowledge of the control protocol and from the tests that run `tsnet` v1.106.8 (B-03).

**N-42** One function, `netPolicy.dial`, opens the connections to the ordinary network that `tsnet` makes through its `SystemDial` hook. Since KR-044 it also opens the relay connections of the node, through the relay gate (section 8). The probes of N-53 and the checks of N-54 use the function too, but not the gate. Other connections that `peer` opens itself are not yet routed through it (NET-15, GAP-57). The download of the relay list (N-28) does not use it yet: `RelayListsConfig.Dial` is not connected to it, and without a caller's function an ordinary dialer is used. It allows the destinations of Table 12 and refuses all others with an error. Log upload is switched off. The paragraphs after Table 12 say which connections of `tsnet` the function covers now, and which it does not.

Table 12. Destinations allowed by the function of N-42.

| Destination | Allowed |
|---|---|
| Relays of the group's list | Yes |
| Address of the relay list (https) | Yes |
| Addresses from valid device records | Yes |
| Addresses with a valid local tag, and typed addresses | Yes |
| Multicast, for local discovery | Yes. NET-15 names it |
| The local router, for port mapping | Yes. NET-15 names it |
| Log and control servers of Tailscale, and everything else | No. Refused with an error |

A tunnel address is dialled only after the device record has been loaded. Until then the call waits. It never goes to the ordinary network.

Implementation (KR-143, `sync/peer/netpolicy.go` and `sync/peer/engine.go`). The one function is `netPolicy.dial`. `tsnet` reaches it through its `SystemDial` hook, which calls `systemDial` in `engine.go`. That method sends the control address to the control server, and every other host-network dial to `netPolicy.dial`. The hook asks the policy with the purpose of a relay, so only relays of the list pass there. Device addresses, the list address, multicast and the router are refused on that hook, because the hook never asks for those purposes; the rules for them are tested on the function in `netpolicy_test.go`. Tunnel addresses are refused by the function for every purpose. The engine dials tunnel addresses with the netstack dialer, and it refuses any address outside `fd7a:115c:a1e0::/48` before it dials.

Implementation (KR-048, `sync/peer/mdnssocket.go` and `sync/peer/discovery.go`). Local discovery asks the same policy as `netPolicy.dial` before it opens the multicast socket: the check `allowed` with the purpose of multicast, `udp4` and `224.0.0.251:5353`. It dials the found and the typed addresses through `dial`, each with the purpose of a local address. A last known address that the caller gives goes the same way as a typed one. The multicast packets themselves are sent on that socket and do not pass through `dial`.

The `SystemDial` doc comment of `tsnet` v1.106.8 says that DERP and WireGuard traffic does not use this hook. Since KR-044, DERP does pass the function, by another route: the DERP client of `tsnet` connects to a listener on 127.0.0.1 in the app (the relay gate, section 8), and the gate dials the relay through `netPolicy.dial` with the purpose of a relay. The gate copies bytes and does not decrypt them, so TLS still runs end to end between the node and the relay. No other public hook for the UDP sockets was found (B-07), so the UDP of WireGuard and the STUN probes still do not pass the function. For those connections the destinations are limited only by what the control server gives the node: the relays of the list, the device addresses, no default relays, and the features of Table 11 switched off. So Table 12 is not fully enforced for `tsnet`. GAP-57 records this.

The traced test `TestOrdinaryNetworkDestinations` runs a normal program under ptrace. It runs on Linux amd64 only, with the build tag `integration && linux && amd64`. It records the destinations of connect, sendto, sendmsg and sendmmsg, and it checks three things: that every destination is allowed (the relay, the addresses that the nodes reported, the local router and multicast), that no tunnel address is recorded, and that the program writes nothing to stdout or stderr. It also checks that the relay was seen. The test does not show that the policy function was called for any destination. Since KR-044, the addresses of the relay gate are allowed too: the probe logs them in the line `relay gate listens`, and the test reads them from it. No other loopback address is allowed.

A program that uses `peer` on Linux must be built with the tag `ts_omit_cloud`, or `tsnet` may connect to `169.254.169.254`, which Table 12 does not allow. Without the tag, `tailscale.com` v1.106.8 asks that metadata address which cloud it runs on (`util/cloudenv/cloudenv.go`, `getCloud`). It does so on Linux when `/sys/class/dmi/id` names Azure or Hyper-V, or an old Google machine, and the connection does not pass through the function of N-42. On macOS and Windows `getCloud` returns without a connection. The traced test builds its program with this tag. It failed without the tag on the Linux machines of GitHub, which run on Azure.

**N-43** The settings of `peer` are fields of one settings value. Table 13 gives their defaults. The value is defined once, in `peer`. The constructor accepts other values and a clock, so that a test can change each value. The app does not offer the settings to users.

Table 13. Settings of `peer`, with the proposed defaults. A test checks each row of this table in this document.

| Setting | Default | Meaning |
|---|---|---|
| `RetryFirst` | 1 s | First wait after a refusal, a rate message, or when no path works |
| `RetryMax` | 5 min | Largest base of the wait. The random variation of N-46 is added on top, so a wait can be just under 6 min |
| `RetryVariation` | 20% | Random variation added to each wait, upwards only (N-46) |
| `RetryReset` | 1 min | A connection that lasted this long resets the wait to `RetryFirst` |
| `RetryNodeEnd` | 10 s | A connection that lasted this long and that the node ends is not a refusal (N-46) |
| `ProbeInterval` | 10 s | Interval between probes of a path |
| `PathLost` | 30 s | No answer to the probes for this long: the connection counts as lost and a new one is opened. Also the interval of the home region check (N-54) and the interval of the contact packet to another device's region (N-32, N-55) |
| `RegionTimeout` | 10 s | A region that cannot be reached for this long is skipped (N-31). Also the time of one probe (N-53), of one check of N-54, of one contact attempt, and the time without an answer after which the home region counts as lost (N-54) |
| `EarlierRegionRetry` | 10 min | Interval for trying an earlier region again (N-34), and for probing all three regions while one answers (N-54). Also the largest wait between checks while no region answers (N-54) |
| `ExchangeWait` | 5 s | Wait for an answer in each region, and interval of the repeated `JOIN_REQUEST` |
| `ExchangeRate` | 20 per second | Messages processed for each address (N-21) |
| `AnnounceInterval` | 60 s | Interval of the local announcement (N-37) |
| `CodeLifetime` | 10 min | Validity of a joining code (N-10) |
| `ListRefresh` | 24 h | Interval for refreshing the relay list (N-28) |
| `ControlKeepAlive` | 50 s | Keep-alive of the long-running control request (N-41) |
| `RelayRate` | 256 KiB/s | Traffic of one group through the relays (N-47) |
| `RelayWindow` | 10 s | Window over which `RelayRate` is measured (N-47) |
| `AppName` | empty | Name sent to a relay (N-45) |
| `RemovalClose` | 10 s | Open connections to a removed device end within this time (KR-143, criterion 3) |
| `NodeStop` | 5 s | Sockets and goroutines of a node close within this time after a cancel (KR-143, criterion 6) |
| `RecoveryWait` | 60 s | Wait for a recovery session of N-25 that has no connection yet, before the device is removed again |

**N-44** Three settings answer criterion 4 of KR-024, each with a value that a test can change:

- the time between attempts: `RetryFirst` and `RetryMax`;
- the time after which a path counts as lost: `PathLost`;
- the time to try earlier regions again: `EarlierRegionRetry`.

Check against the other values: a path that is lost after 30 s (`PathLost`), then three exchange waits of 5 s (`ExchangeWait`), takes 30 + 3 × 5 = 45 s. This is below the 60 s of KR-046 and KR-049. Measured against the region checks of N-54, a home region that stops answering is lost at most 40 s after its last good check: 30 s until the next check, then 10 s without an answer (`RegionTimeout`). The other two regions are known at most 10 s later, so the device has a new home region within 50 s, which is below the 60 s of KR-046. A region that refuses at once is lost after about 40 s, because its attempts are repeated after 1 s pauses until `RegionTimeout` has passed.

## 8. Use of relays

**N-45** App name: none is sent. `tsnet` v1.106.8 has no setting for an app name (GAP-36). KR-008 has no result, so no other way to name the app is known. No name is sent on the connections that `peer` opens itself. `AppName` stays empty until `tsnet` offers a setting, or until Tailscale answers the owner's request (GAP-36). Then the name is Krypton.

Built (KR-044). Tailscale v1.106.8 has an app name in two places: the field `DERPAppName` in the configuration of `wgengine` (`wgengine/userspace.go`), and the field `AppName` in `derp/derphttp`, which passes it on as the option `derp.AppName` of the DERP client. `tsnet` passes neither on, so no name is sent. `TestTsnetHasNoAppNameSetting` (`engine_test.go`) fails when `tsnet.Server` gains a field whose name contains `AppName`. The failure asks for the name Krypton to be set, as this paragraph requires.

**N-46** Wait after a refusal or a rate message. The wait after the n-th refusal is:

- base = min(1,000 × 2^(n − 1), 300,000) ms, for every n from 1 (the base is 300,000 ms from n = 10 on);
- wait = base + floor(base × r / 327,680), where r is a random value from 0 to 65,535.

The random term adds 0% to just under 20% of the base. The wait is never less than the base. Table 14 gives the bases.

A device counts the refusals, n, separately for each group and each region. A connection to the region that lasted at least `RetryReset` (1 min) resets the count, so the next refusal has n = 1. After a restart of the app, no waiting time is shorter than `RetryFirst` (1 s).

What counts as a refusal (decision of the owner of 2026-12-31, VD-66). A connection that the node ends first, after the connection to the relay existed for at least `RetryNodeEnd` (10 s), is not a refusal. The count does not rise, the device stays with the same relay, and a new connection may start after `RetryFirst` (1 s), with the variation above. Every other end is a refusal: a connection that the relay ends, a connection attempt that fails, and a connection that the node ends within 10 s, because the node also hangs up after a rate message. The reset after `RetryReset` applies in all cases.

The limit of 20 attempts in the first hour (KR-044 criterion 3) covers refusals only. A network that keeps resetting can cause more reconnections.

Table 14. Base of the wait, in milliseconds.

| Refusal n | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 and above |
|---|---|---|---|---|---|---|---|---|---|---|
| Base | 1,000 | 2,000 | 4,000 | 8,000 | 16,000 | 32,000 | 64,000 | 128,000 | 256,000 | 300,000 |

The random term never shortens the wait. A variation below the base would let a device make more attempts in the first hour than KR-044 criterion 3 allows (at most 20). The variation therefore only adds time.

The vector has n = 9 and r = 0x8000. Its wait is 256,000 + 25,600 = 281,600 ms (vector 25, `00044c00`).

Built (KR-044, `sync/peer/relayretry.go`). The retry state of each region is kept in the relay gate of the node, and is not stored, so a restart begins anew. A new relay list in a running node (N-54) does not reset it. When the relays of a region change, or the new list leaves the region out, the gate closes the connection to that region, and this is not a refusal. A rate message is inside TLS and the gate does not read it, so the gate decides by who ended the connection and after how long. The side whose read or write fails first is the side that ended it. The node's side is the local connection to the gate. A dial that fails always counts as a refusal. A connection that was established for at least `RetryReset` resets the count, and the next refusal has n = 1. The time of the dial does not count towards the lifetime of the connection.

**N-47** Traffic limit. In any `RelayWindow` of 10 s, one group on one device sends and receives at most `RelayRate` through all its relay connections together. `RelayRate` is 256 KiB/s, which is 2,621,440 bytes in each window (Q-29). Traffic above the limit is delayed, not lost. Direct and local paths are not limited.

Built (KR-044, `sync/peer/relaylimit.go` and `sync/peer/relaygate.go`). A token bucket holds at most 262,144 bytes (`RelayRate` for one second) and gains 2,359,296 bytes in each `RelayWindow`. Together, the capacity and the gain carry at most 2,621,440 bytes in any window of 10 s. One bucket serves both directions and all relay regions of the group. The gate reads at most 16 KiB at a time, and waits for the tokens before it writes them on. It stops reading while it waits, so TCP flow control delays the sender, and no byte is dropped. The handshake takes tokens too.

**N-48** How `peer` stops `tsnet` from using a relay for a time:

- The relay list that the control server gives to the node leaves out a region that waits after a refusal, while another region is not in such a wait. Two waits leave the region in the list: the pause after an end by the node that is not a refusal (N-46), and a short wait. A wait is short when, at its start, the last attempt had reached the relay and the wait is at most the longest first wait (about 1.2 s with the default values).
- The relay gate calls the one function of N-42 for no connection to a waiting region before the wait ends. It closes a new local connection at once or, in the one case described below, holds it until the wait ends or the node closes it.

While the first region of the relay list is left out, each other region keeps the setting `NoMeasureNoHome` (N-55). Its definition then does not change, and the node keeps its connection to it. The network stack does not choose such a region as home by itself. The node makes the first region that is still in the map its home region, as described below. Both measures end when the wait ends. When all three regions wait, local and direct connections go on. The state of the group is then "waiting until" a time.

Built (KR-044). The relay gate stands in front of the function of N-42. While a region waits, the function is not called and no connection to a relay of that region is opened. The gate closes a new local connection to such a region at once, with one exception. It holds the connection if the last attempt that ended had reached the relay, the time left in the wait is at most the longest first wait (about 1.2 s with the default values), and the connection is for the relay that the map gives. The gate holds one connection per region, sends nothing to the relay during the wait, and dials for that connection when the wait ends. If the node closes the held connection before that, the gate releases it at once, dials nothing for it and does not count it as a refusal. The node closes a relay connection when the map leaves its region out, so a short wait keeps the region in the map. There is one exception: after 16 KiB of early data the gate stops reading, does not see the close, and dials when the wait ends. The reason for holding a connection is the latency probe of `tsnet` over HTTPS: the gate counts it as a refusal, and closing the DERP connection that follows would lose the first packets of the node. After a refusal the map gives the next relay of the region, in turn, with one exception: when the node ended the connection and the wait that follows is a short one, the relay stays. After an end by the node that is not a refusal (N-46), the map keeps the relay and the region, and the gate holds the next connection of the node until the pause ends. When every region waits after a refusal, the map keeps all of them. Their STUN probes can then still leave the device. The gate closes or holds each new local connection as described above and dials nothing before a wait ends, so the wait of N-46 still holds. `Node.RelayStates` reports the state as "waiting until" a time.

Home region while a region is left out (KR-044, `connectRegion` in `sync/peer/engine.go`). When the first region of the map changes, or has another relay, the node makes it the home region and connects it as soon as it has the map, through the call `ForceSetNearestDERP` of tailscale. It does not wait for a measurement. So a later region is the home region while the first region of the relay list is left out. When the first region is in the map again, it becomes the home region again. The reason is the latency probe over HTTPS: if the probe came first, the gate would count it as a refusal and start the next wait. While the connection is open, the gate closes the probe. Each tailscale update must be checked against this call. `TestNodeControlLeavesOutWaitingRegion` checks the order in which the node asks for the regions.

Extra region for STUN (KR-044, `udpCheck` in `sync/peer/control.go`). When no measured region of the map has STUN, the map gets one more region, `udp-check`, with the number 65536, which no region of the relay list can have. This is so while the first region of the relay list is left out, and when its relays have no STUN port. The extra region has STUN entries only, so no relay connection is opened in it. They are copied from the first region of the map that has any. If none has, the one entry is 127.0.0.1, port 9, and its packets do not leave the computer. Without this region, `tsnet` takes a network check that sent no UDP packet as a broken socket, and closes its connections to the gate at the next change of the map. The extra region can therefore send STUN probes to the relays of a later region, which `NoMeasureNoHome` would otherwise prevent. It copies no entry of a region that is left out. A waiting region can be the source only while it stays in the map, which is so when every region waits or during a short wait. `TestDERPMapAlwaysHasUDPCheck` checks a map whose first region has STUN, one without the first region, and one without STUN.

**N-49** A group has at most one connection to a region for its node, and one connection to a region for its contact address. This holds for each key number that the device keeps. Two key numbers are kept only during a key change (Q-24). An open invitation adds one more connection. The probes of N-53 are short connections of their own and are not counted here. Each check of N-54 is also a short connection that ends with its request, and it is not counted here either.

Built (KR-044, `sync/peer/relaygate.go`). The node holds at most one upstream connection per region. A second local connection to a region with an open attempt is closed at once and is not counted. During a wait, the gate closes a new local connection at once and does not count it, except for the one connection that it holds after an attempt that reached the relay (N-48). While it holds that connection, it closes each further one. A held connection that the node closes is released without a dial and is not counted (N-48, with one exception there), and the gate can then hold the next one. The slot for the contact address is not built: it has no connection yet, and the work is open under KR-144 (`doc/REMAINING_WORK_2026-12-29.md`, item 36). Two key numbers at once, during a key change, are not built either (KR-039).

Limits of the relay gate (KR-044):

- A rate message from a relay is inside TLS. The gate sees only a connection that ends. It counts it as a refusal when the relay ends it, or when the node ends it within 10 s (N-46). A node that hangs up after a rate message later than 10 s is not counted.
- The limit of 20 attempts in the first hour covers refusals only. A network that keeps resetting can cause more reconnections, about one for each 10 s of connection plus the pause (N-46).
- The gate listens on 127.0.0.1, with one port for each relay. Other programs on the same computer can connect to these ports. Such a connection reaches only the relays of the list, but it can take the slot of a region and use up the traffic budget (N-47).
- Proxy environment variables, which `derphttp` reads, bypass the gate: a relay connection that they route goes to the proxy, not through the gate or its limits. Whether `tsnet` offers a supported way to exempt loopback is not checked (REMAINING_WORK item 30).
- With UDP blocked, the latency probe over HTTPS to a relay may count as a short connection, and so as a refusal. A test with a fake relay and one relay in the region plays the probe followed by the DERP connection (`TestRelayGateHoldsConnectionThatFollowsShortProbe`). With several relays in a region, the relay stays after a first probe, because the node ended it and the wait is short (`TestRelayGateKeepsRelayAfterOneProbe`). The map gives the next relay after a refusal that the relay or a failed dial caused, or one that a longer wait follows. The gate then closes a connection that still goes to the previous port. `TestRelayGateStaysConnectedWithoutUDP` runs a node with two regions whose relays answer no STUN, with one and with three relays in the home region: the home region connects within 30 s. `TestRelayGateHomeReturnsWithoutUDP` covers the return of a relay after an outage.
- With UDP blocked, a home region whose relay was down returns late. It is connected again at the end of the wait in which its relay returned. With the default values that is at most about 6 min (`RetryMax` and 20%), while the region stays in the relay list of the node. A region that the checks of N-54 have removed from that list must first pass them again. If a latency probe reaches the gate before the connection of the node, the return takes one more wait. The other region stays connected until the home region returns. `TestRelayGateHomeReturnsWithoutUDP` passed on Linux with two loopback regions: the home relay down before the start and stopped while connected, each with STUN that gets no answer and with no STUN port. The test shortens `RetryMax` to 8 s, so the 6 min are calculated and not measured (`doc/REMAINING_WORK_2026-12-29.md`, item 59).
- A rebind by the node can cut the connection to the gate, and the gate counts that as a refusal. When `tsnet` v1.106.8 binds its UDP sockets again, it closes each DERP connection whose local address is not on the interface of the default route (`maybeCloseDERPsOnRebind` in `wgengine/magicsock/derp.go`). Connections to the gate have the local address 127.0.0.1, so they are closed. `tsnet` also rebinds before an endpoint update when its last network check could not send IPv4 UDP (`magicsock.go`). The node ends such a connection, so after 10 s it is not a refusal (N-46). A connection that a rebind cuts within 10 s still counts, and rebinds that follow each other faster than 10 s make the waits grow. `TestRelayGateRebindIsNoRefusal` checks a rebind on a relay without STUN, on Linux, with `RetryNodeEnd` shortened to 100 ms.
- STUN has no limit. Its probes are UDP and run outside the gate (B-07). This includes the probes of the extra region `udp-check` (N-48).
- The probes of N-53 and the checks of N-54 also run outside the gate. Their traffic is not in the limit of N-47, and their failures are not refusals in the sense of N-46. They keep to their own limits: at most 8 regions at a time, `RegionTimeout` for each probe, and the intervals of N-54. A check can therefore open a short connection to a region for which the gate waits.
- Table 13 says that `RetryFirst` also applies when no path works. The gate counts refusals, short connections and failed dials only, so a path failure of another kind starts no wait. That part of Table 13 is not built.

**N-50** If the relays refuse the app. KR-008 has no result, so this case is prepared and not established. The list to use instead is <https://tailcat.dev/derpmap.json>. It holds the four separate, rate-limited relays that Tailscale runs for its tool `tailcat` and may withdraw at any time (GAP-36; source [T2] in `README.md`). Whether Krypton may use them is not known.

The other choice is an own list. The administering device changes the list address of the group (N-29). The app never switches to another list by itself. The default stays the list of VD-25, and it stays configurable.

**N-51** Automated tests use relays on loopback only (NET-14). No automated test contacts a public relay.

## 9. Not protected and open points

- The relay operator sees the IP address of each device that uses its relay, the network keys, the contact and temporary addresses, the times, and the volumes (N-06, N-47).
- The relay gate does not limit every path. Proxy environment variables route relay connections around it. STUN probes and the probes and checks of N-53 and N-54 are not limited by it. Other local programs can use the gate's ports (N-47, N-49, section 8).
- A relay shared by two groups can link them by IP address and times, although the relay addresses differ (GAP-49).
- A hostile relay can drop or delay messages. It cannot forge or change them (N-16).
- The length of a message shows the number of addresses in the record.
- A removed device gets no notice of its removal once the old session part is erased (N-26).
- An observer on the local network sees that the app runs, and sees the times and sizes of the announcements (N-37).
- Multicast and the local router's port mapping are allowed by the one function of N-42. NET-15 names both (section 12).

## 10. Assumptions not verified

Table 15. Assumptions that have not been verified. Each choice is behind the settings of Table 13, or behind the small interface around `tsnet` (GAP-38).

| No. | Assumption | Trial or test | What changes if it is wrong | Result of the tests of KR-143, KR-043, KR-046 and KR-048 |
|---|---|---|---|---|
| B-01 | Bonjour works with this service type, with a random host name and with own TXT fields, on macOS and Windows | KR-006 | Local discovery needs another form of announcement (section 6) | Built in KR-048 with our own packets, not with Bonjour (VD-59). Tested on a simulated network. `TestDiscoveryOnRealSockets` runs two devices on the real sockets of one computer, which find each other and open a session. Not verified between two machines, nor with Bonjour of macOS or Windows |
| B-02 | Inbound TCP on the local network passes the firewall | KR-006 | The local connection fails. Relays remain | Not verified. The manual check of KR-048 with a Mac and a PC is not done |
| B-03 | The requests of Table 11 are all that the node makes, and the keep-alive of 50 s works | KR-007, tests of KR-143 | Joining or the control channel fails. A request that is missing from the list gets HTTP 404 | Partly verified. `TestEnginesConnect`: the node asked only for the four paths of Table 11, and each was asked at least once. Not verified: the keep-alive as `tsnet` sends it, and logout at close |
| B-04 | The node reports a discovery key that other devices need | KR-007, tests of KR-143 and KR-043 | The devices cannot find each other's node | Partly verified. `TestEnginesConnect` and `TestNodesConnect`: the nodes report their discovery keys and connect. `TestRelaySessionMiB`: with the addresses left out, the bytes of a session pass through the test relay. Not verified: which path a connection takes when the addresses are known. `TestNodesConnectThroughRelay` does not record the path |
| B-05 | A tunnel works with IPv6 only and with the addresses of N-03 | KR-007, tests of KR-143 | The addressing of section 1 changes | Partly verified. `TestNodesConnect` and `TestEnginesConnect` exchange data on the IPv6 address of N-03. `TestControlFirstAnswerHoldsOwnNodeDevicesAndFilter`: the control server sends no IPv4 address. Not verified: that `tsnet` adds no IPv4 address itself |
| B-06 | Two regions can be used as described, and the region of another device can be set | Tests of KR-143 and KR-046 | The relay order and the meeting rule change | Partly verified (KR-046), in `regions_integration_test.go` with the tag `integration`, with three or four loopback relays: `TestMeasuredRegionsAreStored` (measurement, N-53); `TestMeetInSecondRegion` (meeting in the second region, N-32); `TestReturnToFirstRegion` (return to the first region, N-34); `TestOneSideSeesFirstRegion`; `TestNoRelayKeepsLocalSession`. Not verified: the public relays of Tailscale. No integration test covers the loss of the second or third region while the home region answers; such a loss is seen at the interval of N-54. With UDP blocked, the home region returns after an outage of its relay: `TestRelayGateHomeReturnsWithoutUDP` passed on Linux, with two loopback relays and `RetryMax` shortened to 8 s (section 8, KR-044). No run of it on macOS or Windows is recorded |
| B-07 | Every connection of `tsnet`, UDP included, can be led through the one function of N-42 | Tests of KR-143 and KR-044 | Some connection bypasses the limit on destinations | Not confirmed. Since KR-044, DERP reaches the relays through the function, by way of the relay gate. The `SystemDial` doc comment says that WireGuard does not use the hook, and no other public hook was found for WireGuard or UDP. STUN is not covered either. `TestOrdinaryNetworkDestinations` (Linux amd64 only) passed in KR-143, and every recorded destination was allowed. Not verified on macOS and Windows |
| B-08 | The relays accept the app, the 256 KiB/s limit and the waits of N-46 | KR-008, deferred | The settings change. The fallback of N-50 is used | Not run. KR-008 is deferred |
| B-09 | A relay packet can hold 65,536 bytes | KR-043 | The size of the exchange message changes | Partly verified. `TestRelayPacketLimit`: a packet of 65,536 bytes passes unchanged from one client of the library to another, through the library's own test server, and `Send` refuses one of 65,537 bytes. Not verified: the public relays of Tailscale |
| B-10 | The numeric values of Table 13 are right | None | A value that proves too small or too large raises the specification version | Not verified |
| B-11 | The owner answers Q-08, Q-20, Q-24, Q-29 and Q-36 as recorded in `doc/stories/README.md` | Owner decision | Sections 2, 4, 5, 7 and 8 change | Owner decision. Not made in KR-143 |

The review accepts B-01 to B-11 in R-20 until the trials, the tests and the owner decisions are done. The results of the tests of KR-143, KR-043, KR-046 and KR-048 are in the last column. Every other assumption is not verified.

## 11. Test vectors

The file `doc/vectors/network.json` has three top-level keys: `spec`, `version` and `vectors`. Each vector has a `name`, a list of `inputs` (each with a `name` and `hex`), and an `output` in hex. The generator in `doc/vectors` makes the file. Its test compares the output with the committed file and checks that a changed input byte changes the result.

**N-52** The inputs of every vector are public test values. They must never be used as real keys, seeds, secrets or codes. Vectors 18, 19 and 20 use placeholders for the signed addition and the signed removal. The placeholders are not valid objects of KR-023.

Table 16. The 25 vectors, in order.

| No. | Name | Inputs | Output |
|---|---|---|---|
| 1 | `join-code` | Relay region (2 bytes), secret (16) | 21 bytes |
| 2 | `join-code-text` | Code (21) | 28 characters |
| 3 | `join-relay-private-key` | Secret (16) | 32 bytes |
| 4 | `join-relay-address` | Private key (32) | 32 bytes |
| 5 | `join-request-key` | Secret (16) | 32 bytes |
| 6 | `join-answer-key` | Secret (16) | 32 bytes |
| 7 | `join-local-tag` | Secret (16), salt (16) | 16 bytes |
| 8 | `network-public-key` | Private key (32) | 32 bytes |
| 9 | `tunnel-address` | Network key (32), device identifier (32) | 16 bytes |
| 10 | `device-record-join` | Device identifier, key number 0, sequence 1, network key, discovery key, regions 10, 4, 21, two addresses | 168 bytes |
| 11 | `message-join-request` | Key (32), nonce (12), record of vector 10 | 198 bytes |
| 12 | `message-join-answer` | Key (32), nonce (12), record of vector 10 | 198 bytes |
| 13 | `device-record-member` | Device identifier, key number 5, sequence 2, network key, discovery key, regions, two addresses | 168 bytes |
| 14 | `device-record-signature` | Seed (32), record of vector 13 | 3,309 bytes |
| 15 | `contact-relay-private-key` | Session part (32), device identifier (32) | 32 bytes |
| 16 | `contact-relay-address` | Private key (32) | 32 bytes |
| 17 | `contact-seal-key` | Session part (32), recipient identifier (32) | 32 bytes |
| 18 | `message-introduction` | Key (32), nonce (12), record of vector 13, signature of vector 14, placeholder addition (34) | 3,543 bytes |
| 19 | `message-introduction-answer` | Key (32), nonce (12), record of vector 13, signature of vector 14 | 3,509 bytes |
| 20 | `message-removal` | Key (32), nonce (12), placeholder removal (33) | 63 bytes |
| 21 | `local-device-tag` | Session part (32), salt (16), device identifier (32) | 16 bytes |
| 22 | `region-rank` | Session part (32), region 4 | 32 bytes |
| 23 | `relay-order` | Session part (32), group regions 10, 4, 25, list of 11 regions | 22 bytes: 11 regions |
| 24 | `replacement-order` | Session part (32), list of 8 regions, no group | 16 bytes: 8 regions |
| 25 | `relay-wait` | Refusals 9 (4 bytes), random 0x8000 (2 bytes) | 4 bytes |

The session part is that of the test group key. The two device identifiers are those of the test devices A and B, which come from the test transport seeds.

## 12. Trace and checks

Table 17. Requirements and gaps, with the sections and obligations that carry them.

| ID | Sections and obligations |
|---|---|
| NET-01 | N-16 (records signed by the transport key); `PEER_SPEC.md`, P-03 and P-08 (identifier and public key) |
| NET-02 | N-30 to N-32, N-53 to N-55 (relay order, meeting region, measurement and checks); N-33 (not built, KR-144) |
| NET-03 | N-16 and N-19 (sealed messages, signed records); section 9 |
| NET-04 | N-40, Table 10 (`tsnet` chooses the paths); Table 12 (router port mapping and multicast) |
| NET-05 | Section 7 (`PathLost`, Table 10); N-44; N-54 |
| NET-06 | N-19, N-21 and N-24 (messages that do not open or whose sender does not fit are dropped); N-23 (open invitation); N-41 (the node knows only the devices of the group) |
| NET-07 | N-29 (the address of the list is a setting of the group); N-31 (local sessions continue without a relay); section 6 (local discovery); N-50 |
| NET-08 | Section 1 (Table 2); N-02 |
| NET-09 | N-07 to N-12 (joining code, reachable from any network); N-23 (joining) |
| NET-10 | N-23 (temporary address left within 5 s) |
| NET-11 | N-01 and N-02 (own key and addresses for each group); N-29 (own list address for each group) |
| NET-12 | N-28 (default list, copy, daily refresh, size limit, last valid copy) |
| NET-13 | N-30 to N-35 (the order fills the places of missing regions); N-54 (checks and replacement of the home region) |
| NET-14 | N-45 to N-51 (app name, limits, waits, loopback tests) |
| NET-15 | N-42 and Table 12 (one function); section 12, check against a related requirement |
| NET-16 | N-24 (introduction, signed addition) |
| GAP-11 | Section 6 (N-39); N-38 |
| GAP-12 | Section 5 (N-30 to N-32, N-53 to N-55); section 8 |
| GAP-37 | N-06 (limit); N-02; N-16; N-19; N-24 |
| GAP-40 | Section 2 (N-07 to N-12, Table 4); N-23 |
| GAP-55 | N-41 (requests of the control server); B-03 |
| GAP-56 | N-24 (introduction) |
| GAP-57 | N-42 (one function, log upload off; relay connections through the gate, section 8); N-41 |
| SEC-V09 | N-12 (the secret and derived values never reach logs or errors) |
| Q-20 | N-46 and N-48 (the wait and the stop of the relay) |
| Q-29 | N-47 (limit of 256 KiB/s in 10 s) |

Check against a related requirement:

- **NET-15.** It names the group, the relay list, multicast, for local discovery, and the local router, for port mapping, as the destinations of N-42. N-42 allows exactly these, so the two agree (R-11 of `PEER_REVIEW.md`).

Checks against related stories:

- **KR-034.** A joining code expires after 10 minutes (N-09, N-10, N-23).
- **KR-038 criterion 2.** The notice to a removed device holds only while the informed device keeps the old session part (N-25, N-26). Section 9 states this limit. The notice travels in a session, as PEER_SPEC.md section 3.6 sets out, and that part is built under KR-038. The `REMOVAL` exchange of introductions (N-25) is not built, so a removed device that has no session gets no notice.
- **KR-043.** Sessions through a relay are sealed (N-19). The tests use loopback relays only (N-51). The traffic limit of N-47 was added by KR-044.
- **KR-044.** Naming, limits and waits: N-45 to N-49, built in the relay gate and in the retry and limit code of `sync/peer`. The count of at most 20 attempts in an hour is set by N-46 and covers refusals only. Not built: the slot of the contact address (N-49, KR-144).
- **KR-046.** Choice and order of the regions, meeting region, measurement and checks: N-29 to N-32, N-53 to N-55, Table 13 and vectors 22 to 24. The worst case for a silent home region is 50 s (N-44), below the 60 s of the story. The contact address exchange (KR-144) is not built.
- **KR-047.** Joining from another network (N-07 to N-12, N-23).
- **KR-048.** Local discovery (section 6). `TestDiscoveryAfterAddressChange` shows, in simulated time, that the new address is listed first within 10 s, inside the 2-minute limit. The same test checks that a new announcement is sent after the change. The check with a Mac and a PC is not done.
- **KR-143.** The control server requests (N-41), the one function (N-42), and the assumptions of section 10.
- **KR-144.** Introduction (N-24), removed device (N-25) and contact address (N-02). A message that is not signed as required gets no answer (criterion 3), also when it names a removed device (N-25).

Of this document, these parts have been tested in code, in `sync/peer`:

- the network key pair (N-01, KR-027);
- the joining code (N-07 to N-09) and its validity (N-10, KR-034);
- the tunnel address (N-03, N-04) and the reading and checking of a signed device record (N-13 to N-16, KR-031);
- the relay list of N-28 with the address rules of N-29 (KR-045);
- a session through a relay (KR-043), in `relay_session_integration_test.go` with the build tag `integration`: `TestRelaySessionMiB`, `TestRelaySeesNoText`, `TestRelayFaults`, `TestRelayChangesEverything`, `TestRelayStranger`, `TestRelayAddresses` and `TestRelayRefusals`. The relay is the test relay of `relay_integration_test.go`, and the test dialler refuses every address but loopback (N-51, `loopback_test.go`). `TestNewNetworkKey` in `identity_test.go` checks the new network key of a device;
- the packet size of the relay (B-09): `TestRelayPacketLimit`, with two raw clients of the library and the test relay, and no node;
- the relay gate and its limits (N-45 to N-49, KR-044), with the test files of `sync/peer`: `relayretry_test.go` checks the waits of N-46, both sides of the 10 s of `RetryNodeEnd`, vector 25, the sequence from 1 s to 5 min, the variation, the restart, and at most 20 attempts in a simulated hour (N-46); `relaylimit_test.go` checks N-47 with 5 MiB in every 10 s window, two users, late timers and cancellation; `relaygate_test.go` checks the gate with a fake dialer and simulated clocks, including one connection per region, the reset after 1 minute, at most 20 dials in a simulated hour (N-46), the traffic limit of N-47, the regions that leave out a waiting region, the release of a held connection that the node closes, and the states; `node_test.go`, `control_test.go` and `engine_test.go` check the node's states, the gate entries of the map, and the app name of N-45. `relaygate_integration_test.go` (build tag `integration`) runs a DERP client through the gate to a local TLS server that answers 429, and a full node through its gate. With STUN absent or not answered, it checks that the home region connects (`TestRelayGateStaysConnectedWithoutUDP`) and that it returns after an outage of its relay (`TestRelayGateHomeReturnsWithoutUDP`; N-34, N-46, N-48);
- the order of regions and the meeting region (N-29, N-30, N-32, vectors 22 to 24): `regionorder_test.go`, with `TestRegionRankVector`, `TestRelayOrderVector`, `TestReplacementOrderVector`, `TestTable8Example1`, `TestMeetingRegion` and `TestNetRegions`;
- the measurement and the probes (N-53): `regionprobe_test.go`, with `TestMeasureRegionsOrder`, `TestMeasureRegionsAtMostEightAtOnce`, `TestProbePinnedCertificateAccepted`, `TestProbeWrongPinRefused` and `TestProbeStatusOtherThan200Refused`;
- the checks and the home region (N-54, N-55): `regions_test.go`, with `TestRegionsOneFailureDoesNotSwitch`, `TestRegionsReturnsOnlyAfterEarlierRegionRetry`, `TestRegionsBackoffDoublesAndResets`, `TestRegionsNoneUsableIsNoRelay`, `TestRegionsHomeLostSwitchesAfterRegionTimeout`, `TestRegionsHangingHomeDroppedInTime` and `TestRegionsLaterRegionReturns`; and `TestDERPMapFirstRegionIsHome` in `control_test.go`;
- the order of the regions in a signed base (N-29): `TestBaseRegionsKeepOrder` in `decode_test.go`;
- the choice of regions in a running node, with four loopback relays (N-32, N-34, N-54, N-55): `regions_integration_test.go`, with the tag `integration`: `TestMeasuredRegionsAreStored`, `TestMeetInSecondRegion`, `TestReturnToFirstRegion`, `TestOneSideSeesFirstRegion` and `TestNoRelayKeepsLocalSession`;
- the change of the regions of a group (N-29): `groupregions_test.go`, with `TestSetRelayRegions` and `TestOnlyTheAdministeringDeviceChangesRegions`.

The tests of KR-143 also check these obligations, in part:

- N-03 (tunnel address): the vector `tunnel-address` and the IPv6 addresses of the nodes in `TestNodesConnect`.
- N-05 (ports): the packet filter per access in `TestControlFilterPerAccess`, and the port rules of `Dial` and `Listen` in `node_test.go`.
- N-25 (removed device): only the removal of a device from the node, the one recovery connection and `RecoveryWait`, in `node_test.go` and `TestRemovedDevice`. The rest of N-25 is not built. `sync/peer` has no introduction exchange, no signature check of an introduction, no `REMOVAL` message and no recovery attachment.
- N-41 (control server): the requests of Table 11 and the limits, in `control_test.go`, and the paths that the nodes ask for in `TestEnginesConnect`.
- N-42 (destinations): the policy function and the `SystemDial` hook. The traced test `TestOrdinaryNetworkDestinations` covers Linux amd64 only. Since KR-044, the relay connections of DERP pass the function through the gate, and the gate tests cover them. WireGuard and UDP are not covered (B-07).

The tests of KR-048 also check these obligations, in part:

- N-36 and N-37 (announcement): the TXT strings and the records of a packet in `TestAnnouncementTXTExample` and `TestMDNSAnnouncementRecords`; new values for each announcement in `TestNewDeviceAnnouncement`. `TestAnnouncementHoldsOnlySpecFields` checks the record types, record names and TXT keys of the captured packets. It searches every packet for sample person, group and device names, and for the host name if that has 4 characters or more. It also searches for both device identifiers and their first 8 bytes in raw, hex and base64 form. The sample names are not inputs of discovery. The test also checks that no announcement repeats an instance name, salt or tag.
- N-38 (tags and matching): `TestLocalDeviceTagVector`, `TestDiscoveryIgnoresOthers`, `TestDiscoveryFindsOlderKeyNumber` and `TestFalseAnnouncement`. The rules against replayed announcements are tested in the `TestFoundDevice` tests of `localdevices_test.go`.
- N-39 (states and typed address): `TestDiscoveryStates` for the states. With each injected send or open fault, it also opens a session through a typed address. It checks that a wrong device or a tunnel address is refused there. `TestDialFailure` for the error codes, a refused connection and a typed address with port 0.
- N-42 (two purposes): the multicast purpose in `TestSystemLocalNetworkPolicy` and `TestPolicyTable`; the local purpose in `TestPolicyTable`, `TestSetLocalReplacesAndSkips` and `TestAddTypedRefusesBadValues`.

The settings of Table 13 are checked against this document by `sync/peer/settings_spec_test.go`. The integration tests named in Table 15 run real nodes, except `TestRelayPacketLimit`, which uses two raw clients of the library against the test relay. Table 15 gives the result for each assumption. Every other obligation of this document is not built or not tested in code. The vectors are computed by the generator, and their checks are listed in `doc/vectors`.
