# Answers to the notes on the groups specification

The notes are in [README.md](README.md), section "Notes on version 2". Findings are numbered as in [PEER_REVIEW.md](../PEER_REVIEW.md). `differences: 0` holds for specification version 2 after these answers (`result.txt`, run on 2026-12-29: `groups.json` version 2 with 46 valid and 63 invalid vectors).

| Note | Finding | Severity | Rule | What the text or generator says now |
|---|---|---|---|---|
| 1 | R-26 | medium | P-19, P-24 | P-24 states that the payload length is the value of the header (last paragraph). Resolved in `PEER_SPEC.md`. The generator checks it that way, and the two frame examples were rebuilt. |
| 2 | R-27 | low | section 14 | `LIMIT_EXCEEDED` covers a text or a list over its maximum (refusal table). |
| 3 | R-28 | low | section 14 | The order of the base checks is given below the refusal table: size, parsing, group identifier, link digest, signature, admin device, removed device, ceiling of the key numbers, lowest key number. |
| 4 | R-29 | low | section 14 | The order of the key message checks is given below the refusal table. A key message under the group signing key that names another device than the administering device gives `UNKNOWN_SIGNER`, as the generator had it. This program was changed. |
| 5 | R-30 | low | G-55, section 14 | The invitation order is used, cancelled, failed proofs, time (below the refusal table). At 600,000 ms the invitation has expired (G-55). This program was changed. |
| 6 | R-31 | low | section 3.1, section 14 | Section 3.1 says that a create link has last key number zero. Any other value gives `MALFORMED_OBJECT`, when the link is decoded. Example `link-create-with-key-number`. |

Open notes: none.
