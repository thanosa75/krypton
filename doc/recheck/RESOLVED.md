# Answers to the notes on the groups specification

The notes are in [README.md](README.md), section "Notes on version 2". Findings are numbered as in [PEER_REVIEW.md](../PEER_REVIEW.md). `differences: 0` holds for specification version 2 after these answers.

| Note | Finding | Severity | Rule | What the text or generator says now |
|---|---|---|---|---|
| 1 | R-26 | medium | P-19, P-24 | P-24 states that the payload length is the value of the header. The generator checks it that way, and the two frame examples were rebuilt. |
| 2 | R-27 | low | section 14 | `LIMIT_EXCEEDED` covers a text or a list over its maximum. |
| 3 | R-28 | low | section 14 | The order of the base checks is written under the refusal table. |
| 4 | R-29 | low | section 14 | The order of the key message checks is written there. The other signer is `UNKNOWN_SIGNER`, as the generator had it. This program was changed. |
| 5 | R-30 | low | G-55, section 14 | The order is used, cancelled, failed proofs, time. At 600,000 ms the invitation has expired. This program was changed. |
| 6 | R-31 | low | section 3.1 | Open. The text does not name a refusal for a create link with a last key number above 0 and within the ceiling. |
