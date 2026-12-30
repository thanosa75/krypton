# Recheck of the `peer` test vectors

This program recalculates the test vectors of the `peer` specifications from the text of the specifications, and reports each difference from the committed vector files and the expected refusal of each invalid example.

## Independence

The program was written from the text of the specifications and the JSON files. No Go file of this module imports or copies the generator in `doc/vectors`. Two limits apply, as in [PEER_REVIEW.md](../PEER_REVIEW.md), section 2:

- The author of this program had seen the first 80 lines of a test file of the generator before writing it.
- After the first run, the author read parts of the generator to resolve differences and notes. The changes of R-26, R-29 and R-30 were made after that.

Both programs use the same standard library, so this program is not a fully independent implementation.

## Status

- `PEER_SPEC.md` and `peer.json`: version 2, 19 vectors recalculated.
- `PEER_NETWORK_SPEC.md` and `network.json`: version 4, 25 vectors recalculated.
- `PEER_GROUPS_SPEC.md` and `groups.json`: version 3, 46 vectors recalculated and 63 invalid examples judged.

The committed output is in `result.txt`. Its last line is `differences: 0`.

## How to run

```sh
cd doc/recheck && go run .
```

The program reads `../PEER_SPEC.md`, `../PEER_NETWORK_SPEC.md`, `../PEER_GROUPS_SPEC.md` and `../vectors/*.json`. It prints one line per vector (`file name ok`, or `file name DIFFERENT expected <hex> calculated <hex>`; values longer than 32 bytes are shortened to their first 32 bytes, with length and SHA-256), one line per invalid example with the refusal it calculates, the version check and the counts of each file, and the last line `differences: N`. It exits with 1 on any difference or error. Errors go to standard error through `log/slog`.

Tests: `cd doc/recheck && go test -race -cover ./...`.

## What it does not show

- Both this program and the generator use Go's standard crypto library (`crypto/mldsa`, `crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`, `crypto/sha3`, `crypto/aes`, `crypto/hpke`). An error in the library would appear in both and would not be found. The HPKE key schedule of the valid vectors is written out from the steps of P-54, and each result is opened again with `crypto/hpke`. The invalid examples open sealed keys with `crypto/hpke` only.
- The program checks the arithmetic and the bytes against the text. It does not check the text against the final IETF drafts (assumption A-04 of `PEER_SPEC.md`).
- The names of the expected vectors are fixed in the code, from the tables of the specifications. A vector that is renamed, removed or duplicated is reported as a difference.

## Notes on version 1

No notes. The 19 vectors of `peer.json` and the 25 vectors of `network.json` were calculated from the specification text and matched their committed values on the first run. No value was missing from the text, and no value differed.

Corrections of my own (none of them changed a value that the vectors expected):

- The base58 test first assumed that every 21-byte code fits in 28 characters. `PEER_NETWORK_SPEC.md` N-08 limits that to version bytes 1 to 15, so the test now checks that a larger number is refused. The program code was not changed.
- The test that forbids a sleep call matched its own failure message. The message was reworded.

## Notes on network specification versions 3 and 4

Version 3 of `PEER_NETWORK_SPEC.md` (KR-143) and version 4 (KR-046) changed no vector. The program accepts versions 1 to 4 for this specification, and versions 1 to 3 for `PEER_GROUPS_SPEC.md`, whose version 3 (KR-046) changed the rule for relay regions: they keep the order of the group and must not repeat. This program does not check that rule. The 25 vectors of `network.json` were recalculated from the text and matched on this run.

## Notes on version 2

The notes are numbered as in the first run. Each one names the specification, the rule, the vector or example, what is missing or different, and what this program assumed. Where the text does not state a value, the assumption is the one given here. Tasks t2 and t3 answer these notes in [RESOLVED.md](RESOLVED.md).

Note 1. Specification `PEER_GROUPS_SPEC.md`, rules P-19 and P-24 of `PEER_SPEC.md`. Examples `frame-over-limit` and `frame-header-length` in `groups.json`. The text does not say whether the payload length is read from the header or counted from the bytes received, and the first run gave two readings that differ for these examples. P-24 says that the payload length is the value of the header. Assumed: the header value counts. The answer is in RESOLVED.md (R-26).

Note 2. Specification `PEER_GROUPS_SPEC.md`, section 14. Any text or list over its maximum. The text names no refusal. Assumed: `LIMIT_EXCEEDED`.

Note 3. Specification `PEER_GROUPS_SPEC.md`, section 14. The order of the checks of a base is not given. Assumed: the order in the refusal table.

Note 4. Specification `PEER_GROUPS_SPEC.md`, section 14. The order of the checks of a key message is not given, and no refusal is named for a key message under the group signing key that names another device than the administering device. Assumed: `MALFORMED_OBJECT` for the second case, and the other signer is `UNKNOWN_SIGNER`. The program was changed to follow this.

Note 5. Specification `PEER_GROUPS_SPEC.md`, rule G-55 and section 14. The order of the checks of an invitation is not given, and it is not stated whether 600,000 ms is inside the ten minutes. Examples `invitation-after-ten-minutes`, `invitation-used-twice` and `invitation-cancelled`. Assumed: the order used, cancelled, failed proofs, time; at 600,000 ms the invitation has expired. The program was changed to follow this.

Note 6. Specification `PEER_GROUPS_SPEC.md`, section 3.1 and rule G-01. Example `link-create` and a create link whose last key number is not 0. Section 3.1 gives the last key number of a create link as 0, and G-01 says that an unused field is all zero. The text names no refusal for another value.
- The first run of this program accepted any value up to the ceiling of G-21. That was an error of this program, found in review.
- The generator refuses such a link as `MALFORMED_OBJECT`, and this program now does the same.
- Assumed: `MALFORMED_OBJECT`. Section 3.1 now names `MALFORMED_OBJECT` for this case (RESOLVED.md, R-31), and the example `link-create-with-key-number` in `groups.json` tests it.

Answers to these notes, and to any note added later, go in [RESOLVED.md](RESOLVED.md).
