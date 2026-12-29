# Recheck of the `peer` test vectors

This program recalculates the test vectors of the `peer` specifications from the text of the specifications, and reports each difference from the committed vector files. It was written independently of the generator in `doc/vectors`: it reads only the specifications and the JSON files, and no Go file of this module imports or copies that generator.

## Status

- `PEER_SPEC.md` and `peer.json`: 19 vectors, recalculated.
- `PEER_NETWORK_SPEC.md` and `network.json`: 25 vectors, recalculated.
- `PEER_GROUPS_SPEC.md` and `groups.json`: 46 vectors recalculated and 62 invalid examples judged.

The committed output is in `result.txt`. Its last line is `differences: 0`.

## How to run

```sh
cd doc/recheck && go run .
```

The program reads `../PEER_SPEC.md`, `../PEER_NETWORK_SPEC.md`, `../PEER_GROUPS_SPEC.md` and `../vectors/*.json`. It prints one line per vector (`file name ok`, or `file name DIFFERENT expected <hex> calculated <hex>`; values longer than 32 bytes are shortened to their first 32 bytes, with length and SHA-256), the version check and the counts of each file, and the last line `differences: N`. It exits with 1 on any difference or error. Errors go to standard error through `log/slog`.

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

## Notes on version 2

The first run on the groups file showed three differences. One was an error of this program: it tried to build a chain for the example `link-unknown-format`, which holds one link alone. The other points are below. Where the text did not state a value, the program first used the assumption named here.

1. `frame-over-limit` and `frame-header-length` contradicted P-19 and P-24 when the payload length is read from the header. The generator used the number of bytes received.
2. The text did not name the refusal for a text or list over its maximum. Assumed `LIMIT_EXCEEDED`.
3. Section 14 did not give the order of the checks of a base.
4. It gave no order for the checks of a key message, and no refusal for a key message under the group signing key that names another device than the admin device. Assumed `MALFORMED_OBJECT`.
5. G-55 gave no order for the invitation reasons, and did not say whether 600,000 ms is inside the 10 minutes. Assumed used, cancelled, expired, attempts, and expired at 600,000 ms.
6. Section 3.1 gives the last key number of a create link as 0, and names no refusal for another value. Both programs accept a value up to the ceiling.

Answers to these notes, and to any note added later, go in `RESOLVED.md`.
