package peer

// Inputs: a group key or a session part of 32 bytes, the recovery secret of 32
// bytes, and the labels of this file. Outputs: the session part, the entry part,
// the key check, the proof key of a session and the public halves of the recovery
// keys (G-06), as copies;
// errors with codes of error.go, which never hold a secret. Calls: crypto/hkdf,
// crypto/sha256, slices and publicHalf of identity.go. Nothing here writes to a log.

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"slices"
)

// The info of every derivation starts with labelPrefix, which joincode.go defines once for the package (P-42).

// Labels of the derivations of this file (PEER_SPEC.md P-42, PEER_GROUPS_SPEC.md section 4).
const (
	labelGroupSessionPart      = "group-session-part"
	labelGroupEntryPart        = "group-entry-part"
	labelKeyCheck              = "key-check"
	labelProofKey              = "proof-key"
	labelRecoverySigningSeed   = "recovery-signing-seed"
	labelRecoveryReceivingSeed = "recovery-receiving-seed"
)

// secretLength is the length of a secret that this file derives from: a group key,
// a session part or the recovery secret. identity.go has seedLength with the same value,
// which is for the seeds of the device keys.
const secretLength = 32

// labelled returns the info of a derivation or a signature: the prefix, the label,
// a zero byte and the context (PEER_SPEC.md section 4.1). It returns a new slice.
func labelled(label string, context []byte) []byte {
	return slices.Concat([]byte(labelPrefix), []byte(label), []byte{0}, context)
}

// deriveSecret is HKDF-SHA-256 with an empty salt (P-42) for the 32-byte group secrets. The info is
// labelled(label, context) and the output has 32 bytes. It is named apart from joincode.go's derive,
// which takes the 16-byte join secret. A secret of another length gives CodeInvalidArgument, and
// its text holds the length only.
func deriveSecret(secret []byte, label string, context []byte) ([]byte, error) {
	if len(secret) != secretLength {
		return nil, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("secret has %d bytes, want %d", len(secret), secretLength)}
	}
	info := labelled(label, context)
	out, err := hkdf.Key(sha256.New, secret, nil, string(info), secretLength)
	clear(info)
	if err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("derive %s: %w", label, err)}
	}
	return out, nil
}

// sessionPart derives the session part of a group key. It is readable while the group is locked.
func sessionPart(groupKey []byte) ([]byte, error) {
	return deriveSecret(groupKey, labelGroupSessionPart, nil)
}

// entryPart derives the entry part of a group key. It is never stored.
func entryPart(groupKey []byte) ([]byte, error) {
	return deriveSecret(groupKey, labelGroupEntryPart, nil)
}

// keyCheck derives the key check of a session part. A base holds it, so that a device
// can tell whether its session part belongs to the group.
func keyCheck(sessionPart []byte) ([]byte, error) {
	return deriveSecret(sessionPart, labelKeyCheck, nil)
}

// proofKey derives the key of the group key proof of one session from the session part
// (Table 5). It is computed for each session and kept in memory. The caller overwrites it.
func proofKey(sessionPart []byte) ([]byte, error) {
	return deriveSecret(sessionPart, labelProofKey, nil)
}

// recoveryPublicKeys returns the public signing key (ML-DSA-65) and the public
// receiving key (HPKE) of the recovery secret (G-06). Both seeds are overwritten on
// every path. The caller overwrites the recovery secret.
func recoveryPublicKeys(secret []byte) (signing, receiving []byte, err error) {
	signingSeed, err := deriveSecret(secret, labelRecoverySigningSeed, nil)
	if err != nil {
		return nil, nil, err
	}
	defer clear(signingSeed)
	receivingSeed, err := deriveSecret(secret, labelRecoveryReceivingSeed, nil)
	if err != nil {
		return nil, nil, err
	}
	defer clear(receivingSeed)

	signing, err = publicHalf(KeyRecordSigning, signingSeed)
	if err != nil {
		return nil, nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("recovery signing key: %w", err)}
	}
	receiving, err = publicHalf(KeyReceiving1, receivingSeed)
	if err != nil {
		return nil, nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("recovery receiving key: %w", err)}
	}
	return signing, receiving, nil
}
