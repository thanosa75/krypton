// groups_check.go holds the checks of PEER_GROUPS_SPEC.md section 14: the refusal
// names, the bounded decoder that reads every object, and the frame check of
// PEER_SPEC P-24. It takes bytes and returns a refusal or a value. It does not
// read files, keep state between calls or write output.
//
// Inputs: the bytes of one object or one frame, and the frame types the stage
// allows. Outputs: a decoded value, or a refusalError whose rule is one of the
// 41 names of the table. Calls: the encoding constants of groups.go only.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// refusal is the name of a refusal rule. The value is the name used in the
// table of PEER_GROUPS_SPEC.md section 14, and in the invalid examples.
type refusal string

// The 41 refusal names, in the order of the table.
const (
	refusalUnknownFormat       refusal = "UNKNOWN_FORMAT"
	refusalMalformedObject     refusal = "MALFORMED_OBJECT"
	refusalLimitExceeded       refusal = "LIMIT_EXCEEDED"
	refusalWrongGroup          refusal = "WRONG_GROUP"
	refusalBadSignature        refusal = "BAD_SIGNATURE"
	refusalBrokenChain         refusal = "BROKEN_CHAIN"
	refusalRecoveryKeyChanged  refusal = "RECOVERY_KEY_CHANGED"
	refusalRecoveryKeyReused   refusal = "RECOVERY_KEY_REUSED"
	refusalReplacedRecoveryKey refusal = "REPLACED_RECOVERY_KEY"
	refusalLostFork            refusal = "LOST_FORK"
	refusalStaleLink           refusal = "STALE_LINK"
	refusalOlderVersion        refusal = "OLDER_VERSION"
	refusalSameVersionLost     refusal = "SAME_VERSION_LOST"
	refusalKeyNumberTooLow     refusal = "KEY_NUMBER_TOO_LOW"
	refusalAdminMissing        refusal = "ADMIN_MISSING"
	refusalRemovedDevice       refusal = "REMOVED_DEVICE"
	refusalUnknownSigner       refusal = "UNKNOWN_SIGNER"
	refusalAdditionByRemoved   refusal = "ADDITION_BY_REMOVED_DEVICE"
	refusalOtherPerson         refusal = "OTHER_PERSON"
	refusalAdditionConflict    refusal = "ADDITION_CONFLICT"
	refusalOldCounter          refusal = "OLD_COUNTER"
	refusalWrongRecipient      refusal = "WRONG_RECIPIENT"
	refusalNoAccess            refusal = "NO_ACCESS"
	refusalWrongKeyNumber      refusal = "WRONG_KEY_NUMBER"
	refusalKeyNotOpened        refusal = "KEY_NOT_OPENED"
	refusalKeyCheckFailed      refusal = "KEY_CHECK_FAILED"
	refusalKeysMissing         refusal = "KEYS_MISSING"
	refusalListDiffers         refusal = "LIST_DIFFERS"
	refusalRecordAfterCutoff   refusal = "RECORD_AFTER_CUTOFF"
	refusalNotAdmin            refusal = "NOT_ADMIN"
	refusalWrongCode           refusal = "WRONG_CODE"
	refusalCommitmentMismatch  refusal = "COMMITMENT_MISMATCH"
	refusalIdentityMismatch    refusal = "IDENTITY_MISMATCH"
	refusalNumbersDiffer       refusal = "NUMBERS_DIFFER"
	refusalInvitationUsed      refusal = "INVITATION_USED"
	refusalInvitationExpired   refusal = "INVITATION_EXPIRED"
	refusalTooManyAttempts     refusal = "TOO_MANY_ATTEMPTS"
	refusalInvitationCancelled refusal = "INVITATION_CANCELLED"
	refusalMessageTooLong      refusal = "MESSAGE_TOO_LONG"
	refusalMessageOutOfOrder   refusal = "MESSAGE_OUT_OF_ORDER"
	refusalMalformedMessage    refusal = "MALFORMED_MESSAGE"
)

// refusals lists every refusal name in the order of the table of section 14.
var refusals = []refusal{
	refusalUnknownFormat, refusalMalformedObject, refusalLimitExceeded,
	refusalWrongGroup, refusalBadSignature, refusalBrokenChain,
	refusalRecoveryKeyChanged, refusalRecoveryKeyReused, refusalReplacedRecoveryKey,
	refusalLostFork, refusalStaleLink, refusalOlderVersion, refusalSameVersionLost,
	refusalKeyNumberTooLow, refusalAdminMissing, refusalRemovedDevice,
	refusalUnknownSigner, refusalAdditionByRemoved, refusalOtherPerson,
	refusalAdditionConflict, refusalOldCounter, refusalWrongRecipient, refusalNoAccess,
	refusalWrongKeyNumber, refusalKeyNotOpened, refusalKeyCheckFailed, refusalKeysMissing,
	refusalListDiffers, refusalRecordAfterCutoff, refusalNotAdmin, refusalWrongCode,
	refusalCommitmentMismatch, refusalIdentityMismatch, refusalNumbersDiffer,
	refusalInvitationUsed, refusalInvitationExpired, refusalTooManyAttempts,
	refusalInvitationCancelled, refusalMessageTooLong, refusalMessageOutOfOrder,
	refusalMalformedMessage,
}

// refusalError reports a refused object or frame. The detail names the field
// that failed. It never holds key bytes, secrets or the join number.
type refusalError struct {
	rule   refusal
	detail string
}

func (e *refusalError) Error() string {
	return fmt.Sprintf("%s: %s", e.rule, e.detail)
}

// refuse returns a refusalError for the rule with a fixed detail text.
func refuse(rule refusal, detail string) error {
	return &refusalError{rule: rule, detail: detail}
}

// refusalOf returns the rule of a refusal in err, if there is one.
func refusalOf(err error) (refusal, bool) {
	var re *refusalError
	if errors.As(err, &re) {
		return re.rule, true
	}
	return "", false
}

// decoder reads a byte slice from the front. Every read checks the bounds, so a
// short or long input gives a refusal and never a panic.
type decoder struct {
	b   []byte
	off int
}

func newDecoder(b []byte) *decoder {
	return &decoder{b: b}
}

// take returns the next n bytes. It refuses with MALFORMED_OBJECT when fewer remain.
func (d *decoder) take(n int) ([]byte, error) {
	if n < 0 || n > len(d.b)-d.off {
		return nil, refuse(refusalMalformedObject, "field is shorter than its length")
	}
	out := d.b[d.off : d.off+n]
	d.off += n
	return out, nil
}

func (d *decoder) u8() (uint8, error) {
	b, err := d.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (d *decoder) u16() (uint16, error) {
	b, err := d.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (d *decoder) u32() (uint32, error) {
	b, err := d.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (d *decoder) u64() (uint64, error) {
	b, err := d.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

// text reads a 2-byte length and UTF-8 text of at most max bytes. A longer
// text is LIMIT_EXCEEDED, and invalid UTF-8 is MALFORMED_OBJECT.
func (d *decoder) text(max int) (string, error) {
	n, err := d.u16()
	if err != nil {
		return "", err
	}
	if int(n) > max {
		return "", refuse(refusalLimitExceeded, "text is over its limit")
	}
	b, err := d.take(int(n))
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", refuse(refusalMalformedObject, "text is not UTF-8")
	}
	return string(b), nil
}

// count reads a 2-byte element count of at most max. A larger count is LIMIT_EXCEEDED.
func (d *decoder) count(max int) (int, error) {
	n, err := d.u16()
	if err != nil {
		return 0, err
	}
	if int(n) > max {
		return 0, refuse(refusalLimitExceeded, "count is over its limit")
	}
	return int(n), nil
}

// end refuses with MALFORMED_OBJECT when bytes remain after the last field.
func (d *decoder) end() error {
	if d.off != len(d.b) {
		return refuse(refusalMalformedObject, "trailing bytes")
	}
	return nil
}

// splitSigned separates an object into its body and its signature. The input must
// be longer than the signature. Every signed object ends with the signature.
func splitSigned(signed []byte) (body, signature []byte, err error) {
	if len(signed) <= signatureLength {
		return nil, nil, refuse(refusalMalformedObject, "signed object is shorter than its signature")
	}
	cut := len(signed) - signatureLength
	return signed[:cut], signed[cut:], nil
}

// frameRule describes the length rule of one frame type: the exact length when
// exact is non-negative, otherwise the minimum and maximum payload lengths.
type frameRule struct {
	exact    int
	min, max int
}

// frameRules gives the payload rule of each frame type of section 13 and PEER_SPEC.
var frameRules = map[frameType]frameRule{
	frameRemovalNotice:  {exact: -1, min: removalNoticeSignedLength + 1 + linkSignedLength, max: maxRemovalPayload},
	frameListState:      {exact: listStateLength},
	frameListPart:       {exact: -1, min: listPartHeaderLength + 1, max: maxListPartFrame},
	frameListDone:       {exact: 0},
	frameConfirm:        {exact: confirmationSignedLength},
	frameHandoverOffer:  {exact: handoverOfferLength},
	frameHandoverAccept: {exact: handoverAcceptSignedLen},
	frameJoinProof:      {exact: macLength},
	frameJoinCommit:     {exact: identifierLength},
	frameJoinOpen:       {exact: -1, min: openingFixedLength, max: openingMaxLength},
	frameJoinDecision:   {exact: 1},
	frameJoinReady:      {exact: 0},
	frameJoinPackage:    {exact: sealedKeysThreeLength},
	frameJoinDone:       {exact: confirmationSignedLength},
}

// checkGroupFrame applies the order of checks of PEER_SPEC P-24 to one frame:
// version, known type, length limit, type allowed in this stage, exact or
// minimum length, and then the header length. It returns the type and payload.
// allowed holds the frame types of the current stage or session.
func checkGroupFrame(data []byte, allowed map[frameType]bool) (frameType, []byte, error) {
	if len(data) < headerLength {
		return 0, nil, refuse(refusalMalformedMessage, "frame is shorter than its header")
	}
	if data[0] != protocolVersion {
		return 0, nil, refuse(refusalUnknownFormat, "frame version is not known")
	}
	t := frameType(data[1])
	rule, known := frameRules[t]
	if !known {
		return 0, nil, refuse(refusalMalformedMessage, "frame type is not known")
	}
	payload := data[headerLength:]
	limit := rule.max
	if rule.exact >= 0 {
		limit = rule.exact
	}
	if len(payload) > limit {
		return 0, nil, refuse(refusalMessageTooLong, "frame is over its limit")
	}
	if !allowed[t] {
		return 0, nil, refuse(refusalMessageOutOfOrder, "frame is not allowed in this stage")
	}
	if rule.exact >= 0 && len(payload) != rule.exact {
		return 0, nil, refuse(refusalMalformedMessage, "frame has the wrong length")
	}
	if rule.exact < 0 && len(payload) < rule.min {
		return 0, nil, refuse(refusalMalformedMessage, "frame is shorter than its minimum")
	}
	if int(binary.BigEndian.Uint32(data[2:6])) != len(payload) {
		return 0, nil, refuse(refusalMalformedMessage, "header length does not match the payload")
	}
	return t, payload, nil
}
