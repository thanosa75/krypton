package peer

// Inputs: the 32-byte recovery secret of a group, and the text that a person types
// from the paper recovery kit. Outputs: the kit text as a KitText (printable, for the
// paper kit only), and the recovery secret read back from typed text, as a copy.
// Errors: CodeInvalidArgument for a secret of the wrong length (the text holds the
// length only), and CodeWrongKit for any typed text that is malformed or fails its
// check value (the text holds no typed character). Calls: labelled, crypto/sha256,
// crypto/subtle, errors, fmt and slices. Nothing here writes to a log.
//
// The kit text is the format byte 0x01, the secret and a check value of 2 bytes:
// 35 bytes in base32 (RFC 4648 alphabet, no padding), 56 characters, written in
// groups of 4 separated by hyphens. The check value is the first 2 bytes of
// SHA-256 of labelled("kit-check", format || secret). It tells a typing error
// apart from a wrong secret only up to 1 in 65536.

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
)

const (
	// kitFormat is the format byte of the kit text.
	kitFormat = 1
	// kitCheckLength is the length of the check value in the kit text.
	kitCheckLength = 2
	// kitRawLength is the length of the kit before base32: format, secret and check value.
	kitRawLength = 1 + secretLength + kitCheckLength
	// kitTextLength is the number of base32 characters of the kit: 35 bytes make 56 characters.
	kitTextLength = 56
	// kitGroupLength is the number of characters in each group of the printed kit.
	kitGroupLength = 4
	// kitMaxTyped is the longest typed text that decodeKitText reads.
	kitMaxTyped = 1024
	// kitAlphabet is the base32 alphabet of RFC 4648.
	kitAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	// labelKitCheck labels the check value of the kit.
	labelKitCheck = "kit-check"
)

// errKitText is the cause of every CodeWrongKit error. Its text never holds the typed text.
var errKitText = errors.New("recovery kit text is not valid")

// KitText is the recovery kit as text, ready for printing on paper. It is the one
// secret that this package hands out in printable form, because it is meant for
// the paper kit (G-06, G-07). Format prints only a placeholder, so that it does not
// reach a log by accident. Erase clears it once it is printed or no longer needed.
type KitText struct {
	text []byte
}

// Bytes returns the kit text: the grouped base32 characters with hyphens. The slice
// is the kit's own memory and is cleared by Erase. A nil KitText gives nil.
func (k *KitText) Bytes() []byte {
	if k == nil {
		return nil
	}
	return k.text
}

// Erase overwrites the kit text with zeros and drops it. It is safe on a nil KitText.
func (k *KitText) Erase() {
	if k == nil {
		return
	}
	clear(k.text)
	k.text = nil
}

// Format prints a placeholder in place of the kit text, for every verb.
func (k KitText) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("peer.KitText(hidden)"))
}

// encodeKitText returns the kit text of a recovery secret. A secret of another length
// gives CodeInvalidArgument, and the text names the length only.
func encodeKitText(secret []byte) (*KitText, error) {
	if err := checkLength("recovery secret", secret, secretLength); err != nil {
		return nil, err
	}
	raw := make([]byte, kitRawLength)
	defer clear(raw)
	raw[0] = kitFormat
	copy(raw[1:1+secretLength], secret)
	check := kitCheck(raw[:1+secretLength])
	copy(raw[1+secretLength:], check[:kitCheckLength])

	chars := kitBase32(raw)
	defer clear(chars)
	return &KitText{text: kitGroups(chars)}, nil
}

// decodeKitText reads a typed kit and returns the recovery secret as a copy. Spaces,
// tabs, line breaks and hyphens are skipped, and lower-case letters are accepted. Any
// other problem gives CodeWrongKit with a fixed text: a wrong character, a length
// other than 56 characters, a format byte other than 1, or a check value that does
// not match. The typed slice is not changed.
func decodeKitText(typed []byte) ([]byte, error) {
	if len(typed) > kitMaxTyped {
		return nil, wrongKit()
	}
	chars := make([]byte, 0, kitTextLength)
	defer func() { clear(chars) }() // a plain defer would clear the empty slice of this moment
	for _, c := range typed {
		switch c {
		case ' ', '\t', '\r', '\n', '-':
			continue
		}
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		if _, ok := kitValue(c); !ok {
			return nil, wrongKit()
		}
		if len(chars) == kitTextLength {
			return nil, wrongKit()
		}
		chars = append(chars, c)
	}
	if len(chars) != kitTextLength {
		return nil, wrongKit()
	}

	raw := kitUnbase32(chars)
	defer clear(raw)
	if raw[0] != kitFormat {
		return nil, wrongKit()
	}
	check := kitCheck(raw[:1+secretLength])
	if subtle.ConstantTimeCompare(check[:kitCheckLength], raw[1+secretLength:]) != 1 {
		return nil, wrongKit()
	}
	return slices.Clone(raw[1 : 1+secretLength]), nil
}

// wrongKit returns the CodeWrongKit error. Its text is fixed.
func wrongKit() error {
	return &Error{Code: CodeWrongKit, Err: errKitText}
}

// kitCheck returns the check value of the kit, the SHA-256 digest of the labelled
// format and secret. The labelled copy holds the secret, so it is cleared.
func kitCheck(data []byte) [sha256.Size]byte {
	msg := labelled(labelKitCheck, data)
	defer clear(msg)
	return sha256.Sum256(msg)
}

// kitValue returns the value of an upper-case base32 character. The flag is false for any other byte.
func kitValue(c byte) (uint32, bool) {
	switch {
	case 'A' <= c && c <= 'Z':
		return uint32(c - 'A'), true
	case '2' <= c && c <= '7':
		return uint32(c-'2') + 26, true
	}
	return 0, false
}

// kitBase32 encodes raw, 35 bytes, as 56 base32 characters. The bits of the input
// are read in order, and no padding is added, because 35 bytes are exactly 56 characters.
func kitBase32(raw []byte) []byte {
	out := make([]byte, 0, kitTextLength)
	var buf uint32
	bits := 0
	for _, b := range raw {
		buf = buf<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, kitAlphabet[(buf>>bits)&31])
		}
		buf &= 1<<bits - 1
	}
	return out
}

// kitUnbase32 decodes 56 upper-case base32 characters into 35 bytes. The caller
// checks that every character is in the alphabet.
func kitUnbase32(chars []byte) []byte {
	out := make([]byte, 0, kitRawLength)
	var buf uint32
	bits := 0
	for _, c := range chars {
		v, _ := kitValue(c)
		buf = buf<<5 | v
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte((buf>>bits)&0xff))
		}
		buf &= 1<<bits - 1
	}
	return out
}

// kitGroups writes the characters in groups of 4, separated by hyphens.
func kitGroups(chars []byte) []byte {
	out := make([]byte, 0, kitTextLength+kitTextLength/kitGroupLength-1)
	for i, c := range chars {
		if i > 0 && i%kitGroupLength == 0 {
			out = append(out, '-')
		}
		out = append(out, c)
	}
	return out
}
