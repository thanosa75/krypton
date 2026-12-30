package peer

// Inputs: a session part of 32 bytes, a device identifier, the TCP port of the
// exchange listener, a random source, and the fields that a received DNS-SD record
// gives (instance name, port, TXT strings). Outputs: an announcement with its TXT
// strings, the device tag of Table 9, and a parsed announcement or a refusal; errors
// with codes of error.go, which hold no value of the caller. Calls: crypto/hkdf
// through deriveSecret of derive.go, encoding/hex, io, fmt, slices and strings. The
// values never go to a log: the Format method prints the instance name only, and
// nothing in this file writes to a log.

import (
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Names and values of a local announcement (N-36, N-37, Table 9).
const (
	// localServiceType is the DNS-SD service type, in the domain localDomain.
	localServiceType = "_krypton-peer._tcp"
	localDomain      = "local."
	// labelLocalDeviceTag is the label of the device tag (Table 9).
	labelLocalDeviceTag = "local-device-tag"
	localTagLength      = 16
	localSaltLength     = 16
	// announcementVersion is the value of TXT v.
	announcementVersion = "1"
	// kindDevice is the value of TXT k for a device; kindInvitation for an invitation.
	kindDevice     = "d"
	kindInvitation = "j"
)

// instanceRandomLength is the number of random bytes after "k-" in an instance name (16 hex digits).
const instanceRandomLength = 8

// announcement is the content of one local announcement (N-36, Table 9).
type announcement struct {
	instance string // "k-" and 16 lowercase hex digits; the host name uses the same digits
	port     uint16
	kind     string // kindDevice or kindInvitation
	salt     [localSaltLength]byte
	tag      [localTagLength]byte
}

// Format prints the instance name only, so that the salt and the tag never reach a log.
func (a announcement) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, a.instance)
}

// localDeviceTag returns the first 16 bytes of derive(session part, local-device-tag, salt || device identifier),
// with the salt first (Table 9). The 32-byte output is overwritten before the function returns.
func localDeviceTag(sessionPart []byte, salt [localSaltLength]byte, id DeviceID) ([localTagLength]byte, error) {
	var tag [localTagLength]byte
	context := slices.Concat(salt[:], id[:])
	out, err := deriveSecret(sessionPart, labelLocalDeviceTag, context)
	clear(context)
	if err != nil {
		return tag, err
	}
	copy(tag[:], out)
	clear(out)
	return tag, nil
}

// newDeviceAnnouncement makes the announcement of a device with a new instance name, a new salt
// and the tag of the session part (N-37). The instance name takes 8 random bytes and the salt 16,
// both read with io.ReadFull from random. A port of 0 gives CodeInvalidArgument, and a failing
// random source gives CodeKeyGeneration.
func newDeviceAnnouncement(sessionPart []byte, id DeviceID, port uint16, random io.Reader) (announcement, error) {
	if port == 0 {
		return announcement{}, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("announced port is 0")}
	}
	var random8 [instanceRandomLength]byte
	if _, err := io.ReadFull(random, random8[:]); err != nil {
		return announcement{}, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("instance name: %w", err)}
	}
	var a announcement
	a.instance = "k-" + hex.EncodeToString(random8[:])
	a.port = port
	a.kind = kindDevice
	if _, err := io.ReadFull(random, a.salt[:]); err != nil {
		return announcement{}, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("salt: %w", err)}
	}
	tag, err := localDeviceTag(sessionPart, a.salt, id)
	if err != nil {
		return announcement{}, err
	}
	a.tag = tag
	return a, nil
}

// txt returns the TXT strings of the announcement, in this order: v, k, s and t (Table 9).
// A device sends no other key (N-37).
func (a announcement) txt() []string {
	return []string{
		"v=" + announcementVersion,
		"k=" + a.kind,
		"s=" + hex.EncodeToString(a.salt[:]),
		"t=" + hex.EncodeToString(a.tag[:]),
	}
}

// parseAnnouncement reads a received announcement (N-37). The instance name is lowercased and must be
// "k-" and 16 hex digits. The port must not be 0. TXT v must be "1", k must be "d" or "j", and s and t must
// be 32 lowercase hex digits. Keys are compared without regard to case, and the first occurrence of a key
// counts. Unknown keys and strings without "=" are ignored. Anything else gives false. It never panics.
func parseAnnouncement(instance string, port uint16, txt []string) (announcement, bool) {
	var a announcement
	name := strings.ToLower(instance)
	rest, found := strings.CutPrefix(name, "k-")
	if !found || !isLowerHex(rest, 2*instanceRandomLength) {
		return announcement{}, false
	}
	if port == 0 {
		return announcement{}, false
	}
	seen := map[string]bool{}
	values := map[string]string{}
	for _, field := range txt {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(key)
		if seen[key] {
			continue
		}
		seen[key] = true
		values[key] = value
	}
	if values["v"] != announcementVersion {
		return announcement{}, false
	}
	kind := values["k"]
	if kind != kindDevice && kind != kindInvitation {
		return announcement{}, false
	}
	salt, ok := decodeLowerHex(values["s"], localSaltLength)
	if !ok {
		return announcement{}, false
	}
	tag, ok := decodeLowerHex(values["t"], localTagLength)
	if !ok {
		return announcement{}, false
	}
	a.instance = name
	a.port = port
	a.kind = kind
	copy(a.salt[:], salt)
	copy(a.tag[:], tag)
	return a, true
}

// isLowerHex reports whether s has exactly n characters, all of them lowercase hex digits.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// decodeLowerHex decodes s, which must be 2*n lowercase hex digits, into n bytes.
func decodeLowerHex(s string, n int) ([]byte, bool) {
	if !isLowerHex(s, 2*n) {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}
