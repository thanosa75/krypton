package peer

// Inputs: a signed object of the member list as received, with its kind (G-48 and
// the device record), and the public key of its signer for verify. Outputs: the
// fields of the object as copies that point into the object, its digest (G-04), and
// refusals as *Error with a code of section 14 of PEER_GROUPS_SPEC.md. Every length
// and count is checked before anything is allocated, so a hostile object costs no
// memory beyond its own bytes. Calls: derive and labelled (joincode.go, derive.go),
// verifySignature, parseCreateLink, objectDigest and the constants of object.go;
// crypto/sha256, bytes, encoding/binary, fmt, net/netip, slices, strings and
// unicode/utf8. Nothing here writes to a log, and nothing here holds a secret.
// A signedObject is not safe for concurrent use.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
)

// recordVersion is the version byte of a device record (N-13).
const recordVersion = 1

// tunnelPrefix is fd7a:115c:a1e0::/48, the prefix of every tunnel address (N-03).
var tunnelPrefix = []byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0}

// Lengths of a tunnel address and of its derived part (N-03).
const (
	tunnelAddressLength = 16
	tunnelSuffixLength  = 10
)

// ObjectKind is the kind of a signed object (G-48). A device record is not a kind of
// G-48; it has the local number 128 here.
type ObjectKind uint8

// The kinds of the signed objects of the member list.
const (
	ObjectLink          ObjectKind = 1
	ObjectBase          ObjectKind = 2
	ObjectAddition      ObjectKind = 3
	ObjectUpdate        ObjectKind = 4
	ObjectConfirmation  ObjectKind = 5
	ObjectRemovalNotice ObjectKind = 6
	ObjectDeviceRecord  ObjectKind = 128
)

// String returns the name of the kind, or "invalid" for a kind that is not known.
func (k ObjectKind) String() string {
	switch k {
	case ObjectLink:
		return "link"
	case ObjectBase:
		return "base"
	case ObjectAddition:
		return "addition"
	case ObjectUpdate:
		return "update"
	case ObjectConfirmation:
		return "confirmation"
	case ObjectRemovalNotice:
		return "removal notice"
	case ObjectDeviceRecord:
		return "device record"
	default:
		return "invalid"
	}
}

// kindLabel returns the label of the signature of a kind (section 2).
func kindLabel(kind ObjectKind) string {
	switch kind {
	case ObjectLink:
		return labelSignLink
	case ObjectBase:
		return labelSignBase
	case ObjectAddition:
		return labelSignAddition
	case ObjectUpdate:
		return labelSignUpdate
	case ObjectConfirmation:
		return labelSignConfirmation
	case ObjectRemovalNotice:
		return labelSignRemoval
	case ObjectDeviceRecord:
		return labelDeviceRecord
	default:
		return ""
	}
}

// kindLimit returns the largest signed size of a kind, in bytes. A link has an exact size and is not listed.
func kindLimit(kind ObjectKind) int {
	switch kind {
	case ObjectBase:
		return maxBaseSigned
	case ObjectAddition:
		return maxAdditionSigned
	case ObjectUpdate:
		return maxUpdateSigned
	case ObjectConfirmation:
		return signedConfirmationLength
	case ObjectRemovalNotice:
		return signedRemovalLength
	case ObjectDeviceRecord:
		return maxRecordSigned
	default:
		return linkBodyLength + signatureLength
	}
}

// reader reads the fields of a body from the front and keeps the first refusal. After
// a refusal every read returns a zero value and consumes nothing, so a caller reads
// all fields and checks the error once, and a loop over a count stops at the refusal.
type reader struct {
	b   []byte
	off int
	err error
}

// fail records a refusal with the code, unless one is recorded already.
func (r *reader) fail(code Code, format string, args ...any) {
	if r.err == nil {
		r.err = &Error{Code: code, Err: fmt.Errorf(format, args...)}
	}
}

// require records MALFORMED_OBJECT unless ok holds or a refusal is recorded already.
func (r *reader) require(ok bool, format string, args ...any) {
	if r.err == nil && !ok {
		r.fail(MalformedObject, format, args...)
	}
}

// take returns the next n bytes as a slice that cannot grow into the rest of the body.
// It returns nil and records a refusal when fewer than n bytes remain.
func (r *reader) take(field string, n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.b)-r.off {
		r.fail(MalformedObject, "%s is shorter than its length", field)
		return nil
	}
	out := r.b[r.off : r.off+n : r.off+n]
	r.off += n
	return out
}

func (r *reader) u8(field string) uint8 {
	b := r.take(field, 1)
	if r.err != nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16(field string) uint16 {
	b := r.take(field, 2)
	if r.err != nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *reader) u32(field string) uint32 {
	b := r.take(field, 4)
	if r.err != nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) u64(field string) uint64 {
	b := r.take(field, 8)
	if r.err != nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

// text reads a u16 length and the bytes of a text. A longer text is LIMIT_EXCEEDED,
// and text that is not valid UTF-8 is MALFORMED_OBJECT.
func (r *reader) text(field string, limit int) string {
	n := int(r.u16(field + " length"))
	if r.err != nil {
		return ""
	}
	if n > limit {
		r.fail(LimitExceeded, "%s has %d bytes, the limit is %d", field, n, limit)
		return ""
	}
	b := r.take(field, n)
	if r.err != nil {
		return ""
	}
	if !utf8.Valid(b) {
		r.fail(MalformedObject, "%s is not valid UTF-8", field)
		return ""
	}
	return string(b)
}

// count reads a u16 count of entries. A count above the limit is LIMIT_EXCEEDED.
// The count does not size any allocation: the entries are appended as they are read.
func (r *reader) count(field string, limit int) int {
	n := int(r.u16(field))
	if r.err != nil {
		return 0
	}
	if n > limit {
		r.fail(LimitExceeded, "%s has %d entries, the limit is %d", field, n, limit)
		return 0
	}
	return n
}

// ascending checks that key is above the key before it, so that a list is sorted
// and has no duplicate. A nil prev means that key is the first one.
func (r *reader) ascending(field string, prev *[]byte, key []byte) {
	r.require(*prev == nil || bytes.Compare(*prev, key) < 0, "%s is not strictly ascending", field)
	*prev = key
}

// format reads the format byte. Any other value than objectFormat is UNKNOWN_FORMAT.
func (r *reader) format() {
	if v := r.u8("format"); r.err == nil && v != objectFormat {
		r.fail(UnknownFormat, "format is %d, want %d", v, objectFormat)
	}
}

// finish returns the first refusal, or MALFORMED_OBJECT when bytes remain after the last field.
func (r *reader) finish() error {
	if r.err != nil {
		return r.err
	}
	if r.off != len(r.b) {
		return malformed("%d bytes follow the last field", len(r.b)-r.off)
	}
	return nil
}

// groupLink is a decoded link (section 3.1). The create link has the zero group
// identifier and previous digest, serial 1 and zero recovery and key numbers. The
// handover and the recovery links name the group and the digest of the link before.
type groupLink struct {
	createLink
	kind           uint8
	group          [identifierLength]byte
	prev           [identifierLength]byte
	serial         uint32
	recoveryNumber uint32
	lastKeyNumber  uint32
}

// parseLink decodes the body of a link of any kind. The length, the format and
// the kind are checked first. A create link is read by parseCreateLink. A
// recovery number above maxRecoveries is LIMIT_EXCEEDED.
func parseLink(body []byte) (*groupLink, error) {
	if len(body) != linkBodyLength {
		return nil, malformed("link has %d bytes, want %d", len(body), linkBodyLength)
	}
	if body[0] != objectFormat {
		return nil, &Error{Code: UnknownFormat, Err: fmt.Errorf("link has format %d, want %d", body[0], objectFormat)}
	}
	switch body[1] {
	case linkKindCreate:
		c, err := parseCreateLink(body)
		if err != nil {
			return nil, err
		}
		return &groupLink{createLink: c, kind: linkKindCreate, serial: 1}, nil
	case linkKindHandover, linkKindRecovery:
	default:
		return nil, malformed("link has kind %d, want 1 to 3", body[1])
	}

	r := &reader{b: body}
	r.format()
	var l groupLink
	l.kind = r.u8("link kind")
	copy(l.group[:], r.take("group identifier", identifierLength))
	copy(l.prev[:], r.take("previous digest", identifierLength))
	l.serial = r.u32("serial")
	l.recoveryNumber = r.u32("recovery number")
	l.lastKeyNumber = r.u32("last key number")
	copy(l.admin[:], r.take("admin identifier", identifierLength))
	l.groupSigning = r.take("group signing public key", signingPublicKeyLength)
	l.recoverySigning = r.take("recovery signing public key", signingPublicKeyLength)
	l.recoveryReceiving = r.take("recovery receiving public key", receivingPublicKeyLength)
	if r.err == nil && l.recoveryNumber > maxRecoveries {
		r.fail(LimitExceeded, "recovery number %d is above the limit %d", l.recoveryNumber, maxRecoveries)
	}
	if err := r.finish(); err != nil {
		return nil, err
	}
	return &l, nil
}

// readDevice reads one device entry (section 3.2). The identifier must be the digest
// of the transport key, which is MALFORMED_OBJECT otherwise. The person and the
// name are not checked here.
func readDevice(r *reader) deviceEntry {
	var d deviceEntry
	copy(d.id[:], r.take("device identifier", identifierLength))
	d.person = r.take("device person", personLength)
	d.name = r.text("device name", maxDeviceName)
	d.transport = r.take("device transport key", signingPublicKeyLength)
	d.recordSigning = r.take("device record-signing key", signingPublicKeyLength)
	d.receiving1 = r.take("device receiving key 1", receivingPublicKeyLength)
	d.receiving2 = r.take("device receiving key 2", receivingPublicKeyLength)
	sum := sha256.Sum256(d.transport)
	r.require(bytes.Equal(sum[:], d.id[:]), "device identifier does not match its transport key")
	return d
}

// parseBase decodes the body of a base (section 3.3). It checks the fixed fields,
// the order and the limits of every list, that each device and each vault access
// names a person of the base, and that the cut-offs resume above their last record
// or do not resume. The first baseHeadLength bytes are read by parseBaseHead, the
// rest by the reader. The head is a copy; the rest points into body.
func parseBase(body []byte) (*baseBody, error) {
	head, err := parseBaseHead(body)
	if err != nil {
		return nil, err
	}
	r := &reader{b: body, off: baseHeadLength}
	var b baseBody
	b.head = head
	b.groupName = r.text("group name", maxGroupName)

	n := r.count("relay regions", maxRelayRegions)
	for i := 0; i < n && r.err == nil; i++ {
		v := r.u16("relay region")
		r.require(!slices.Contains(b.relayRegions, v), "relay regions contain a duplicate")
		b.relayRegions = append(b.relayRegions, v)
	}

	b.relayListAddress = r.text("relay list address", maxRelayListAddress)
	r.require(b.relayListAddress == "" || strings.HasPrefix(b.relayListAddress, relayListScheme),
		"relay list address does not start with %s", relayListScheme)

	people := map[string]bool{}
	var prev []byte
	n = r.count("people", maxPeople)
	for i := 0; i < n && r.err == nil; i++ {
		p := personEntry{id: r.take("person identifier", personLength)}
		p.name = r.text("person name", maxPersonName)
		r.ascending("people", &prev, p.id)
		people[string(p.id)] = true
		b.people = append(b.people, p)
	}

	n = r.count("device entries", maxDevices)
	r.require(n >= 1, "a base has at least one device")
	prev = nil
	for i := 0; i < n && r.err == nil; i++ {
		d := readDevice(r)
		r.ascending("device entries", &prev, d.id[:])
		r.require(people[string(d.person)], "device person is not a person of the base")
		b.devices = append(b.devices, d)
	}

	n = r.count("shared vaults", maxSharedVaults)
	prev = nil
	for i := 0; i < n && r.err == nil; i++ {
		v := sharedVault{id: r.take("vault identifier", vaultLength)}
		v.keyNumber = r.u32("vault key number")
		pending := r.u8("vault key pending mark")
		r.require(v.keyNumber >= 1 && pending <= 1, "vault key number starts from 1 and the pending mark is 0 or 1")
		v.keyPending = pending == 1
		r.ascending("shared vaults", &prev, v.id)
		m := r.count("vault access entries", maxAccess)
		var prevPerson []byte
		for j := 0; j < m && r.err == nil; j++ {
			a := vaultAccess{person: r.take("vault access person", personLength)}
			a.role = Role(r.u8("vault access role"))
			r.ascending("vault access", &prevPerson, a.person)
			r.require(a.role == RoleReader || a.role == RoleEditor, "vault access role is not reader or editor")
			r.require(people[string(a.person)], "vault access person is not a person of the base")
			v.access = append(v.access, a)
		}
		b.vaults = append(b.vaults, v)
	}

	n = r.count("removed devices", maxRemoved)
	prev = nil
	for i := 0; i < n && r.err == nil; i++ {
		var rd removedDevice
		copy(rd.id[:], r.take("removed device identifier", identifierLength))
		rd.person = r.take("removed device person", personLength)
		rd.recordSigning = r.take("removed device record-signing key", signingPublicKeyLength)
		rd.lastRecord = r.u64("removed device last record")
		r.ascending("removed devices", &prev, rd.id[:])
		b.removed = append(b.removed, rd)
	}

	n = r.count("vault cut-offs", maxCutoffs)
	var prevKey []byte
	for i := 0; i < n && r.err == nil; i++ {
		var c vaultCutoff
		c.vault = r.take("cut-off vault", vaultLength)
		copy(c.device[:], r.take("cut-off device", identifierLength))
		c.lastRecord = r.u64("cut-off last record")
		c.resume = r.u64("cut-off resume")
		r.ascending("vault cut-offs", &prevKey, c.key())
		r.require(c.resume == 0 || c.resume > c.lastRecord, "cut-off resumes at or below its last record")
		b.cutoffs = append(b.cutoffs, c)
	}

	if err := r.finish(); err != nil {
		return nil, err
	}
	return &b, nil
}

// additionBody is a device added to the group (section 3.4): the group, the device
// that signed the addition, and the new device entry.
type additionBody struct {
	group  [identifierLength]byte
	signer DeviceID
	entry  deviceEntry
}

// parseAddition decodes the body of an addition. The entry is checked as a device
// entry, but its person is not checked here, because the base that the addition
// follows decides that.
func parseAddition(body []byte) (*additionBody, error) {
	r := &reader{b: body}
	r.format()
	var a additionBody
	copy(a.group[:], r.take("group identifier", identifierLength))
	copy(a.signer[:], r.take("signer identifier", identifierLength))
	a.entry = readDevice(r)
	if err := r.finish(); err != nil {
		return nil, err
	}
	return &a, nil
}

// updateBody is the update of a device (section 3.4): the device, its counter, the
// network key and its relay region. The contact is read and not kept.
type updateBody struct {
	group      [identifierLength]byte
	device     DeviceID
	counter    uint64
	networkKey []byte
	region     uint16
}

// parseUpdate decodes the body of a device update. A contact longer than maxContact
// is LIMIT_EXCEEDED and is refused before its bytes are read. A counter of 0 is
// MALFORMED_OBJECT.
func parseUpdate(body []byte) (*updateBody, error) {
	r := &reader{b: body}
	r.format()
	var u updateBody
	copy(u.group[:], r.take("group identifier", identifierLength))
	copy(u.device[:], r.take("device identifier", identifierLength))
	u.counter = r.u64("counter")
	u.networkKey = r.take("network key", networkKeyLength)
	u.region = r.u16("relay region")
	n := int(r.u16("contact length"))
	if r.err == nil && n > maxContact {
		r.fail(LimitExceeded, "contact has %d bytes, the limit is %d", n, maxContact)
	}
	r.take("contact", n)
	r.require(u.counter >= 1, "counter starts from 1")
	if err := r.finish(); err != nil {
		return nil, err
	}
	return &u, nil
}

// tunnelAddress returns the tunnel address of a device in the network with the
// network key (N-03): the prefix fd7a:115c:a1e0::/48 and the first 10 bytes of the
// derivation of the key, with the label "tunnel-address" and the device identifier.
func tunnelAddress(networkKey []byte, device DeviceID) (netip.Addr, error) {
	if err := checkLength("network key", networkKey, networkKeyLength); err != nil {
		return netip.Addr{}, err
	}
	suffix, err := derive(networkKey, labelTunnelAddress, device[:])
	if err != nil {
		return netip.Addr{}, invalid("tunnel address: %w", err)
	}
	var addr [tunnelAddressLength]byte
	copy(addr[:], tunnelPrefix)
	copy(addr[len(tunnelPrefix):], suffix[:tunnelSuffixLength])
	return netip.AddrFrom16(addr), nil
}

// recordBody is a device record (N-13): the device, its key number and sequence
// number, the network key, the discovery key, the tunnel address, the used relay
// regions and the addresses of the device.
type recordBody struct {
	device       DeviceID
	keyNumber    uint32
	sequence     uint64
	networkKey   []byte
	discoveryKey []byte
	tunnel       netip.Addr
	regions      []uint16
	addresses    []netip.AddrPort
}

// confirmationBody is the confirmation of a device (section 3.5): the device states
// the base version, its digest and the key number that it holds under the link.
type confirmationBody struct {
	group       [identifierLength]byte
	device      DeviceID
	link        [identifierLength]byte
	baseVersion uint64
	baseDigest  [identifierLength]byte
	keyNumber   uint32
}

// parseConfirmation decodes the body of a confirmation. The body has exactly
// confirmationBodyLength bytes. A base version and a key number of 0 are
// MALFORMED_OBJECT, because both start from 1.
func parseConfirmation(body []byte) (*confirmationBody, error) {
	r := &reader{b: body}
	r.format()
	var c confirmationBody
	copy(c.group[:], r.take("group identifier", identifierLength))
	copy(c.device[:], r.take("device identifier", identifierLength))
	copy(c.link[:], r.take("link digest", identifierLength))
	c.baseVersion = r.u64("base version")
	copy(c.baseDigest[:], r.take("base digest", identifierLength))
	c.keyNumber = r.u32("group key number")
	r.require(c.baseVersion >= 1, "base version starts from 1")
	r.require(c.keyNumber >= 1, "group key number starts from 1")
	if err := r.finish(); err != nil {
		return nil, err
	}
	return &c, nil
}

// removalBody is the removal notice of a device (section 3.5): the group signing key
// of the link names the device that is removed, after the base version in which it
// was removed. The last record number tells which of the device's records it cuts off.
type removalBody struct {
	group       [identifierLength]byte
	link        [identifierLength]byte
	baseVersion uint64
	device      DeviceID
	lastRecord  uint64
}

// parseRemoval decodes the body of a removal notice. The body has exactly
// removalBodyLength bytes. A base version of 0 is MALFORMED_OBJECT, because the
// versions start from 1.
func parseRemoval(body []byte) (*removalBody, error) {
	r := &reader{b: body}
	r.format()
	var n removalBody
	copy(n.group[:], r.take("group identifier", identifierLength))
	copy(n.link[:], r.take("link digest", identifierLength))
	n.baseVersion = r.u64("base version")
	copy(n.device[:], r.take("device identifier", identifierLength))
	n.lastRecord = r.u64("last record number")
	r.require(n.baseVersion >= 1, "base version starts from 1")
	if err := r.finish(); err != nil {
		return nil, err
	}
	return &n, nil
}

// parseRecord decodes the body of a device record. The length must be exactly the
// fixed part and the addresses that the count gives. A count above maxRecordAddresses
// is LIMIT_EXCEEDED. The key number and the sequence number start from 1. The three
// region slots hold the used regions first, with no repeat, and unused slots (0)
// after them. The tunnel address must follow from the network key and the device.
func parseRecord(body []byte) (*recordBody, error) {
	return parseRecordAs(body, false)
}

// parseJoinRecord decodes the device record of the join exchange (N-15). It is parseRecord
// with the key number 0 that the exchange requires, in place of the key number from 1.
func parseJoinRecord(body []byte) (*recordBody, error) {
	return parseRecordAs(body, true)
}

// parseRecordAs is the shared decoder of a device record. The join flag sets the key number
// that is accepted: 0 for the join exchange, and from 1 otherwise. Every other check is the same.
func parseRecordAs(body []byte, join bool) (*recordBody, error) {
	if len(body) < recordHeadLength {
		return nil, malformed("device record has %d bytes, want at least %d", len(body), recordHeadLength)
	}
	if body[0] != recordVersion {
		return nil, &Error{Code: UnknownFormat, Err: fmt.Errorf("device record has version %d, want %d", body[0], recordVersion)}
	}
	n := int(body[recordHeadLength-1])
	if n > maxRecordAddresses {
		return nil, &Error{Code: LimitExceeded, Err: fmt.Errorf("device record has %d addresses, the limit is %d", n, maxRecordAddresses)}
	}
	if len(body) != recordHeadLength+n*recordAddressLength {
		return nil, malformed("device record has %d bytes, want %d for %d addresses", len(body), recordHeadLength+n*recordAddressLength, n)
	}

	r := &reader{b: body}
	r.u8("record version")
	var rec recordBody
	copy(rec.device[:], r.take("device identifier", identifierLength))
	rec.keyNumber = r.u32("key number")
	rec.sequence = r.u64("sequence number")
	rec.networkKey = r.take("network key", networkKeyLength)
	rec.discoveryKey = r.take("discovery key", networkKeyLength)
	tunnel := r.take("tunnel address", tunnelAddressLength)
	slots := r.take("relay regions", recordRegions*2)
	r.u8("number of addresses")
	if join {
		r.require(rec.keyNumber == 0, "record key number of the join is 0")
	} else {
		r.require(rec.keyNumber >= 1, "record key number starts from 1")
	}
	r.require(rec.sequence >= 1, "record sequence number starts from 1")

	if r.err == nil {
		rs := make([]uint16, recordRegions)
		for i := range rs {
			rs[i] = binary.BigEndian.Uint16(slots[2*i:])
		}
		used := 0
		for used < len(rs) && rs[used] != 0 {
			used++
		}
		for _, v := range rs[used:] {
			r.require(v == 0, "relay region follows an unused slot")
		}
		for i, v := range rs[:used] {
			for _, w := range rs[:i] {
				r.require(v != w, "relay region is repeated")
			}
		}
		rec.regions = rs[:used]
	}

	for i := 0; i < n && r.err == nil; i++ {
		a16 := r.take("address", 16)
		port := r.u16("address port")
		if r.err != nil {
			break
		}
		var b16 [16]byte
		copy(b16[:], a16)
		rec.addresses = append(rec.addresses, netip.AddrPortFrom(netip.AddrFrom16(b16).Unmap(), port))
	}

	if err := r.finish(); err != nil {
		return nil, err
	}
	want, err := tunnelAddress(rec.networkKey, rec.device)
	if err != nil {
		return nil, err
	}
	var got [tunnelAddressLength]byte
	copy(got[:], tunnel)
	if netip.AddrFrom16(got) != want {
		return nil, malformed("tunnel address does not follow from the network key and the device")
	}
	rec.tunnel = want
	return &rec, nil
}

// signedObject is a signed object of the member list. The body and the signature
// are kept apart, and the digest is that of the labelled body (G-04). Exactly one
// of the parsed fields is set, according to the kind.
type signedObject struct {
	kind      ObjectKind
	raw       []byte
	body      []byte
	signature []byte
	digest    [identifierLength]byte

	link         *groupLink
	base         *baseBody
	addition     *additionBody
	update       *updateBody
	confirmation *confirmationBody
	removal      *removalBody
	record       *recordBody

	checked map[string]error
}

// parseObject splits a signed object of the kind into body and signature, parses the
// body, and computes the digest. The length of the whole object is checked first. A
// link has an exact size, and every other kind is at most its limit and longer than
// the signature. An unknown kind is CodeInvalidArgument, because it is a value of the
// caller and not of the sender. The object is copied once, so the fields do not
// share memory with raw.
func parseObject(kind ObjectKind, raw []byte) (*signedObject, error) {
	switch kind {
	case ObjectLink, ObjectBase, ObjectAddition, ObjectUpdate, ObjectConfirmation, ObjectRemovalNotice, ObjectDeviceRecord:
	default:
		return nil, invalid("object kind %d is not known", kind)
	}
	if len(raw) > kindLimit(kind) {
		return nil, &Error{Code: LimitExceeded, Err: fmt.Errorf("%s has %d bytes, the limit is %d", kind, len(raw), kindLimit(kind))}
	}
	if kind == ObjectLink {
		if want := linkBodyLength + signatureLength; len(raw) != want {
			return nil, malformed("link has %d bytes, want %d", len(raw), want)
		}
	} else if len(raw) <= signatureLength {
		return nil, malformed("%s has %d bytes, want more than the signature of %d", kind, len(raw), signatureLength)
	}

	raw = slices.Clone(raw)
	cut := len(raw) - signatureLength
	o := &signedObject{kind: kind, raw: raw, body: raw[:cut:cut], signature: raw[cut:]}
	var err error
	switch kind {
	case ObjectLink:
		o.link, err = parseLink(o.body)
	case ObjectBase:
		o.base, err = parseBase(o.body)
	case ObjectAddition:
		o.addition, err = parseAddition(o.body)
	case ObjectUpdate:
		o.update, err = parseUpdate(o.body)
	case ObjectConfirmation:
		o.confirmation, err = parseConfirmation(o.body)
	case ObjectRemovalNotice:
		o.removal, err = parseRemoval(o.body)
	case ObjectDeviceRecord:
		o.record, err = parseRecord(o.body)
	}
	if err != nil {
		return nil, err
	}
	o.digest = objectDigest(kindLabel(kind), o.body)
	return o, nil
}

// verify checks the signature of the object with the public key of its signer. The
// result for each key is kept, so that a second check with the same key costs
// nothing. A key that does not parse, or a signature that does not verify, gives
// BAD_SIGNATURE. It is not safe for concurrent use, because it writes the map of results.
func (o *signedObject) verify(public []byte) error {
	key := string(public)
	if err, ok := o.checked[key]; ok {
		return err
	}
	err := verifySignature(public, kindLabel(o.kind), o.body, o.signature)
	if o.checked == nil {
		o.checked = map[string]error{}
	}
	o.checked[key] = err
	return err
}
