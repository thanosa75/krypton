package main

// This file holds the names, limits and derivations of doc/PEER_NETWORK_SPEC.md
// and the definitions that build network.json: the joining code, the temporary
// relay key, the tunnel address, the device record, the signature of a record,
// the exchange messages, the contact and local tags, the relay order and the
// relay wait. It uses the derivations of peer.go and the HPKE part of hpke.go
// only through their helpers.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/netip"
	"slices"
	"strings"
)

const (
	networkSpecPath    = "doc/PEER_NETWORK_SPEC.md"
	networkSpecVersion = 4

	joinCodeVersion    = 1
	joinCodeLength     = 21
	joinCodeTextLength = 28
	joinSecretLength   = 16
	joinChecksumLength = 2
	joinSaltLength     = 16
	localTagLength     = 16
	regionLength       = 2

	tunnelSuffixLength  = 10
	tunnelAddressLength = 16

	recordVersion      = 1
	addressLength      = 18
	maxAddresses       = 16
	relaySlots         = 3
	relaySlotsLength   = relaySlots * regionLength
	recordFixedLength  = 1 + identifierLength + keyNumberLength + sequenceLength + x25519KeyLen + x25519KeyLen + tunnelAddressLength + relaySlotsLength + 1
	maxRecordLength    = recordFixedLength + maxAddresses*addressLength
	sequenceLength     = 8
	signatureLength    = 3309
	exchangeVersion    = 1
	exchangeNonceLen   = 12
	exchangeTagLen     = 16
	exchangeOverhead   = 2 + exchangeNonceLen + exchangeTagLen
	maxExchangeMessage = 65536

	relayFirstMs        = 1000
	relayMaxMs          = 300000
	relayVariationScale = 5 * 65536
	relayFirstRefusal   = 16 // from here on the base is relayMaxMs
)

// joinAlphabet is the base58 alphabet of the joining code: no 0, O, I or l.
const joinAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// Labels of HKDF, as written in PEER_NETWORK_SPEC.md.
const (
	labelJoinCodeChecksum = "join-code-checksum"
	labelJoinRelayKey     = "join-relay-key"
	labelJoinRequestKey   = "join-request-key"
	labelJoinAnswerKey    = "join-answer-key"
	labelJoinLocalTag     = "join-local-tag"
	labelTunnelAddress    = "tunnel-address"
	labelContactRelayKey  = "contact-relay-key"
	labelContactSealKey   = "contact-seal-key"
	labelLocalDeviceTag   = "local-device-tag"
	labelRegionRank       = "region-rank"
	labelDeviceRecord     = "device-record"
)

// networkLabels lists the labels of this file.
var networkLabels = []string{
	labelJoinCodeChecksum, labelJoinRelayKey, labelJoinRequestKey, labelJoinAnswerKey,
	labelJoinLocalTag, labelTunnelAddress, labelContactRelayKey, labelContactSealKey,
	labelLocalDeviceTag, labelRegionRank, labelDeviceRecord,
}

// Names of the vectors of network.json, in the order of PEER_NETWORK_SPEC.md, section 11.
const (
	vecJoinCode               = "join-code"
	vecJoinCodeText           = "join-code-text"
	vecJoinRelayPrivateKey    = "join-relay-private-key"
	vecJoinRelayAddress       = "join-relay-address"
	vecJoinRequestKey         = "join-request-key"
	vecJoinAnswerKey          = "join-answer-key"
	vecJoinLocalTag           = "join-local-tag"
	vecNetworkPublicKey       = "network-public-key"
	vecTunnelAddress          = "tunnel-address"
	vecDeviceRecordJoin       = "device-record-join"
	vecMessageJoinRequest     = "message-join-request"
	vecMessageJoinAnswer      = "message-join-answer"
	vecDeviceRecordMember     = "device-record-member"
	vecDeviceRecordSignature  = "device-record-signature"
	vecContactRelayPrivateKey = "contact-relay-private-key"
	vecContactRelayAddress    = "contact-relay-address"
	vecContactSealKey         = "contact-seal-key"
	vecMessageIntroduction    = "message-introduction"
	vecMessageIntroAnswer     = "message-introduction-answer"
	vecMessageRemoval         = "message-removal"
	vecLocalDeviceTag         = "local-device-tag"
	vecRegionRank             = "region-rank"
	vecRelayOrder             = "relay-order"
	vecReplacementOrder       = "replacement-order"
	vecRelayWait              = "relay-wait"
)

// Errors of the joining code. Their texts never contain the code or the secret.
var (
	errCodeMalformed = errors.New("join code is malformed")
	errCodeVersion   = errors.New("join code version is not 1")
	errCodeChecksum  = errors.New("join code checksum is wrong")
)

// tunnelPrefix is fd7a:115c:a1e0::/48, the prefix of the addresses inside a group network.
var tunnelPrefix = []byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0}

// exchangeKind is the kind byte of an exchange message (PEER_NETWORK_SPEC.md, Table 6).
type exchangeKind byte

const (
	kindJoinRequest        exchangeKind = 0x01
	kindJoinAnswer         exchangeKind = 0x02
	kindIntroduction       exchangeKind = 0x03
	kindIntroductionAnswer exchangeKind = 0x04
	kindRemoval            exchangeKind = 0x05
)

// exchangeNames holds the name of each kind, as written in PEER_NETWORK_SPEC.md.
var exchangeNames = map[exchangeKind]string{
	kindJoinRequest:        "JOIN_REQUEST",
	kindJoinAnswer:         "JOIN_ANSWER",
	kindIntroduction:       "INTRODUCTION",
	kindIntroductionAnswer: "INTRODUCTION_ANSWER",
	kindRemoval:            "REMOVAL",
}

// checkRegions refuses region 0 and a region that appears twice.
func checkRegions(name string, rs []uint16) error {
	for i, r := range rs {
		if r == 0 {
			return fmt.Errorf("%s holds region 0", name)
		}
		if slices.Contains(rs[:i], r) {
			return fmt.Errorf("%s holds region %d twice", name, r)
		}
	}
	return nil
}

// regionsOf reads a list of 2-byte regions.
func regionsOf(name string, b []byte) ([]uint16, error) {
	if len(b)%regionLength != 0 {
		return nil, fmt.Errorf("%s has %d bytes, want a multiple of %d", name, len(b), regionLength)
	}
	rs := make([]uint16, 0, len(b)/regionLength)
	for i := 0; i < len(b); i += regionLength {
		rs = append(rs, binary.BigEndian.Uint16(b[i:]))
	}
	return rs, nil
}

// regionOf reads one 2-byte region.
func regionOf(name string, b []byte) (uint16, error) {
	if err := need(name, b, regionLength); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

// regionBytes writes regions as 2-byte values, in order.
func regionBytes(rs []uint16) []byte {
	out := make([]byte, 0, regionLength*len(rs))
	for _, r := range rs {
		out = binary.BigEndian.AppendUint16(out, r)
	}
	return out
}

// joinCodeChecksum returns the first two bytes of the SHA-256 of the first 19 bytes of a code.
func joinCodeChecksum(head []byte) []byte {
	sum := sha256.Sum256(info(labelJoinCodeChecksum, head))
	return sum[:joinChecksumLength]
}

// joinCodeBytes returns the 21 bytes of a joining code: version, relay region,
// secret and checksum. Region 0 means the local network only.
func joinCodeBytes(region, secret []byte) ([]byte, error) {
	if err := need("relay_region", region, regionLength); err != nil {
		return nil, err
	}
	if err := need("secret", secret, joinSecretLength); err != nil {
		return nil, err
	}
	head := join([]byte{joinCodeVersion}, region, secret)
	return join(head, joinCodeChecksum(head)), nil
}

// checkJoinCode checks the length, version and checksum of the 21 bytes of a code.
func checkJoinCode(raw []byte) error {
	if err := need("join code", raw, joinCodeLength); err != nil {
		return err
	}
	if raw[0] != joinCodeVersion {
		return fmt.Errorf("%w: version %d", errCodeVersion, raw[0])
	}
	if !bytes.Equal(raw[joinCodeLength-joinChecksumLength:], joinCodeChecksum(raw[:joinCodeLength-joinChecksumLength])) {
		return errCodeChecksum
	}
	return nil
}

// base58Text writes 21 bytes as one big-endian number in base58, with exactly
// 28 characters. It does not check the content.
func base58Text(raw []byte) (string, error) {
	n := new(big.Int).SetBytes(raw)
	base := big.NewInt(58)
	digit := new(big.Int)
	out := make([]byte, joinCodeTextLength)
	for i := len(out) - 1; i >= 0; i-- {
		n.DivMod(n, base, digit)
		out[i] = joinAlphabet[digit.Int64()]
	}
	if n.Sign() != 0 {
		return "", fmt.Errorf("join code does not fit in %d characters", joinCodeTextLength)
	}
	return string(out), nil
}

// formatJoinCode returns the text of a joining code. It refuses a version other
// than 1 and a wrong checksum.
func formatJoinCode(raw []byte) (string, error) {
	if err := checkJoinCode(raw); err != nil {
		return "", err
	}
	return base58Text(raw)
}

// parseJoinCode reads the text of a joining code. Spaces, hyphens, tabs and line
// breaks are removed first. The errors never contain the text or the secret.
func parseJoinCode(text string) (region uint16, secret []byte, err error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '\t', '\n', '\r':
			return -1
		}
		return r
	}, text)
	for i := 0; i < len(clean); i++ {
		if strings.IndexByte(joinAlphabet, clean[i]) < 0 {
			return 0, nil, fmt.Errorf("join code: %w: character %d is not in the alphabet", errCodeMalformed, i+1)
		}
	}
	if len(clean) != joinCodeTextLength {
		return 0, nil, fmt.Errorf("join code: %w: %d characters, want %d", errCodeMalformed, len(clean), joinCodeTextLength)
	}
	n := new(big.Int)
	base := big.NewInt(58)
	for i := 0; i < len(clean); i++ {
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(strings.IndexByte(joinAlphabet, clean[i]))))
	}
	if n.BitLen() > joinCodeLength*8 {
		return 0, nil, fmt.Errorf("join code: %w: the number is above %d bytes", errCodeMalformed, joinCodeLength)
	}
	raw := n.FillBytes(make([]byte, joinCodeLength))
	if err := checkJoinCode(raw); err != nil {
		return 0, nil, fmt.Errorf("join code: %w", err)
	}
	return binary.BigEndian.Uint16(raw[1:3]), raw[3:19], nil
}

// joinDerive derives a 32-byte key from the secret of a joining code under a label.
func joinDerive(secret []byte, label string) ([]byte, error) {
	if err := need("secret", secret, joinSecretLength); err != nil {
		return nil, err
	}
	return derive(secret, label)
}

// joinRelayKey returns the temporary private key of the relay of a joining code.
func joinRelayKey(secret []byte) ([]byte, error) {
	return joinDerive(secret, labelJoinRelayKey)
}

// joinLocalTag returns the tag that an invitation announces on the local network.
func joinLocalTag(secret, salt []byte) ([]byte, error) {
	if err := need("salt", salt, joinSaltLength); err != nil {
		return nil, err
	}
	if err := need("secret", secret, joinSecretLength); err != nil {
		return nil, err
	}
	out, err := deriveWith(secret, labelJoinLocalTag, salt)
	if err != nil {
		return nil, err
	}
	return out[:localTagLength], nil
}

// x25519Public returns the 32-byte public key of a 32-byte X25519 private key.
func x25519Public(private []byte) ([]byte, error) {
	if err := need("private_key", private, x25519KeyLen); err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("X25519 private key: %w", err)
	}
	return key.PublicKey().Bytes(), nil
}

// tunnelAddress returns the address of a device inside the network of a group: the
// prefix fd7a:115c:a1e0::/48 and 10 bytes derived from the network public key and
// the device identifier.
func tunnelAddress(networkKey, deviceID []byte) ([]byte, error) {
	if err := need("network_key", networkKey, x25519KeyLen); err != nil {
		return nil, err
	}
	if err := need("device_id", deviceID, identifierLength); err != nil {
		return nil, err
	}
	suffix, err := deriveWith(networkKey, labelTunnelAddress, deviceID)
	if err != nil {
		return nil, err
	}
	return join(tunnelPrefix, suffix[:tunnelSuffixLength]), nil
}

// addressEntry returns the 18 bytes of one address of a record: the 16-byte IPv6
// form (IPv4 as ::ffff:a.b.c.d) and the port.
func addressEntry(addr string, port uint16) ([]byte, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("address %s: %w", addr, err)
	}
	b := a.As16()
	return join(b[:], binary.BigEndian.AppendUint16(nil, port)), nil
}

// checkRegionSlots checks the three relay region slots of a record. A region 0
// marks an unused slot; unused slots come only at the end, and no region repeats.
func checkRegionSlots(slots []byte) error {
	if err := need("relay_regions", slots, relaySlotsLength); err != nil {
		return err
	}
	rs, err := regionsOf("relay_regions", slots)
	if err != nil {
		return err
	}
	used := 0
	for used < len(rs) && rs[used] != 0 {
		used++
	}
	for _, r := range rs[used:] {
		if r != 0 {
			return errors.New("relay_regions has a region after an unused slot")
		}
	}
	return checkRegions("relay_regions", rs[:used])
}

// deviceRecord returns a device record: version, device identifier, key number,
// sequence number, network key, discovery key, tunnel address, the three relay
// slots and the addresses. Sequence number 0 is refused.
func deviceRecord(deviceID, keyNumber, sequence, networkKey, discoveryKey, regions, addresses []byte) ([]byte, error) {
	if err := need("device_id", deviceID, identifierLength); err != nil {
		return nil, err
	}
	if err := need("key_number", keyNumber, keyNumberLength); err != nil {
		return nil, err
	}
	if err := need("sequence", sequence, sequenceLength); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint64(sequence) == 0 {
		return nil, errors.New("sequence number 0 is not valid")
	}
	if err := need("discovery_key", discoveryKey, x25519KeyLen); err != nil {
		return nil, err
	}
	if err := checkRegionSlots(regions); err != nil {
		return nil, err
	}
	if len(addresses)%addressLength != 0 || len(addresses)/addressLength > maxAddresses {
		return nil, fmt.Errorf("addresses have %d bytes: want at most %d entries of %d bytes", len(addresses), maxAddresses, addressLength)
	}
	tunnel, err := tunnelAddress(networkKey, deviceID)
	if err != nil {
		return nil, err
	}
	count, err := byteLength("number of addresses", len(addresses)/addressLength)
	if err != nil {
		return nil, err
	}
	return join([]byte{recordVersion}, deviceID, keyNumber, sequence, networkKey, discoveryKey,
		tunnel, regions, []byte{count}, addresses), nil
}

// checkRecordLength checks that a device record has the length of the format.
func checkRecordLength(record []byte) error {
	if len(record) < recordFixedLength || len(record) > maxRecordLength {
		return fmt.Errorf("device record has %d bytes, want %d to %d", len(record), recordFixedLength, maxRecordLength)
	}
	return nil
}

// byteLength returns n as one byte. It refuses n outside 0 to 255.
func byteLength(name string, n int) (byte, error) {
	if n < 0 || n > math.MaxUint8 {
		return 0, fmt.Errorf("%s is %d: want 0 to %d", name, n, math.MaxUint8)
	}
	return byte(n), nil
}

// uint16Length returns n as a 2-byte length. It refuses n outside 0 to 65,535.
func uint16Length(name string, n int) (uint16, error) {
	if n < 0 || n > math.MaxUint16 {
		return 0, fmt.Errorf("%s is %d bytes: want 0 to %d", name, n, math.MaxUint16)
	}
	return uint16(n), nil
}

// signRecord signs a device record with the transport key, deterministically, over
// info(device-record, record). The context is empty.
func signRecord(seed, record []byte) ([]byte, error) {
	if err := checkRecordLength(record); err != nil {
		return nil, err
	}
	key, err := transportKey(seed)
	if err != nil {
		return nil, err
	}
	sig, err := key.SignDeterministic(info(labelDeviceRecord, record), &mldsa.Options{})
	if err != nil {
		return nil, fmt.Errorf("sign record: %w", err)
	}
	if err := need("signature", sig, signatureLength); err != nil {
		return nil, err
	}
	return sig, nil
}

// signedRecordPayload returns record length (2) || record || signature || attachment.
func signedRecordPayload(record, signature, attachment []byte) ([]byte, error) {
	if err := checkRecordLength(record); err != nil {
		return nil, err
	}
	if err := need("signature", signature, signatureLength); err != nil {
		return nil, err
	}
	length, err := uint16Length("device record", len(record))
	if err != nil {
		return nil, err
	}
	return join(binary.BigEndian.AppendUint16(nil, length), record, signature, attachment), nil
}

// exchangeMessage seals a payload with AES-256-GCM and returns version || kind ||
// nonce || ciphertext || tag. Version and kind are the additional data. The whole
// message has at most 65,536 bytes, and the payload is not empty.
func exchangeMessage(kind exchangeKind, key, nonce, payload []byte) ([]byte, error) {
	if _, ok := exchangeNames[kind]; !ok {
		return nil, fmt.Errorf("message kind %d is not known", kind)
	}
	if err := need("key", key, symmetricKeyLen); err != nil {
		return nil, err
	}
	if err := need("nonce", nonce, exchangeNonceLen); err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errors.New("exchange payload is empty")
	}
	if n := exchangeOverhead + len(payload); n > maxExchangeMessage {
		return nil, fmt.Errorf("exchange message has %d bytes, the limit is %d", n, maxExchangeMessage)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("AES key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM: %w", err)
	}
	head := []byte{exchangeVersion, byte(kind)}
	return join(head, nonce, gcm.Seal(nil, nonce, payload, head)), nil
}

// contactRelayKey returns the private key of the contact address of a device under
// a session part.
func contactRelayKey(sessionPart, deviceID []byte) ([]byte, error) {
	if err := need("session_part", sessionPart, symmetricKeyLen); err != nil {
		return nil, err
	}
	if err := need("device_id", deviceID, identifierLength); err != nil {
		return nil, err
	}
	return deriveWith(sessionPart, labelContactRelayKey, deviceID)
}

// contactSealKey returns the key that seals a message to the device recipientID
// under a session part.
func contactSealKey(sessionPart, recipientID []byte) ([]byte, error) {
	if err := need("session_part", sessionPart, symmetricKeyLen); err != nil {
		return nil, err
	}
	if err := need("recipient_id", recipientID, identifierLength); err != nil {
		return nil, err
	}
	return deriveWith(sessionPart, labelContactSealKey, recipientID)
}

// localDeviceTag returns the tag of a device on the local network, under a session
// part and a random salt.
func localDeviceTag(sessionPart, salt, deviceID []byte) ([]byte, error) {
	if err := need("session_part", sessionPart, symmetricKeyLen); err != nil {
		return nil, err
	}
	if err := need("salt", salt, joinSaltLength); err != nil {
		return nil, err
	}
	if err := need("device_id", deviceID, identifierLength); err != nil {
		return nil, err
	}
	out, err := deriveWith(sessionPart, labelLocalDeviceTag, join(salt, deviceID))
	if err != nil {
		return nil, err
	}
	return out[:localTagLength], nil
}

// regionRank returns the rank of a relay region under a session part. Region 0 is refused.
func regionRank(sessionPart []byte, region uint16) ([]byte, error) {
	if err := need("session_part", sessionPart, symmetricKeyLen); err != nil {
		return nil, err
	}
	if region == 0 {
		return nil, errors.New("region 0 has no rank")
	}
	return deriveWith(sessionPart, labelRegionRank, binary.BigEndian.AppendUint16(nil, region))
}

// relayOrder returns the order of the relay regions of a device. First come the
// regions of group that are in list, in the order of group. Then come the other
// regions of list, in ascending order of their rank bytes. A device uses the first
// relaySlots of them. Group holds at most relaySlots regions.
func relayOrder(sessionPart []byte, group, list []uint16) ([]uint16, error) {
	if err := need("session_part", sessionPart, symmetricKeyLen); err != nil {
		return nil, err
	}
	if len(group) > relaySlots {
		return nil, fmt.Errorf("group has %d regions, the limit is %d", len(group), relaySlots)
	}
	if err := checkRegions("group", group); err != nil {
		return nil, err
	}
	if err := checkRegions("list", list); err != nil {
		return nil, err
	}
	var order []uint16
	for _, g := range group {
		if slices.Contains(list, g) {
			order = append(order, g)
		}
	}
	type ranked struct {
		region uint16
		rank   []byte
	}
	var rest []ranked
	for _, r := range list {
		if slices.Contains(group, r) {
			continue
		}
		rank, err := regionRank(sessionPart, r)
		if err != nil {
			return nil, err
		}
		rest = append(rest, ranked{region: r, rank: rank})
	}
	slices.SortFunc(rest, func(a, b ranked) int { return bytes.Compare(a.rank, b.rank) })
	for _, r := range rest {
		order = append(order, r.region)
	}
	return order, nil
}

// relayOrderBytes is relayOrder on the byte forms of the vectors. The group may be nil.
func relayOrderBytes(sessionPart, group, list []byte) ([]byte, error) {
	g, err := regionsOf("group_regions", group)
	if err != nil {
		return nil, err
	}
	l, err := regionsOf("list_regions", list)
	if err != nil {
		return nil, err
	}
	order, err := relayOrder(sessionPart, g, l)
	if err != nil {
		return nil, err
	}
	return regionBytes(order), nil
}

// relayWait returns the wait in milliseconds after the refusals-th refusal or rate
// message. The base doubles from 1 s and stops at 5 min. The random value adds
// floor(base * random / (5 * 65,536)): 0% to just under 20%, never less than the base.
func relayWait(refusals uint32, random uint16) (uint32, error) {
	if refusals == 0 {
		return 0, errors.New("relay wait after 0 refusals")
	}
	base := uint64(relayMaxMs)
	if refusals <= relayFirstRefusal {
		base = min(uint64(relayFirstMs)<<(refusals-1), relayMaxMs)
	}
	total := base + base*uint64(random)/relayVariationScale
	if total > math.MaxUint32 {
		return 0, fmt.Errorf("relay wait of %d ms does not fit 32 bits", total)
	}
	return uint32(total), nil
}

// generateNetwork returns network.json: indented by two spaces, with a final newline.
func generateNetwork() ([]byte, error) {
	vs, err := buildNetwork()
	if err != nil {
		return nil, err
	}
	return encode(networkSpecPath, networkSpecVersion, vs)
}

// buildNetwork computes the vectors of network.json.
func buildNetwork() ([]computed, error) {
	defs, err := networkDefinitions()
	if err != nil {
		return nil, err
	}
	return buildFrom(defs)
}

// addressList returns the two addresses of the vectors: an IPv4 and an IPv6 one.
func addressList() ([]byte, error) {
	v4, err := addressEntry("192.0.2.10", 41641)
	if err != nil {
		return nil, err
	}
	v6, err := addressEntry("2001:db8::10", 41641)
	if err != nil {
		return nil, err
	}
	return join(v4, v6), nil
}

// networkDefinitions lists the vectors of network.json, in the order of PEER_NETWORK_SPEC.md,
// section 11. The inputs are visible test values.
func networkDefinitions() ([]definition, error) {
	seedA := pattern(0x10, seedLength)
	seedB := pattern(0x40, seedLength)
	pubA, err := transportPublicKey(seedA)
	if err != nil {
		return nil, err
	}
	idA, err := deviceIdentifier(pubA)
	if err != nil {
		return nil, err
	}
	pubB, err := transportPublicKey(seedB)
	if err != nil {
		return nil, err
	}
	idB, err := deviceIdentifier(pubB)
	if err != nil {
		return nil, err
	}
	session, err := sessionPart(pattern(0x70, symmetricKeyLen))
	if err != nil {
		return nil, err
	}
	discoveryPub, err := x25519Public(pattern(0x58, x25519KeyLen))
	if err != nil {
		return nil, err
	}
	addresses, err := addressList()
	if err != nil {
		return nil, err
	}
	regions := regionBytes([]uint16{10, 4, 21})
	joinSecret := pattern(0x20, joinSecretLength)
	salt := pattern(0x30, joinSaltLength)
	networkPrivate := pattern(0x80, x25519KeyLen)
	keyNumber0 := binary.BigEndian.AppendUint32(nil, 0)
	keyNumber5 := binary.BigEndian.AppendUint32(nil, 5)
	sequence1 := binary.BigEndian.AppendUint64(nil, 1)
	sequence2 := binary.BigEndian.AppendUint64(nil, 2)

	record := func(name string, keyNumber, sequence []byte) definition {
		return definition{
			name: name,
			sources: []source{
				fixed("device_id", idA),
				fixed("key_number", keyNumber),
				fixed("sequence", sequence),
				chained("network_key", vecNetworkPublicKey),
				fixed("discovery_key", discoveryPub),
				fixed("relay_regions", regions),
				fixed("addresses", addresses),
			},
			compute: func(in [][]byte) ([]byte, error) {
				return deviceRecord(in[0], in[1], in[2], in[3], in[4], in[5], in[6])
			},
		}
	}

	return []definition{
		{
			name: vecJoinCode,
			sources: []source{
				fixed("relay_region", binary.BigEndian.AppendUint16(nil, 10)),
				fixed("secret", joinSecret),
			},
			compute: func(in [][]byte) ([]byte, error) { return joinCodeBytes(in[0], in[1]) },
		},
		{
			name:    vecJoinCodeText,
			sources: []source{chained("code", vecJoinCode)},
			compute: func(in [][]byte) ([]byte, error) {
				text, err := formatJoinCode(in[0])
				if err != nil {
					return nil, err
				}
				return []byte(text), nil
			},
		},
		{
			name:    vecJoinRelayPrivateKey,
			sources: []source{fixed("secret", joinSecret)},
			compute: func(in [][]byte) ([]byte, error) { return joinRelayKey(in[0]) },
		},
		{
			name:    vecJoinRelayAddress,
			sources: []source{chained("private_key", vecJoinRelayPrivateKey)},
			compute: func(in [][]byte) ([]byte, error) { return x25519Public(in[0]) },
		},
		{
			name:    vecJoinRequestKey,
			sources: []source{fixed("secret", joinSecret)},
			compute: func(in [][]byte) ([]byte, error) { return joinDerive(in[0], labelJoinRequestKey) },
		},
		{
			name:    vecJoinAnswerKey,
			sources: []source{fixed("secret", joinSecret)},
			compute: func(in [][]byte) ([]byte, error) { return joinDerive(in[0], labelJoinAnswerKey) },
		},
		{
			name:    vecJoinLocalTag,
			sources: []source{fixed("secret", joinSecret), fixed("salt", salt)},
			compute: func(in [][]byte) ([]byte, error) { return joinLocalTag(in[0], in[1]) },
		},
		{
			name:    vecNetworkPublicKey,
			sources: []source{fixed("private_key", networkPrivate)},
			compute: func(in [][]byte) ([]byte, error) { return x25519Public(in[0]) },
		},
		{
			name: vecTunnelAddress,
			sources: []source{
				chained("network_key", vecNetworkPublicKey),
				fixed("device_id", idA),
			},
			compute: func(in [][]byte) ([]byte, error) { return tunnelAddress(in[0], in[1]) },
		},
		record(vecDeviceRecordJoin, keyNumber0, sequence1),
		{
			name: vecMessageJoinRequest,
			sources: []source{
				chained("key", vecJoinRequestKey),
				fixed("nonce", pattern(0xb0, exchangeNonceLen)),
				chained("payload", vecDeviceRecordJoin),
			},
			compute: func(in [][]byte) ([]byte, error) {
				return exchangeMessage(kindJoinRequest, in[0], in[1], in[2])
			},
		},
		{
			name: vecMessageJoinAnswer,
			sources: []source{
				chained("key", vecJoinAnswerKey),
				fixed("nonce", pattern(0xc0, exchangeNonceLen)),
				chained("payload", vecDeviceRecordJoin),
			},
			compute: func(in [][]byte) ([]byte, error) {
				return exchangeMessage(kindJoinAnswer, in[0], in[1], in[2])
			},
		},
		record(vecDeviceRecordMember, keyNumber5, sequence2),
		{
			name: vecDeviceRecordSignature,
			sources: []source{
				fixed("seed", seedA),
				chained("record", vecDeviceRecordMember),
			},
			compute: func(in [][]byte) ([]byte, error) { return signRecord(in[0], in[1]) },
		},
		{
			name: vecContactRelayPrivateKey,
			sources: []source{
				fixed("session_part", session),
				fixed("device_id", idA),
			},
			compute: func(in [][]byte) ([]byte, error) { return contactRelayKey(in[0], in[1]) },
		},
		{
			name:    vecContactRelayAddress,
			sources: []source{chained("private_key", vecContactRelayPrivateKey)},
			compute: func(in [][]byte) ([]byte, error) { return x25519Public(in[0]) },
		},
		{
			name: vecContactSealKey,
			sources: []source{
				fixed("session_part", session),
				fixed("recipient_id", idB),
			},
			compute: func(in [][]byte) ([]byte, error) { return contactSealKey(in[0], in[1]) },
		},
		{
			name: vecMessageIntroduction,
			sources: []source{
				chained("key", vecContactSealKey),
				fixed("nonce", pattern(0xd0, exchangeNonceLen)),
				chained("record", vecDeviceRecordMember),
				chained("signature", vecDeviceRecordSignature),
				fixed("addition", []byte("signed addition, defined by KR-023")),
			},
			compute: func(in [][]byte) ([]byte, error) {
				payload, err := signedRecordPayload(in[2], in[3], in[4])
				if err != nil {
					return nil, err
				}
				return exchangeMessage(kindIntroduction, in[0], in[1], payload)
			},
		},
		{
			name: vecMessageIntroAnswer,
			sources: []source{
				chained("key", vecContactSealKey),
				fixed("nonce", pattern(0xe0, exchangeNonceLen)),
				chained("record", vecDeviceRecordMember),
				chained("signature", vecDeviceRecordSignature),
			},
			compute: func(in [][]byte) ([]byte, error) {
				payload, err := signedRecordPayload(in[2], in[3], nil)
				if err != nil {
					return nil, err
				}
				return exchangeMessage(kindIntroductionAnswer, in[0], in[1], payload)
			},
		},
		{
			name: vecMessageRemoval,
			sources: []source{
				chained("key", vecContactSealKey),
				fixed("nonce", pattern(0xf0, exchangeNonceLen)),
				fixed("removal", []byte("signed removal, defined by KR-023")),
			},
			compute: func(in [][]byte) ([]byte, error) {
				return exchangeMessage(kindRemoval, in[0], in[1], in[2])
			},
		},
		{
			name: vecLocalDeviceTag,
			sources: []source{
				fixed("session_part", session),
				fixed("salt", salt),
				fixed("device_id", idA),
			},
			compute: func(in [][]byte) ([]byte, error) { return localDeviceTag(in[0], in[1], in[2]) },
		},
		{
			name: vecRegionRank,
			sources: []source{
				fixed("session_part", session),
				fixed("region", binary.BigEndian.AppendUint16(nil, 4)),
			},
			compute: func(in [][]byte) ([]byte, error) {
				r, err := regionOf("region", in[1])
				if err != nil {
					return nil, err
				}
				return regionRank(in[0], r)
			},
		},
		{
			name: vecRelayOrder,
			sources: []source{
				fixed("session_part", session),
				fixed("group_regions", regionBytes([]uint16{10, 4, 25})),
				fixed("list_regions", regionBytes([]uint16{1, 2, 4, 5, 7, 10, 12, 15, 18, 21, 25})),
			},
			compute: func(in [][]byte) ([]byte, error) { return relayOrderBytes(in[0], in[1], in[2]) },
		},
		{
			name: vecReplacementOrder,
			sources: []source{
				fixed("session_part", session),
				fixed("list_regions", regionBytes([]uint16{1, 2, 5, 7, 12, 15, 18, 25})),
			},
			compute: func(in [][]byte) ([]byte, error) { return relayOrderBytes(in[0], nil, in[1]) },
		},
		{
			name: vecRelayWait,
			sources: []source{
				fixed("refusals", binary.BigEndian.AppendUint32(nil, 9)),
				fixed("random", binary.BigEndian.AppendUint16(nil, 0x8000)),
			},
			compute: func(in [][]byte) ([]byte, error) {
				if err := need("refusals", in[0], 4); err != nil {
					return nil, err
				}
				if err := need("random", in[1], 2); err != nil {
					return nil, err
				}
				ms, err := relayWait(binary.BigEndian.Uint32(in[0]), binary.BigEndian.Uint16(in[1]))
				if err != nil {
					return nil, err
				}
				return binary.BigEndian.AppendUint32(nil, ms), nil
			},
		},
	}, nil
}
