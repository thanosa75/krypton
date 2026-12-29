package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// flipMask is the mask of the byte changes of the tests. X25519 ignores some
// bits of its private key, so a mask in those bits would not change the output.
const flipMask = 0x10

// flipPositions returns the positions to change in an input of n bytes: all of
// them up to 64 bytes, and the first, middle and last one otherwise.
func flipPositions(n int) []int {
	if n <= 64 {
		all := make([]int, n)
		for i := range all {
			all[i] = i
		}
		return all
	}
	return []int{0, n / 2, n - 1}
}

// specText reads doc/PEER_SPEC.md, which the vectors must follow.
func specText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "PEER_SPEC.md"))
	if err != nil {
		t.Fatalf("read the specification: %v", err)
	}
	return string(raw)
}

// TestSpecNamesAppear checks that every label, vector name, message name and
// error code used by the generator is written in the specification.
func TestSpecNamesAppear(t *testing.T) {
	spec := specText(t)
	var names []string
	names = append(names, labelPrefix, labelGroupSessionPart, labelGroupEntryPart, labelProofKey,
		labelEntryKey, labelDeliverSession, labelDeliverGroupKey, labelDeliverVaultKey,
		labelProofDialler, labelProofListener, labelExporter)
	names = append(names, hpkeVersionLabel, hpkeLabelPSKIDHash, hpkeLabelInfoHash,
		hpkeLabelSecret, hpkeLabelKey, hpkeLabelBaseNonce)
	names = append(names, vecNames()...)
	for _, n := range frameNames {
		names = append(names, n)
	}
	for _, n := range errorNames {
		names = append(names, n)
	}
	for _, n := range names {
		if !strings.Contains(spec, "`"+n+"`") {
			t.Errorf("%q is used by the generator but is not written in backticks in PEER_SPEC.md", n)
		}
	}
	for _, n := range []string{"65,536", "8,192", "10,000", strconv.FormatUint(minTimeMs, 10), strconv.FormatUint(maxTimeMs, 10)} {
		if !strings.Contains(spec, n) {
			t.Errorf("PEER_SPEC.md does not contain the limit %s", n)
		}
	}
}

// specHeaderRow returns the value of the row of a header table whose first
// cell is key, and reports whether the row exists.
func specHeaderRow(spec, key string) (string, bool) {
	for _, line := range strings.Split(spec, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) >= 3 && strings.TrimSpace(cells[1]) == key {
			return strings.TrimSpace(cells[2]), true
		}
	}
	return "", false
}

// TestOtherSecretsLockRule checks that P-44 covers the group signing private
// key and the recovery secret: unavailable while locked and removed from memory
// at lock.
func TestOtherSecretsLockRule(t *testing.T) {
	spec := specText(t)
	_, rest, found := strings.Cut(spec, "**P-44**")
	if !found {
		t.Fatal("P-44 is missing from the specification")
	}
	body, _, _ := strings.Cut(rest, "\n\n")
	for _, s := range []string{
		"group signing private key and the recovery secret",
		"unavailable while the group is locked",
		"removed from memory at lock",
	} {
		if !strings.Contains(body, s) {
			t.Errorf("P-44 does not contain %q", s)
		}
	}
}

// TestSpecHeader checks that PEER_SPEC.md states the version of the generator
// and that it is reviewed, and that peer.json carries the same version.
func TestSpecHeader(t *testing.T) {
	spec := specText(t)
	version, ok := specHeaderRow(spec, "Specification version")
	if !ok || version != strconv.Itoa(specVersion) {
		t.Errorf("PEER_SPEC.md says version %q, the generator says %d", version, specVersion)
	}
	status, ok := specHeaderRow(spec, "Status")
	if !ok || !strings.Contains(status, "reviewed in KR-025") || strings.Contains(status, "draft") {
		t.Errorf("PEER_SPEC.md status is %q, want it to say reviewed in KR-025", status)
	}
	raw, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read %s: %v", outputPath, err)
	}
	var f struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse %s: %v", outputPath, err)
	}
	if f.Version != specVersion {
		t.Errorf("%s says version %d, the generator says %d", outputPath, f.Version, specVersion)
	}
}

// vecNames lists the vector names as constants, in order.
func vecNames() []string {
	return []string{
		vecTransportPublicKey, vecDeviceIdentifier, vecCertificate, vecReceivingPublicKey,
		vecGroupSessionPart, vecGroupEntryPart, vecProofKey, vecEntryKey,
		vecDeliverSessionPart, vecDeliverGroupKey, vecDeliverVaultKey,
		vecProofDialler, vecProofListener, vecMessageProof, vecMessageClockRequest,
		vecMessageClockResp, vecMessageRefuse, vecMessageData, vecClockDifference,
	}
}

// TestVectorOrder checks the names and order of the vectors against the list of
// PEER_SPEC.md, section 10.
func TestVectorOrder(t *testing.T) {
	vs, err := build()
	if err != nil {
		t.Fatal(err)
	}
	want := vecNames()
	if len(vs) != len(want) {
		t.Fatalf("got %d vectors, want %d", len(vs), len(want))
	}
	for i, c := range vs {
		if c.def.name != want[i] {
			t.Errorf("vector %d is %s, want %s", i+1, c.def.name, want[i])
		}
	}
}

// TestGenerateIsDeterministic checks that two runs give the same bytes.
func TestGenerateIsDeterministic(t *testing.T) {
	a, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("two runs of generate differ")
	}
}

// TestSizes checks the sizes of the outputs against the specification.
func TestSizes(t *testing.T) {
	vs, err := build()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		vecTransportPublicKey:  mldsaPublicKeyLen,
		vecDeviceIdentifier:    identifierLength,
		vecReceivingPublicKey:  hpkePublicKeyLen,
		vecGroupSessionPart:    symmetricKeyLen,
		vecGroupEntryPart:      symmetricKeyLen,
		vecProofKey:            symmetricKeyLen,
		vecEntryKey:            symmetricKeyLen,
		vecDeliverSessionPart:  1168,
		vecDeliverGroupKey:     1168,
		vecDeliverVaultKey:     1168,
		vecProofDialler:        macLength,
		vecProofListener:       macLength,
		vecMessageProof:        headerLength + keyNumberLength + macLength,
		vecMessageClockRequest: headerLength + echoLength,
		vecMessageClockResp:    headerLength + echoLength + timeLength,
		vecMessageRefuse:       headerLength + codeLength,
		vecClockDifference:     timeLength,
	}
	for _, c := range vs {
		if n, ok := want[c.def.name]; ok && len(c.output) != n {
			t.Errorf("%s has %d bytes, want %d", c.def.name, len(c.output), n)
		}
	}
	for _, c := range vs {
		if c.def.name == vecCertificate && (len(c.output) == 0 || len(c.output) > maxCertificate) {
			t.Errorf("certificate has %d bytes, want at most %d", len(c.output), maxCertificate)
		}
		if c.def.name == vecMessageData && len(c.output) != headerLength+len(c.inputs[0]) {
			t.Errorf("DATA frame has %d bytes", len(c.output))
		}
	}
}

// TestFrameHeaders checks the version, type and length of the frame vectors.
func TestFrameHeaders(t *testing.T) {
	vs, err := build()
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]frameType{
		vecMessageProof:        frameProof,
		vecMessageClockRequest: frameClockRequest,
		vecMessageClockResp:    frameClockResponse,
		vecMessageRefuse:       frameRefuse,
		vecMessageData:         frameData,
	}
	for _, c := range vs {
		ft, ok := types[c.def.name]
		if !ok {
			continue
		}
		if c.output[0] != protocolVersion || c.output[1] != byte(ft) {
			t.Errorf("%s header is %x %x", c.def.name, c.output[0], c.output[1])
		}
		if int(binary.BigEndian.Uint32(c.output[2:6])) != len(c.output)-headerLength {
			t.Errorf("%s declares the wrong payload length", c.def.name)
		}
	}
}

// TestCertificate checks that the certificate parses, is ML-DSA-65, and that
// its public key hashes to the device identifier.
func TestCertificate(t *testing.T) {
	vs, err := build()
	if err != nil {
		t.Fatal(err)
	}
	var der, id []byte
	for _, c := range vs {
		switch c.def.name {
		case vecCertificate:
			der = c.output
		case vecDeviceIdentifier:
			id = c.output
		}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if cert.Subject.CommonName != commonName || cert.Issuer.CommonName != commonName {
		t.Errorf("names are %q and %q", cert.Subject.CommonName, cert.Issuer.CommonName)
	}
	pk, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("public key is %T, want *mldsa.PublicKey", cert.PublicKey)
	}
	h := sha256.Sum256(pk.Bytes())
	if !bytes.Equal(h[:], id) {
		t.Error("the public key of the certificate does not hash to the device identifier")
	}
}

// TestFlippedByteChangesOutput changes one byte of every input and checks that
// the output changes or that the computation fails.
func TestFlippedByteChangesOutput(t *testing.T) {
	vs, err := build()
	if err != nil {
		t.Fatal(err)
	}
	checkFlippedBytes(t, vs)
}

// checkFlippedBytes changes one byte of every input of the vectors and checks
// that each output changes or that its computation fails.
func checkFlippedBytes(t *testing.T, vs []computed) {
	t.Helper()
	for _, c := range vs {
		for i := range c.inputs {
			for _, pos := range flipPositions(len(c.inputs[i])) {
				in := slices.Clone(c.inputs)
				in[i] = bytes.Clone(c.inputs[i])
				in[i][pos] ^= flipMask
				out, err := c.def.run(in)
				if err == nil && bytes.Equal(out, c.output) {
					t.Errorf("%s: changing byte %d of input %s does not change the output", c.def.name, pos, c.def.sources[i].name)
				}
			}
		}
	}
}

// TestProofsDifferByRoleAndKey checks that the proofs of the two roles differ,
// and that the proofs under two key numbers with two proof keys differ.
func TestProofsDifferByRoleAndKey(t *testing.T) {
	key := pattern(0x01, symmetricKeyLen)
	other := pattern(0x02, symmetricKeyLen)
	exporter := pattern(0x03, exporterLength)
	d := pattern(0x04, identifierLength)
	l := pattern(0x05, identifierLength)
	kn5 := binary32(5)
	kn4 := binary32(4)

	dialler, err := groupProof(labelProofDialler, key, kn5, exporter, d, l)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := groupProof(labelProofListener, key, kn5, exporter, d, l)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(dialler, listener) {
		t.Error("the dialler and listener proofs are equal")
	}
	under5, err := groupProof(labelProofDialler, key, kn5, exporter, d, l)
	if err != nil {
		t.Fatal(err)
	}
	under4, err := groupProof(labelProofDialler, other, kn4, exporter, d, l)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(under5, under4) {
		t.Error("proofs under two key numbers and two keys are equal")
	}
	again, err := groupProof(labelProofDialler, key, kn5, exporter, d, l)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, dialler) {
		t.Error("the same inputs give different proofs")
	}
}

// binary32 returns a 4-byte key number.
func binary32(v uint32) []byte {
	return binary.BigEndian.AppendUint32(nil, v)
}

// TestRefusedInputs checks the error of each computation for invalid values.
func TestRefusedInputs(t *testing.T) {
	seed32 := pattern(0x10, 32)
	short := pattern(0x10, 31)
	zero := make([]byte, 4)
	cases := []struct {
		name string
		run  func() ([]byte, error)
	}{
		{"transport seed too short", func() ([]byte, error) { return transportPublicKey(short) }},
		{"identifier of a short key", func() ([]byte, error) { return deviceIdentifier(short) }},
		{"certificate of a short seed", func() ([]byte, error) { return certificateDER(short) }},
		{"HPKE key of a short seed", func() ([]byte, error) { return hpkePublicKey(short) }},
		{"session part of a short key", func() ([]byte, error) { return sessionPart(short) }},
		{"entry part of a short key", func() ([]byte, error) { return entryPart(short) }},
		{"proof key of a short part", func() ([]byte, error) { return proofKey(short) }},
		{"entry key with a short vault key", func() ([]byte, error) { return entryKey(seed32, short) }},
		{"proof with key number 0", func() ([]byte, error) {
			return groupProof(labelProofDialler, seed32, zero, seed32, pattern(0, 32), pattern(1, 32))
		}},
		{"proof with a short exporter", func() ([]byte, error) {
			return groupProof(labelProofDialler, seed32, binary32(1), short, pattern(0, 32), pattern(1, 32))
		}},
		{"deliver with key number 0", func() ([]byte, error) {
			return deliverKey(labelDeliverSession, seed32, pattern(0, 32), pattern(0, 32), pattern(0, 32), zero, seed32)
		}},
		{"deliver with a short plaintext", func() ([]byte, error) {
			return deliverKey(labelDeliverSession, seed32, pattern(0, 32), pattern(0, 32), pattern(0, 32), binary32(1), short)
		}},
		{"message proof with key number 0", func() ([]byte, error) {
			return messageProof(zero, pattern(0, macLength))
		}},
		{"message proof with a short MAC", func() ([]byte, error) { return messageProof(binary32(1), short) }},
		{"clock request with a short echo", func() ([]byte, error) { return messageClockRequest(short[:7]) }},
		{"clock response with a short echo", func() ([]byte, error) {
			return messageClockResponse(short[:7], binary64(1798761600000))
		}},
		{"clock response with a time before 2020", func() ([]byte, error) {
			return messageClockResponse(pattern(0, echoLength), binary64(minTimeMs-1))
		}},
		{"clock response with a time after 2100", func() ([]byte, error) {
			return messageClockResponse(pattern(0, echoLength), binary64(maxTimeMs+1))
		}},
		{"refusal code 0", func() ([]byte, error) { return messageRefuse([]byte{0, 0}) }},
		{"refusal code 1", func() ([]byte, error) { return messageRefuse([]byte{0, 1}) }},
		{"refusal code 3", func() ([]byte, error) { return messageRefuse([]byte{0, 3}) }},
		{"refusal code 9", func() ([]byte, error) { return messageRefuse([]byte{0, 9}) }},
		{"refusal code 11", func() ([]byte, error) { return messageRefuse([]byte{0, 11}) }},
		{"refusal code of one byte", func() ([]byte, error) { return messageRefuse([]byte{4}) }},
		{"empty DATA", func() ([]byte, error) { return messageData(nil) }},
		{"DATA above 65,536 bytes", func() ([]byte, error) { return messageData(make([]byte, maxFramePayload+1)) }},
		{"clock difference with an invalid own time", func() ([]byte, error) {
			return clockDifference(binary64(minTimeMs-1), binary32(0), binary64(minTimeMs))
		}},
		{"clock difference with an invalid peer time", func() ([]byte, error) {
			return clockDifference(binary64(minTimeMs), binary32(0), binary64(maxTimeMs+1))
		}},
		{"clock difference above 10,000 ms", func() ([]byte, error) {
			return clockDifference(binary64(minTimeMs), binary32(10001), binary64(minTimeMs))
		}},
		{"clock difference with a short round trip", func() ([]byte, error) {
			return clockDifference(binary64(minTimeMs), binary32(0)[:3], binary64(minTimeMs))
		}},
	}
	for _, c := range cases {
		if _, err := c.run(); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
	// The valid edges must not fail.
	if _, err := messageData(make([]byte, maxFramePayload)); err != nil {
		t.Errorf("DATA of 65,536 bytes: %v", err)
	}
	if _, err := messageRefuse([]byte{0, 2}); err != nil {
		t.Errorf("refusal code 2: %v", err)
	}
	if _, err := messageRefuse([]byte{0, 10}); err != nil {
		t.Errorf("refusal code 10: %v", err)
	}
	if _, err := clockDifference(binary64(minTimeMs), binary32(10000), binary64(maxTimeMs)); err != nil {
		t.Errorf("round trip of 10,000 ms: %v", err)
	}
}

// binary64 returns an 8-byte time or echo value.
func binary64(v uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, v)
}

// TestTimeRange checks the first and last valid times.
func TestTimeRange(t *testing.T) {
	if err := validTime(minTimeMs); err != nil {
		t.Errorf("2020-01-01: %v", err)
	}
	if err := validTime(maxTimeMs); err != nil {
		t.Errorf("2100-01-01: %v", err)
	}
	if err := validTime(minTimeMs - 1); err == nil {
		t.Error("a time before 2020 is valid")
	}
	if err := validTime(maxTimeMs + 1); err == nil {
		t.Error("a time after 2100 is valid")
	}
}

// TestClockDifferenceExamples checks the sign and the rounding of the difference.
func TestClockDifferenceExamples(t *testing.T) {
	own := uint64(1798761600000)
	cases := []struct {
		name string
		rt   uint32
		peer uint64
		want uint64 // the two's complement of the difference
	}{
		{"peer ahead by 119 s", 0, own + 119000, 119000},
		{"peer ahead by 121 s", 0, own + 121000, 121000},
		{"peer behind by 29 s", 0, own - 29000, ^uint64(29000 - 1)},
		{"peer behind by 31 s", 0, own - 31000, ^uint64(31000 - 1)},
		{"round trip of 3 ms rounds down", 3, own + 10, 10 - 1},
		{"peer equal to own time plus half the round trip", 400, own + 200, 0},
	}
	for _, c := range cases {
		out, err := clockDifference(binary64(own), binary32(c.rt), binary64(c.peer))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := binary.BigEndian.Uint64(out); got != c.want {
			t.Errorf("%s: got %x, want %x", c.name, got, c.want)
		}
	}
}

// TestDeliverAndHPKEDoNotLeakKeys is a smoke check that the output of a delivery
// is not the plaintext.
func TestDeliverOutputHidesPlaintext(t *testing.T) {
	vs, err := build()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range vs {
		if c.def.name != vecDeliverSessionPart {
			continue
		}
		if bytes.Contains(c.output, c.inputs[5]) {
			t.Error("the delivery contains the plaintext")
		}
	}
}

// asyncConn is one end of a net.Pipe whose writes return at once. A net.Pipe
// write waits for the peer to read it, so when one side of a failed handshake
// sends an alert while the other side is still writing, both wait forever. The
// queue keeps the order of the writes.
type asyncConn struct {
	net.Conn
	queue     chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

// newAsyncConn starts the writer goroutine of a net.Pipe end.
func newAsyncConn(c net.Conn) *asyncConn {
	a := &asyncConn{Conn: c, queue: make(chan []byte, 256), done: make(chan struct{})}
	go func() {
		for {
			select {
			case b := <-a.queue:
				if _, err := c.Write(b); err != nil {
					return
				}
			case <-a.done:
				return
			}
		}
	}()
	return a
}

// Write queues a copy of p and returns at once.
func (a *asyncConn) Write(p []byte) (int, error) {
	select {
	case a.queue <- bytes.Clone(p):
		return len(p), nil
	case <-a.done:
		return 0, io.ErrClosedPipe
	}
}

// Close stops the writer and closes the pipe end.
func (a *asyncConn) Close() error {
	var err error
	a.closeOnce.Do(func() {
		close(a.done)
		err = a.Conn.Close()
	})
	return err
}

// tlsResult holds what one side of a handshake reports.
type tlsResult struct {
	state tls.ConnectionState
	err   error
}

// pinPeer returns a VerifyConnection that accepts only a peer whose ML-DSA-65
// public key hashes to the expected identifier.
func pinPeer(expected []byte) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("the peer sent no certificate")
		}
		pk, ok := cs.PeerCertificates[0].PublicKey.(*mldsa.PublicKey)
		if !ok {
			return fmt.Errorf("the peer key is %T", cs.PeerCertificates[0].PublicKey)
		}
		h := sha256.Sum256(pk.Bytes())
		if !bytes.Equal(h[:], expected) {
			return errors.New("the peer identifier is not the expected one")
		}
		return nil
	}
}

// testIdentity returns a certificate of a seed, and the identifier of its key.
func testIdentity(t *testing.T, seed []byte) (tls.Certificate, []byte) {
	t.Helper()
	der, err := certificateDER(seed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := transportKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	id, err := deviceIdentifier(key.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, id
}

// handshake runs a TLS 1.3 handshake of the server and the client over net.Pipe.
// The server expects serverPin for the client, and the client expects clientPin
// for the server.
func handshake(t *testing.T, serverCert, clientCert tls.Certificate, serverPin, clientPin []byte) (tlsResult, tlsResult) {
	t.Helper()
	serverConf := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{alpnProtocol},
		Certificates:           []tls.Certificate{serverCert},
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection:       pinPeer(serverPin),
	}
	clientConf := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{alpnProtocol},
		Certificates:           []tls.Certificate{clientCert},
		SessionTicketsDisabled: true,
		// The identity is checked by pinPeer, because the certificate is self-signed.
		InsecureSkipVerify: true, //nolint:gosec // self-signed certificates, pinned by VerifyConnection
		VerifyConnection:   pinPeer(clientPin),
	}
	cRaw, sRaw := net.Pipe()
	cSide := newAsyncConn(cRaw)
	sSide := newAsyncConn(sRaw)
	defer func() { _ = cSide.Close() }()
	defer func() { _ = sSide.Close() }()

	serverDone := make(chan tlsResult, 1)
	go func() {
		conn := tls.Server(sSide, serverConf)
		err := conn.Handshake()
		serverDone <- tlsResult{state: conn.ConnectionState(), err: err}
		if err != nil {
			_ = sSide.Close()
		}
	}()
	conn := tls.Client(cSide, clientConf)
	clientErr := conn.Handshake()
	if clientErr != nil {
		_ = cSide.Close()
	}
	client := tlsResult{state: conn.ConnectionState(), err: clientErr}
	return <-serverDone, client
}

// alpnProtocol is the application protocol of the peer connections.
const alpnProtocol = "krypton-peer"

// TestTLSHandshake checks the TLS 1.3 profile: the key exchange, the protocol,
// the pinned identities and the exported keying material.
func TestTLSHandshake(t *testing.T) {
	serverCert, serverID := testIdentity(t, pattern(0x10, seedLength))
	clientCert, clientID := testIdentity(t, pattern(0x40, seedLength))

	server, client := handshake(t, serverCert, clientCert, clientID, serverID)
	if server.err != nil {
		t.Fatalf("server handshake: %v", server.err)
	}
	if client.err != nil {
		t.Fatalf("client handshake: %v", client.err)
	}
	for name, cs := range map[string]tls.ConnectionState{"server": server.state, "client": client.state} {
		if cs.Version != tls.VersionTLS13 {
			t.Errorf("%s: version %x, want TLS 1.3", name, cs.Version)
		}
		if cs.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s: key exchange %v, want X25519MLKEM768", name, cs.CurveID)
		}
		if cs.NegotiatedProtocol != alpnProtocol {
			t.Errorf("%s: protocol %q, want %q", name, cs.NegotiatedProtocol, alpnProtocol)
		}
	}
	serverKey, err := server.state.ExportKeyingMaterial(labelExporter, nil, exporterLength)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := client.state.ExportKeyingMaterial(labelExporter, nil, exporterLength)
	if err != nil {
		t.Fatal(err)
	}
	if len(serverKey) != exporterLength || !bytes.Equal(serverKey, clientKey) {
		t.Fatal("the exported keying material differs between the two sides")
	}

	server2, client2 := handshake(t, serverCert, clientCert, clientID, serverID)
	if server2.err != nil || client2.err != nil {
		t.Fatalf("second handshake: %v, %v", server2.err, client2.err)
	}
	again, err := client2.state.ExportKeyingMaterial(labelExporter, nil, exporterLength)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(again, clientKey) {
		t.Error("two sessions export the same keying material")
	}
}

// TestTLSWrongIdentifierFails checks that a handshake fails when a side expects
// an identifier that the other side does not have.
func TestTLSWrongIdentifierFails(t *testing.T) {
	serverCert, serverID := testIdentity(t, pattern(0x10, seedLength))
	clientCert, clientID := testIdentity(t, pattern(0x40, seedLength))
	wrong := pattern(0xee, identifierLength)

	// The client expects a wrong identifier for the server.
	_, client := handshake(t, serverCert, clientCert, clientID, wrong)
	if client.err == nil {
		t.Error("the client accepted a server with another identifier")
	}
	// The server expects a wrong identifier for the client.
	server, _ := handshake(t, serverCert, clientCert, wrong, serverID)
	if server.err == nil {
		t.Error("the server accepted a client with another identifier")
	}
}

// TestHexIsLowerCase checks that every hex field of peer.json is lower case.
func TestHexIsLowerCase(t *testing.T) {
	data, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, v := range doc.Vectors {
		for _, in := range v.Inputs {
			if raw, err := hex.DecodeString(in.Hex); err != nil || hex.EncodeToString(raw) != in.Hex {
				t.Errorf("%s input %s is not lower case hex", v.Name, in.Name)
			}
		}
		if raw, err := hex.DecodeString(v.Output); err != nil || hex.EncodeToString(raw) != v.Output {
			t.Errorf("%s output is not lower case hex", v.Name)
		}
	}
}
