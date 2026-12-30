package peer

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// errRandom is the failure of the random source in the tests.
var errRandom = errors.New("random source failed")

// limitedReader gives n bytes and then fails, as a random source that breaks down.
type limitedReader struct {
	left int
}

func (r *limitedReader) Read(p []byte) (int, error) {
	if r.left <= 0 {
		return 0, errRandom
	}
	n := min(len(p), r.left)
	for i := range n {
		p[i] = 0x33
	}
	r.left -= n
	return n, nil
}

// markerReader gives the marker as each of the five seeds of Create.
func markerReader() io.Reader {
	parts := make([]io.Reader, len(identityKeys))
	for i := range parts {
		parts[i] = strings.NewReader(secretMarker)
	}
	return io.MultiReader(parts...)
}

// createdStore returns a store that holds one new identity of the group keyNumber.
func createdStore(t *testing.T, keyNumber uint32) *memoryStore {
	t.Helper()
	store := newMemoryStore()
	if _, err := Create(t.Context(), store, keyNumber); err != nil {
		t.Fatal(err)
	}
	return store
}

// identityNames returns the ten names that Create stores for a group key number.
func identityNames(keyNumber uint32) []Name {
	names := make([]Name, 0, 2*len(identityKeys))
	for _, key := range identityKeys {
		names = append(names, nameOf(key, false, keyNumber), nameOf(key, true, keyNumber))
	}
	return names
}

// allZero reports whether every byte of b is zero.
func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// vectorFile is the layout of the JSON files of doc/vectors.
type vectorFile struct {
	Vectors []struct {
		Name   string `json:"name"`
		Inputs []struct {
			Name string `json:"name"`
			Hex  string `json:"hex"`
		} `json:"inputs"`
		Output string `json:"output"`
	} `json:"vectors"`
}

// vectorBytes returns the output of a vector, or its input when input is not empty.
// The values are read from the committed files and are not copied into the tests.
func vectorBytes(t *testing.T, file, vector, input string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "doc", "vectors", file)) // #nosec G304 -- fixed path of a committed test vector file
	if err != nil {
		t.Fatal(err)
	}
	var doc vectorFile
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	for _, v := range doc.Vectors {
		if v.Name != vector {
			continue
		}
		text := v.Output
		if input != "" {
			text = ""
			for _, in := range v.Inputs {
				if in.Name == input {
					text = in.Hex
				}
			}
		}
		if text == "" {
			t.Fatalf("vector %s of %s has no %q", vector, file, input)
		}
		b, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	t.Fatalf("vector %s not found in %s", vector, file)
	return nil
}

// TestCreateMatchesVectors checks the device identifier and the public halves against the committed vectors.
func TestCreateMatchesVectors(t *testing.T) {
	transportSeed := vectorBytes(t, "peer.json", "transport-public-key", "seed")
	receivingSeed := vectorBytes(t, "peer.json", "receiving-public-key", "receiving_seed")
	networkPrivate := vectorBytes(t, "network.json", "network-public-key", "private_key")
	wantTransport := vectorBytes(t, "peer.json", "transport-public-key", "")
	wantID := vectorBytes(t, "peer.json", "device-identifier", "")
	wantReceiving := vectorBytes(t, "peer.json", "receiving-public-key", "")
	wantNetwork := vectorBytes(t, "network.json", "network-public-key", "")

	filler1 := bytes.Repeat([]byte{0xa5}, seedLength)
	filler2 := bytes.Repeat([]byte{0x5a}, seedLength)
	// The order of the seeds is transport, record signing, receiving 1, receiving 2, network.
	random := io.MultiReader(
		bytes.NewReader(transportSeed),
		bytes.NewReader(filler1),
		bytes.NewReader(receivingSeed),
		bytes.NewReader(filler2),
		bytes.NewReader(networkPrivate),
	)
	store := newMemoryStore()
	id, err := create(t.Context(), store, 1, random)
	if err != nil {
		t.Fatal(err)
	}
	if got := id.PublicKey(KeyTransport); !bytes.Equal(got, wantTransport) {
		t.Errorf("transport public key differs from the vector")
	}
	if got := id.DeviceID(); !bytes.Equal(got[:], wantID) {
		t.Errorf("device identifier = %x, want the vector %x", got, wantID)
	}
	if got := id.DeviceID().String(); got != hex.EncodeToString(wantID) {
		t.Errorf("DeviceID().String() = %s, want %x", got, wantID)
	}
	if got := sha256.Sum256(wantTransport); !bytes.Equal(got[:], wantID) {
		t.Error("the vector of the identifier is not the hash of the vector of the transport key")
	}
	if got := id.PublicKey(KeyReceiving1); !bytes.Equal(got, wantReceiving) {
		t.Errorf("receiving pair 1 differs from the vector")
	}
	if got := id.PublicKey(KeyNetwork); !bytes.Equal(got, wantNetwork) {
		t.Errorf("network public key differs from the vector")
	}

	loaded, err := Load(t.Context(), store, 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.DeviceID() != id.DeviceID() {
		t.Error("Load gives another device identifier")
	}
	lengths := map[Key]int{KeyTransport: 1952, KeyRecordSigning: 1952, KeyReceiving1: 1216, KeyReceiving2: 1216, KeyNetwork: 32}
	for key, n := range lengths {
		if got := len(loaded.PublicKey(key)); got != n {
			t.Errorf("public half of %s has %d bytes, want %d", key, got, n)
		}
		if !bytes.Equal(loaded.PublicKey(key), id.PublicKey(key)) {
			t.Errorf("Load gives another public half of %s", key)
		}
	}
	if bytes.Equal(id.PublicKey(KeyTransport), id.PublicKey(KeyRecordSigning)) {
		t.Error("transport and record signing pairs are equal")
	}
	if bytes.Equal(id.PublicKey(KeyReceiving1), id.PublicKey(KeyReceiving2)) {
		t.Error("receiving pairs 1 and 2 are equal")
	}
	if got := store.putCount(); got != 1 {
		t.Errorf("Put was called %d times, want 1 for Create and none for Load", got)
	}
}

// TestTwoGroupsShareNothing pins S-1 and criterion 2: two groups on one device share no secret, public half or identifier.
func TestTwoGroupsShareNothing(t *testing.T) {
	storeA := newMemoryStore()
	storeB := newMemoryStore()
	a, err := Create(t.Context(), storeA, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Create(t.Context(), storeB, 1)
	if err != nil {
		t.Fatal(err)
	}
	if a.DeviceID() == b.DeviceID() {
		t.Error("two groups have the same device identifier")
	}
	storeA.mu.Lock()
	valuesA := map[string]bool{}
	for _, v := range storeA.items {
		valuesA[string(v)] = true
	}
	storeA.mu.Unlock()
	storeB.mu.Lock()
	defer storeB.mu.Unlock()
	for name, v := range storeB.items {
		if valuesA[string(v)] {
			t.Errorf("item %s of the second group equals an item of the first group", name.String())
		}
	}
	for _, key := range identityKeys {
		if bytes.Equal(a.PublicKey(key), b.PublicKey(key)) {
			t.Errorf("public half of %s is the same in both groups", key)
		}
	}
}

// TestAvailability pins S-6 for the stored marks: every stored name has the mark of the specification, and Create makes one Put.
func TestAvailability(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	id, err := Create(ctx, store, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := store.putCount(); got != 1 {
		t.Errorf("Create called Put %d times, want 1", got)
	}
	if err := id.StoreSessionPart(ctx, 1, bytes.Repeat([]byte{7}, sessionPartLength)); err != nil {
		t.Fatal(err)
	}
	want := map[Name]Availability{
		{Key: KeyTransport}:                           WhileLocked,
		{Key: KeyTransport, Public: true}:             Public,
		{Key: KeyRecordSigning}:                       OnlyOpen,
		{Key: KeyRecordSigning, Public: true}:         Public,
		{Key: KeyReceiving1}:                          WhileLocked,
		{Key: KeyReceiving1, Public: true}:            Public,
		{Key: KeyReceiving2}:                          OnlyOpen,
		{Key: KeyReceiving2, Public: true}:            Public,
		{Key: KeyNetwork, KeyNumber: 1}:               WhileLocked,
		{Key: KeyNetwork, Public: true, KeyNumber: 1}: Public,
		{Key: KeySessionPart, KeyNumber: 1}:           WhileLocked,
	}
	got := store.availabilities()
	if len(got) != 11 {
		t.Errorf("the store holds %d items, want 11", len(got))
	}
	for name, a := range want {
		if got[name] != a {
			t.Errorf("%s has availability %v, want %v", name.String(), got[name], a)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("unexpected item %s", name.String())
		}
	}
}

// asyncConn queues the writes of a net.Pipe end, so that both sides of a handshake can write at once.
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

// handshakeTimeout bounds each side of a handshake, so that a fault ends the test.
const handshakeTimeout = 20 * time.Second

// testServerName is the name in the certificates of the tests.
const testServerName = "krypton-peer-test"

// handshake runs a TLS 1.3 handshake of the server and the client over net.Pipe,
// with a deadline on both ends. It returns the state and the error of each side.
func handshake(t *testing.T, serverConf, clientConf *tls.Config) (serverState, clientState tls.ConnectionState, serverErr, clientErr error) {
	t.Helper()
	cRaw, sRaw := net.Pipe()
	deadline := time.Now().Add(handshakeTimeout)
	if err := cRaw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := sRaw.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	cSide := newAsyncConn(cRaw)
	sSide := newAsyncConn(sRaw)
	defer func() { _ = cSide.Close() }()
	defer func() { _ = sSide.Close() }()

	type result struct {
		state tls.ConnectionState
		err   error
	}
	serverDone := make(chan result, 1)
	go func() {
		conn := tls.Server(sSide, serverConf)
		err := conn.Handshake()
		serverDone <- result{state: conn.ConnectionState(), err: err}
	}()
	conn := tls.Client(cSide, clientConf)
	clientErr = conn.Handshake()
	clientState = conn.ConnectionState()
	if clientErr != nil {
		_ = cSide.Close()
	}
	server := <-serverDone
	return server.state, clientState, server.err, clientErr
}

// pinPeer returns a VerifyConnection that accepts only a peer whose ML-DSA-65
// public key hashes to the expected identifier (P-08).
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

// selfSigned returns a certificate of the key, which signs itself, and its parsed form.
func selfSigned(t *testing.T, key *mldsa.PrivateKey) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: testServerName},
		DNSNames:     []string{testServerName},
		NotBefore:    time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// TestLocked pins criterion 4: while the group is locked, SignRecord gives CodeLocked,
// Load works, the transport key opens a TLS 1.3 session with X25519MLKEM768, and
// the items that the specification marks as usable while locked can be read.
func TestLocked(t *testing.T) {
	ctx := t.Context()
	storeA := newMemoryStore()
	a, err := Create(ctx, storeA, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Create(ctx, newMemoryStore(), 1)
	if err != nil {
		t.Fatal(err)
	}
	session := bytes.Repeat([]byte{9}, sessionPartLength)
	if err := a.StoreSessionPart(ctx, 1, session); err != nil {
		t.Fatal(err)
	}
	storeA.lock()

	_, err = a.SignRecord(ctx, []byte("record"))
	if codeOf(err) != CodeLocked {
		t.Fatalf("SignRecord while locked: %v, want %s", err, CodeLocked)
	}
	if !errors.Is(err, ErrLocked) {
		t.Errorf("SignRecord error does not match ErrLocked: %v", err)
	}
	loaded, err := Load(ctx, storeA, 1)
	if err != nil {
		t.Fatalf("Load while locked: %v", err)
	}
	if loaded.DeviceID() != a.DeviceID() {
		t.Error("Load while locked gives another identifier")
	}

	serverKey, err := a.signingKey(ctx, KeyTransport)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := b.signingKey(ctx, KeyTransport)
	if err != nil {
		t.Fatal(err)
	}
	serverCert, serverLeaf := selfSigned(t, serverKey)
	clientCert, clientLeaf := selfSigned(t, clientKey)
	serverPool := x509.NewCertPool()
	serverPool.AddCert(serverLeaf)
	clientPool := x509.NewCertPool()
	clientPool.AddCert(clientLeaf)
	aID := a.DeviceID()
	bID := b.DeviceID()
	serverConf := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{"krypton-peer"},
		Certificates:           []tls.Certificate{serverCert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              clientPool,
		SessionTicketsDisabled: true,
		VerifyConnection:       pinPeer(bID[:]),
	}
	clientConf := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{"krypton-peer"},
		Certificates:           []tls.Certificate{clientCert},
		RootCAs:                serverPool,
		ServerName:             testServerName,
		SessionTicketsDisabled: true,
		VerifyConnection:       pinPeer(aID[:]),
	}
	serverState, clientState, serverErr, clientErr := handshake(t, serverConf, clientConf)
	if serverErr != nil {
		t.Fatalf("server handshake while locked: %v", serverErr)
	}
	if clientErr != nil {
		t.Fatalf("client handshake while locked: %v", clientErr)
	}
	for name, cs := range map[string]tls.ConnectionState{"server": serverState, "client": clientState} {
		if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s: version %x, key exchange %v", name, cs.Version, cs.CurveID)
		}
	}

	for _, name := range []Name{{Key: KeySessionPart, KeyNumber: 1}, {Key: KeyNetwork, KeyNumber: 1}, {Key: KeyReceiving1}} {
		if _, err := readItem(ctx, storeA, name, seedLength); err != nil {
			t.Errorf("%s is not readable while locked: %v", name.String(), err)
		}
	}
	if _, err := readItem(ctx, storeA, Name{Key: KeyReceiving2}, seedLength); codeOf(err) != CodeLocked {
		t.Errorf("receiving pair 2 while locked: %v, want %s", err, CodeLocked)
	}

	storeA.unlock()
	msg := []byte("record bytes with their label")
	sig, err := a.SignRecord(ctx, msg)
	if err != nil {
		t.Fatalf("SignRecord after unlocking: %v", err)
	}
	if len(sig) != 3309 {
		t.Errorf("signature has %d bytes, want 3309", len(sig))
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), a.PublicKey(KeyRecordSigning))
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(pk, msg, sig, &mldsa.Options{}); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
}

// TestStoreFailures pins criterion 5 and S-2 (nothing is stored when Put fails) and S-3 (no replacement).
func TestStoreFailures(t *testing.T) {
	ctx := t.Context()
	for _, name := range identityNames(1) {
		t.Run("get fails "+name.String(), func(t *testing.T) {
			store := createdStore(t, 1)
			store.getErr[name] = errors.New("disk read failed")
			puts := store.putCount()
			id, err := Load(ctx, store, 1)
			if codeOf(err) != CodeStoreFailed {
				t.Errorf("error = %v, want %s", err, CodeStoreFailed)
			}
			if id != nil {
				t.Error("Load returned an identity with an error")
			}
			if store.putCount() != puts {
				t.Error("Load called Put")
			}
		})
		t.Run("removed "+name.String(), func(t *testing.T) {
			store := createdStore(t, 1)
			store.remove(name)
			puts := store.putCount()
			id, err := Load(ctx, store, 1)
			if codeOf(err) != CodeKeyMissing {
				t.Errorf("error = %v, want %s", err, CodeKeyMissing)
			}
			if id != nil {
				t.Error("Load returned an identity with an error")
			}
			if store.putCount() != puts {
				t.Error("Load called Put")
			}
		})
	}

	t.Run("empty store", func(t *testing.T) {
		id, err := Load(ctx, newMemoryStore(), 1)
		if codeOf(err) != CodeKeyMissing || id != nil {
			t.Errorf("Load on an empty store = %v, %v; want %s and nil", id, err, CodeKeyMissing)
		}
	})

	t.Run("put fails and stores nothing", func(t *testing.T) {
		store := newMemoryStore()
		store.putErr = errors.New("disk full")
		id, err := Create(ctx, store, 1)
		if codeOf(err) != CodeStoreFailed || id != nil {
			t.Errorf("Create = %v, %v; want %s and nil", id, err, CodeStoreFailed)
		}
		if n := len(store.availabilities()); n != 0 {
			t.Errorf("the store holds %d items after a failed Put, want 0", n)
		}
	})

	t.Run("put while locked", func(t *testing.T) {
		store := newMemoryStore()
		store.lock()
		id, err := Create(ctx, store, 1)
		if codeOf(err) != CodeLocked || id != nil || !errors.Is(err, ErrLocked) {
			t.Errorf("Create while locked = %v, %v; want %s and nil", id, err, CodeLocked)
		}
		if n := len(store.availabilities()); n != 0 {
			t.Errorf("the store holds %d items after a refused Put, want 0", n)
		}
	})

	t.Run("create on a store with an identity", func(t *testing.T) {
		store := createdStore(t, 1)
		before, err := Load(ctx, store, 1)
		if err != nil {
			t.Fatal(err)
		}
		values := map[Name][]byte{}
		for _, n := range identityNames(1) {
			values[n] = store.raw(n)
		}
		id, err := Create(ctx, store, 1)
		if codeOf(err) != CodeKeyExists || id != nil {
			t.Errorf("second Create = %v, %v; want %s and nil", id, err, CodeKeyExists)
		}
		after, err := Load(ctx, store, 1)
		if err != nil {
			t.Fatalf("Load after the refused Create: %v", err)
		}
		if after.DeviceID() != before.DeviceID() {
			t.Error("the refused Create replaced the identity")
		}
		for _, n := range identityNames(1) {
			if !bytes.Equal(store.raw(n), values[n]) {
				t.Errorf("item %s changed after the refused Create", n.String())
			}
		}
	})

	t.Run("context error from the store", func(t *testing.T) {
		store := createdStore(t, 1)
		store.getAllErr = context.Canceled
		_, err := Load(ctx, store, 1)
		if !errors.Is(err, context.Canceled) || codeOf(err) != CodeStoreFailed {
			t.Errorf("Load = %v, want context.Canceled with %s", err, CodeStoreFailed)
		}
	})

	for k := range len(identityKeys) {
		t.Run(fmt.Sprintf("random fails at seed %d", k), func(t *testing.T) {
			store := newMemoryStore()
			id, err := create(ctx, store, 1, &limitedReader{left: k * seedLength})
			if codeOf(err) != CodeKeyGeneration || id != nil {
				t.Errorf("create = %v, %v; want %s and nil", id, err, CodeKeyGeneration)
			}
			if !errors.Is(err, errRandom) {
				t.Errorf("error does not reach the random source failure: %v", err)
			}
			if store.putCount() != 0 {
				t.Error("Put was called after a failure of the random source")
			}
		})
	}
}

// TestMismatch pins criterion 7: a stored pair whose halves do not match is refused.
func TestMismatch(t *testing.T) {
	ctx := t.Context()
	for _, key := range identityKeys {
		pub := nameOf(key, true, 1)
		sec := nameOf(key, false, 1)
		t.Run("public half of "+string(key), func(t *testing.T) {
			store := createdStore(t, 1)
			other := createdStore(t, 1)
			store.set(pub, other.raw(pub))
			checkMismatch(t, ctx, store)
		})
		t.Run("secret of "+string(key), func(t *testing.T) {
			store := createdStore(t, 1)
			other := createdStore(t, 1)
			store.set(sec, other.raw(sec))
			checkMismatch(t, ctx, store)
		})
		t.Run("wrong lengths of "+string(key), func(t *testing.T) {
			store := createdStore(t, 1)
			store.set(pub, store.raw(pub)[:len(store.raw(pub))-1])
			checkMismatch(t, ctx, store)

			store = createdStore(t, 1)
			store.set(sec, store.raw(sec)[:seedLength-1])
			checkMismatch(t, ctx, store)
		})
	}

	// An OnlyOpen pair that is wrong is accepted by Load while the group is locked (the secret
	// cannot be read), and is refused at its first use after unlocking.
	for _, key := range []Key{KeyRecordSigning, KeyReceiving2} {
		t.Run("open only pair wrong while locked "+string(key), func(t *testing.T) {
			store := createdStore(t, 1)
			other := createdStore(t, 1)
			sec := nameOf(key, false, 1)
			store.set(sec, other.raw(sec))
			store.lock()
			id, err := Load(ctx, store, 1)
			if err != nil || id == nil {
				t.Fatalf("Load while locked = %v, %v; want success, because the pair is checked at use", id, err)
			}
			store.unlock()
			if key != KeyRecordSigning {
				// Receiving pair 2 has no use in this package yet, so the test checks the pair by hand.
				secret, err := readItem(ctx, store, sec, seedLength)
				if err != nil {
					t.Fatalf("read after unlocking: %v", err)
				}
				derived, err := publicHalf(key, secret)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(derived, id.PublicKey(key)) {
					t.Error("the wrong pair matches its public half after unlocking")
				}
				return
			}
			if _, err := id.SignRecord(ctx, []byte("record")); codeOf(err) != CodeKeyMismatch {
				t.Errorf("SignRecord after unlocking = %v, want %s", err, CodeKeyMismatch)
			}
		})
	}
}

// checkMismatch checks that Load refuses the store with CodeKeyMismatch and gives no identity.
func checkMismatch(t *testing.T, ctx context.Context, store *memoryStore) {
	t.Helper()
	id, err := Load(ctx, store, 1)
	if codeOf(err) != CodeKeyMismatch {
		t.Errorf("Load = %v, want %s", err, CodeKeyMismatch)
	}
	if id != nil {
		t.Error("Load returned an identity with an error")
	}
}

// secretForm is one way a secret can be printed, with a sample that shows the form in a real rendering.
type secretForm struct {
	name   string
	text   string
	sample string
}

// secretForms returns the forms in which the search of TestSecretsDoNotAppear looks for a value.
func secretForms(b []byte) []secretForm {
	dec := make([]string, len(b))
	goHex := make([]string, len(b))
	for i, c := range b {
		dec[i] = strconv.Itoa(int(c))
		goHex[i] = fmt.Sprintf("0x%02x", c)
	}
	jsonSample, _ := json.Marshal(b)
	return []secretForm{
		{name: "text", text: string(b), sample: fmt.Sprintf("[%s]", b)},
		{name: "lowercase hex", text: hex.EncodeToString(b), sample: fmt.Sprintf("%x", b)},
		{name: "uppercase hex", text: strings.ToUpper(hex.EncodeToString(b)), sample: fmt.Sprintf("%X", b)},
		{name: "base64", text: base64.StdEncoding.EncodeToString(b), sample: string(jsonSample)},
		{name: "decimal list", text: strings.Join(dec, " "), sample: strings.Trim(fmt.Sprintf("%v", b), "[]")},
		{name: "0x list", text: strings.Join(goHex, ", "), sample: fmt.Sprintf("%#v", b)},
	}
}

// TestSecretsDoNotAppear pins criterion 6: a secret does not appear in logs, error texts or %v output.
func TestSecretsDoNotAppear(t *testing.T) {
	marker := []byte(secretMarker)
	if len(marker) != seedLength {
		t.Fatalf("the marker has %d bytes, want %d", len(marker), seedLength)
	}
	ctx := t.Context()

	// The store logs its items while their values are live, as a careless caller could.
	var logs bytes.Buffer
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	textLogger := slog.New(slog.NewTextHandler(&logs, nil))
	jsonLogger := slog.New(slog.NewJSONHandler(&logs, nil))

	store := newMemoryStore()
	store.logger = textLogger
	id, err := create(ctx, store, 1, markerReader())
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	texts = append(texts, renderAll(id), renderAll(*id))
	if err := id.StoreSessionPart(ctx, 1, marker); err != nil {
		t.Fatal(err)
	}
	texts = append(texts, store.formatted...)

	failing := newMemoryStore()
	failing.logger = jsonLogger
	failing.putErr = fmt.Errorf("the disk refused %s", secretMarker)
	_, createErr := create(ctx, failing, 1, markerReader())
	texts = append(texts, renderAll(createErr))

	reading := newMemoryStore()
	reading.getAllErr = fmt.Errorf("read of %s failed", secretMarker)
	loadID, loadErr := Load(ctx, reading, 1)
	texts = append(texts, renderAll(loadErr), renderAll(loadID))

	mismatched := createdStore(t, 1)
	mismatched.set(nameOf(KeyTransport, false, 1), []byte(secretMarker[:seedLength-1]+"!"))
	_, mismatchErr := Load(ctx, mismatched, 1)
	texts = append(texts, renderAll(mismatchErr))

	sessionErr := id.StoreSessionPart(ctx, 1, append(bytes.Clone(marker), 'x'))
	texts = append(texts, renderAll(sessionErr))
	zeroErr := id.StoreSessionPart(ctx, 0, marker)
	texts = append(texts, renderAll(zeroErr))

	netStore := newMemoryStore()
	netID, err := create(ctx, netStore, 1, markerReader())
	if err != nil {
		t.Fatal(err)
	}
	netStore.putErr = fmt.Errorf("the disk refused %s", secretMarker)
	_, netErr := netID.newNetworkKey(ctx, 2, markerReader())
	texts = append(texts, renderAll(netErr), renderAll(netID))
	texts = append(texts, netStore.formatted...)

	// The caller's logs: the identity, its value, the errors, and the items in both handlers.
	slog.SetDefault(textLogger)
	slog.Info("identity", "id", id, "value", *id, "err", createErr, "load", loadErr, "mismatch", mismatchErr)
	slog.SetDefault(jsonLogger)
	slog.Info("identity", "id", id, "value", *id, "err", mismatchErr, "session", sessionErr, "zero", zeroErr)

	itemJSON, err := json.Marshal(Item{Name: Name{Key: KeyTransport}, Availability: WhileLocked, value: marker})
	if err != nil {
		t.Fatal(err)
	}

	haystack := logs.String() + "\n" + strings.Join(texts, "\n") + "\n" + string(itemJSON)
	for _, want := range []string{"peer.Identity(", "peer.Item(transport/secret", "STORE_FAILED", "KEY_MISMATCH"} {
		if !strings.Contains(haystack, want) {
			t.Fatalf("the output does not contain %q, so the search proves nothing", want)
		}
	}
	for _, f := range secretForms(marker) {
		if !strings.Contains(f.sample, f.text) {
			t.Fatalf("the %s search does not find the marker in its own rendering: %q", f.name, f.sample)
		}
		if strings.Contains(haystack, f.text) {
			t.Errorf("the marker appears in the output as %s", f.name)
		}
	}
}

// TestIdentityFormat checks that the Identity prints only its identifier.
func TestIdentityFormat(t *testing.T) {
	id, err := Create(t.Context(), newMemoryStore(), 1)
	if err != nil {
		t.Fatal(err)
	}
	want := "peer.Identity(" + id.DeviceID().String() + ")"
	for _, text := range []string{fmt.Sprintf("%v", id), fmt.Sprintf("%+v", id), fmt.Sprintf("%#v", id), fmt.Sprintf("%s", id), fmt.Sprintf("%x", *id), fmt.Sprintf("%d", *id)} {
		if text != want {
			t.Errorf("Format = %q, want %q", text, want)
		}
	}
	var nilID *Identity
	if got := fmt.Sprintf("%v", nilID); got != "<nil>" {
		t.Errorf("nil Identity prints %q", got)
	}
}

// TestBuffersOverwritten pins S-4 and S-5: every secret slice that the store receives or returns is overwritten.
// It also checks that the session part of the caller is not changed.
func TestBuffersOverwritten(t *testing.T) {
	ctx := t.Context()
	check := func(label string, s *memoryStore) {
		t.Helper()
		secrets := s.secrets()
		if len(secrets) == 0 {
			t.Errorf("%s: the store saw no secret", label)
		}
		for i, b := range secrets {
			if !allZero(b) {
				t.Errorf("%s: secret slice %d was not overwritten", label, i)
			}
		}
	}

	store := newMemoryStore()
	id, err := create(ctx, store, 1, markerReader())
	if err != nil {
		t.Fatal(err)
	}
	check("create", store)

	failing := newMemoryStore()
	failing.putErr = errors.New("disk full")
	if _, err := create(ctx, failing, 1, markerReader()); err == nil {
		t.Fatal("create with a failing Put gave no error")
	}
	check("create with failing put", failing)

	if _, err := Load(ctx, store, 1); err != nil {
		t.Fatal(err)
	}
	check("load", store)

	mismatched := createdStore(t, 1)
	other := createdStore(t, 1)
	mismatched.set(nameOf(KeyTransport, false, 1), other.raw(nameOf(KeyRecordSigning, false, 1)))
	if _, err := Load(ctx, mismatched, 1); codeOf(err) != CodeKeyMismatch {
		t.Fatalf("load with a mismatch: %v", err)
	}
	check("load with mismatch", mismatched)

	short := createdStore(t, 1)
	short.set(nameOf(KeyReceiving1, false, 1), []byte(secretMarker[:seedLength-2]))
	if _, err := Load(ctx, short, 1); codeOf(err) != CodeKeyMismatch {
		t.Fatalf("load with a short secret: %v", err)
	}
	check("load with wrong length", short)

	if _, err := id.newNetworkKey(ctx, 2, markerReader()); err != nil {
		t.Fatal(err)
	}
	check("new network key", store)

	failingNet := newMemoryStore()
	failingNetID, err := create(ctx, failingNet, 1, markerReader())
	if err != nil {
		t.Fatal(err)
	}
	failingNet.putErr = errors.New("disk full")
	if _, err := failingNetID.newNetworkKey(ctx, 2, markerReader()); codeOf(err) != CodeStoreFailed {
		t.Fatalf("new network key with a failing Put: %v, want %s", err, CodeStoreFailed)
	}
	check("new network key with failing put", failingNet)

	if _, err := id.SignRecord(ctx, []byte("record")); err != nil {
		t.Fatal(err)
	}
	check("sign record", store)

	netSeed, err := id.networkKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clear(netSeed)
	check("network key", store)

	session := []byte(secretMarker)
	sessionCopy := bytes.Clone(session)
	if err := id.StoreSessionPart(ctx, 1, session); err != nil {
		t.Fatal(err)
	}
	check("store session part", store)
	if !bytes.Equal(session, sessionCopy) {
		t.Error("StoreSessionPart changed the slice of the caller")
	}
}

// TestNetworkKey checks networkKey: it returns the seed of the network key, also
// while the group is locked, and it refuses a missing, damaged or foreign seed.
func TestNetworkKey(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	id, err := Create(ctx, store, 3)
	if err != nil {
		t.Fatal(err)
	}
	checkSeed := func(label string, seed []byte) {
		t.Helper()
		derived, err := publicHalf(KeyNetwork, seed)
		if err != nil || !bytes.Equal(derived, id.PublicKey(KeyNetwork)) {
			t.Errorf("%s: seed does not match the public network key", label)
		}
	}

	seed, err := id.networkKey(ctx)
	if err != nil {
		t.Fatalf("networkKey: %v", err)
	}
	checkSeed("open", seed)
	if allZero(seed) {
		t.Error("networkKey returned an all-zero seed")
	}
	clear(seed)

	store.lock()
	seed, err = id.networkKey(ctx)
	if err != nil {
		t.Fatalf("networkKey while locked: %v", err)
	}
	checkSeed("locked", seed)
	clear(seed)
	store.unlock()

	var nilID *Identity
	if _, err := nilID.networkKey(ctx); codeOf(err) != CodeInvalidArgument {
		t.Errorf("nil Identity: %v, want %s", err, CodeInvalidArgument)
	}
	if _, err := (&Identity{}).networkKey(ctx); codeOf(err) != CodeInvalidArgument {
		t.Errorf("Identity without store: %v, want %s", err, CodeInvalidArgument)
	}

	name := nameOf(KeyNetwork, false, 3)
	tests := []struct {
		label  string
		damage func(s *memoryStore)
		want   Code
	}{
		{"missing item", func(s *memoryStore) { s.remove(name) }, CodeKeyMissing},
		{"short item", func(s *memoryStore) { s.set(name, bytes.Repeat([]byte{1}, seedLength-2)) }, CodeKeyMismatch},
		{"foreign seed", func(s *memoryStore) { s.set(name, bytes.Repeat([]byte{5}, seedLength)) }, CodeKeyMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			s := newMemoryStore()
			id, err := Create(ctx, s, 3)
			if err != nil {
				t.Fatal(err)
			}
			tt.damage(s)
			seed, err := id.networkKey(ctx)
			if codeOf(err) != tt.want {
				t.Fatalf("networkKey: %v, want %s", err, tt.want)
			}
			if seed != nil {
				t.Error("networkKey returned a seed together with an error")
			}
			for i, b := range s.secrets() {
				if !allZero(b) {
					t.Errorf("secret slice %d was not overwritten", i)
				}
			}
		})
	}
}

// TestConcurrentUse pins S-7 for the identity: one identity serves several goroutines at once.
func TestConcurrentUse(t *testing.T) {
	ctx := t.Context()
	store := createdStore(t, 1)
	id, err := Load(ctx, store, 1)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := id.SignRecord(ctx, []byte("record")); err != nil {
				errs <- err
			}
			if _, err := Load(ctx, store, 1); err != nil {
				errs <- err
			}
			_ = id.PublicKey(KeyTransport)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent use: %v", err)
	}
}

// TestZeroAndNilArguments checks the argument checks and the use of an Identity that was not made by Create or Load.
func TestZeroAndNilArguments(t *testing.T) {
	ctx := t.Context()
	if _, err := Create(ctx, nil, 1); codeOf(err) != CodeInvalidArgument {
		t.Errorf("Create with nil store: %v", err)
	}
	if _, err := Load(ctx, nil, 1); codeOf(err) != CodeInvalidArgument {
		t.Errorf("Load with nil store: %v", err)
	}

	var zero Identity
	var nilID *Identity
	if zero.DeviceID() != (DeviceID{}) || nilID.DeviceID() != (DeviceID{}) {
		t.Error("DeviceID of a zero Identity is not zero")
	}
	if zero.PublicKey(KeyTransport) != nil || nilID.PublicKey(KeyTransport) != nil {
		t.Error("PublicKey of a zero Identity is not nil")
	}
	if _, err := zero.SignRecord(ctx, nil); codeOf(err) != CodeInvalidArgument {
		t.Errorf("SignRecord of a zero Identity: %v", err)
	}
	if err := nilID.StoreSessionPart(ctx, 1, make([]byte, sessionPartLength)); codeOf(err) != CodeInvalidArgument {
		t.Errorf("StoreSessionPart of a nil Identity: %v", err)
	}

	id := createdStore(t, 1)
	loaded, err := Load(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.signingKey(ctx, KeyReceiving1); codeOf(err) != CodeInvalidArgument {
		t.Errorf("signingKey of a receiving key: %v", err)
	}
	if loaded.PublicKey(KeySessionPart) != nil || loaded.PublicKey("unknown") != nil {
		t.Error("PublicKey of the session part or of an unknown key is not nil")
	}
	if err := loaded.StoreSessionPart(ctx, 0, make([]byte, sessionPartLength)); codeOf(err) != CodeInvalidArgument {
		t.Errorf("StoreSessionPart with key number 0: %v", err)
	}
	err = loaded.StoreSessionPart(ctx, 1, []byte(secretMarker)[:31])
	if codeOf(err) != CodeInvalidArgument || strings.Contains(err.Error(), secretMarker[:31]) {
		t.Errorf("StoreSessionPart with 31 bytes: %v", err)
	}
	pubCopy := loaded.PublicKey(KeyNetwork)
	pubCopy[0] ^= 0xff
	if bytes.Equal(pubCopy, loaded.PublicKey(KeyNetwork)) {
		t.Error("PublicKey returns the slice of the identity")
	}
}

// TestNewNetworkKey checks NewNetworkKey: the new network key differs from the old one and from
// the device identifier, the other public keys do not change, the receiver keeps its old key, and
// Load finds the old key under the old number and the new key under the new number.
func TestNewNetworkKey(t *testing.T) {
	ctx := t.Context()
	store := newMemoryStore()
	old, err := Create(ctx, store, 1)
	if err != nil {
		t.Fatal(err)
	}
	oldNet := old.PublicKey(KeyNetwork)
	puts := store.putCount()

	neu, err := old.NewNetworkKey(ctx, 2)
	if err != nil {
		t.Fatalf("NewNetworkKey: %v", err)
	}
	if got := store.putCount() - puts; got != 1 {
		t.Errorf("NewNetworkKey called Put %d times, want 1", got)
	}
	newNet := neu.PublicKey(KeyNetwork)
	id := neu.DeviceID()
	if bytes.Equal(newNet, oldNet) {
		t.Error("the new network key equals the old one")
	}
	if bytes.Equal(newNet, id[:]) || bytes.Equal(oldNet, id[:]) {
		t.Error("a network key equals the device identifier")
	}
	if neu.DeviceID() != old.DeviceID() {
		t.Error("the new identity has another device identifier")
	}
	for _, key := range identityKeys {
		if key != KeyNetwork && !bytes.Equal(neu.PublicKey(key), old.PublicKey(key)) {
			t.Errorf("public half of %s changed", key)
		}
	}

	// The receiver is unchanged: its key and its secret still work.
	if !bytes.Equal(old.PublicKey(KeyNetwork), oldNet) {
		t.Error("the receiver changed its network key")
	}
	seed, err := old.networkKey(ctx)
	if err != nil {
		t.Fatalf("receiver networkKey after NewNetworkKey: %v", err)
	}
	derived, err := publicHalf(KeyNetwork, seed)
	clear(seed)
	if err != nil || !bytes.Equal(derived, oldNet) {
		t.Error("the receiver no longer reads its old network seed")
	}

	avail := store.availabilities()
	if got := avail[nameOf(KeyNetwork, false, 2)]; got != WhileLocked {
		t.Errorf("new network secret has availability %v, want %v", got, WhileLocked)
	}
	if got := avail[nameOf(KeyNetwork, true, 2)]; got != Public {
		t.Errorf("new network public half has availability %v, want %v", got, Public)
	}

	loadedOld, err := Load(ctx, store, 1)
	if err != nil {
		t.Fatalf("Load old number: %v", err)
	}
	if !bytes.Equal(loadedOld.PublicKey(KeyNetwork), oldNet) {
		t.Error("Load of the old number returns another network key")
	}
	loadedNew, err := Load(ctx, store, 2)
	if err != nil {
		t.Fatalf("Load new number: %v", err)
	}
	if !bytes.Equal(loadedNew.PublicKey(KeyNetwork), newNet) {
		t.Error("Load of the new number returns another network key")
	}
}

// TestNewNetworkKeyTwoGroups checks that two groups on one device get different network keys,
// also after each of them gives itself a key under the same new number.
func TestNewNetworkKeyTwoGroups(t *testing.T) {
	ctx := t.Context()
	a, err := Create(ctx, newMemoryStore(), 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Create(ctx, newMemoryStore(), 1)
	if err != nil {
		t.Fatal(err)
	}
	a2, err := a.NewNetworkKey(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := b.NewNetworkKey(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	ids := []*Identity{a, a2, b, b2}
	for i := range ids {
		for j := i + 1; j < len(ids); j++ {
			if bytes.Equal(ids[i].PublicKey(KeyNetwork), ids[j].PublicKey(KeyNetwork)) {
				t.Errorf("network keys %d and %d are equal", i, j)
			}
		}
	}
}

// TestNewNetworkKeyErrors checks the refusals of NewNetworkKey: each gives its code, the
// receiver is not returned, and the stored items stay as they were.
func TestNewNetworkKeyErrors(t *testing.T) {
	ctx := t.Context()
	tests := []struct {
		label string
		run   func(s *memoryStore, id *Identity) (*Identity, error)
		want  Code
	}{
		{
			label: "nil receiver",
			run: func(_ *memoryStore, _ *Identity) (*Identity, error) {
				var nilID *Identity
				return nilID.NewNetworkKey(ctx, 2)
			},
			want: CodeInvalidArgument,
		},
		{
			label: "zero identity",
			run: func(_ *memoryStore, _ *Identity) (*Identity, error) {
				return (&Identity{}).NewNetworkKey(ctx, 2)
			},
			want: CodeInvalidArgument,
		},
		{
			label: "key number 0",
			run: func(_ *memoryStore, id *Identity) (*Identity, error) {
				return id.NewNetworkKey(ctx, 0)
			},
			want: CodeInvalidArgument,
		},
		{
			label: "existing number",
			run: func(_ *memoryStore, id *Identity) (*Identity, error) {
				return id.NewNetworkKey(ctx, 1)
			},
			want: CodeKeyExists,
		},
		{
			label: "failing random source",
			run: func(_ *memoryStore, id *Identity) (*Identity, error) {
				return id.newNetworkKey(ctx, 2, &limitedReader{left: 0})
			},
			want: CodeKeyGeneration,
		},
		{
			label: "failing store",
			run: func(s *memoryStore, id *Identity) (*Identity, error) {
				s.putErr = errors.New("disk full")
				return id.NewNetworkKey(ctx, 2)
			},
			want: CodeStoreFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			s := newMemoryStore()
			id, err := Create(ctx, s, 1)
			if err != nil {
				t.Fatal(err)
			}
			names := append(identityNames(1), nameOf(KeyNetwork, false, 2), nameOf(KeyNetwork, true, 2))
			before := make(map[Name][]byte, len(names))
			for _, n := range names {
				before[n] = s.raw(n)
			}

			got, err := tt.run(s, id)
			if codeOf(err) != tt.want {
				t.Fatalf("NewNetworkKey: %v, want %s", err, tt.want)
			}
			if got != nil {
				t.Error("NewNetworkKey returned an identity with an error")
			}
			for n, v := range before {
				if !bytes.Equal(s.raw(n), v) {
					t.Errorf("stored item %s changed", n.String())
				}
			}
		})
	}
}

// TestPublicHalfErrors checks that a seed of the wrong length gives an error for each kind of key.
func TestPublicHalfErrors(t *testing.T) {
	short := make([]byte, seedLength-1)
	for _, key := range identityKeys {
		if _, err := publicHalf(key, short); err == nil {
			t.Errorf("publicHalf(%s) accepted a short seed", key)
		}
	}
	if _, err := publicHalf(KeySessionPart, make([]byte, seedLength)); err == nil {
		t.Error("publicHalf of the session part gave no error")
	}
}

// TestPublicLengths checks the sizes of the public halves of the specification (P-02).
func TestPublicLengths(t *testing.T) {
	want := map[Key]int{KeyTransport: 1952, KeyRecordSigning: 1952, KeyReceiving1: 1216, KeyReceiving2: 1216, KeyNetwork: 32}
	for key, n := range want {
		if got := publicLength(key); got != n {
			t.Errorf("publicLength(%s) = %d, want %d", key, got, n)
		}
	}
}

// TestDeviceIDString checks the text of an identifier (P-03): 64 lowercase hexadecimal digits.
func TestDeviceIDString(t *testing.T) {
	var d DeviceID
	for i := range d {
		d[i] = byte(i * 7)
	}
	got := d.String()
	if len(got) != 64 || got != strings.ToLower(got) {
		t.Errorf("String() = %q, want 64 lowercase digits", got)
	}
	if want := hex.EncodeToString(d[:]); got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}
