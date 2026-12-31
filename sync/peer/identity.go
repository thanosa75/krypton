package peer

// Inputs: a Store of one group, the group key number (0 while a device is still
// joining, N-15, and the new number in NewNetworkKey), the random source
// (crypto/rand.Reader in Create and NewNetworkKey), the message that SignRecord
// signs, and the session part that StoreSessionPart stores.
// Outputs: the device identifier (P-03), copies of the public halves, the
// ML-DSA-65 record signature, and the errors with codes of error.go. Calls: the
// store, through readItem and putItems in store.go; crypto/mldsa, crypto/hpke,
// crypto/ecdh, crypto/sha256 and crypto/rand. Nothing here writes to a log.
//
// GAP-17: the seeds that this package holds in slices are overwritten after use.
// Copies made inside crypto/mldsa, crypto/hpke and crypto/ecdh, and copies that
// the garbage collector makes, cannot be overwritten by this package.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// Lengths of the values of this file, each defined once.
const (
	// DeviceIDLength is the length of a device identifier (P-03).
	DeviceIDLength = 32
	// seedLength is the length of every private seed (P-01, P-02).
	seedLength = 32
	// signingPublicKeyLength is the length of an ML-DSA-65 public key (P-02).
	signingPublicKeyLength = 1952
	// receivingPublicKeyLength is the length of an HPKE MLKEM768-X25519 public key (P-02).
	receivingPublicKeyLength = 1216
	// x25519KeyLength is the length of an X25519 key (P-02).
	x25519KeyLength = 32
	// sessionPartLength is the length of a session part (P-46).
	sessionPartLength = 32
)

// identityKeys lists the five keys that Create makes, in the order in which it reads their seeds.
var identityKeys = []Key{KeyTransport, KeyRecordSigning, KeyReceiving1, KeyReceiving2, KeyNetwork}

// errNilStore is the cause of CodeInvalidArgument when the caller gives no store.
var errNilStore = errors.New("store is nil")

// errNotCreated is the cause of CodeInvalidArgument for an Identity that was not made by Create or Load.
var errNotCreated = errors.New("identity was not created or loaded")

// DeviceID identifies a device: the SHA-256 hash of its transport public key (P-03).
type DeviceID [DeviceIDLength]byte

// String returns the identifier as 64 lowercase hexadecimal digits (P-03).
func (d DeviceID) String() string {
	return hex.EncodeToString(d[:])
}

// Identity is the device identity of one group: its public halves and the
// store that holds the secrets. It is immutable after Create or Load and safe
// for concurrent use. It holds no private key: each signing call reads the seed
// again, so that locking takes effect at once.
type Identity struct {
	store     Store
	id        DeviceID
	keyNumber uint32
	public    map[Key][]byte
}

// Create makes the keys of a new device in the group and stores them in one Put.
// keyNumber is the group key number of the network key (N-01). It is 0 while
// the device is still joining and does not know the number (N-15). Create never
// replaces an identity: a store that already holds one gives CodeKeyExists.
func Create(ctx context.Context, store Store, keyNumber uint32) (*Identity, error) {
	return create(ctx, store, keyNumber, rand.Reader)
}

// create is Create with the random source as a parameter, so that tests can make it fail.
func create(ctx context.Context, store Store, keyNumber uint32, random io.Reader) (*Identity, error) {
	if store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNilStore}
	}
	seeds, public, err := newIdentityKeys(random)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, s := range seeds {
			clear(s)
		}
	}()
	if err := putItems(ctx, store, identityItems(keyNumber, seeds, public)); err != nil {
		return nil, err
	}
	return newIdentity(store, keyNumber, public), nil
}

// newIdentityKeys reads the five seeds of a device from random, in the order of
// identityKeys, and derives their public halves. On an error it overwrites the
// seeds it has read and returns none. The caller overwrites the seeds it gets.
func newIdentityKeys(random io.Reader) ([][]byte, map[Key][]byte, error) {
	seeds := make([][]byte, 0, len(identityKeys))
	done := false
	defer func() {
		if !done {
			for _, s := range seeds {
				clear(s)
			}
		}
	}()
	for range identityKeys {
		seed := make([]byte, seedLength)
		seeds = append(seeds, seed)
		if _, err := io.ReadFull(random, seed); err != nil {
			return nil, nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("random seed: %w", err)}
		}
	}

	public := make(map[Key][]byte, len(identityKeys))
	for i, key := range identityKeys {
		pub, err := publicHalf(key, seeds[i])
		if err != nil {
			return nil, nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("public half of %s: %w", string(key), err)}
		}
		public[key] = pub
	}
	done = true
	return seeds, public, nil
}

// identityItems returns the ten items of the identity of a group key number: the
// five secrets, which take over the seeds, and the five public halves, which are copies.
func identityItems(keyNumber uint32, seeds [][]byte, public map[Key][]byte) []Item {
	items := make([]Item, 0, 2*len(identityKeys))
	for i, key := range identityKeys {
		items = append(items, Item{Name: nameOf(key, false, keyNumber), Availability: secretAvailability(key), value: seeds[i]})
	}
	for _, key := range identityKeys {
		items = append(items, Item{Name: nameOf(key, true, keyNumber), Availability: Public, value: bytes.Clone(public[key])})
	}
	return items
}

// NewNetworkKey gives the device a new network key under keyNumber and stores its
// secret and its public half in one Put. It returns a new Identity with the same
// device identifier and the same other public keys; the receiver is not changed
// and stays usable, so that a node with the old key can keep running. keyNumber 0
// gives CodeInvalidArgument. Items of that number that already exist give CodeKeyExists,
// and then nothing is stored. The method does not announce the key to other
// devices (KR-039), and it makes no session part and no group key for the number:
// a session under the new number needs its session part in the store first.
func (i *Identity) NewNetworkKey(ctx context.Context, keyNumber uint32) (*Identity, error) {
	return i.newNetworkKey(ctx, keyNumber, rand.Reader)
}

// newNetworkKey is NewNetworkKey with the random source as a parameter, so that tests can make it fail.
func (i *Identity) newNetworkKey(ctx context.Context, keyNumber uint32, random io.Reader) (*Identity, error) {
	if i == nil || i.store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	if keyNumber == 0 {
		return nil, &Error{Code: CodeInvalidArgument, Err: errors.New("key number 0 is not a group key number")}
	}
	seed := make([]byte, seedLength)
	defer clear(seed)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("random seed: %w", err)}
	}
	pub, err := publicHalf(KeyNetwork, seed)
	if err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("public half of %s: %w", string(KeyNetwork), err)}
	}
	items := []Item{
		{Name: nameOf(KeyNetwork, false, keyNumber), Availability: secretAvailability(KeyNetwork), value: seed},
		{Name: nameOf(KeyNetwork, true, keyNumber), Availability: Public, value: pub},
	}
	if err := putItems(ctx, i.store, items); err != nil {
		return nil, err
	}
	public := make(map[Key][]byte, len(i.public))
	for key, value := range i.public {
		public[key] = bytes.Clone(value)
	}
	public[KeyNetwork] = pub
	return newIdentity(i.store, keyNumber, public), nil
}

// Load reads the identity of the group from the store and checks that each
// secret matches its public half (P-05). A secret that is OnlyOpen may be
// unreadable while the group is locked; its pair is then checked at its first
// use. Load never calls Put and never creates keys. On an error it returns a nil Identity.
func Load(ctx context.Context, store Store, keyNumber uint32) (*Identity, error) {
	if store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNilStore}
	}
	public := make(map[Key][]byte, len(identityKeys))
	for _, key := range identityKeys {
		value, err := readItem(ctx, store, nameOf(key, true, keyNumber), publicLength(key))
		if err != nil {
			return nil, err
		}
		public[key] = value
	}
	for _, key := range identityKeys {
		name := nameOf(key, false, keyNumber)
		secret, err := readItem(ctx, store, name, seedLength)
		if err != nil {
			if secretAvailability(key) == OnlyOpen && codeOf(err) == CodeLocked {
				continue
			}
			return nil, err
		}
		derived, err := publicHalf(key, secret)
		clear(secret)
		if err != nil {
			return nil, mismatchError(name, err)
		}
		if !bytes.Equal(derived, public[key]) {
			return nil, mismatchError(name, nil)
		}
	}
	return newIdentity(store, keyNumber, public), nil
}

// newIdentity builds an Identity from its public halves, which it takes over.
func newIdentity(store Store, keyNumber uint32, public map[Key][]byte) *Identity {
	return &Identity{
		store:     store,
		id:        DeviceID(sha256.Sum256(public[KeyTransport])),
		keyNumber: keyNumber,
		public:    public,
	}
}

// DeviceID returns the identifier of the device (P-03).
func (i *Identity) DeviceID() DeviceID {
	if i == nil {
		return DeviceID{}
	}
	return i.id
}

// PublicKey returns a copy of the public half of a key, or nil for the session
// part and for an unknown key.
func (i *Identity) PublicKey(key Key) []byte {
	if i == nil {
		return nil
	}
	return bytes.Clone(i.public[key])
}

// SignRecord signs the message with the record signing key, in ML-DSA-65 with
// randomised signing (3,309 bytes). The caller passes the complete bytes to sign,
// including their label, which KR-052 defines. When the group is locked, the
// error has CodeLocked.
func (i *Identity) SignRecord(ctx context.Context, message []byte) ([]byte, error) {
	key, err := i.signingKey(ctx, KeyRecordSigning)
	if err != nil {
		return nil, err
	}
	sig, err := key.Sign(rand.Reader, message, &mldsa.Options{})
	if err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("sign record: %w", err)}
	}
	return sig, nil
}

// StoreSessionPart stores the session part of a group key number, usable while
// the group is locked. keyNumber 0 (P-47) and a part of another length than 32
// bytes give CodeInvalidArgument; the text holds no value. The caller's slice is
// not changed: the method stores and overwrites a copy. CreateGroup stores the
// part of the first group key itself.
func (i *Identity) StoreSessionPart(ctx context.Context, keyNumber uint32, part []byte) error {
	if i == nil || i.store == nil {
		return &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	if keyNumber == 0 {
		return &Error{Code: CodeInvalidArgument, Err: errors.New("key number 0 is not a group key number")}
	}
	if len(part) != sessionPartLength {
		return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("session part has %d bytes, want %d", len(part), sessionPartLength)}
	}
	items := []Item{{Name: nameOf(KeySessionPart, false, keyNumber), Availability: WhileLocked, value: bytes.Clone(part)}}
	return putItems(ctx, i.store, items)
}

// Format writes the identifier for every verb, so that the store of the caller
// is never printed by reflection.
func (i Identity) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "peer.Identity(%s)", i.id.String())
}

// signingKey reads the seed of an ML-DSA-65 key (transport or record signing),
// builds the key, checks it against the public half of the identity, and
// overwrites the seed. The key is not kept, so that locking takes effect at once.
// session.go uses it for the TLS certificate of the transport key. The TLS stack
// keeps a copy of that key for the life of the connection, which GAP-17 covers:
// this package cannot overwrite it.
func (i *Identity) signingKey(ctx context.Context, key Key) (*mldsa.PrivateKey, error) {
	if i == nil || i.store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	if key != KeyTransport && key != KeyRecordSigning {
		return nil, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("key %s is not an ML-DSA key", string(key))}
	}
	name := nameOf(key, false, i.keyNumber)
	secret, err := readItem(ctx, i.store, name, seedLength)
	if err != nil {
		return nil, err
	}
	defer func() {
		clear(secret)
	}()
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), secret)
	if err != nil {
		return nil, mismatchError(name, err)
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), i.public[key]) {
		return nil, mismatchError(name, nil)
	}
	return priv, nil
}

// networkKey reads the private seed of the network key of the group, checks it
// against its public half, and returns it. The network key stays readable while
// the group is locked, so that a node can keep running. The caller overwrites
// the returned slice when it has passed the seed to the node. On an error the
// seed is overwritten here.
func (i *Identity) networkKey(ctx context.Context) ([]byte, error) {
	if i == nil || i.store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	name := nameOf(KeyNetwork, false, i.keyNumber)
	secret, err := readItem(ctx, i.store, name, seedLength)
	if err != nil {
		return nil, err
	}
	derived, err := publicHalf(KeyNetwork, secret)
	if err != nil {
		clear(secret)
		return nil, mismatchError(name, err)
	}
	if !bytes.Equal(derived, i.public[KeyNetwork]) {
		clear(secret)
		return nil, mismatchError(name, nil)
	}
	return secret, nil
}

// receivingSeed reads the seed of a receiving key (KeyReceiving1 or KeyReceiving2), checks it
// against the public half of the identity, and returns it. Receiving pair 1 is readable while
// the group is locked, and pair 2 only while it is open, as secretAvailability gives. The caller
// overwrites the returned slice when it has used it. On an error the seed is overwritten here.
func (i *Identity) receivingSeed(ctx context.Context, key Key) ([]byte, error) {
	if i == nil || i.store == nil {
		return nil, &Error{Code: CodeInvalidArgument, Err: errNotCreated}
	}
	if key != KeyReceiving1 && key != KeyReceiving2 {
		return nil, &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("key %s is not a receiving key", string(key))}
	}
	name := nameOf(key, false, i.keyNumber)
	secret, err := readItem(ctx, i.store, name, seedLength)
	if err != nil {
		return nil, err
	}
	derived, err := publicHalf(key, secret)
	if err != nil {
		clear(secret)
		return nil, mismatchError(name, err)
	}
	if !bytes.Equal(derived, i.public[key]) {
		clear(secret)
		return nil, mismatchError(name, nil)
	}
	return secret, nil
}

// publicHalf derives the public half of a private seed of one key kind. The
// derivations are the ones of the specification: ML-DSA-65 (P-01), HPKE
// MLKEM768-X25519 as in step 1 of P-54, and X25519 for the network key (N-01).
func publicHalf(key Key, private []byte) ([]byte, error) {
	switch key {
	case KeyTransport, KeyRecordSigning, KeyGroupSigning:
		priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private)
		if err != nil {
			return nil, fmt.Errorf("ML-DSA-65 seed: %w", err)
		}
		return priv.PublicKey().Bytes(), nil
	case KeyReceiving1, KeyReceiving2:
		priv, err := hpke.MLKEM768X25519().NewPrivateKey(private)
		if err != nil {
			return nil, fmt.Errorf("receiving seed: %w", err)
		}
		return priv.PublicKey().Bytes(), nil
	case KeyNetwork:
		priv, err := ecdh.X25519().NewPrivateKey(private)
		if err != nil {
			return nil, fmt.Errorf("X25519 private key: %w", err)
		}
		return priv.PublicKey().Bytes(), nil
	default:
		return nil, fmt.Errorf("key %s has no public half in this package", string(key))
	}
}

// publicLength returns the length of the public half of a key.
func publicLength(key Key) int {
	switch key {
	case KeyTransport, KeyRecordSigning, KeyGroupSigning:
		return signingPublicKeyLength
	case KeyReceiving1, KeyReceiving2:
		return receivingPublicKeyLength
	default:
		return x25519KeyLength
	}
}

// secretAvailability returns when the secret of a key may be read (P-01, Q-03, Q-30).
// The transport key, the network key, receiving pair 1 and the session part are
// readable while locked. The record signing key and receiving pair 2 only while open.
func secretAvailability(key Key) Availability {
	switch key {
	case KeyRecordSigning, KeyReceiving2, KeyGroup, KeyGroupSigning, KeyRecovery, KeyVault:
		return OnlyOpen
	default:
		return WhileLocked
	}
}

// nameOf returns the name of an item. The group key number is part of the name only for the keys that numbered reports.
func nameOf(key Key, public bool, keyNumber uint32) Name {
	n := Name{Key: key, Public: public}
	if numbered(key) {
		n.KeyNumber = keyNumber
	}
	return n
}

// mismatchError returns CodeKeyMismatch for an item. Its text names the item and, when there is one, the cause.
func mismatchError(name Name, cause error) *Error {
	if cause == nil {
		return &Error{Code: CodeKeyMismatch, Err: fmt.Errorf("item %s does not match its public half", name.String())}
	}
	return &Error{Code: CodeKeyMismatch, Err: fmt.Errorf("item %s: %w", name.String(), cause)}
}

// codeOf returns the code of an *Error in err, or "" when there is none.
func codeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
