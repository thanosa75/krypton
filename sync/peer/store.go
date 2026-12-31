package peer

// Inputs: the Store that the caller passes to Create, Load and CreateGroup, the
// names and items that identity.go and group.go build, and the Key and Name
// values of the caller. Outputs: Name, Item, Availability and the errors
// ErrLocked, ErrNotFound and ErrExists, returned to the caller; secret values are
// read or written only through readItem, readItemMax and putItems, and the public
// items of the member list only through replaceItems. Calls: the Put, Replace,
// Get and Delete methods of the caller's Store and nothing else. Nothing in this
// file writes to a log.

import (
	"context"
	"errors"
	"fmt"
)

// Key names one kind of key of a device in a group.
type Key string

// The kinds of key. The first five are made by Create; the session part is stored by StoreSessionPart.
const (
	KeyTransport     Key = "transport"
	KeyRecordSigning Key = "record-signing"
	KeyReceiving1    Key = "receiving-1"
	KeyReceiving2    Key = "receiving-2"
	KeyNetwork       Key = "network"
	KeySessionPart   Key = "session-part"
	// KeyGroup, KeyGroupSigning and KeyRecovery are made by CreateGroup.
	KeyGroup        Key = "group-key"
	KeyGroupSigning Key = "group-signing"
	KeyRecovery     Key = "recovery-secret"
	// KeyLink and KeyBase name signed public objects, not keys, and always have Public=true.
	KeyLink Key = "link"
	KeyBase Key = "base"
	// KeyChanges names the signed changes of the member list besides the base, one public item, not numbered.
	KeyChanges Key = "changes"
	// KeyVault is the key of one shared vault, a secret that is readable only while the group is open. It is numbered
	// by the key number of the group key, and the name also gives the vault (Name.Vault).
	KeyVault Key = "vault-key"
	// KeyMessages names the signed key messages that a device keeps for the other devices, one public item, not numbered.
	KeyMessages Key = "key-messages"
)

// numbered reports whether the name of a key carries a group key number.
func numbered(key Key) bool {
	return key == KeyNetwork || key == KeySessionPart || key == KeyGroup || key == KeyVault
}

// Name names one item in the store of one group.
type Name struct {
	Key       Key
	Public    bool              // public half; false for a secret
	KeyNumber uint32            // group key number for KeyNetwork, KeySessionPart, KeyGroup and KeyVault, 0 for the others
	Vault     [vaultLength]byte // vault identifier for KeyVault, zero for the others
}

// String returns a stable text such as transport/secret, network/secret/5, or vault-key/secret/<vault hex>/5.
func (n Name) String() string {
	kind := "secret"
	if n.Public {
		kind = "public"
	}
	if n.Key == KeyVault {
		return fmt.Sprintf("%s/%s/%x/%d", string(n.Key), kind, n.Vault[:], n.KeyNumber)
	}
	if numbered(n.Key) {
		return fmt.Sprintf("%s/%s/%d", string(n.Key), kind, n.KeyNumber)
	}
	return string(n.Key) + "/" + kind
}

// Availability tells the store when an item may be read.
type Availability uint8

// The availabilities. The zero value is not one of them.
const (
	// Public marks a public half. It is readable at all times.
	Public Availability = iota + 1
	// WhileLocked marks a secret that stays readable while the group is locked.
	WhileLocked
	// OnlyOpen marks a secret that is readable only while the group is open.
	OnlyOpen
)

// String returns the text of the availability, or "invalid" for another value.
func (a Availability) String() string {
	switch a {
	case Public:
		return "public"
	case WhileLocked:
		return "available while locked"
	case OnlyOpen:
		return "only while open"
	default:
		return "invalid"
	}
}

// Item is one name, its availability and, for a secret or a public half, its value.
// The value is unexported, so that encoding/json and reflection outside this package cannot read it.
type Item struct {
	Name         Name
	Availability Availability
	value        []byte
}

// Bytes returns the value of the item without a copy. The caller must not change it.
func (i Item) Bytes() []byte {
	return i.value
}

// Format writes the name and the availability for every verb. It never writes the value or its length.
func (i Item) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "peer.Item(%s, %s)", i.Name.String(), i.Availability.String())
}

// Errors that a Store returns. A store wraps them with %w, so that errors.Is finds them.
var (
	// ErrLocked: the item is OnlyOpen and the group is locked.
	ErrLocked = errors.New("group is locked")
	// ErrNotFound: the store has no item with the name.
	ErrNotFound = errors.New("item not found")
	// ErrExists: the store already holds an item with one of the names of a Put.
	ErrExists = errors.New("item exists")
)

// Store keeps the items of one group on one device. The caller implements it, for
// example the core of the app (KR-071). peer contains no key store of an operating system.
// Protecting OnlyOpen items, for example by wrapping them under the master password,
// is the job of the implementation, in phase 4.
//
// The obligations of a Store are numbered. Each one is named in the test that pins it, where peer can test it.
//
//   - S-1 One Store value holds the items of exactly one group on one device. The caller gives each group its own.
//   - S-2 Put stores all items or none, also when the process ends in between.
//   - S-3 Put never replaces: if any name exists it stores nothing and returns an error that matches ErrExists.
//     Only Replace (S-9) replaces an item.
//   - S-4 Put copies the values. peer overwrites the secret ones when Put returns.
//   - S-5 Get returns a new slice that belongs to peer, which overwrites it if it is a secret.
//   - S-6 Get returns an error matching ErrNotFound if there is no item, also while the group is locked, and one
//     matching ErrLocked if the item is OnlyOpen and the group is locked. Items marked Public and WhileLocked stay
//     readable while locked. Put of an OnlyOpen item while locked returns ErrLocked. peer relies on the ErrNotFound
//     of a locked group to know whether the recovery kit was checked.
//   - S-7 A Store is safe for concurrent use.
//   - S-8 Delete removes the item for good, including every wrapped copy that the store keeps, or leaves it
//     unchanged, also when the process ends in between. An absent item is not an error, so a repeated Delete
//     succeeds. Delete of an OnlyOpen item while the group is locked returns an error matching ErrLocked and
//     removes nothing. peer deletes only the recovery secret today.
//   - S-9 Replace stores all items or none, also when the process ends in between. It replaces an item that
//     exists and adds one that does not. It accepts only items marked Public; for any other item it returns an
//     error and changes nothing. It copies the values, and it works while the group is locked. peer uses it
//     only for the base, the changes and the key messages of the member list.
type Store interface {
	Put(ctx context.Context, items []Item) error
	Replace(ctx context.Context, items []Item) error
	Get(ctx context.Context, name Name) ([]byte, error)
	Delete(ctx context.Context, name Name) error
}

// storeError is the cause that the store's error becomes in an *Error. Its
// text holds the operation and the item name, but not the text of the cause,
// because the error of a caller's store could quote a secret. Unwrap returns
// the cause, so that errors.Is and errors.As still reach it.
type storeError struct {
	op    string
	name  Name
	cause error
}

// Error returns the operation and, when there is one, the item name.
func (e *storeError) Error() string {
	if e.name.Key == "" {
		return "store " + e.op + " failed"
	}
	return "store " + e.op + " " + e.name.String() + " failed"
}

// Unwrap returns the error of the store.
func (e *storeError) Unwrap() error {
	return e.cause
}

// storeFailure turns an error of the store into an *Error. ErrLocked, ErrNotFound
// and ErrExists get their own codes; every other error, context errors included,
// gets CodeStoreFailed.
func storeFailure(op string, name Name, cause error) *Error {
	code := CodeStoreFailed
	switch {
	case errors.Is(cause, ErrLocked):
		code = CodeLocked
	case errors.Is(cause, ErrNotFound):
		code = CodeKeyMissing
	case errors.Is(cause, ErrExists):
		code = CodeKeyExists
	}
	return &Error{Code: code, Err: &storeError{op: op, name: name, cause: cause}}
}

// readItem gets one item and checks its length. When the store returns bytes
// together with an error, or the length is wrong, and the item is a secret, the
// bytes are overwritten. A wrong length gives CodeKeyMismatch; its text names the
// item and the lengths, never the value.
func readItem(ctx context.Context, store Store, name Name, length int) ([]byte, error) {
	return readValue(ctx, store, name, length, length)
}

// readItemMax gets a public item of variable length, which has from 1 to maximum
// bytes. Otherwise it behaves as readItem.
func readItemMax(ctx context.Context, store Store, name Name, maximum int) ([]byte, error) {
	return readValue(ctx, store, name, 1, maximum)
}

// readValue is the code that readItem and readItemMax share: it accepts a value of
// minimum to maximum bytes.
func readValue(ctx context.Context, store Store, name Name, minimum, maximum int) ([]byte, error) {
	value, err := store.Get(ctx, name)
	if err != nil {
		if !name.Public {
			clear(value)
		}
		return nil, storeFailure("get", name, err)
	}
	if len(value) < minimum || len(value) > maximum {
		if !name.Public {
			clear(value)
		}
		want := fmt.Sprintf("want %d", maximum)
		if minimum != maximum {
			want = fmt.Sprintf("want %d to %d", minimum, maximum)
		}
		return nil, &Error{Code: CodeKeyMismatch, Err: fmt.Errorf("item %s has %d bytes, %s", name.String(), len(value), want)}
	}
	return value, nil
}

// deleteItem removes one item from the store (S-8). An absent item is no error.
// A failure gets the code of storeFailure, for example CodeLocked.
func deleteItem(ctx context.Context, store Store, name Name) error {
	if err := store.Delete(ctx, name); err != nil {
		return storeFailure("delete", name, err)
	}
	return nil
}

// replaceItems passes public items to Replace (S-9). An item that is not public, or
// whose name is not public, gives CodeInvalidArgument before the store is called. A
// failure of the store gets the code of storeFailure.
func replaceItems(ctx context.Context, store Store, items []Item) error {
	for _, it := range items {
		if it.Availability != Public || !it.Name.Public {
			return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("item %s is not a public item", it.Name.String())}
		}
	}
	if err := store.Replace(ctx, items); err != nil {
		return storeFailure("replace", Name{}, err)
	}
	return nil
}

// putItems passes the items to the store. Whatever the outcome, it then
// overwrites every value that is not public, so that the secrets of the caller
// of putItems do not stay in memory.
func putItems(ctx context.Context, store Store, items []Item) error {
	err := store.Put(ctx, items)
	for i := range items {
		if items[i].Availability != Public {
			clear(items[i].value)
		}
	}
	if err != nil {
		return storeFailure("put", Name{}, err)
	}
	return nil
}
