package peer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
)

// secretMarker is a visible value of 32 bytes. Tests use it as a seed and as a
// session part, and search the output of logs and errors for it.
const secretMarker = "KRYPTON-MARKER-0123456789-ABCDEF"

// memoryStore is a Store in memory for the tests. It obeys S-1 to S-7: it
// keeps one group, checks all names before it stores one item (S-2, S-3), copies
// values (S-4, S-5), refuses OnlyOpen items while locked (S-6) and locks itself
// with a mutex (S-7). It also records the secret slices that it receives and returns,
// so that the tests can check that peer overwrote them.
type memoryStore struct {
	mu     sync.Mutex
	locked bool
	items  map[Name][]byte
	avail  map[Name]Availability

	getErr    map[Name]error // errors of Get for one name
	getAllErr error          // error of every Get, when set
	putErr    error          // error of every Put, when set
	replErr   error          // error of every Replace, when set; nothing is replaced then
	delErr    error          // error of every Delete, when set; nothing is removed then

	puts      int          // number of calls to Put, failing ones included
	replaces  int          // number of calls to Replace, failing ones included
	deletes   int          // number of calls to Delete, failing ones included
	received  [][]byte     // secret slices that Put received, in every call
	returned  [][]byte     // secret slices that Get returned
	formatted []string     // text of the items and the slices, formatted by Put while the values are live
	logger    *slog.Logger // when set, Put logs its items while their values are live, as a careless caller could
}

// newMemoryStore returns an empty store that is not locked.
func newMemoryStore() *memoryStore {
	return &memoryStore{
		items:  map[Name][]byte{},
		avail:  map[Name]Availability{},
		getErr: map[Name]error{},
	}
}

// Put stores all items or none (S-2), never replaces (S-3) and copies the values (S-4).
func (s *memoryStore) Put(_ context.Context, items []Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.puts++
	if s.logger != nil {
		s.logger.Info("put", "items", items)
	}
	s.formatted = append(s.formatted, renderAll(items))
	for _, it := range items {
		s.formatted = append(s.formatted, renderAll(it))
		if !it.Name.Public {
			s.received = append(s.received, it.Bytes())
		}
	}
	if s.putErr != nil {
		return s.putErr
	}
	for _, it := range items {
		if _, ok := s.items[it.Name]; ok {
			return fmt.Errorf("%s: %w", it.Name.String(), ErrExists)
		}
		if s.locked && it.Availability == OnlyOpen {
			return ErrLocked
		}
	}
	for _, it := range items {
		s.items[it.Name] = bytes.Clone(it.Bytes())
		s.avail[it.Name] = it.Availability
	}
	return nil
}

// Replace replaces the items that exist and adds the others, all or none (S-9). An
// item that is not public, by Availability or by name, is refused before anything changes.
// Replace copies the values and works while the group is locked.
func (s *memoryStore) Replace(_ context.Context, items []Item) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replaces++
	if s.replErr != nil {
		return s.replErr
	}
	for _, it := range items {
		if it.Availability != Public || !it.Name.Public {
			return fmt.Errorf("%s is not a public item", it.Name.String())
		}
	}
	for _, it := range items {
		s.items[it.Name] = bytes.Clone(it.Bytes())
		s.avail[it.Name] = it.Availability
	}
	return nil
}

// Get returns a copy of the value (S-5), or the errors of S-6.
func (s *memoryStore) Get(_ context.Context, name Name) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getAllErr != nil {
		return nil, s.getAllErr
	}
	if err := s.getErr[name]; err != nil {
		return nil, err
	}
	v, ok := s.items[name]
	if !ok {
		return nil, fmt.Errorf("%s: %w", name.String(), ErrNotFound)
	}
	if s.locked && s.avail[name] == OnlyOpen {
		return nil, ErrLocked
	}
	out := bytes.Clone(v)
	if !name.Public {
		s.returned = append(s.returned, out)
	}
	return out, nil
}

// Delete removes the item for good (S-8). An absent item is no error. An OnlyOpen
// item is refused while the group is locked, and then nothing is removed.
func (s *memoryStore) Delete(_ context.Context, name Name) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes++
	if s.delErr != nil {
		return s.delErr
	}
	if _, ok := s.items[name]; !ok {
		return nil
	}
	if s.locked && s.avail[name] == OnlyOpen {
		return ErrLocked
	}
	delete(s.items, name)
	delete(s.avail, name)
	return nil
}

// lock makes the group locked, and unlock opens it.
func (s *memoryStore) lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.locked = true
}

func (s *memoryStore) unlock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.locked = false
}

// set replaces the stored value of a name without any check. Tests use it to damage the store.
func (s *memoryStore) set(name Name, value []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[name] = bytes.Clone(value)
}

// remove deletes a stored item, as a store that lost it would.
func (s *memoryStore) remove(name Name) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, name)
}

// raw returns a copy of the stored value of a name, or nil.
func (s *memoryStore) raw(name Name) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.items[name])
}

// putCount returns the number of calls to Put.
func (s *memoryStore) putCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.puts
}

// availabilities returns the availability of every stored name.
func (s *memoryStore) availabilities() map[Name]Availability {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[Name]Availability, len(s.avail))
	for n, a := range s.avail {
		out[n] = a
	}
	return out
}

// secrets returns every secret slice that the store received or returned, and that has to be overwritten.
func (s *memoryStore) secrets() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, 0, len(s.received)+len(s.returned))
	out = append(out, s.received...)
	return append(out, s.returned...)
}

// renderAll formats a value with every verb that a caller may use.
func renderAll(v any) string {
	return fmt.Sprintf("%v|%+v|%#v|%s|%x|%X|%d|%q", v, v, v, v, v, v, v, v)
}

// partialStore returns a value together with an error from Get, as a faulty store could.
type partialStore struct {
	value []byte
	err   error
}

func (s partialStore) Put(context.Context, []Item) error { return nil }

func (s partialStore) Replace(context.Context, []Item) error { return nil }

func (s partialStore) Get(context.Context, Name) ([]byte, error) {
	return s.value, s.err
}

func (s partialStore) Delete(context.Context, Name) error { return nil }

// TestNameString pins the text of the names, which the tests and the errors use.
func TestNameString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name Name
		want string
	}{
		{name: Name{Key: KeyTransport}, want: "transport/secret"},
		{name: Name{Key: KeyTransport, Public: true}, want: "transport/public"},
		{name: Name{Key: KeyRecordSigning}, want: "record-signing/secret"},
		{name: Name{Key: KeyReceiving1, Public: true}, want: "receiving-1/public"},
		{name: Name{Key: KeyReceiving2}, want: "receiving-2/secret"},
		{name: Name{Key: KeyNetwork, KeyNumber: 5}, want: "network/secret/5"},
		{name: Name{Key: KeyNetwork, Public: true, KeyNumber: 5}, want: "network/public/5"},
		{name: Name{Key: KeySessionPart, KeyNumber: 5}, want: "session-part/secret/5"},
		{name: Name{Key: KeyGroup, KeyNumber: 1}, want: "group-key/secret/1"},
		{name: Name{Key: KeyGroupSigning}, want: "group-signing/secret"},
		{name: Name{Key: KeyRecovery}, want: "recovery-secret/secret"},
		{name: Name{Key: KeyLink, Public: true}, want: "link/public"},
		{name: Name{Key: KeyBase, Public: true}, want: "base/public"},
		{name: Name{Key: KeyChanges, Public: true}, want: "changes/public"},
		{name: Name{Key: KeyVault, KeyNumber: 5, Vault: [vaultLength]byte{0xab, 0x01}}, want: "vault-key/secret/ab010000000000000000000000000000/5"},
		{name: Name{Key: KeyMessages, Public: true}, want: "key-messages/public"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.name.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestVaultKeyNames checks that a vault key is readable only while open, and that its name tells the vaults
// and the key numbers apart, so that two vault keys never share one item. The name stays a map key.
func TestVaultKeyNames(t *testing.T) {
	t.Parallel()
	if got := secretAvailability(KeyVault); got != OnlyOpen {
		t.Errorf("availability of a vault key = %v, want %v", got, OnlyOpen)
	}
	first := Name{Key: KeyVault, KeyNumber: 1, Vault: [vaultLength]byte{1}}
	otherVault := Name{Key: KeyVault, KeyNumber: 1, Vault: [vaultLength]byte{2}}
	otherNumber := Name{Key: KeyVault, KeyNumber: 2, Vault: [vaultLength]byte{1}}
	items := map[Name]bool{first: true}
	if items[otherVault] || items[otherNumber] {
		t.Error("names of other vaults or key numbers are equal to the first name")
	}
	if first.String() == otherVault.String() || first.String() == otherNumber.String() {
		t.Error("names of other vaults or key numbers print the same")
	}
}

func TestAvailabilityString(t *testing.T) {
	tests := []struct {
		a    Availability
		want string
	}{
		{a: Public, want: "public"},
		{a: WhileLocked, want: "available while locked"},
		{a: OnlyOpen, want: "only while open"},
		{a: 0, want: "invalid"},
		{a: 9, want: "invalid"},
	}
	for _, tt := range tests {
		if got := tt.a.String(); got != tt.want {
			t.Errorf("Availability(%d).String() = %q, want %q", uint8(tt.a), got, tt.want)
		}
	}
}

func TestItemFormatHidesValue(t *testing.T) {
	item := Item{Name: Name{Key: KeyTransport}, Availability: WhileLocked, value: []byte(secretMarker)}
	want := "peer.Item(transport/secret, available while locked)"
	for _, text := range []string{renderAll(item), renderAll(&item), renderAll([]Item{item})} {
		if bytes.Contains([]byte(text), []byte(secretMarker)) {
			t.Errorf("the text of an item holds the value: %s", text)
		}
	}
	if got := fmt.Sprintf("%v", item); got != want {
		t.Errorf("%%v = %q, want %q", got, want)
	}
	if got := string(item.Bytes()); got != secretMarker {
		t.Errorf("Bytes() = %q, want the value", got)
	}
}

func TestStoreErrorHidesCause(t *testing.T) {
	cause := fmt.Errorf("the disk refused %s", secretMarker)
	err := storeFailure("get", Name{Key: KeyNetwork, KeyNumber: 3}, cause)
	if err.Code != CodeStoreFailed {
		t.Errorf("Code = %q, want %q", err.Code, CodeStoreFailed)
	}
	if bytes.Contains([]byte(err.Error()), []byte(secretMarker)) {
		t.Errorf("Error() holds the text of the cause: %s", err.Error())
	}
	if want := "peer: STORE_FAILED: store get network/secret/3 failed"; err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
	if !errors.Is(err, cause) {
		t.Error("errors.Is does not reach the cause")
	}
	if noName := storeFailure("put", Name{}, cause).Error(); noName != "peer: STORE_FAILED: store put failed" {
		t.Errorf("Error() without a name = %q", noName)
	}
}

// TestStoreFailureCodes pins S-6: the store's ErrLocked, ErrNotFound and ErrExists get their own codes, and the rest are STORE_FAILED.
func TestStoreFailureCodes(t *testing.T) {
	tests := []struct {
		name  string
		cause error
		want  Code
	}{
		{name: "locked", cause: fmt.Errorf("x: %w", ErrLocked), want: CodeLocked},
		{name: "not found", cause: fmt.Errorf("x: %w", ErrNotFound), want: CodeKeyMissing},
		{name: "exists", cause: fmt.Errorf("x: %w", ErrExists), want: CodeKeyExists},
		{name: "context canceled", cause: context.Canceled, want: CodeStoreFailed},
		{name: "other", cause: errors.New("disk"), want: CodeStoreFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := storeFailure("get", Name{Key: KeyTransport}, tt.cause)
			if err.Code != tt.want {
				t.Errorf("Code = %q, want %q", err.Code, tt.want)
			}
			if !errors.Is(err, tt.cause) {
				t.Errorf("errors.Is does not reach %v", tt.cause)
			}
		})
	}
}

func TestReadItemClearsSecretOnError(t *testing.T) {
	value := []byte(secretMarker)
	store := partialStore{value: value, err: errors.New("broken")}
	got, err := readItem(t.Context(), store, Name{Key: KeyTransport}, seedLength)
	if got != nil {
		t.Errorf("value = %v, want nil", got)
	}
	if err == nil || codeOf(err) != CodeStoreFailed {
		t.Fatalf("error = %v, want %s", err, CodeStoreFailed)
	}
	if !bytes.Equal(value, make([]byte, len(value))) {
		t.Error("the secret bytes returned with the error were not overwritten")
	}
}

func TestReadItemKeepsPublicOnError(t *testing.T) {
	value := []byte("public half, not a secret")
	store := partialStore{value: value, err: errors.New("broken")}
	if _, err := readItem(t.Context(), store, Name{Key: KeyTransport, Public: true}, 1); err == nil {
		t.Fatal("no error")
	}
	if string(value) != "public half, not a secret" {
		t.Error("a public value was overwritten")
	}
}

func TestReadItemWrongLength(t *testing.T) {
	value := []byte(secretMarker)
	store := partialStore{value: value}
	_, err := readItem(t.Context(), store, Name{Key: KeyNetwork, KeyNumber: 2}, 31)
	if codeOf(err) != CodeKeyMismatch {
		t.Fatalf("error = %v, want %s", err, CodeKeyMismatch)
	}
	if want := "peer: KEY_MISMATCH: item network/secret/2 has 32 bytes, want 31"; err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
	if !bytes.Equal(value, make([]byte, len(value))) {
		t.Error("a secret of the wrong length was not overwritten")
	}
}

func TestReadItemCodes(t *testing.T) {
	tests := []struct {
		name  string
		store Store
		want  Code
	}{
		{name: "missing", store: newMemoryStore(), want: CodeKeyMissing},
		{name: "locked", store: lockedStore(), want: CodeLocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readItem(t.Context(), tt.store, Name{Key: KeyReceiving2}, seedLength)
			if codeOf(err) != tt.want {
				t.Errorf("error = %v, want %s", err, tt.want)
			}
		})
	}
}

// lockedStore returns a store in which the only item is OnlyOpen and the group is locked.
func lockedStore() *memoryStore {
	s := newMemoryStore()
	s.items[Name{Key: KeyReceiving2}] = []byte(secretMarker)
	s.avail[Name{Key: KeyReceiving2}] = OnlyOpen
	s.locked = true
	return s
}

// TestPutItemsOverwritesSecrets pins S-4: whatever the outcome of Put, the caller overwrites the secrets it gave.
func TestPutItemsOverwritesSecrets(t *testing.T) {
	tests := []struct {
		name    string
		putErr  error
		wantErr bool
	}{
		{name: "success", wantErr: false},
		{name: "failure", putErr: errors.New("disk full"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newMemoryStore()
			store.putErr = tt.putErr
			secret := []byte(secretMarker)
			public := []byte("public half")
			items := []Item{
				{Name: Name{Key: KeyTransport}, Availability: WhileLocked, value: secret},
				{Name: Name{Key: KeyTransport, Public: true}, Availability: Public, value: public},
			}
			err := putItems(t.Context(), store, items)
			if (err != nil) != tt.wantErr {
				t.Fatalf("putItems error = %v, want error %t", err, tt.wantErr)
			}
			if !bytes.Equal(secret, make([]byte, len(secret))) {
				t.Error("the secret was not overwritten")
			}
			if string(public) != "public half" {
				t.Error("the public value was overwritten")
			}
		})
	}
}

// TestDeleteItemCodes pins the codes that deleteItem gives: an absent item is no error, a locked
// OnlyOpen item gives CodeLocked and is kept, and any other store failure gives CodeStoreFailed.
func TestDeleteItemCodes(t *testing.T) {
	recovery := Name{Key: KeyRecovery}
	failing := newMemoryStore()
	failing.delErr = errors.New("disk")
	tests := []struct {
		name  string
		store *memoryStore
		item  Name
		want  Code // "" when no error is expected
	}{
		{name: "absent", store: newMemoryStore(), item: recovery, want: ""},
		{name: "absent while locked", store: lockedStore(), item: Name{Key: KeyGroup, KeyNumber: 1}, want: ""},
		{name: "locked", store: lockedStore(), item: Name{Key: KeyReceiving2}, want: CodeLocked},
		{name: "store fails", store: failing, item: recovery, want: CodeStoreFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := deleteItem(t.Context(), tt.store, tt.item)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("deleteItem = %v, want no error", err)
				}
				return
			}
			if codeOf(err) != tt.want {
				t.Fatalf("deleteItem = %v, want %s", err, tt.want)
			}
			if tt.want == CodeLocked && tt.store.raw(tt.item) == nil {
				t.Error("a locked item was removed")
			}
		})
	}
}

// TestReadItemMax pins the lengths that readItemMax accepts: 1 to the maximum, and nothing else.
func TestReadItemMax(t *testing.T) {
	name := Name{Key: KeyBase, Public: true}
	tests := []struct {
		name  string
		value []byte
		store Store
		want  Code // "" when the value is accepted
	}{
		{name: "empty", value: []byte{}, want: CodeKeyMismatch},
		{name: "one byte", value: []byte{1}, want: ""},
		{name: "maximum", value: make([]byte, 5), want: ""},
		{name: "maximum plus one", value: make([]byte, 6), want: CodeKeyMismatch},
		{name: "missing", store: newMemoryStore(), want: CodeKeyMissing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := tt.store
			if store == nil {
				store = partialStore{value: tt.value}
			}
			got, err := readItemMax(t.Context(), store, name, 5)
			if tt.want == "" {
				if err != nil || len(got) != len(tt.value) {
					t.Fatalf("readItemMax = %d bytes, %v; want %d bytes", len(got), err, len(tt.value))
				}
				return
			}
			if codeOf(err) != tt.want {
				t.Fatalf("error = %v, want %s", err, tt.want)
			}
		})
	}
	_, err := readItemMax(t.Context(), partialStore{value: make([]byte, 6)}, name, 5)
	if want := "peer: KEY_MISMATCH: item base/public has 6 bytes, want 1 to 5"; err == nil || err.Error() != want {
		t.Errorf("Error() = %v, want %q", err, want)
	}
}

// TestMemoryStoreDelete pins S-8 for the fake store, and the S-6 rule that an absent item is
// not found while the group is locked. That rule is how peer knows that the kit was checked.
func TestMemoryStoreDelete(t *testing.T) {
	ctx := t.Context()
	recovery := Name{Key: KeyRecovery}
	transport := Name{Key: KeyTransport}
	link := Name{Key: KeyLink, Public: true}
	filled := func(t *testing.T) *memoryStore {
		t.Helper()
		s := newMemoryStore()
		items := []Item{
			{Name: recovery, Availability: OnlyOpen, value: []byte(secretMarker)},
			{Name: transport, Availability: WhileLocked, value: []byte(secretMarker)},
			{Name: link, Availability: Public, value: []byte("public link")},
		}
		if err := s.Put(ctx, items); err != nil {
			t.Fatal(err)
		}
		return s
	}

	t.Run("removes the item for good", func(t *testing.T) {
		s := filled(t)
		if err := s.Delete(ctx, recovery); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get(ctx, recovery); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get after Delete = %v, want ErrNotFound", err)
		}
		if _, ok := s.availabilities()[recovery]; ok {
			t.Error("the availability of the deleted item is kept")
		}
		if err := s.Delete(ctx, recovery); err != nil {
			t.Errorf("repeated Delete = %v, want no error", err)
		}
	})

	t.Run("absent item is no error", func(t *testing.T) {
		if err := newMemoryStore().Delete(ctx, recovery); err != nil {
			t.Errorf("Delete of an absent item = %v, want no error", err)
		}
	})

	t.Run("locked: OnlyOpen item is refused and kept", func(t *testing.T) {
		s := filled(t)
		s.lock()
		if err := s.Delete(ctx, recovery); !errors.Is(err, ErrLocked) {
			t.Fatalf("Delete while locked = %v, want ErrLocked", err)
		}
		if s.raw(recovery) == nil {
			t.Fatal("the OnlyOpen item was removed while locked")
		}
		s.unlock()
		if got, err := s.Get(ctx, recovery); err != nil || string(got) != secretMarker {
			t.Errorf("Get after unlock = %q, %v; want the value", got, err)
		}
	})

	t.Run("locked: WhileLocked and public items are removed", func(t *testing.T) {
		s := filled(t)
		s.lock()
		if err := s.Delete(ctx, transport); err != nil {
			t.Errorf("Delete of a WhileLocked item = %v", err)
		}
		if err := s.Delete(ctx, link); err != nil {
			t.Errorf("Delete of a public item = %v", err)
		}
		if s.raw(transport) != nil || s.raw(link) != nil {
			t.Error("an item was kept")
		}
	})

	t.Run("deleted recovery secret is not found while locked", func(t *testing.T) {
		s := filled(t)
		if err := s.Delete(ctx, recovery); err != nil {
			t.Fatal(err)
		}
		s.lock()
		if _, err := s.Get(ctx, recovery); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrLocked) {
			t.Errorf("Get of a deleted OnlyOpen item while locked = %v, want ErrNotFound only", err)
		}
	})

	t.Run("failing store removes nothing", func(t *testing.T) {
		s := filled(t)
		s.delErr = errors.New("disk")
		if err := s.Delete(ctx, recovery); err == nil {
			t.Fatal("no error")
		}
		if s.raw(recovery) == nil {
			t.Error("the item was removed although Delete failed")
		}
		if s.deletes != 1 {
			t.Errorf("deletes = %d, want 1", s.deletes)
		}
	})
}

// TestReplaceStoresAllOrNone pins S-9: Replace adds the items that do not exist, replaces
// the ones that do, stores nothing when one item is not public, works while the group is
// locked, and copies the values.
func TestReplaceStoresAllOrNone(t *testing.T) {
	ctx := t.Context()
	base := Name{Key: KeyBase, Public: true}
	changes := Name{Key: KeyChanges, Public: true}
	public := func(n Name, v string) Item {
		return Item{Name: n, Availability: Public, value: []byte(v)}
	}

	t.Run("adds and replaces", func(t *testing.T) {
		s := newMemoryStore()
		if err := s.Replace(ctx, []Item{public(base, "first")}); err != nil {
			t.Fatal(err)
		}
		if err := s.Replace(ctx, []Item{public(base, "second"), public(changes, "c")}); err != nil {
			t.Fatal(err)
		}
		if string(s.raw(base)) != "second" || string(s.raw(changes)) != "c" {
			t.Errorf("stored %q and %q", s.raw(base), s.raw(changes))
		}
		if s.replaces != 2 {
			t.Errorf("replaces = %d, want 2", s.replaces)
		}
	})

	t.Run("a secret in the batch stores nothing", func(t *testing.T) {
		s := newMemoryStore()
		if err := s.Replace(ctx, []Item{public(base, "first")}); err != nil {
			t.Fatal(err)
		}
		secret := Item{Name: nameOf(KeyGroup, false, 1), Availability: OnlyOpen, value: []byte(secretMarker)}
		if err := s.Replace(ctx, []Item{public(base, "changed"), secret}); err == nil {
			t.Fatal("no error for a secret")
		}
		if string(s.raw(base)) != "first" || s.raw(secret.Name) != nil {
			t.Error("the batch changed the store although it was refused")
		}
	})

	t.Run("a public availability with a secret name is refused", func(t *testing.T) {
		s := newMemoryStore()
		unnamed := Item{Name: Name{Key: KeyBase}, Availability: Public, value: []byte("x")}
		if err := s.Replace(ctx, []Item{unnamed}); err == nil {
			t.Fatal("no error for a secret name")
		}
		if s.raw(unnamed.Name) != nil {
			t.Error("the item was stored")
		}
	})

	t.Run("works while locked", func(t *testing.T) {
		s := lockedStore()
		if err := s.Replace(ctx, []Item{public(base, "locked")}); err != nil {
			t.Fatalf("Replace while locked: %v", err)
		}
		if string(s.raw(base)) != "locked" {
			t.Error("the item was not stored while locked")
		}
	})

	t.Run("copies the values", func(t *testing.T) {
		s := newMemoryStore()
		value := []byte("kept")
		if err := s.Replace(ctx, []Item{{Name: base, Availability: Public, value: value}}); err != nil {
			t.Fatal(err)
		}
		value[0] = 'X'
		if string(s.raw(base)) != "kept" {
			t.Errorf("the store changed with the caller's slice: %q", s.raw(base))
		}
	})
}

// TestReplaceItemsCodes pins the codes of replaceItems: an item that is not public gives
// CodeInvalidArgument before the store is called, and a failure of the store gives CodeStoreFailed.
func TestReplaceItemsCodes(t *testing.T) {
	ctx := t.Context()
	base := Name{Key: KeyBase, Public: true}
	secret := Item{Name: nameOf(KeyGroup, false, 1), Availability: OnlyOpen, value: []byte(secretMarker)}
	unnamed := Item{Name: Name{Key: KeyBase}, Availability: Public, value: []byte("x")}
	good := Item{Name: base, Availability: Public, value: []byte("x")}

	tests := []struct {
		name  string
		items []Item
		store func() *memoryStore
		want  Code
		calls int // calls to Replace that the store must see
	}{
		{name: "secret", items: []Item{secret}, store: newMemoryStore, want: CodeInvalidArgument, calls: 0},
		{name: "public availability with a secret name", items: []Item{unnamed}, store: newMemoryStore, want: CodeInvalidArgument, calls: 0},
		{name: "store failure", items: []Item{good}, store: func() *memoryStore {
			s := newMemoryStore()
			s.replErr = errors.New("disk full")
			return s
		}, want: CodeStoreFailed, calls: 1},
		{name: "success", items: []Item{good}, store: newMemoryStore, want: "", calls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := tt.store()
			err := replaceItems(ctx, s, tt.items)
			if codeOf(err) != tt.want {
				t.Fatalf("code %q, want %q (error %v)", codeOf(err), tt.want, err)
			}
			if s.replaces != tt.calls {
				t.Errorf("Replace called %d times, want %d", s.replaces, tt.calls)
			}
		})
	}
}
