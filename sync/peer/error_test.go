package peer_test

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/thanosa75/krypton/sync/peer"
)

// TestRefusalCodesAreInTheSpecification checks that each refusal code of section 14 of PEER_GROUPS_SPEC.md
// appears there as the first cell of a table row, with the value of the code.
func TestRefusalCodesAreInTheSpecification(t *testing.T) {
	raw, err := os.ReadFile("../../doc/PEER_GROUPS_SPEC.md") // #nosec G304 -- fixed path of a committed specification
	if err != nil {
		t.Fatal(err)
	}
	spec := string(raw)
	codes := []peer.Code{
		peer.UnknownFormat, peer.MalformedObject, peer.LimitExceeded, peer.WrongGroup, peer.BadSignature,
		peer.StaleLink, peer.OlderVersion, peer.SameVersionLost, peer.KeyNumberTooLow, peer.AdminMissing,
		peer.DeviceRemoved, peer.UnknownSigner, peer.AdditionByRemovedDevice, peer.OtherPerson,
		peer.AdditionConflict, peer.OldCounter, peer.WrongKeyNumber, peer.KeysMissing,
	}
	for _, c := range codes {
		row := "| `" + string(c) + "` |"
		if !strings.Contains(spec, "\n"+row) {
			t.Errorf("the specification has no table row that starts with %q", row)
		}
	}
}

func TestErrorText(t *testing.T) {
	cause := errors.New("timeout")
	tests := []struct {
		name string
		err  *peer.Error
		want string
	}{
		{name: "without cause", err: &peer.Error{Code: "example"}, want: "peer: example"},
		{name: "with cause", err: &peer.Error{Code: "example", Err: cause}, want: "peer: example: timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestErrorWrappedByCallers(t *testing.T) {
	cause := errors.New("timeout")
	e := &peer.Error{Code: "example", Err: cause}
	wrapped := fmt.Errorf("join group: %w", e)

	var found *peer.Error
	if !errors.As(wrapped, &found) {
		t.Fatalf("errors.As did not find *peer.Error in %v", wrapped)
	}
	if found.Code != "example" {
		t.Errorf("Code = %q, want %q", found.Code, "example")
	}
	if !errors.Is(wrapped, cause) {
		t.Errorf("errors.Is did not find the cause in %v", wrapped)
	}
}

func TestCodeText(t *testing.T) {
	tests := []struct {
		code peer.Code
		want string
	}{
		{code: peer.CodeLocked, want: "LOCKED"},
		{code: peer.CodeKeyMissing, want: "KEY_MISSING"},
		{code: peer.CodeKeyExists, want: "KEY_EXISTS"},
		{code: peer.CodeStoreFailed, want: "STORE_FAILED"},
		{code: peer.CodeKeyMismatch, want: "KEY_MISMATCH"},
		{code: peer.CodeInvalidArgument, want: "INVALID_ARGUMENT"},
		{code: peer.CodeKeyGeneration, want: "KEY_GENERATION_FAILED"},
		{code: peer.CodeDestinationRefused, want: "DESTINATION_REFUSED"},
		{code: peer.CodeNodeStopped, want: "NODE_STOPPED"},
		{code: peer.CodeNodeFailed, want: "NODE_FAILED"},
		{code: peer.CodeTimeout, want: "TIMEOUT"},
		{code: peer.CodeDeviceRemoved, want: "DEVICE_REMOVED"},
		{code: peer.CodeWrongKit, want: "WRONG_KIT"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := string(tt.code); got != tt.want {
				t.Errorf("code = %q, want %q", got, tt.want)
			}
			err := &peer.Error{Code: tt.code}
			if got, want := err.Error(), "peer: "+tt.want; got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}
		})
	}
}
