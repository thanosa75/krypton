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
	t.Parallel()
	raw, err := os.ReadFile("../../doc/PEER_GROUPS_SPEC.md") // #nosec G304 -- fixed path of a committed specification
	if err != nil {
		t.Fatal(err)
	}
	spec := string(raw)
	codes := []peer.Code{
		peer.UnknownFormat, peer.MalformedObject, peer.LimitExceeded, peer.WrongGroup, peer.BadSignature,
		peer.BrokenChain, peer.RecoveryKeyChanged, peer.RecoveryKeyReused, peer.ReplacedRecoveryKey, peer.LostFork,
		peer.StaleLink, peer.OlderVersion, peer.SameVersionLost, peer.KeyNumberTooLow, peer.AdminMissing,
		peer.DeviceRemoved, peer.UnknownSigner, peer.AdditionByRemovedDevice, peer.OtherPerson,
		peer.AdditionConflict, peer.OldCounter, peer.WrongKeyNumber, peer.KeysMissing,
		peer.NotAdmin, peer.CommitmentMismatch, peer.IdentityMismatch, peer.NumbersDiffer,
		peer.WrongRecipient, peer.NoAccess, peer.KeyNotOpened, peer.KeyCheckFailed,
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

func TestVersionError(t *testing.T) {
	cause := &peer.VersionError{Own: 1, Other: 2}
	want := "the other device uses version 2, this device uses version 1"
	if got := cause.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}

	err := &peer.Error{Code: peer.CodeUnknownVersion, Err: cause}
	wrapped := fmt.Errorf("session: %w", err)

	var found *peer.Error
	if !errors.As(wrapped, &found) {
		t.Fatalf("errors.As did not find *peer.Error in %v", wrapped)
	}
	if found.Code != peer.CodeUnknownVersion {
		t.Errorf("Code = %q, want %q", found.Code, peer.CodeUnknownVersion)
	}
	var version *peer.VersionError
	if !errors.As(wrapped, &version) {
		t.Fatalf("errors.As did not find *peer.VersionError through *peer.Error")
	}
	if version.Own != 1 || version.Other != 2 {
		t.Errorf("versions = %d and %d, want 1 and 2", version.Own, version.Other)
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
		{code: peer.CodeNoRelay, want: "NO_RELAY"},
		{code: peer.CodeTimeout, want: "TIMEOUT"},
		{code: peer.CodeDeviceRemoved, want: "DEVICE_REMOVED"},
		{code: peer.CodeWrongKit, want: "WRONG_KIT"},
		{code: peer.CodeLocalPermission, want: "LOCAL_NETWORK_PERMISSION"},
		{code: peer.CodeMulticastBlocked, want: "MULTICAST_BLOCKED"},
		{code: peer.CodeDeviceNotFound, want: "DEVICE_NOT_FOUND"},
		{code: peer.CodeRemoveSelf, want: "ADMIN_CANNOT_REMOVE_ITSELF"},
		{code: peer.CodePeerClassicalOnly, want: "PEER_CLASSICAL_ONLY"},
		{code: peer.CodeUnknownVersion, want: "UNKNOWN_VERSION"},
		{code: peer.CodeWrongDeviceKey, want: "WRONG_DEVICE_KEY"},
		{code: peer.CodeWrongGroupKey, want: "WRONG_GROUP_KEY"},
		{code: peer.CodeMessageTooLong, want: "MESSAGE_TOO_LONG"},
		{code: peer.CodeMessageOutOfOrder, want: "MESSAGE_OUT_OF_ORDER"},
		{code: peer.CodeMalformedMessage, want: "MALFORMED_MESSAGE"},
		{code: peer.CodeTimedOut, want: "TIMED_OUT"},
		{code: peer.CodeHandshakeFailed, want: "HANDSHAKE_FAILED"},
		{code: peer.CodeDeviceRemoved, want: "DEVICE_REMOVED"},
		{code: peer.CodeCanceled, want: "CANCELED"},
		{code: peer.CodeSessionClosed, want: "SESSION_CLOSED"},
		{code: peer.CodeConnectionFailed, want: "CONNECTION_FAILED"},
		{code: peer.CodeRefused, want: "REFUSED"},
		{code: peer.JoinCodeMalformed, want: "CODE_MALFORMED"},
		{code: peer.JoinCodeUnknownVersion, want: "CODE_UNKNOWN_VERSION"},
		{code: peer.JoinCodeChecksum, want: "CODE_CHECKSUM"},
		{code: peer.RegionNotInList, want: "REGION_NOT_IN_LIST"},
		{code: peer.WrongCode, want: "WRONG_CODE"},
		{code: peer.InvitationUsed, want: "INVITATION_USED"},
		{code: peer.InvitationExpired, want: "INVITATION_EXPIRED"},
		{code: peer.TooManyAttempts, want: "TOO_MANY_ATTEMPTS"},
		{code: peer.InvitationCancelled, want: "INVITATION_CANCELLED"},
		{code: peer.TimedOut, want: "TIMED_OUT"},
		{code: peer.InvalidSettings, want: "INVALID_SETTINGS"},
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
