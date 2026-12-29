package peer_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/thanosa75/krypton/sync/peer"
)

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
