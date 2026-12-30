//go:build integration

package peer

import (
	"context"
	"testing"
	"time"
)

// TestDiscoveryOnRealSockets starts local discovery on the sockets of this computer. It checks that the
// announcement of the device comes back on the local network and that the state becomes LocalSearching.
// A machine that refuses or blocks multicast ends the test with a skip, because the network is not under
// the control of the project.
func TestDiscoveryOnRealSockets(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	d, err := NewDiscovery(ctx, DiscoveryConfig{
		Identity: freshIdentity(t),
		Port:     40111,
		Settings: DefaultSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()

	for {
		v, changed := d.View()
		switch v.State {
		case LocalSearching:
			return
		case LocalNoPermission, LocalBlocked:
			t.Skipf("local network is not usable on this computer: %v", v.Err)
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatalf("state stayed %v: %v", v.State, ctx.Err())
		}
	}
}
