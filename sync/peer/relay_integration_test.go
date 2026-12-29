//go:build integration

package peer

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/types/key"
)

// startTestRelay runs a DERP server with a self-signed TLS certificate and a STUN
// server, both on 127.0.0.1, and returns them as one relay region. Both are
// stopped by t.Cleanup. The certificate is pinned by its hash in CertName.
func startTestRelay(t *testing.T) NetRelayRegion {
	t.Helper()
	// The DERP server logs nothing: t.Logf must not be called after the test ends.
	derpSrv := derpserver.New(key.NewNode(), func(string, ...any) {})
	mux := http.NewServeMux()
	mux.Handle("/derp", derpserver.Handler(derpSrv))
	mux.HandleFunc("/derp/probe", derpserver.ProbeHandler)

	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	t.Cleanup(func() { _ = derpSrv.Close() })

	sum := sha256.Sum256(ts.Certificate().Raw)
	certName := "sha256-raw:" + hex.EncodeToString(sum[:])
	derpPort := ts.Listener.Addr().(*net.TCPAddr).Port

	stunAddr, stopSTUN := stuntest.Serve(t)
	t.Cleanup(stopSTUN)

	return NetRelayRegion{
		ID:   1,
		Code: "test",
		Relays: []NetRelay{{
			Host:     "127.0.0.1",
			IPv4:     netip.MustParseAddr("127.0.0.1"),
			DERPPort: derpPort,
			STUNPort: stunAddr.Port,
			CertName: certName,
		}},
	}
}
