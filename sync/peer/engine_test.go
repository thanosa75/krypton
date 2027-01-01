package peer

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"tailscale.com/tsnet"
)

// testEngine returns an engine with a control server, a policy and a logger that
// writes to the returned buffer. The engine is not started.
func testEngine(t *testing.T, secret []byte) (*tsnetEngine, *syncBuffer) {
	t.Helper()
	tc := newTestControl(t)
	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	eng, err := newTsnetEngine(engineConfig{
		dir:           t.TempDir(),
		networkSecret: secret,
		control:       tc.srv,
		policy:        newNetPolicy(),
		logger:        logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	e, ok := eng.(*tsnetEngine)
	if !ok {
		t.Fatalf("engine has type %T", eng)
	}
	return e, logs
}

// testSecret returns a 32-byte network secret for tests.
func testSecret(t *testing.T) []byte {
	t.Helper()
	secret, _ := networkVector(t, "network-public-key")
	return secret
}

func TestNewTsnetEngineRefusesBadConfig(t *testing.T) {
	tc := newTestControl(t)
	cases := map[string]engineConfig{
		"empty directory": {dir: "", networkSecret: testSecret(t), control: tc.srv, policy: newNetPolicy()},
		"no control":      {dir: t.TempDir(), networkSecret: testSecret(t), policy: newNetPolicy()},
		"no policy":       {dir: t.TempDir(), networkSecret: testSecret(t), control: tc.srv},
	}
	for name, cfg := range cases {
		if _, err := newTsnetEngine(cfg); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestNewTsnetEngineRefusesWrongSecretWithoutValue(t *testing.T) {
	tc := newTestControl(t)
	secret := bytes.Repeat([]byte{0xcd}, 31)
	_, err := newTsnetEngine(engineConfig{dir: t.TempDir(), networkSecret: secret, control: tc.srv, policy: newNetPolicy()})
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
		t.Fatalf("error %v, want CodeInvalidArgument", err)
	}
	if strings.Contains(err.Error(), "cd") {
		t.Fatalf("error text holds the secret: %q", err)
	}
}

func TestEngineLogsToLoggerAtDebug(t *testing.T) {
	e, logs := testEngine(t, testSecret(t))
	e.srv.Logf("hello %d", 42)
	e.srv.UserLogf("user %s", "notice")
	out := logs.String()
	// Both the debug and the user output of tsnet go to the logger at debug level.
	for _, want := range []string{"hello 42", "user notice"} {
		var line string
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, want) {
				line = l
			}
		}
		if line == "" {
			t.Fatalf("tsnet output %q missing from the logger: %s", want, out)
		}
		if !strings.Contains(line, "level=DEBUG") {
			t.Fatalf("tsnet output %q is not at debug level: %s", want, line)
		}
	}
}

func TestEngineDialRefusesBeforeStartAndOutsideTunnel(t *testing.T) {
	e, _ := testEngine(t, testSecret(t))
	ctx := context.Background()
	to := netip.MustParseAddrPort("[fd7a:115c:a1e0::5]:7410")

	_, err := e.dial(ctx, to)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeNodeStopped {
		t.Fatalf("dial before start: error %v, want CodeNodeStopped", err)
	}

	e.started.Store(true)
	_, err = e.dial(ctx, netip.MustParseAddrPort("8.8.8.8:443"))
	if !errors.As(err, &pe) || pe.Code != CodeDestinationRefused {
		t.Fatalf("dial outside the tunnel: error %v, want CodeDestinationRefused", err)
	}
}

func TestEngineContactRefusesBeforeStartAndOutsideTunnel(t *testing.T) {
	e, _ := testEngine(t, testSecret(t))
	ctx := context.Background()

	err := e.contact(ctx, netip.MustParseAddr("fd7a:115c:a1e0::5"))
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeNodeStopped {
		t.Fatalf("contact before start: error %v, want CodeNodeStopped", err)
	}

	e.started.Store(true)
	err = e.contact(ctx, netip.MustParseAddr("8.8.8.8"))
	if !errors.As(err, &pe) || pe.Code != CodeDestinationRefused {
		t.Fatalf("contact outside the tunnel: error %v, want CodeDestinationRefused", err)
	}
}

// TestEngineRegionCallsBeforeStart checks that a change of the regions before the start does
// nothing: the node has no magicsock yet.
func TestEngineRegionCallsBeforeStart(t *testing.T) {
	e, _ := testEngine(t, testSecret(t))
	e.regionReturned("test")
	e.preferRelay(1)
	e.connectRegion(NetRelayRegion{ID: 1, Code: "test"})
}

func TestEngineHostDialPassesOnlyControl(t *testing.T) {
	e, _ := testEngine(t, testSecret(t))
	ctx := context.Background()

	conn, err := e.systemDial(ctx, "tcp", controlAddress)
	if err != nil {
		t.Fatalf("control dial: %v", err)
	}
	_ = conn.Close()

	_, err = e.systemDial(ctx, "tcp", "203.0.113.9:443")
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != CodeDestinationRefused {
		t.Fatalf("other host dial: error %v, want CodeDestinationRefused", err)
	}
}

func TestEngineCloseBeforeStartAndKeepsControl(t *testing.T) {
	tc := newTestControl(t)
	eng, err := newTsnetEngine(engineConfig{dir: t.TempDir(), networkSecret: testSecret(t), control: tc.srv, policy: newNetPolicy(), logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	_ = eng.close()
	// The engine does not close the control server.
	if _, err := tc.srv.dialControl(context.Background()); err != nil {
		t.Fatalf("control server closed by the engine: %v", err)
	}
}

// TestTsnetHasNoAppNameSetting checks N-45: tsnet v1.106.8 has no setting for an app
// name, so none is sent. When an upgrade adds such a setting, the name must become Krypton.
func TestTsnetHasNoAppNameSetting(t *testing.T) {
	typ := reflect.TypeOf(tsnet.Server{})
	for i := 0; i < typ.NumField(); i++ {
		if name := typ.Field(i).Name; strings.Contains(strings.ToLower(name), "appname") {
			t.Fatalf("tsnet.Server has the field %s: an upgrade added a setting for the app name. "+
				"N-45 now requires the name Krypton in AppName (doc/PEER_NETWORK_SPEC.md), so set it and update this test", name)
		}
	}
}
