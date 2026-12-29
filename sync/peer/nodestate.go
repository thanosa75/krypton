package peer

// Inputs: the 32-byte network secret of the group, the URL of the control server
// of the group, and a logger function. Outputs: an in-memory state store that
// holds the machine key, one login profile and the prefs of the node, and the
// public machine key that the control server must accept (N-01, N-41). Calls:
// tailscale.com/ipn, tailscale.com/ipn/store/mem, tailscale.com/types/key and
// tailscale.com/types/persist. Errors name the field and never print the secret.
// Nothing here writes to a log.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"go4.org/mem"
	"tailscale.com/ipn"
	memstore "tailscale.com/ipn/store/mem"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/persist"
)

// networkSecretLength is the length of the network secret (N-01).
const networkSecretLength = 32

// nodeProfileID and nodeProfileKey name the one login profile of a node.
const (
	nodeProfileID  ipn.ProfileID = "krypton"
	nodeProfileKey ipn.StateKey  = "profile-krypton"
)

// nodeKeyOf returns the node private key whose 32 bytes are the given secret.
// The key is parsed from hex text. The hex copy is cleared, because a string
// would stay in memory.
func nodeKeyOf(secret []byte) (key.NodePrivate, error) {
	hexKey := make([]byte, hex.EncodedLen(len(secret)))
	defer clear(hexKey)
	hex.Encode(hexKey, secret)
	return key.ParseNodePrivateUntyped(mem.B(hexKey))
}

// newNodeState builds the state of a node that is logged in to the control
// server at controlURL with the network secret as its node key. Every call
// creates a new machine key. The caller's slice is not kept.
//
// GAP-17: the Tailscale types copy the node key and the machine key inside
// their own memory, and this package cannot overwrite those copies. Only the
// local copy made here is cleared.
func newNodeState(networkSecret []byte, controlURL string, logf logger.Logf) (ipn.StateStore, key.MachinePublic, error) {
	if len(networkSecret) != networkSecretLength {
		return nil, key.MachinePublic{}, invalidSecret(len(networkSecret))
	}
	var local [networkSecretLength]byte
	copy(local[:], networkSecret)
	defer clear(local[:])

	nodeKey, err := nodeKeyOf(local[:])
	if err != nil {
		return nil, key.MachinePublic{}, fmt.Errorf("parse node key: %w", err)
	}
	machine := key.NewMachine()
	machineText, err := machine.MarshalText()
	if err != nil {
		return nil, key.MachinePublic{}, fmt.Errorf("encode machine key: %w", err)
	}

	store, err := memstore.New(logf, "")
	if err != nil {
		return nil, key.MachinePublic{}, fmt.Errorf("create state store: %w", err)
	}
	profiles, err := json.Marshal(map[ipn.ProfileID]ipn.LoginProfile{
		nodeProfileID: {ID: nodeProfileID, Name: "krypton", Key: nodeProfileKey},
	})
	if err != nil {
		return nil, key.MachinePublic{}, fmt.Errorf("encode profiles: %w", err)
	}
	prefs := ipn.NewPrefs()
	prefs.WantRunning = true
	prefs.ControlURL = controlURL
	prefs.CorpDNS = false
	prefs.RouteAll = false
	prefs.AdvertiseRoutes = nil
	prefs.RunSSH = false
	prefs.RunWebClient = false
	prefs.AutoUpdate.Check = false
	prefs.Persist = &persist.Persist{PrivateNodeKey: nodeKey}

	writes := []struct {
		id  ipn.StateKey
		val []byte
	}{
		{ipn.MachineKeyStateKey, machineText},
		{ipn.KnownProfilesStateKey, profiles},
		{ipn.CurrentProfileStateKey, []byte(nodeProfileKey)},
		{nodeProfileKey, prefs.ToBytes()},
	}
	for _, w := range writes {
		if err := store.WriteState(w.id, w.val); err != nil {
			return nil, key.MachinePublic{}, fmt.Errorf("write state %q: %w", w.id, err)
		}
	}
	return store, machine.Public(), nil
}

// invalidSecret reports a network secret of the wrong length. It names the
// expected and the given length and does not print the value.
func invalidSecret(got int) error {
	return &Error{Code: CodeInvalidArgument, Err: fmt.Errorf("network secret is %d bytes, want %d", got, networkSecretLength)}
}
