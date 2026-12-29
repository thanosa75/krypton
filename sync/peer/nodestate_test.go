package peer

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/types/key"
)

// netVectorFile is the part of doc/vectors/network.json that these tests read.
type netVectorFile struct {
	Vectors []struct {
		Name   string `json:"name"`
		Inputs []struct {
			Name string `json:"name"`
			Hex  string `json:"hex"`
		} `json:"inputs"`
		Output string `json:"output"`
	} `json:"vectors"`
}

// networkVector returns the input and output of the named vector of the network document.
func networkVector(t *testing.T, name string) (input, output []byte) {
	t.Helper()
	raw, err := os.ReadFile("../../doc/vectors/network.json")
	if err != nil {
		t.Fatal(err)
	}
	var file netVectorFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, v := range file.Vectors {
		if v.Name != name {
			continue
		}
		if len(v.Inputs) != 1 {
			t.Fatalf("vector %q has %d inputs, want 1", name, len(v.Inputs))
		}
		in, err := hex.DecodeString(v.Inputs[0].Hex)
		if err != nil {
			t.Fatal(err)
		}
		out, err := hex.DecodeString(v.Output)
		if err != nil {
			t.Fatal(err)
		}
		return in, out
	}
	t.Fatalf("vector %q not found", name)
	return nil, nil
}

// storedPrefs reads the prefs of the one profile from the store.
func storedPrefs(t *testing.T, store ipn.StateStore) ipn.Prefs {
	t.Helper()
	raw, err := store.ReadState(nodeProfileKey)
	if err != nil {
		t.Fatalf("read prefs: %v", err)
	}
	var prefs ipn.Prefs
	if err := json.Unmarshal(raw, &prefs); err != nil {
		t.Fatalf("decode prefs: %v", err)
	}
	return prefs
}

func TestNodeStateStoresNetworkPublicKey(t *testing.T) {
	secret, want := networkVector(t, "network-public-key")
	store, machinePub, err := newNodeState(secret, "http://192.0.2.1:80", t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	prefs := storedPrefs(t, store)
	if prefs.Persist == nil {
		t.Fatal("prefs hold no persist entry")
	}
	got := rawNode(prefs.Persist.PrivateNodeKey.Public())
	if !bytes.Equal(got[:], want) {
		t.Fatalf("stored node public key = %x, want vector %x", got, want)
	}
	if !prefs.WantRunning || prefs.ControlURL != "http://192.0.2.1:80" {
		t.Fatalf("prefs WantRunning=%v ControlURL=%q", prefs.WantRunning, prefs.ControlURL)
	}
	if prefs.CorpDNS || prefs.RunSSH || prefs.AutoUpdate.Check || len(prefs.AdvertiseRoutes) != 0 || prefs.RouteAll {
		t.Fatalf("prefs enable DNS, SSH, auto update or routes: %+v", prefs)
	}

	raw, err := store.ReadState(ipn.MachineKeyStateKey)
	if err != nil {
		t.Fatalf("read machine key: %v", err)
	}
	var machine key.MachinePrivate
	if err := machine.UnmarshalText(raw); err != nil {
		t.Fatalf("decode machine key: %v", err)
	}
	if machine.Public() != machinePub {
		t.Fatal("stored machine key does not match the returned public key")
	}
}

func TestNodeStateRefusesWrongLengthWithoutValue(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		secret := bytes.Repeat([]byte{0xab}, n)
		_, _, err := newNodeState(secret, "http://192.0.2.1:80", t.Logf)
		if err == nil {
			t.Fatalf("secret of %d bytes accepted", n)
		}
		var pe *Error
		if !errors.As(err, &pe) || pe.Code != CodeInvalidArgument {
			t.Fatalf("length %d: error %v, want CodeInvalidArgument", n, err)
		}
		if strings.Contains(err.Error(), "ab") {
			t.Fatalf("length %d: error text holds the secret: %q", n, err)
		}
	}
}

func TestNodeStateNewMachineKeyEachTime(t *testing.T) {
	secret, _ := networkVector(t, "network-public-key")
	_, first, err := newNodeState(secret, "http://192.0.2.1:80", t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := newNodeState(secret, "http://192.0.2.1:80", t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two starts gave the same machine key")
	}
}

func TestNodeStateKeepsNoReferenceToInput(t *testing.T) {
	secret, want := networkVector(t, "network-public-key")
	input := bytes.Clone(secret)
	store, _, err := newNodeState(input, "http://192.0.2.1:80", t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	clear(input)
	prefs := storedPrefs(t, store)
	got := rawNode(prefs.Persist.PrivateNodeKey.Public())
	if !bytes.Equal(got[:], want) {
		t.Fatal("clearing the input changed the stored node key")
	}
}
