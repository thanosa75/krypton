package peer

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// announcementSalt and announcementTag are the example of section 6 of PEER_NETWORK_SPEC.md (N-36).
const (
	announcementSaltHex = "303132333435363738393a3b3c3d3e3f"
	announcementTagHex  = "47a31fdc46fc9b1df34655a4f28a7dd4"
)

// hexArray decodes a hex string into an array of n bytes, failing the test when the length differs.
func hexArray(t *testing.T, s string, n int) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != n {
		t.Fatalf("hex %q: %v, want %d bytes", s, err, n)
	}
	return b
}

// exampleAnnouncement returns the device announcement of the example of section 6.
func exampleAnnouncement(t *testing.T, kind string) announcement {
	t.Helper()
	a := announcement{instance: "k-5f0c2a7e91d34b86", port: 41641, kind: kind}
	copy(a.salt[:], hexArray(t, announcementSaltHex, localSaltLength))
	copy(a.tag[:], hexArray(t, announcementTagHex, localTagLength))
	return a
}

// TestLocalDeviceTagVector checks localDeviceTag against the vector local-device-tag of doc/vectors/network.json.
// The vector has three inputs; the helpers of joincode_test.go read them.
func TestLocalDeviceTagVector(t *testing.T) {
	vectors := joinTestReadVectors(t, true)
	v, ok := vectors["local-device-tag"]
	if !ok {
		t.Fatal("doc/vectors/network.json has no vector local-device-tag")
	}
	sessionPart := joinTestInputHex(t, v, "session_part")
	salt := joinTestInputHex(t, v, "salt")
	deviceID := joinTestInputHex(t, v, "device_id")
	if len(sessionPart) != 32 || len(salt) != localSaltLength || len(deviceID) != 32 {
		t.Fatalf("input lengths %d, %d, %d", len(sessionPart), len(salt), len(deviceID))
	}
	tag, err := localDeviceTag(sessionPart, [localSaltLength]byte(salt), DeviceID([32]byte(deviceID)))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(tag[:]); got != v.Output {
		t.Errorf("localDeviceTag = %s, want vector %s", got, v.Output)
	}
}

// TestLocalDeviceTagRejectsShortSessionPart checks that a session part of another length gives CodeInvalidArgument.
func TestLocalDeviceTagRejectsShortSessionPart(t *testing.T) {
	_, err := localDeviceTag(make([]byte, 31), [localSaltLength]byte{}, DeviceID{})
	if codeOf(err) != CodeInvalidArgument {
		t.Errorf("error %v, want %s", err, CodeInvalidArgument)
	}
}

// TestAnnouncementTXTExample checks the TXT strings against the example of section 6 (N-36, Table 9).
func TestAnnouncementTXTExample(t *testing.T) {
	a := exampleAnnouncement(t, kindDevice)
	want := []string{
		"v=1",
		"k=d",
		"s=303132333435363738393a3b3c3d3e3f",
		"t=47a31fdc46fc9b1df34655a4f28a7dd4",
	}
	got := a.txt()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("txt() = %q, want %q", got, want)
	}
	j := exampleAnnouncement(t, kindInvitation)
	if j.txt()[1] != "k=j" {
		t.Errorf("invitation k = %q, want k=j", j.txt()[1])
	}
}

// TestNewDeviceAnnouncement checks the instance name, the salt and the tag of a new announcement.
func TestNewDeviceAnnouncement(t *testing.T) {
	sessionPart := hexArray(t, "bb4b5dc269274c0a9df43b974249d6538e73c85429cecfbee6b9fc2f786ee0ad", 32)
	id := DeviceID([32]byte(hexArray(t, "06db29355658b39ad798483378ec0d1b787c5b5b2192c7c8c07a55e77775dee7", 32)))
	instanceRE := regexp.MustCompile(`^k-[0-9a-f]{16}$`)

	first, err := newDeviceAnnouncement(sessionPart, id, 41641, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newDeviceAnnouncement(sessionPart, id, 41641, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []announcement{first, second} {
		if !instanceRE.MatchString(a.instance) {
			t.Errorf("instance %q does not match %s", a.instance, instanceRE)
		}
		if a.port != 41641 || a.kind != kindDevice {
			t.Errorf("port %d and kind %q, want 41641 and d", a.port, a.kind)
		}
		want, err := localDeviceTag(sessionPart, a.salt, id)
		if err != nil {
			t.Fatal(err)
		}
		if a.tag != want {
			t.Error("the tag is not the device tag of the salt")
		}
	}
	if first.instance == second.instance {
		t.Error("two announcements have the same instance name")
	}
	if first.salt == second.salt {
		t.Error("two announcements have the same salt")
	}
	if first.tag == second.tag {
		t.Error("two announcements have the same tag")
	}
}

// TestNewDeviceAnnouncementErrors checks the codes for port 0 and for a failing random source.
func TestNewDeviceAnnouncementErrors(t *testing.T) {
	sessionPart := make([]byte, 32)
	id := DeviceID{1}
	tests := []struct {
		name   string
		port   uint16
		random *bytes.Reader
		code   Code
	}{
		{"port 0", 0, bytes.NewReader(make([]byte, 64)), CodeInvalidArgument},
		{"random source ends in the instance name", 1, bytes.NewReader(make([]byte, 4)), CodeKeyGeneration},
		{"random source ends in the salt", 1, bytes.NewReader(make([]byte, 10)), CodeKeyGeneration},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newDeviceAnnouncement(sessionPart, id, tt.port, tt.random)
			if codeOf(err) != tt.code {
				t.Errorf("error %v, want %s", err, tt.code)
			}
		})
	}
}

// TestParseAnnouncement checks the rules of N-37 for the fields that a receiver reads.
func TestParseAnnouncement(t *testing.T) {
	const (
		instance = "k-5f0c2a7e91d34b86"
		salt     = "303132333435363738393a3b3c3d3e3f"
		tag      = "47a31fdc46fc9b1df34655a4f28a7dd4"
	)
	valid := []string{"v=1", "k=d", "s=" + salt, "t=" + tag}
	with := func(extra ...string) []string { return append(slices.Clone(valid), extra...) }
	replace := func(key, value string) []string {
		out := slices.Clone(valid)
		for i, s := range out {
			if strings.HasPrefix(s, key+"=") {
				out[i] = key + "=" + value
			}
		}
		return out
	}
	without := func(key string) []string {
		var out []string
		for _, s := range valid {
			if !strings.HasPrefix(s, key+"=") {
				out = append(out, s)
			}
		}
		return out
	}

	tests := []struct {
		name     string
		instance string
		port     uint16
		txt      []string
		ok       bool
		kind     string
	}{
		{"device", instance, 41641, valid, true, "d"},
		{"invitation", instance, 41641, replace("k", "j"), true, "j"},
		{"unknown extra key is accepted", instance, 41641, with("x=anything"), true, "d"},
		{"string without equals is ignored", instance, 41641, with("junk"), true, "d"},
		{"repeated key uses the first", instance, 41641, with("k=j", "v=2"), true, "d"},
		{"key in other case", instance, 41641, []string{"V=1", "K=d", "S=" + salt, "T=" + tag}, true, "d"},
		{"uppercase instance is accepted and lowercased", "K-5F0C2A7E91D34B86", 41641, valid, true, "d"},
		{"missing v", instance, 41641, without("v"), false, ""},
		{"missing k", instance, 41641, without("k"), false, ""},
		{"missing s", instance, 41641, without("s"), false, ""},
		{"missing t", instance, 41641, without("t"), false, ""},
		{"v=2", instance, 41641, replace("v", "2"), false, ""},
		{"k=x", instance, 41641, replace("k", "x"), false, ""},
		{"short salt", instance, 41641, replace("s", salt[:30]), false, ""},
		{"long tag", instance, 41641, replace("t", tag+"0"), false, ""},
		{"uppercase salt", instance, 41641, replace("s", strings.ToUpper(salt)), false, ""},
		{"short tag", instance, 41641, replace("t", tag[:30]), false, ""},
		{"uppercase tag", instance, 41641, replace("t", strings.ToUpper(tag)), false, ""},
		{"non-hex tag", instance, 41641, replace("t", strings.Repeat("g", 32)), false, ""},
		{"instance without k- prefix", "x-5f0c2a7e91d34b86", 41641, valid, false, ""},
		{"instance with 15 digits", "k-5f0c2a7e91d34b8", 41641, valid, false, ""},
		{"instance with 17 digits", "k-5f0c2a7e91d34b860", 41641, valid, false, ""},
		{"instance not hex", "k-5f0c2a7e91d34b8z", 41641, valid, false, ""},
		{"port 0", instance, 0, valid, false, ""},
		{"empty", "", 41641, nil, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, ok := parseAnnouncement(tt.instance, tt.port, tt.txt)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}
			if !ok {
				return
			}
			if a.kind != tt.kind {
				t.Errorf("kind = %q, want %q", a.kind, tt.kind)
			}
			if a.instance != "k-5f0c2a7e91d34b86" {
				t.Errorf("instance = %q, want lowercase", a.instance)
			}
			if a.port != tt.port {
				t.Errorf("port = %d, want %d", a.port, tt.port)
			}
			if hex.EncodeToString(a.salt[:]) != salt || hex.EncodeToString(a.tag[:]) != tag {
				t.Errorf("salt or tag differ from the input")
			}
		})
	}
}

// TestParseAnnouncementRoundTrip checks that the TXT strings of an announcement parse to the same announcement.
func TestParseAnnouncementRoundTrip(t *testing.T) {
	a := exampleAnnouncement(t, kindDevice)
	got, ok := parseAnnouncement(a.instance, a.port, a.txt())
	if !ok {
		t.Fatal("parseAnnouncement refused its own announcement")
	}
	if got != a {
		t.Errorf("round trip = %+v, want %+v", got, a)
	}
}

// TestAnnouncementFormatHidesSaltAndTag checks that printing an announcement shows its instance name only.
func TestAnnouncementFormatHidesSaltAndTag(t *testing.T) {
	a := exampleAnnouncement(t, kindDevice)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		text := fmt.Sprintf(verb, a)
		if strings.Contains(text, announcementSaltHex) || strings.Contains(text, announcementTagHex) {
			t.Errorf("%s shows the salt or the tag: %s", verb, text)
		}
		if !strings.Contains(text, a.instance) {
			t.Errorf("%s does not show the instance name: %s", verb, text)
		}
	}
}

// TestParseAnnouncementNeverPanics feeds odd inputs to parseAnnouncement.
func TestParseAnnouncementNeverPanics(t *testing.T) {
	inputs := [][]string{nil, {""}, {"="}, {"v="}, {"=1", "k=d"}, {"s=", "t="}}
	for _, txt := range inputs {
		_, _ = parseAnnouncement("", 1, txt)
		_, _ = parseAnnouncement("k-", 1, txt)
	}
	if _, ok := parseAnnouncement("k-5f0c2a7e91d34b86", 1, nil); ok {
		t.Error("empty TXT accepted")
	}
}
