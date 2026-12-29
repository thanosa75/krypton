package main

// Checks that doc/PEER_NETWORK_SPEC.md agrees with the generator of this
// package and with network.json. It reads the specification, the vector file
// and the constants of network.go. It writes nothing and uses no network.

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const specDocPath = "../PEER_NETWORK_SPEC.md"

type specInput struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

type specVector struct {
	Name   string      `json:"name"`
	Inputs []specInput `json:"inputs"`
	Output string      `json:"output"`
}

type specFile struct {
	Spec    string       `json:"spec"`
	Version int          `json:"version"`
	Vectors []specVector `json:"vectors"`
}

func readSpecDoc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(specDocPath)
	if err != nil {
		t.Fatalf("read %s: %v", specDocPath, err)
	}
	return string(b)
}

func readVectorFile(t *testing.T) specFile {
	t.Helper()
	b, err := os.ReadFile("network.json")
	if err != nil {
		t.Fatalf("read network.json: %v", err)
	}
	var f specFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("parse network.json: %v", err)
	}
	return f
}

func vectorNamed(t *testing.T, f specFile, name string) specVector {
	t.Helper()
	for _, v := range f.Vectors {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("network.json has no vector %q", name)
	return specVector{}
}

func inputNamed(t *testing.T, v specVector, name string) []byte {
	t.Helper()
	for _, in := range v.Inputs {
		if in.Name == name {
			return decodeSpecHex(t, in.Hex)
		}
	}
	t.Fatalf("vector %q has no input %q", v.Name, name)
	return nil
}

func decodeSpecHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// decodeSpecRegions reads 2-byte regions, as the generator writes them.
func decodeSpecRegions(t *testing.T, b []byte) []uint16 {
	t.Helper()
	if len(b)%2 != 0 {
		t.Fatalf("%d bytes is not a list of 2-byte regions", len(b))
	}
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i < len(b); i += 2 {
		out = append(out, uint16(b[i])<<8|uint16(b[i+1]))
	}
	return out
}

// formatRegions writes regions the way the specification writes them: "10, 4, 25".
func formatRegions(r []uint16) string {
	parts := make([]string, 0, len(r))
	for _, x := range r {
		parts = append(parts, strconv.Itoa(int(x)))
	}
	return strings.Join(parts, ", ")
}

// TestSpecNamesAreQuoted checks that every label, vector name and message kind
// of the generator appears in backticks in the specification.
func TestSpecNamesAreQuoted(t *testing.T) {
	doc := readSpecDoc(t)

	for _, l := range networkLabels {
		re := regexp.MustCompile("`[^`]*" + regexp.QuoteMeta(l) + "[^`]*`")
		if !re.MatchString(doc) {
			t.Errorf("label %q is not in a code span of the specification", l)
		}
	}

	for _, v := range readVectorFile(t).Vectors {
		if !strings.Contains(doc, "`"+v.Name+"`") {
			t.Errorf("vector %q is not in backticks in the specification", v.Name)
		}
	}

	for _, name := range exchangeNames {
		if !strings.Contains(doc, "`"+name+"`") {
			t.Errorf("message kind %q is not in backticks in the specification", name)
		}
	}
}

// TestSpecAlphabetAndCodeText checks the base58 alphabet and the 28-character
// text of the test joining code.
func TestSpecAlphabetAndCodeText(t *testing.T) {
	doc := readSpecDoc(t)
	f := readVectorFile(t)

	if !strings.Contains(doc, joinAlphabet) {
		t.Errorf("the alphabet %q is not in the specification", joinAlphabet)
	}

	text := string(decodeSpecHex(t, vectorNamed(t, f, "join-code-text").Output))
	if len(text) != joinCodeTextLength {
		t.Errorf("join-code-text has %d characters, want %d", len(text), joinCodeTextLength)
	}
	if !strings.Contains(doc, text) {
		t.Errorf("the code text %q of join-code-text is not in the specification", text)
	}
}

// TestSpecFixedValues checks the fixed values of the specification against the
// constants of the generator, and the texts that the specification must hold.
func TestSpecFixedValues(t *testing.T) {
	doc := readSpecDoc(t)

	for _, s := range []string{"_krypton-peer._tcp", "65,536", "2,621,440"} {
		if !strings.Contains(doc, s) {
			t.Errorf("the specification does not contain %q", s)
		}
	}

	checks := []struct {
		name string
		got  int
		want int
	}{
		{"relayFirstMs", relayFirstMs, 1000},
		{"relayMaxMs", relayMaxMs, 300000},
		{"maxExchangeMessage", maxExchangeMessage, 65536},
		{"signatureLength", signatureLength, 3309},
		{"recordFixedLength", recordFixedLength, 132},
		{"addressLength", addressLength, 18},
		{"maxAddresses", maxAddresses, 16},
		{"relaySlots", relaySlots, 3},
		{"relayFirstRefusal", relayFirstRefusal, 16},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s is %d, the specification says %d", c.name, c.got, c.want)
		}
	}
}

// TestSpecInputRules checks that the obligations on input from outside state
// their limits and checks: the size of a relay list, the size and time of a
// local exchange connection, and the signature check before a removed device
// gets an answer.
func TestSpecInputRules(t *testing.T) {
	doc := readSpecDoc(t)
	for _, c := range []struct{ obligation, text string }{
		{"N-20", "65,536 bytes"},
		{"N-20", "closes after 10 s at the latest"},
		{"N-24", "**removed** device: it checks the signature"},
		{"N-25", "verifies the record signature of the `INTRODUCTION` with the transport key that it holds for the removed device"},
		{"N-25", "If the signature does not fit, or if it holds no such key, it drops the message without an answer (N-21)"},
		{"N-25", "keeps that transport key at least as long as it keeps the old session part"},
		{"N-25", "Exception for a competing recovery"},
		{"N-25", "krypton-recovery"},
		{"N-25", "61,726"},
		{"N-25", "63,226"},
		{"N-24", "Apart from the exception of N-25, it answers only with `REMOVAL`"},
		{"N-25", "That happens only in the recovery session, together with a base."},
		{"N-28", "at most 1 MiB (1,048,576 bytes)"},
	} {
		_, rest, found := strings.Cut(doc, "**"+c.obligation+"**")
		if !found {
			t.Errorf("obligation %s is missing", c.obligation)
			continue
		}
		body, _, _ := strings.Cut(rest, "\n**N-")
		if !strings.Contains(body, c.text) {
			t.Errorf("obligation %s does not contain %q", c.obligation, c.text)
		}
	}
}

// TestRemovedDeviceExceptionIsOnly checks that no sentence gives a removed
// device to a node without the one exception of N-25, or limits its answer to
// the signed removal without that exception.
func TestRemovedDeviceExceptionIsOnly(t *testing.T) {
	doc := readSpecDoc(t)
	for _, s := range []string{"is never given to a node", "gets only the signed removal", "removed device is never"} {
		if strings.Contains(doc, s) {
			t.Errorf("the specification says %q, which the exception of N-25 contradicts", s)
		}
	}
}

// TestNet15NamesBothDestinations checks that NET-15 is recorded as naming
// multicast and the router's port mapping, not as a requirement still to do.
func TestNet15NamesBothDestinations(t *testing.T) {
	doc := readSpecDoc(t)
	if strings.Contains(doc, "is to name") {
		t.Error("the specification still says that NET-15 is to name a destination")
	}
	if n := strings.Count(doc, "NET-15 names"); n < 3 {
		t.Errorf("the specification says NET-15 names something in %d places, want at least 3 (Table 12 twice, section 9 and section 12)", n)
	}
}

// TestNetworkSpecHeader checks that PEER_NETWORK_SPEC.md states the version of
// the generator and that it is reviewed, and that network.json carries the
// same version.
func TestNetworkSpecHeader(t *testing.T) {
	doc := readSpecDoc(t)
	version, ok := specHeaderRow(doc, "Specification version")
	if !ok || version != strconv.Itoa(networkSpecVersion) {
		t.Errorf("PEER_NETWORK_SPEC.md says version %q, the generator says %d", version, networkSpecVersion)
	}
	status, ok := specHeaderRow(doc, "Status")
	if !ok || !strings.Contains(status, "reviewed in KR-025") || strings.Contains(status, "draft") {
		t.Errorf("PEER_NETWORK_SPEC.md status is %q, want it to say reviewed in KR-025", status)
	}
	if f := readVectorFile(t); f.Version != networkSpecVersion {
		t.Errorf("network.json says version %d, the generator says %d", f.Version, networkSpecVersion)
	}
}

// TestSpecSettingsRows checks that each setting of Table 13 starts with its name
// and default, as the specification writes them.
func TestSpecSettingsRows(t *testing.T) {
	doc := readSpecDoc(t)
	rows := []struct{ name, def string }{
		{"RetryFirst", "1 s"},
		{"RetryMax", "5 min"},
		{"RetryVariation", "20%"},
		{"RetryReset", "1 min"},
		{"ProbeInterval", "10 s"},
		{"PathLost", "30 s"},
		{"RegionTimeout", "10 s"},
		{"EarlierRegionRetry", "10 min"},
		{"ExchangeWait", "5 s"},
		{"ExchangeRate", "20 per second"},
		{"AnnounceInterval", "60 s"},
		{"CodeLifetime", "10 min"},
		{"ListRefresh", "24 h"},
		{"ControlKeepAlive", "50 s"},
		{"RelayRate", "256 KiB/s"},
		{"RelayWindow", "10 s"},
		{"AppName", "empty"},
		{"RemovalClose", "10 s"},
		{"NodeStop", "5 s"},
		{"RecoveryWait", "60 s"},
	}

	lines := strings.Split(doc, "\n")
	for _, r := range rows {
		prefix := "| `" + r.name + "` | " + r.def + " |"
		found := false
		for _, line := range lines {
			if strings.HasPrefix(line, prefix) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no settings row starts with %q", prefix)
		}
	}
}

// TestSpecRelayExamples checks the first three regions of the worked examples
// against the generator's relay order and replacement order.
func TestSpecRelayExamples(t *testing.T) {
	doc := readSpecDoc(t)
	f := readVectorFile(t)

	ro := vectorNamed(t, f, "relay-order")
	sp := inputNamed(t, ro, "session_part")
	group := decodeSpecRegions(t, inputNamed(t, ro, "group_regions"))
	listA := decodeSpecRegions(t, inputNamed(t, ro, "list_regions"))

	gotA, err := relayOrder(sp, group, listA)
	if err != nil {
		t.Fatalf("relayOrder for example 1, device A: %v", err)
	}
	if want := decodeSpecRegions(t, decodeSpecHex(t, ro.Output)); formatRegions(gotA) != formatRegions(want) {
		t.Errorf("relayOrder gives %s, vector relay-order gives %s", formatRegions(gotA), formatRegions(want))
	}
	firstA := formatRegions(gotA[:3])
	if !strings.Contains(doc, firstA) {
		t.Errorf("example 1, device A: the first three regions %q are not in the specification", firstA)
	}

	// Device B lacks region 10 of device A's list. The group is the same.
	listB := make([]uint16, 0, len(listA))
	for _, r := range listA {
		if r != 10 {
			listB = append(listB, r)
		}
	}
	gotB, err := relayOrder(sp, group, listB)
	if err != nil {
		t.Fatalf("relayOrder for example 1, device B: %v", err)
	}
	firstB := formatRegions(gotB[:3])
	if !strings.Contains(doc, firstB) {
		t.Errorf("example 1, device B: the first three regions %q are not in the specification", firstB)
	}

	rp := vectorNamed(t, f, "replacement-order")
	listR := decodeSpecRegions(t, inputNamed(t, rp, "list_regions"))
	gotR, err := relayOrder(inputNamed(t, rp, "session_part"), nil, listR)
	if err != nil {
		t.Fatalf("relayOrder for example 3: %v", err)
	}
	if want := decodeSpecRegions(t, decodeSpecHex(t, rp.Output)); formatRegions(gotR) != formatRegions(want) {
		t.Errorf("relayOrder gives %s, vector replacement-order gives %s", formatRegions(gotR), formatRegions(want))
	}
	firstR := formatRegions(gotR[:3])
	if !strings.Contains(doc, firstR) {
		t.Errorf("example 3: the first three replacement regions %q are not in the specification", firstR)
	}
}

// TestSpecObligationsAreNumbered checks that the obligations N-01 and up are
// bold definitions with no gap and no duplicate.
func TestSpecObligationsAreNumbered(t *testing.T) {
	doc := readSpecDoc(t)
	re := regexp.MustCompile(`\*\*N-(\d{2})\*\*`)

	seen := map[int]bool{}
	maxNo := 0
	for _, m := range re.FindAllStringSubmatch(doc, -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("bad obligation number %q: %v", m[1], err)
		}
		if seen[n] {
			t.Errorf("obligation N-%02d is defined twice", n)
		}
		seen[n] = true
		maxNo = max(maxNo, n)
	}
	if maxNo == 0 {
		t.Fatal("the specification defines no obligation as **N-01**")
	}
	for n := 1; n <= maxNo; n++ {
		if !seen[n] {
			t.Errorf("obligation N-%02d is missing", n)
		}
	}
}

// TestSpecServerAddresses checks that both relay list addresses appear.
func TestSpecServerAddresses(t *testing.T) {
	doc := readSpecDoc(t)
	for _, s := range []string{
		"https://controlplane.tailscale.com/derpmap/default",
		"https://tailcat.dev/derpmap.json",
	} {
		if !strings.Contains(doc, s) {
			t.Errorf("the specification does not contain %q", s)
		}
	}
}
