package peer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
)

// joinTestVector is one entry of a file in doc/vectors.
type joinTestVector struct {
	Name   string          `json:"name"`
	Inputs []joinTestInput `json:"inputs"`
	Output string          `json:"output"`
}

// joinTestInput is one input of a vector: a hex value or a reference to another vector.
type joinTestInput struct {
	Name   string `json:"name"`
	Hex    string `json:"hex"`
	Vector string `json:"vector"`
}

// joinTestSecret is a public test value (N-07).
var joinTestSecret = mustJoinTestHex("202122232425262728292a2b2c2d2e2f")

// joinTestBinding is a fixed session binding for the tests.
var joinTestBinding = JoinBinding{
	Exporter: [32]byte(mustJoinTestHex("0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c")),
	Newcomer: [32]byte(mustJoinTestHex("5ed445d5982b0890d92f6546711afe93ea00c6410ff0367832a8c08520c10eca")),
	Inviter:  [32]byte(mustJoinTestHex("8a3338f5b334b6a33064e208032833b85e975592a12ad90df6ac713ad8116288")),
}

func mustJoinTestHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// joinTestParse reads the vectors of a file given as its bytes.
func joinTestParse(t *testing.T, raw []byte) map[string]joinTestVector {
	t.Helper()
	var file struct {
		Vectors []joinTestVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	out := make(map[string]joinTestVector, len(file.Vectors))
	for _, v := range file.Vectors {
		out[v.Name] = v
	}
	return out
}

// joinTestInputHex returns the bytes of the named hex input of a vector.
func joinTestInputHex(t *testing.T, v joinTestVector, name string) []byte {
	t.Helper()
	for _, in := range v.Inputs {
		if in.Name == name {
			b, err := hex.DecodeString(in.Hex)
			if err != nil {
				t.Fatalf("vector %s input %s: %v", v.Name, name, err)
			}
			return b
		}
	}
	t.Fatalf("vector %s has no input %s", v.Name, name)
	return nil
}

// joinTestCode makes a code with a fixed secret.
func joinTestCode(t *testing.T, region uint16, secret []byte) JoinCode {
	t.Helper()
	if len(secret) != joinSecretLength {
		t.Fatalf("secret has %d bytes, want %d", len(secret), joinSecretLength)
	}
	c := JoinCode{region: region, secret: new([joinSecretLength]byte)}
	copy(c.secret[:], secret)
	return c
}

// joinTestCodeOf returns the Code of an error, which must be an *Error.
func joinTestCodeOf(t *testing.T, err error) Code {
	t.Helper()
	var pe *Error
	if !errors.As(err, &pe) {
		t.Fatalf("error %v is not an *Error", err)
	}
	return pe.Code
}

// joinTestDecode reads 28 characters of the alphabet as a number of 21 bytes,
// independently of the production code.
func joinTestDecode(t *testing.T, text string) []byte {
	t.Helper()
	n := new(big.Int)
	for i := 0; i < len(text); i++ {
		idx := strings.IndexByte(joinAlphabet, text[i])
		if idx < 0 {
			t.Fatalf("character %d of %q is not in the alphabet", i, text)
		}
		n.Mul(n, big.NewInt(58))
		n.Add(n, big.NewInt(int64(idx)))
	}
	if n.BitLen() > 21*8 {
		t.Fatalf("%q does not fit in 21 bytes", text)
	}
	return n.FillBytes(make([]byte, 21))
}

// joinTestRegions is the relay list that holds every region number.
func joinTestRegions() []uint16 {
	all := make([]uint16, 0, 1<<16)
	for r := uint16(0); ; r++ {
		all = append(all, r)
		if r == math.MaxUint16 {
			return all
		}
	}
}

// joinTestReadVectors reads a file of doc/vectors. The paths are literals, so that the read is of a fixed file.
func joinTestReadVectors(t *testing.T, network bool) map[string]joinTestVector {
	t.Helper()
	var raw []byte
	var err error
	if network {
		raw, err = os.ReadFile("../../doc/vectors/network.json")
	} else {
		raw, err = os.ReadFile("../../doc/vectors/groups.json")
	}
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	return joinTestParse(t, raw)
}

func TestJoinCodeVectors(t *testing.T) {
	vectors := joinTestReadVectors(t, true)

	join, ok := vectors["join-code"]
	if !ok {
		t.Fatal("network.json has no vector join-code")
	}
	regionBytes := joinTestInputHex(t, join, "relay_region")
	if len(regionBytes) != 2 {
		t.Fatalf("relay_region has %d bytes, want 2", len(regionBytes))
	}
	region := binary.BigEndian.Uint16(regionBytes)
	c := joinTestCode(t, region, joinTestInputHex(t, join, "secret"))

	if got, want := hex.EncodeToString(c.codeBytes()), join.Output; got != want {
		t.Errorf("21 bytes = %s, want %s", got, want)
	}

	text, ok := vectors["join-code-text"]
	if !ok {
		t.Fatal("network.json has no vector join-code-text")
	}
	wantText := string(mustJoinTestHex(text.Output))
	if got := c.Text(); got != wantText {
		t.Errorf("Text() = %q, want %q", got, wantText)
	}

	parsed, err := ParseJoinCode(wantText, []uint16{10})
	if err != nil {
		t.Fatalf("ParseJoinCode: %v", err)
	}
	if parsed.Region() != 10 {
		t.Errorf("Region() = %d, want 10", parsed.Region())
	}
	if !bytes.Equal(parsed.secret[:], joinTestSecret) {
		t.Errorf("parsed secret = %x, want %x", parsed.secret[:], joinTestSecret)
	}
}

func TestNewcomerProofVector(t *testing.T) {
	vectors := joinTestReadVectors(t, false)

	keyVector, ok := vectors["join-proof-key"]
	if !ok {
		t.Fatal("groups.json has no vector join-proof-key")
	}
	secret := joinTestInputHex(t, keyVector, "code_secret")
	c := joinTestCode(t, 0, secret)

	wantKey := mustJoinTestHex(keyVector.Output)
	gotKey, err := derive(secret, labelJoinProofKey, nil)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	if !bytes.Equal(gotKey, wantKey) {
		t.Errorf("proof key = %x, want %x", gotKey, wantKey)
	}

	proofVector, ok := vectors["join-proof-newcomer"]
	if !ok {
		t.Fatal("groups.json has no vector join-proof-newcomer")
	}
	var proofKeyRef joinTestInput
	for _, in := range proofVector.Inputs {
		if in.Name == "proof_key" {
			proofKeyRef = in
		}
	}
	if proofKeyRef.Vector != "join-proof-key" {
		t.Fatalf("proof_key refers to %q, want join-proof-key", proofKeyRef.Vector)
	}
	if !bytes.Equal(mustJoinTestHex(vectors[proofKeyRef.Vector].Output), wantKey) {
		t.Fatal("the referenced proof key differs from the output of join-proof-key")
	}

	binding := JoinBinding{
		Exporter: [32]byte(joinTestInputHex(t, proofVector, "exporter")),
		Newcomer: [32]byte(joinTestInputHex(t, proofVector, "newcomer_id")),
		Inviter:  [32]byte(joinTestInputHex(t, proofVector, "inviter_id")),
	}
	mac, err := c.NewcomerProof(binding)
	if err != nil {
		t.Fatalf("NewcomerProof: %v", err)
	}
	if got, want := hex.EncodeToString(mac), proofVector.Output; got != want {
		t.Errorf("NewcomerProof = %s, want %s", got, want)
	}
}

func TestNewJoinCode(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 1000; i++ {
		c, err := newJoinCode(10)
		if err != nil {
			t.Fatalf("newJoinCode: %v", err)
		}
		text := c.Text()
		if len(text) != joinCodeTextLength || len(text) > 30 {
			t.Fatalf("text has %d characters, want %d", len(text), joinCodeTextLength)
		}
		raw := joinTestDecode(t, text)
		if raw[0] != 1 {
			t.Fatalf("version byte = %d, want 1", raw[0])
		}
		if got := binary.BigEndian.Uint16(raw[1:3]); got != 10 {
			t.Fatalf("region in text = %d, want 10", got)
		}
		wantSum := sha256.Sum256(append([]byte("krypton/v1/join-code-checksum\x00"), raw[:19]...))
		if !bytes.Equal(raw[19:], wantSum[:2]) {
			t.Fatalf("checksum = %x, want %x", raw[19:], wantSum[:2])
		}
		key := hex.EncodeToString(raw[3:19])
		if seen[key] {
			t.Fatalf("secret %s was made twice", key)
		}
		seen[key] = true
	}

	for _, region := range []uint16{0, 10, 65535} {
		c, err := newJoinCode(region)
		if err != nil {
			t.Fatalf("newJoinCode(%d): %v", region, err)
		}
		parsed, err := ParseJoinCode(c.Text(), []uint16{region})
		if err != nil {
			t.Fatalf("ParseJoinCode of region %d: %v", region, err)
		}
		if parsed.Region() != region {
			t.Errorf("region %d came back as %d", region, parsed.Region())
		}
		if !bytes.Equal(parsed.secret[:], c.secret[:]) {
			t.Errorf("region %d: secret changed in the round trip", region)
		}
	}
}

func TestParseJoinCodeRefusals(t *testing.T) {
	valid := joinTestCode(t, 10, joinTestSecret)
	validRaw := valid.codeBytes()
	validText := valid.Text()

	badChecksum := append([]byte(nil), validRaw...)
	badChecksum[20] ^= 1

	version2 := append([]byte(nil), validRaw...)
	version2[0] = 2
	sum2 := joinCodeChecksum(version2[:19])
	copy(version2[19:], sum2)

	spaced := validText[:4] + " " + validText[4:8] + "-" + validText[8:12] + "\t" + validText[12:16] + "\r\n" + validText[16:]

	tests := []struct {
		name    string
		text    string
		regions []uint16
		want    Code // empty when the text must be accepted
		region  uint16
	}{
		{name: "empty", text: "", regions: []uint16{10}, want: JoinCodeMalformed},
		{name: "27 characters", text: strings.Repeat("1", 27), regions: []uint16{10}, want: JoinCodeMalformed},
		{name: "29 characters", text: strings.Repeat("1", 29), regions: []uint16{10}, want: JoinCodeMalformed},
		{name: "contains 0", text: strings.Repeat("1", 13) + "0" + strings.Repeat("1", 14), regions: []uint16{10}, want: JoinCodeMalformed},
		{name: "contains O", text: strings.Repeat("1", 13) + "O" + strings.Repeat("1", 14), regions: []uint16{10}, want: JoinCodeMalformed},
		{name: "contains I", text: strings.Repeat("1", 13) + "I" + strings.Repeat("1", 14), regions: []uint16{10}, want: JoinCodeMalformed},
		{name: "contains l", text: strings.Repeat("1", 13) + "l" + strings.Repeat("1", 14), regions: []uint16{10}, want: JoinCodeMalformed},
		{name: "non-ASCII character", text: "\u00e9" + strings.Repeat("1", 27), regions: []uint16{10}, want: JoinCodeMalformed},
		{name: "version 2 with a correct checksum", text: encodeText(version2), regions: []uint16{10}, want: JoinCodeUnknownVersion},
		{name: "largest number, version byte 16", text: strings.Repeat("z", 28), want: JoinCodeUnknownVersion},
		{name: "wrong checksum", text: encodeText(badChecksum), regions: []uint16{10}, want: JoinCodeChecksum},
		{name: "region not in the list", text: validText, regions: []uint16{11}, want: RegionNotInList},
		{name: "separators are removed", text: spaced, regions: []uint16{10}, region: 10},
		{name: "region 0 with a nil list", text: joinTestCode(t, 0, joinTestSecret).Text(), regions: nil, region: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := ParseJoinCode(tt.text, tt.regions)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("ParseJoinCode: %v", err)
				}
				if c.Region() != tt.region {
					t.Errorf("Region() = %d, want %d", c.Region(), tt.region)
				}
				if !bytes.Equal(c.secret[:], joinTestSecret) {
					t.Errorf("secret differs from the input")
				}
				return
			}
			if err == nil {
				t.Fatalf("ParseJoinCode accepted the text, want %s", tt.want)
			}
			if got := joinTestCodeOf(t, err); got != tt.want {
				t.Errorf("code = %s, want %s", got, tt.want)
			}
			if c != (JoinCode{}) {
				t.Errorf("refused text returned a code")
			}
			if tt.text != "" && strings.Contains(err.Error(), tt.text) {
				t.Errorf("error text %q contains the input", err.Error())
			}
		})
	}
}

// TestDamagedJoinCodes checks criterion 2: 10,000 damaged codes, of which at
// least 9,990 are refused by the format checks alone.
func TestDamagedJoinCodes(t *testing.T) {
	const total = 10000
	regions := joinTestRegions()
	refused, accepted := 0, 0
	for i := 0; i < total; i++ {
		seed := sha256.Sum256([]byte(strconv.Itoa(i)))
		region := binary.BigEndian.Uint16(seed[0:2])
		orig := joinTestCode(t, region, seed[:joinSecretLength])
		text := orig.Text()
		damaged := []byte(text)
		if i%2 == 0 {
			p := (i / 2) % joinCodeTextLength
			idx := strings.IndexByte(joinAlphabet, text[p])
			damaged[p] = joinAlphabet[(idx+1+i%57)%58]
		} else {
			q := (i / 2) % (joinCodeTextLength - 1)
			for j := 0; j < joinCodeTextLength-1; j++ {
				k := (q + j) % (joinCodeTextLength - 1)
				if text[k] != text[k+1] {
					damaged[k], damaged[k+1] = damaged[k+1], damaged[k]
					break
				}
			}
		}
		if string(damaged) == text {
			t.Fatalf("code %d: the damage did not change the text", i)
		}

		parsed, err := ParseJoinCode(string(damaged), regions)
		if err != nil {
			switch joinTestCodeOf(t, err) {
			case JoinCodeMalformed, JoinCodeUnknownVersion, JoinCodeChecksum:
				refused++
			default:
				t.Errorf("code %d: refused with %v, which is not a format check", i, err)
			}
			continue
		}

		accepted++
		if bytes.Equal(parsed.secret[:], orig.secret[:]) && parsed.Region() != orig.Region() {
			t.Errorf("code %d: accepted damaged code differs only in its region, so its proof would equal the original's", i)
			continue
		}
		want, err := orig.NewcomerProof(joinTestBinding)
		if err != nil {
			t.Fatalf("NewcomerProof of the original: %v", err)
		}
		got, err := parsed.NewcomerProof(joinTestBinding)
		if err != nil {
			t.Fatalf("NewcomerProof of the damaged code: %v", err)
		}
		if bytes.Equal(got, want) {
			t.Errorf("code %d: accepted damaged code has the same proof as the original", i)
		}
	}
	if refused < 9990 {
		t.Errorf("refused %d of %d damaged codes, want at least 9990 (accepted %d)", refused, total, accepted)
	}
	if refused+accepted != total {
		t.Errorf("refused %d and accepted %d do not add up to %d", refused, accepted, total)
	}
}

func TestJoinCodeZeroValue(t *testing.T) {
	var zero JoinCode
	if zero.Text() != "" {
		t.Errorf("Text() of the zero value = %q, want empty", zero.Text())
	}
	if zero.Region() != 0 {
		t.Errorf("Region() of the zero value = %d, want 0", zero.Region())
	}
	_, err := zero.NewcomerProof(joinTestBinding)
	if got := joinTestCodeOf(t, err); got != JoinCodeMalformed {
		t.Errorf("NewcomerProof of the zero value = %s, want %s", got, JoinCodeMalformed)
	}
	if got := fmt.Sprint(zero); got != joinCodeHidden {
		t.Errorf("zero value prints %q", got)
	}
}

// joinTestSecretForms returns the secret as the forms a leak could take.
func joinTestSecretForms(secret []byte) []string {
	return append([]string{
		hex.EncodeToString(secret),
		strings.ToUpper(hex.EncodeToString(secret)),
		base64.StdEncoding.EncodeToString(secret),
		base64.RawStdEncoding.EncodeToString(secret),
		base64.URLEncoding.EncodeToString(secret),
	}, byteListForms(secret)...)
}

// byteListForms returns the decimal list forms of b that a leak could take: the list as fmt
// prints a byte slice, and the list separated by commas.
func byteListForms(b []byte) []string {
	parts := make([]string, len(b))
	for i, x := range b {
		parts[i] = strconv.Itoa(int(x))
	}
	return []string{"[" + strings.Join(parts, " ") + "]", strings.Join(parts, ",")}
}

// TestInviterProofVector checks the inviter's MAC of G-51 against its vector.
func TestInviterProofVector(t *testing.T) {
	t.Parallel()
	vectors := joinTestReadVectors(t, false)
	proofVector, ok := vectors["join-proof-inviter"]
	if !ok {
		t.Fatal("groups.json has no vector join-proof-inviter")
	}
	c := joinTestCode(t, 0, joinTestInputHex(t, vectors["join-proof-key"], "code_secret"))
	binding := JoinBinding{
		Exporter: [32]byte(joinTestInputHex(t, proofVector, "exporter")),
		Newcomer: [32]byte(joinTestInputHex(t, proofVector, "newcomer_id")),
		Inviter:  [32]byte(joinTestInputHex(t, proofVector, "inviter_id")),
	}
	mac, err := c.InviterProof(binding)
	if err != nil {
		t.Fatalf("InviterProof: %v", err)
	}
	if got, want := hex.EncodeToString(mac), proofVector.Output; got != want {
		t.Errorf("InviterProof = %s, want %s", got, want)
	}
	// The two roles use different labels, so the newcomer's MAC of the same binding differs.
	newcomer, err := c.NewcomerProof(binding)
	if err != nil {
		t.Fatalf("NewcomerProof: %v", err)
	}
	if bytes.Equal(mac, newcomer) {
		t.Error("InviterProof equals NewcomerProof for the same binding")
	}
}

// TestDeliveryKeysVector checks the key and nonce of JOIN_PACKAGE (G-54) against their vectors.
func TestDeliveryKeysVector(t *testing.T) {
	t.Parallel()
	vectors := joinTestReadVectors(t, false)
	keyVector, ok := vectors["join-delivery-key"]
	if !ok {
		t.Fatal("groups.json has no vector join-delivery-key")
	}
	nonceVector, ok := vectors["join-delivery-nonce"]
	if !ok {
		t.Fatal("groups.json has no vector join-delivery-nonce")
	}
	secret := joinTestInputHex(t, keyVector, "code_secret")
	exporter := [32]byte(joinTestInputHex(t, keyVector, "exporter"))
	key, nonce, err := joinTestCode(t, 0, secret).deliveryKeys(exporter)
	if err != nil {
		t.Fatalf("deliveryKeys: %v", err)
	}
	if got, want := hex.EncodeToString(key), keyVector.Output; got != want {
		t.Errorf("delivery key = %s, want %s", got, want)
	}
	if got, want := hex.EncodeToString(nonce), nonceVector.Output; got != want {
		t.Errorf("delivery nonce = %s, want %s", got, want)
	}
	if len(nonce) != joinNonceLength {
		t.Errorf("nonce has %d bytes, want %d", len(nonce), joinNonceLength)
	}
}

// TestExchangeKeyVectors checks the keys of JOIN_REQUEST and JOIN_ANSWER (N-15) against their vectors.
func TestExchangeKeyVectors(t *testing.T) {
	t.Parallel()
	vectors := joinTestReadVectors(t, true)
	for _, name := range []string{"join-request-key", "join-answer-key"} {
		v, ok := vectors[name]
		if !ok {
			t.Fatalf("network.json has no vector %s", name)
		}
		c := joinTestCode(t, 0, joinTestInputHex(t, v, "secret"))
		key, err := c.exchangeKey(name)
		if err != nil {
			t.Fatalf("%s: exchangeKey: %v", name, err)
		}
		if got, want := hex.EncodeToString(key), v.Output; got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
}

// TestZeroJoinCodeDerivesNothing checks that the keys and proofs of a zero JoinCode give CODE_MALFORMED.
func TestZeroJoinCodeDerivesNothing(t *testing.T) {
	t.Parallel()
	var zero JoinCode
	var exporter [32]byte
	if _, err := zero.InviterProof(JoinBinding{}); codeOf(err) != JoinCodeMalformed {
		t.Errorf("InviterProof of the zero value: %v, want JOIN_CODE_MALFORMED", err)
	}
	if _, _, err := zero.deliveryKeys(exporter); codeOf(err) != JoinCodeMalformed {
		t.Errorf("deliveryKeys of the zero value: %v, want JOIN_CODE_MALFORMED", err)
	}
	if _, err := zero.exchangeKey(labelJoinProofKey); codeOf(err) != JoinCodeMalformed {
		t.Errorf("exchangeKey of the zero value: %v, want JOIN_CODE_MALFORMED", err)
	}
}

func TestJoinCodeHidesSecret(t *testing.T) {
	c := joinTestCode(t, 10, joinTestSecret)
	forbidden := append(joinTestSecretForms(joinTestSecret), c.Text())

	outputs := map[string]string{}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		outputs[verb] = fmt.Sprintf(verb, c)
	}
	holder := struct{ code JoinCode }{code: c}
	outputs["struct with an unexported field, %+v"] = fmt.Sprintf("%+v", holder)

	// JoinCode has no exported fields, so it is marshalled inside a struct that has one
	exported, err := json.Marshal(struct{ Code JoinCode }{c})
	if err != nil {
		t.Fatalf("json.Marshal of a struct: %v", err)
	}
	outputs["json.Marshal of a struct"] = string(exported)

	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("test", "code", c)
	outputs["slog text"] = buf.String()
	buf.Reset()
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("test", "code", c)
	outputs["slog json"] = buf.String()

	for name, out := range outputs {
		for _, f := range forbidden {
			if strings.Contains(out, f) {
				t.Errorf("%s output %q contains the code or its secret", name, out)
			}
		}
	}
}
