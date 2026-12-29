package peer

import (
	"crypto/sha256"
	"encoding/base32"
	"slices"
	"strings"
	"testing"
)

// kitTextExample is the kit of the recovery secret pattern(0x07, 32). It was computed with python3
// (hashlib, base64) over format 0x01 || secret, with the check value the first 2 bytes of
// SHA-256(b"krypton/v1/kit-check\x00" + format + secret), in base32 without padding, in groups of 4.
const kitTextExample = "AEDQ-QCIK-BMGA-2DQP-CAIR-EEYU-CULB-OGAZ-DINR-YHI6-D4QC-CIRD-EQSS-N26E"

// kitPlainExample is kitTextExample without its hyphens: 56 characters.
var kitPlainExample = strings.ReplaceAll(kitTextExample, "-", "")

// fixtureKitRaw returns format || secret || check value, using the standard library only.
func fixtureKitRaw(format byte, secret []byte) []byte {
	raw := append([]byte{format}, secret...)
	msg := append([]byte("krypton/v1/kit-check\x00"), raw...)
	sum := sha256.Sum256(msg)
	return append(raw, sum[:2]...)
}

// fixtureKitPlain returns the 56 base32 characters of raw, using encoding/base32.
func fixtureKitPlain(raw []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

// groupKit writes 56 characters in groups of 4, separated by hyphens.
func groupKit(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// requireWrongKit fails the test unless err is a CodeWrongKit error.
func requireWrongKit(t *testing.T, err error) {
	t.Helper()
	if codeOf(err) != CodeWrongKit {
		t.Fatalf("error = %v, want %s", err, CodeWrongKit)
	}
}

// TestKitKnownAnswer pins the kit of the vector secret and checks it against the standard library.
func TestKitKnownAnswer(t *testing.T) {
	secret := pattern(0x07, secretLength)
	k, err := encodeKitText(secret)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(k.Bytes()); got != kitTextExample {
		t.Fatalf("kit text = %q, want %q", got, kitTextExample)
	}
	if want := groupKit(fixtureKitPlain(fixtureKitRaw(kitFormat, secret))); string(k.Bytes()) != want {
		t.Errorf("kit text differs from the standard library encoding")
	}
	if n := len(k.Bytes()); n != 69 {
		t.Errorf("kit text has %d bytes, want 69", n)
	}
	back, err := decodeKitText(k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(back, secret) {
		t.Error("the decoded secret differs from the encoded one")
	}
}

// TestKitRoundTrip encodes and decodes several secrets.
func TestKitRoundTrip(t *testing.T) {
	secrets := [][]byte{
		make([]byte, secretLength),
		slices.Repeat([]byte{0xff}, secretLength),
		pattern(0x00, secretLength),
		pattern(0xf0, secretLength),
		pattern(0x6b, secretLength),
	}
	for i, secret := range secrets {
		k, err := encodeKitText(secret)
		if err != nil {
			t.Fatalf("secret %d: %v", i, err)
		}
		back, err := decodeKitText(k.Bytes())
		if err != nil {
			t.Fatalf("secret %d: decode: %v", i, err)
		}
		if !slices.Equal(back, secret) {
			t.Errorf("secret %d: round trip differs", i)
		}
	}
}

// TestKitDecodeAcceptsVariants accepts lower-case letters, no hyphens, spaces, tabs and line breaks.
func TestKitDecodeAcceptsVariants(t *testing.T) {
	want := pattern(0x07, secretLength)
	variants := map[string]string{
		"lower case":      strings.ToLower(kitTextExample),
		"no hyphens":      kitPlainExample,
		"spaces":          strings.ReplaceAll(kitTextExample, "-", " "),
		"tabs and padded": "\t  " + strings.ReplaceAll(kitTextExample, "-", "\t") + "  \t",
		"line breaks":     strings.ReplaceAll(kitTextExample, "-", "\r\n"),
		"mixed":           " aedq-qcik BMGA\n2dqp-" + strings.ToLower(strings.ReplaceAll(kitTextExample[20:], "-", " ")),
	}
	for name, typed := range variants {
		t.Run(name, func(t *testing.T) {
			got, err := decodeKitText([]byte(typed))
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, want) {
				t.Error("the decoded secret differs")
			}
		})
	}
}

// TestKitDecodeRefusesSubstitutions changes each of the 56 characters to each of the other 31 letters
// and digits of the alphabet. Every change must be refused.
func TestKitDecodeRefusesSubstitutions(t *testing.T) {
	for pos := range kitTextLength {
		for i := range len(kitAlphabet) {
			alt := kitAlphabet[i]
			if alt == kitPlainExample[pos] {
				continue
			}
			mutated := []byte(kitPlainExample)
			mutated[pos] = alt
			_, err := decodeKitText([]byte(groupKit(string(mutated))))
			if err == nil {
				t.Fatalf("position %d changed to %c was accepted", pos, alt)
			}
			requireWrongKit(t, err)
		}
	}
}

// TestKitDecodeRefusesSwappedNeighbours refuses two neighbouring characters that exchange places.
func TestKitDecodeRefusesSwappedNeighbours(t *testing.T) {
	for i := range kitTextLength - 1 {
		if kitPlainExample[i] == kitPlainExample[i+1] {
			continue
		}
		swapped := []byte(kitPlainExample)
		swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
		_, err := decodeKitText([]byte(groupKit(string(swapped))))
		requireWrongKit(t, err)
	}
}

// TestKitDecodeRefusesLength refuses a kit that is one character short or long.
func TestKitDecodeRefusesLength(t *testing.T) {
	_, err := decodeKitText([]byte(kitPlainExample[:kitTextLength-1]))
	requireWrongKit(t, err)
	_, err = decodeKitText([]byte(kitPlainExample + "A"))
	requireWrongKit(t, err)
	_, err = decodeKitText(nil)
	requireWrongKit(t, err)
	_, err = decodeKitText([]byte(" - \n\t"))
	requireWrongKit(t, err)
}

// TestKitDecodeRefusesCharacters refuses characters outside the base32 alphabet, and non-ASCII bytes.
func TestKitDecodeRefusesCharacters(t *testing.T) {
	for _, bad := range []string{"0", "1", "8", "9", "!", "\x00", "\xc3\xa9"} {
		for _, pos := range []int{0, 27, 55} {
			mutated := kitPlainExample[:pos] + bad + kitPlainExample[pos+1:]
			_, err := decodeKitText([]byte(groupKit(mutated)))
			requireWrongKit(t, err)
		}
	}
}

// TestKitDecodeRefusesFormat refuses a format byte other than 1, even with a correct check value for it.
func TestKitDecodeRefusesFormat(t *testing.T) {
	secret := pattern(0x07, secretLength)
	for _, format := range []byte{0, 2, 0xff} {
		text := groupKit(fixtureKitPlain(fixtureKitRaw(format, secret)))
		_, err := decodeKitText([]byte(text))
		requireWrongKit(t, err)
	}
}

// TestKitDecodeRefusesCheck refuses a correct format and secret with a wrong check value.
func TestKitDecodeRefusesCheck(t *testing.T) {
	secret := pattern(0x07, secretLength)
	for _, at := range []int{33, 34} {
		raw := fixtureKitRaw(kitFormat, secret)
		raw[at] ^= 0x01
		_, err := decodeKitText([]byte(groupKit(fixtureKitPlain(raw))))
		requireWrongKit(t, err)
	}
}

// TestKitDecodeErrorText pins the fixed text of the error, which never holds the typed text.
func TestKitDecodeErrorText(t *testing.T) {
	typed := "SECRETTYPED0"
	_, err := decodeKitText([]byte(typed))
	requireWrongKit(t, err)
	if want := "peer: WRONG_KIT: recovery kit text is not valid"; err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
	if strings.Contains(err.Error(), typed) {
		t.Error("the error text holds the typed text")
	}
}

// TestKitDecodeKeepsCallerSlice checks that decoding does not change the typed slice.
func TestKitDecodeKeepsCallerSlice(t *testing.T) {
	typed := []byte(strings.ToLower(kitTextExample))
	before := slices.Clone(typed)
	if _, err := decodeKitText(typed); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(typed, before) {
		t.Error("decodeKitText changed the typed slice")
	}
}

// TestKitDecodeLimit accepts a typed text of 1024 bytes and refuses one of 1025 bytes.
func TestKitDecodeLimit(t *testing.T) {
	padded := kitTextExample + strings.Repeat(" ", kitMaxTyped-len(kitTextExample))
	if _, err := decodeKitText([]byte(padded)); err != nil {
		t.Errorf("1024 bytes: %v", err)
	}
	_, err := decodeKitText([]byte(padded + " "))
	requireWrongKit(t, err)
}

// TestEncodeKitTextRefusesLength refuses a secret of another length and names the length only.
func TestEncodeKitTextRefusesLength(t *testing.T) {
	_, err := encodeKitText(make([]byte, secretLength-1))
	if codeOf(err) != CodeInvalidArgument {
		t.Fatalf("error = %v, want %s", err, CodeInvalidArgument)
	}
	if want := "peer: INVALID_ARGUMENT: recovery secret has 31 bytes, want 32"; err.Error() != want {
		t.Errorf("Error() = %q, want %q", err.Error(), want)
	}
}

// TestKitTextErase checks that Erase overwrites the text, and that a nil KitText is safe.
func TestKitTextErase(t *testing.T) {
	k, err := encodeKitText(pattern(0x07, secretLength))
	if err != nil {
		t.Fatal(err)
	}
	text := k.Bytes()
	k.Erase()
	if k.Bytes() != nil {
		t.Error("Bytes after Erase is not nil")
	}
	if !allZero(text) {
		t.Error("Erase left the text in memory")
	}
	k.Erase()

	var nilKit *KitText
	if nilKit.Bytes() != nil {
		t.Error("nil KitText has bytes")
	}
	nilKit.Erase()
}

// TestKitTextFormat prints a placeholder for the value and the pointer, and never the text.
func TestKitTextFormat(t *testing.T) {
	k, err := encodeKitText(pattern(0x07, secretLength))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{*k, k} {
		out := renderAll(v)
		if !strings.Contains(out, "peer.KitText(hidden)") {
			t.Errorf("rendered %q, want the placeholder", out)
		}
		if strings.Contains(out, "AEDQ") || strings.Contains(out, kitPlainExample[:8]) {
			t.Errorf("rendered %q, which holds kit characters", out)
		}
	}
}
