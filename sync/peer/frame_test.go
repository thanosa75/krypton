package peer

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// rawFrame returns a header with the given fields, followed by payload. It does not
// check the fields, so that the tests can send wrong ones.
func rawFrame(version uint8, kind frameType, length uint32, payload []byte) []byte {
	out := make([]byte, frameHeaderLength, frameHeaderLength+len(payload))
	out[0] = version
	out[1] = byte(kind)
	binary.BigEndian.PutUint32(out[2:], length)
	return append(out, payload...)
}

// allowData accepts only DATA, as the data stage of a session does.
func allowData(t frameType) bool {
	return t == frameData
}

// allowAll accepts every type, so that only the length and the content are checked.
func allowAll(frameType) bool {
	return true
}

// failingReader fails the test when it is read. It stands for a payload that must not be read.
type failingReader struct {
	t *testing.T
}

// Read reports a failure of the test and returns an error.
func (r failingReader) Read([]byte) (int, error) {
	r.t.Error("the payload was read")
	return 0, errors.New("read after the header")
}

func TestFrameVectors(t *testing.T) {
	refuseIn := vectorBytes(t, "peer.json", "message-refuse", "code")
	if len(refuseIn) != 2 {
		t.Fatalf("code input has %d bytes, want 2", len(refuseIn))
	}
	if got, want := encodeRefuse(binary.BigEndian.Uint16(refuseIn)), vectorBytes(t, "peer.json", "message-refuse", ""); !bytes.Equal(got, want) {
		t.Errorf("encodeRefuse = %x, want %x", got, want)
	}

	content := vectorBytes(t, "peer.json", "message-data", "content")
	if got, want := encodeFrame(frameData, content), vectorBytes(t, "peer.json", "message-data", ""); !bytes.Equal(got, want) {
		t.Errorf("encodeFrame(DATA) = %x, want %x", got, want)
	}
}

func TestReadFrameChecksInOrder(t *testing.T) {
	zeros := func(n int) []byte { return bytes.Repeat([]byte{0}, n) }
	tests := []struct {
		name    string
		data    []byte
		allowed func(frameType) bool
		want    Code // "" means that the frame is accepted
	}{
		// Each check alone.
		{name: "version alone", data: rawFrame(2, frameData, 1, []byte{'x'}), allowed: allowData, want: CodeUnknownVersion},
		{name: "unknown type alone", data: rawFrame(1, 0x7f, 1, []byte{'x'}), allowed: allowData, want: CodeMalformedMessage},
		{name: "length alone", data: rawFrame(1, frameData, 65537, nil), allowed: allowData, want: CodeMessageTooLong},
		{name: "stage alone", data: rawFrame(1, frameProof, 36, zeros(36)), allowed: allowData, want: CodeMessageOutOfOrder},
		{name: "length below alone", data: rawFrame(1, frameData, 0, nil), allowed: allowData, want: CodeMalformedMessage},
		{name: "fixed length longer", data: rawFrame(1, frameProof, 37, zeros(37)), allowed: allowAll, want: CodeMessageTooLong},
		{name: "fixed length shorter", data: rawFrame(1, frameProof, 35, zeros(35)), allowed: allowAll, want: CodeMalformedMessage},
		{name: "fixed length exact", data: rawFrame(1, frameProof, 36, zeros(36)), allowed: allowAll},

		// Two checks wrong: the earlier check gives the code.
		{name: "version before type", data: rawFrame(2, frameType(0x7f), 1, []byte{'x'}), allowed: allowData, want: CodeUnknownVersion},
		{name: "version before stage", data: rawFrame(2, frameProof, 36, zeros(36)), allowed: allowData, want: CodeUnknownVersion},
		{name: "type before length", data: rawFrame(1, frameType(0x7f), 0xffffffff, nil), allowed: allowData, want: CodeMalformedMessage},
		{name: "length before stage", data: rawFrame(1, frameProof, 37, zeros(37)), allowed: allowData, want: CodeMessageTooLong},
		{name: "stage before length below", data: rawFrame(1, frameProof, 0, nil), allowed: allowData, want: CodeMessageOutOfOrder},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := readFrame(bytes.NewReader(tt.data), tt.allowed)
			if got := codeOf(err); got != tt.want {
				t.Fatalf("code = %q, want %q (error: %v)", got, tt.want, err)
			}
			if tt.want == "" && err != nil {
				t.Fatalf("frame refused: %v", err)
			}
			if f.version != tt.data[0] || f.kind != frameType(tt.data[1]) {
				t.Errorf("frame has version %d and type %d, want %d and %d, also with an error", f.version, f.kind, tt.data[0], tt.data[1])
			}
		})
	}
}

func TestReadFrameVersionCause(t *testing.T) {
	_, err := readFrame(bytes.NewReader(rawFrame(2, frameData, 1, []byte{'x'})), allowData)
	var version *VersionError
	if !errors.As(err, &version) {
		t.Fatalf("errors.As did not find VersionError in %v", err)
	}
	if version.Own != 1 || version.Other != 2 {
		t.Errorf("versions = %d and %d, want 1 and 2", version.Own, version.Other)
	}
}

func TestReadFrameRefuseAcceptedWithAnyVersion(t *testing.T) {
	// REFUSE is read with version 9. It is accepted, and its code is kept.
	f, err := readFrame(bytes.NewReader(rawFrame(9, frameRefuse, 2, []byte{0, 2})), allowData)
	if err != nil {
		t.Fatalf("REFUSE with version 9 refused: %v", err)
	}
	if f.version != 9 || f.kind != frameRefuse || !bytes.Equal(f.payload, []byte{0, 2}) {
		t.Errorf("frame = %+v, want version 9, REFUSE and code 2", f)
	}
	refused := refusalError(f)
	var version *VersionError
	if refused.Code != CodeUnknownVersion || !errors.As(refused, &version) || version.Other != 9 {
		t.Errorf("refusal = %v, want UNKNOWN_VERSION naming version 9", refused)
	}

	// A REFUSE of the wrong length is still refused by the length checks.
	tests := []struct {
		name string
		data []byte
		want Code
	}{
		{name: "REFUSE of 3 bytes", data: rawFrame(1, frameRefuse, 3, []byte{0, 2, 0}), want: CodeMessageTooLong},
		{name: "REFUSE of 1 byte", data: rawFrame(1, frameRefuse, 1, []byte{0}), want: CodeMalformedMessage},
		{name: "REFUSE of 3 bytes with version 9", data: rawFrame(9, frameRefuse, 3, []byte{0, 2, 0}), want: CodeMessageTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := readFrame(bytes.NewReader(tt.data), allowData)
			if got := codeOf(err); got != tt.want {
				t.Errorf("code = %q, want %q (error: %v)", got, tt.want, err)
			}
			if f.kind != frameRefuse {
				t.Errorf("kind = %d, want REFUSE, so that the caller does not answer it", f.kind)
			}
		})
	}
}

func TestReadFrameDataLengths(t *testing.T) {
	tests := []struct {
		length uint32
		want   Code
	}{
		{length: 0, want: CodeMalformedMessage},
		{length: 1},
		{length: MaxDataLength},
		{length: MaxDataLength + 1, want: CodeMessageTooLong},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%d bytes", tt.length), func(t *testing.T) {
			// The header is written here, not by encodeFrame, so that the length is exact.
			payload := make([]byte, tt.length)
			f, err := readFrame(bytes.NewReader(rawFrame(frameVersion, frameData, tt.length, payload)), allowData)
			if got := codeOf(err); got != tt.want {
				t.Fatalf("code = %q, want %q (error: %v)", got, tt.want, err)
			}
			if tt.want == "" && !bytes.Equal(f.payload, payload) {
				t.Errorf("payload of %d bytes differs after reading", len(f.payload))
			}
		})
	}
}

// TestListFrameLimits pins the exact payload length of each list type of G-48 (KR-031): the length one
// byte short of the limit, the limit, and one byte over. LIST_PART has a range, so its bounds are tested.
func TestListFrameLimits(t *testing.T) {
	tests := []struct {
		kind   frameType
		length uint32
		want   Code
	}{
		{kind: frameListState, length: 111, want: CodeMalformedMessage},
		{kind: frameListState, length: 112},
		{kind: frameListState, length: 113, want: CodeMessageTooLong},
		{kind: frameListPart, length: 9, want: CodeMalformedMessage},
		{kind: frameListPart, length: 10},
		{kind: frameListPart, length: 65009},
		{kind: frameListPart, length: 65010, want: CodeMessageTooLong},
		{kind: frameListDone, length: 0},
		{kind: frameListDone, length: 1, want: CodeMessageTooLong},
		{kind: frameConfirm, length: 3449, want: CodeMalformedMessage},
		{kind: frameConfirm, length: 3450},
		{kind: frameConfirm, length: 3451, want: CodeMessageTooLong},
		{kind: frameHandoverOffer, length: 63, want: CodeMalformedMessage},
		{kind: frameHandoverOffer, length: 64},
		{kind: frameHandoverOffer, length: 65, want: CodeMessageTooLong},
		{kind: frameHandoverAccept, length: 5357, want: CodeMalformedMessage},
		{kind: frameHandoverAccept, length: 5358},
		{kind: frameHandoverAccept, length: 5359, want: CodeMessageTooLong},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("type %#x, %d bytes", uint8(tt.kind), tt.length), func(t *testing.T) {
			// The header is written here, so that the length is exact. The payload is read only when the length passes.
			payload := make([]byte, tt.length)
			_, err := readFrame(bytes.NewReader(rawFrame(frameVersion, tt.kind, tt.length, payload)), allowAll)
			if got := codeOf(err); got != tt.want {
				t.Errorf("code = %q, want %q (error: %v)", got, tt.want, err)
			}
		})
	}
	if minimum, maximum, known := limits(frameListPart); !known || minimum != 10 || maximum != 65009 {
		t.Errorf("LIST_PART limits = %d to %d, want 10 to 65009", minimum, maximum)
	}
	if _, _, known := limits(0x17); known {
		t.Error("type 0x17 is known, want reserved and unknown")
	}
}

// TestJoinFrameLengths pins the payload lengths of the join types 0x20 to 0x26 (section 12): each
// length at the edge of its range is accepted, and one byte beyond it is refused.
func TestJoinFrameLengths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		kind   frameType
		length int
		want   Code
	}{
		{kind: frameJoinProof, length: 31, want: CodeMalformedMessage},
		{kind: frameJoinProof, length: 32},
		{kind: frameJoinProof, length: 33, want: CodeMessageTooLong},
		{kind: frameJoinCommit, length: 31, want: CodeMalformedMessage},
		{kind: frameJoinCommit, length: 32},
		{kind: frameJoinCommit, length: 33, want: CodeMessageTooLong},
		{kind: frameJoinOpen, length: 6369, want: CodeMalformedMessage},
		{kind: frameJoinOpen, length: 6370},
		{kind: frameJoinOpen, length: 6470},
		{kind: frameJoinOpen, length: 6471, want: CodeMessageTooLong},
		{kind: frameJoinDecision, length: 0, want: CodeMalformedMessage},
		{kind: frameJoinDecision, length: 1},
		{kind: frameJoinDecision, length: 2, want: CodeMessageTooLong},
		{kind: frameJoinReady, length: 0},
		{kind: frameJoinReady, length: 1, want: CodeMessageTooLong},
		{kind: frameJoinPackage, length: 9, want: CodeMalformedMessage},
		{kind: frameJoinPackage, length: 10},
		{kind: frameJoinPackage, length: 65009},
		{kind: frameJoinPackage, length: 65010, want: CodeMessageTooLong},
		{kind: frameJoinDone, length: 3449, want: CodeMalformedMessage},
		{kind: frameJoinDone, length: 3450},
		{kind: frameJoinDone, length: 3451, want: CodeMessageTooLong},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("type %#x, %d bytes", uint8(tt.kind), tt.length), func(t *testing.T) {
			_, err := readFrame(bytes.NewReader(encodeFrame(tt.kind, make([]byte, tt.length))), allowAll)
			if got := codeOf(err); got != tt.want {
				t.Errorf("code = %q, want %q (error: %v)", got, tt.want, err)
			}
		})
	}
	for _, kind := range []frameType{0x27, 0x17} {
		if _, _, known := limits(kind); known {
			t.Errorf("type %#x is known, want unknown", uint8(kind))
		}
	}
}

// TestJoinFramesOutOfOrder checks that each join type 0x20 to 0x26 is refused as out of order by the
// readers of the other stages: PROOF, DATA, LIST_STATE, LIST_PART or LIST_DONE, and CONFIRM (P-27, X-4).
func TestJoinFramesOutOfOrder(t *testing.T) {
	t.Parallel()
	stages := []struct {
		name    string
		allowed func(frameType) bool
	}{
		{name: "proofOnly", allowed: proofOnly},
		{name: "dataOnly", allowed: dataOnly},
		{name: "onlyListState", allowed: onlyListState},
		{name: "partOrDone", allowed: partOrDone},
		{name: "onlyConfirm", allowed: onlyConfirm},
	}
	for _, stage := range stages {
		for kind := frameJoinProof; kind <= frameJoinDone; kind++ {
			t.Run(fmt.Sprintf("%s, type %#x", stage.name, uint8(kind)), func(t *testing.T) {
				_, err := readFrame(bytes.NewReader(encodeFrame(kind, nil)), stage.allowed)
				if got := codeOf(err); got != CodeMessageOutOfOrder {
					t.Errorf("code = %q, want %q (error: %v)", got, CodeMessageOutOfOrder, err)
				}
			})
		}
	}
}

// TestListFrameVectors checks the four list frames of doc/vectors/groups.json: each frame is accepted by
// readFrame at its exact length, and encodeFrame gives the same bytes from its payload.
func TestListFrameVectors(t *testing.T) {
	tests := []struct {
		vector string
		kind   frameType
		length int
	}{
		{vector: "message-list-state", kind: frameListState, length: 112},
		{vector: "message-list-part", kind: frameListPart, length: -1},
		{vector: "message-list-done", kind: frameListDone, length: 0},
		{vector: "message-confirm", kind: frameConfirm, length: 3450},
	}
	for _, tt := range tests {
		t.Run(tt.vector, func(t *testing.T) {
			full := vectorBytes(t, "groups.json", tt.vector, "")
			if len(full) < frameHeaderLength {
				t.Fatalf("vector has %d bytes, want a frame", len(full))
			}
			if full[0] != frameVersion || frameType(full[1]) != tt.kind {
				t.Fatalf("vector starts with version %d and type %#x, want %d and %#x", full[0], full[1], frameVersion, uint8(tt.kind))
			}
			payload := full[frameHeaderLength:]
			if tt.length >= 0 && len(payload) != tt.length {
				t.Fatalf("payload has %d bytes, want %d", len(payload), tt.length)
			}
			if got := encodeFrame(tt.kind, payload); !bytes.Equal(got, full) {
				t.Errorf("encodeFrame = %x, want %x", got, full)
			}
			f, err := readFrame(bytes.NewReader(full), allowAll)
			if err != nil {
				t.Fatalf("readFrame refused the vector: %v", err)
			}
			if !bytes.Equal(f.payload, payload) {
				t.Error("payload differs after reading")
			}
		})
	}
}

func TestEncodeFrameRoundTripsAtTheLimit(t *testing.T) {
	payload := make([]byte, MaxDataLength)
	for i := range payload {
		payload[i] = byte(i)
	}
	encoded := encodeFrame(frameData, payload)
	if len(encoded) != frameHeaderLength+MaxDataLength {
		t.Fatalf("encoded length = %d, want %d", len(encoded), frameHeaderLength+MaxDataLength)
	}
	f, err := readFrame(bytes.NewReader(encoded), allowData)
	if err != nil {
		t.Fatalf("frame at the limit refused: %v", err)
	}
	if !bytes.Equal(f.payload, payload) {
		t.Error("payload differs after a round trip")
	}
}

func TestReadFrameHugeLengthReadsNoPayload(t *testing.T) {
	// The header claims 0xffffffff bytes. The check refuses it before any payload is read.
	header := rawFrame(1, frameData, 0xffffffff, nil)
	r := io.MultiReader(bytes.NewReader(header), failingReader{t: t})
	_, err := readFrame(r, allowData)
	if got := codeOf(err); got != CodeMessageTooLong {
		t.Errorf("code = %q, want %q (error: %v)", got, CodeMessageTooLong, err)
	}
}

func TestReadFrameStreamEnds(t *testing.T) {
	full := encodeFrame(frameProof, bytes.Repeat([]byte{1}, 36))
	tests := []struct {
		name string
		data []byte
		want Code
	}{
		{name: "cut in the header", data: full[:3], want: CodeMalformedMessage},
		{name: "cut in the payload", data: full[:frameHeaderLength+10], want: CodeMalformedMessage},
		{name: "cut before the payload", data: full[:frameHeaderLength], want: CodeMalformedMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readFrame(bytes.NewReader(tt.data), allowAll)
			if got := codeOf(err); got != tt.want {
				t.Errorf("code = %q, want %q (error: %v)", got, tt.want, err)
			}
		})
	}

	t.Run("clean end", func(t *testing.T) {
		_, err := readFrame(bytes.NewReader(nil), allowAll)
		if !errors.Is(err, io.EOF) {
			t.Errorf("error = %v, want io.EOF unchanged", err)
		}
	})
}

func TestReadFrameForeignErrorPassesThrough(t *testing.T) {
	boom := errors.New("connection reset")

	_, err := readFrame(iotest.ErrReader(boom), allowAll)
	if !errors.Is(err, boom) {
		t.Errorf("error in the header = %v, want the foreign error unchanged", err)
	}

	r := io.MultiReader(bytes.NewReader(rawFrame(1, frameProof, 36, nil)), iotest.ErrReader(boom))
	_, err = readFrame(r, allowAll)
	if !errors.Is(err, boom) {
		t.Errorf("error in the payload = %v, want the foreign error unchanged", err)
	}
}

func TestWireCodesBothDirections(t *testing.T) {
	for _, r := range refusable {
		number, ok := wireCode(r.code)
		if !ok || number != r.number {
			t.Errorf("wireCode(%s) = %d, %t, want %d, true", r.code, number, ok, r.number)
		}

		f, err := readFrame(bytes.NewReader(encodeRefuse(r.number)), allowAll)
		if err != nil {
			t.Fatalf("REFUSE %d refused: %v", r.number, err)
		}
		refused := refusalError(f)
		if refused.Code != r.code {
			t.Errorf("refusal of %d has code %q, want %q", r.number, refused.Code, r.code)
		}
		if !errors.Is(refused, ErrRefused) {
			t.Errorf("refusal of %d does not wrap ErrRefused: %v", r.number, refused)
		}
	}

	// Codes that REFUSE may not carry, and numbers that no code has, are refused as an unknown reason.
	for _, code := range []Code{CodePeerClassicalOnly, CodeWrongDeviceKey, CodeHandshakeFailed, CodeCanceled} {
		if number, ok := wireCode(code); ok {
			t.Errorf("wireCode(%s) = %d, want no number", code, number)
		}
	}
	for _, number := range []uint16{1, 3, 9, 99} {
		f, err := readFrame(bytes.NewReader(encodeRefuse(number)), allowAll)
		if err != nil {
			t.Fatalf("REFUSE %d refused: %v", number, err)
		}
		refused := refusalError(f)
		if refused.Code != CodeRefused {
			t.Errorf("REFUSE %d has code %q, want %q", number, refused.Code, CodeRefused)
		}
		if !errors.Is(refused, ErrRefused) {
			t.Errorf("REFUSE %d does not wrap ErrRefused: %v", number, refused)
		}
		if !strings.Contains(refused.Error(), strconv.Itoa(int(number))) {
			t.Errorf("text %q does not give the number %d", refused.Error(), number)
		}
	}

	// A REFUSE without a 2-byte payload has no code to read.
	if got := refusalError(frame{version: frameVersion, kind: frameRefuse, payload: []byte{0}}).Code; got != CodeMalformedMessage {
		t.Errorf("code of a 1-byte REFUSE = %q, want %q", got, CodeMalformedMessage)
	}
}

func TestRefusalUnknownVersionNamesBothVersions(t *testing.T) {
	f := frame{version: 2, kind: frameRefuse, payload: []byte{0, 2}}
	refused := refusalError(f)
	var version *VersionError
	if !errors.As(refused, &version) {
		t.Fatalf("errors.As did not find VersionError in %v", refused)
	}
	if version.Own != 1 || version.Other != 2 {
		t.Errorf("versions = %d and %d, want 1 and 2", version.Own, version.Other)
	}
	if !errors.Is(refused, ErrRefused) {
		t.Errorf("refusal does not wrap ErrRefused: %v", refused)
	}
}

func TestSpecificationMatchesFrameAndCertificateLimits(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "doc", "PEER_SPEC.md")) // #nosec G304 -- fixed path of a committed document
	if err != nil {
		t.Fatal(err)
	}
	spec := string(data)

	// The number and the name of each refusable code in Table 10.
	for _, r := range refusable {
		row := fmt.Sprintf("| %d | `%s`", r.number, r.code)
		if !strings.Contains(spec, row) {
			t.Errorf("PEER_SPEC.md has no row %q", row)
		}
	}

	// The limits as the document writes them, with a comma as the thousands separator.
	checks := []struct {
		text  string
		value int
	}{
		{text: "65,536", value: MaxDataLength},
		{text: "8,192", value: maxCertificateLength},
	}
	for _, l := range checks {
		if got := strings.ReplaceAll(l.text, ",", ""); got != strconv.Itoa(l.value) {
			t.Errorf("constant = %d, want the value of %q", l.value, l.text)
		}
		if !strings.Contains(spec, l.text) {
			t.Errorf("PEER_SPEC.md does not give the limit %q", l.text)
		}
	}
}
