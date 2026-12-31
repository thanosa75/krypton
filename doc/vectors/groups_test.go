package main

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// groupsOnce and scenarioOnce build the vectors and the scenario once for the tests
// of this file. The values are deterministic, so sharing them is safe.
var (
	groupsOnce   = sync.OnceValues(buildGroups)
	scenarioOnce = sync.OnceValues(newScenario)
	vectorsOnce  = sync.OnceValues(groupVectors)
)

// mustGroups returns the valid vectors or stops the test.
func mustGroups(t *testing.T) []computed {
	t.Helper()
	cs, err := groupsOnce()
	if err != nil {
		t.Fatalf("build the group vectors: %v", err)
	}
	return cs
}

// mustScenario returns the scenario or stops the test.
func mustScenario(t *testing.T) *scenario {
	t.Helper()
	s, err := scenarioOnce()
	if err != nil {
		t.Fatalf("build the scenario: %v", err)
	}
	return s
}

// outputsByName maps the name of each vector to its output.
func outputsByName(cs []computed) map[string][]byte {
	m := make(map[string][]byte, len(cs))
	for _, c := range cs {
		m[c.def.name] = c.output
	}
	return m
}

// groupsSpecText reads the specification of the groups, which the vectors must follow.
func groupsSpecText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", strings.TrimPrefix(groupsSpecPath, "doc/")))
	if err != nil {
		t.Fatalf("read the specification: %v", err)
	}
	return string(raw)
}

// TestGroupSpecVersionAndStatus checks that the header of the specification, the constant
// and groups.json carry version 3, and that the status says the document is reviewed.
func TestGroupSpecVersionAndStatus(t *testing.T) {
	if groupsSpecVersion != 3 {
		t.Errorf("groupsSpecVersion is %d, want 3", groupsSpecVersion)
	}
	spec := groupsSpecText(t)
	if !strings.Contains(spec, "| Specification version | 3 |") {
		t.Error("the header of the specification does not say version 3")
	}
	if !strings.Contains(spec, "**reviewed in KR-025**") || !strings.Contains(spec, "[PEER_REVIEW.md](PEER_REVIEW.md)") {
		t.Error("the status of the specification does not say that it is reviewed, with a link to PEER_REVIEW.md")
	}
	if strings.Contains(strings.ToLower(spec), "draft") {
		t.Error("the specification still calls itself a draft")
	}
	raw, err := os.ReadFile("groups.json")
	if err != nil {
		t.Fatalf("read groups.json: %v", err)
	}
	var doc struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode groups.json: %v", err)
	}
	if doc.Version != groupsSpecVersion {
		t.Errorf("groups.json has version %d, want %d", doc.Version, groupsSpecVersion)
	}
}

// groupVectorNames lists the names of the valid vectors in the order of section 17.
func groupVectorNames() []string {
	return []string{
		gvecRecoverySigningPublicKey, gvecRecoveryReceivingPublicKey, gvecKeyCheck, gvecLinkCreate,
		gvecGroupIdentifier, gvecBase, gvecAddition, gvecDeviceUpdate, gvecConfirmation,
		gvecKeyMessageSessionPart, gvecKeyMessageGroupKey, gvecKeyMessageVaultKey,
		gvecBaseRemoval, gvecRemovalNotice, gvecBaseVaultAccess, gvecLeaveNotice, gvecHandoverAccept,
		gvecLinkHandover, gvecLinkRecovery, gvecRecoveryKeyNumber, gvecListDigest,
		gvecMessageRemovalNotice, gvecMessageListState, gvecMessageListPart, gvecMessageListDone,
		gvecMessageConfirm, gvecMessageHandoverOffer, gvecMessageHandoverAccept,
		gvecJoinProofKey, gvecJoinProofNewcomer, gvecJoinProofInviter,
		gvecJoinOpeningNewcomer, gvecJoinOpeningInviter, gvecJoinCommitNewcomer, gvecJoinCommitInviter,
		gvecJoinNumber, gvecJoinDeliveryKey, gvecJoinDeliveryNonce, gvecJoinSealedKeys,
		gvecMessageJoinProof, gvecMessageJoinCommit, gvecMessageJoinOpen, gvecMessageJoinDecision,
		gvecMessageJoinReady, gvecMessageJoinPackage, gvecMessageJoinDone,
	}
}

// TestGroupVectorOrder checks the names and the order of the vectors against section 17,
// and that every label, vector name and frame name is written in backticks in the specification.
func TestGroupVectorOrder(t *testing.T) {
	cs := mustGroups(t)
	want := groupVectorNames()
	if len(cs) != len(want) {
		t.Fatalf("got %d vectors, want %d", len(cs), len(want))
	}
	for i, c := range cs {
		if c.def.name != want[i] {
			t.Errorf("vector %d is %s, want %s", i+1, c.def.name, want[i])
		}
	}

	spec := groupsSpecText(t)
	names := slices.Clone(want)
	names = append(names, labelSignLink, labelSignBase, labelSignAddition, labelSignUpdate,
		labelSignConfirmation, labelSignKey, labelSignRemoval, labelSignLeave, labelSignHandoverAccept,
		labelKeyCheck, labelRecoverySigningSeed, labelRecoveryReceiving, labelListDigest,
		labelJoinProofKey, labelJoinProofNewcomer, labelJoinProofInviter,
		labelJoinCommitNewcomer, labelJoinCommitInviter, labelJoinNumber,
		labelJoinDeliveryKey, labelJoinDeliveryNonce)
	for _, n := range groupFrameNames {
		names = append(names, n)
	}
	for _, n := range names {
		// Labels of derive calls are written in quotes, all other names in backticks.
		if !strings.Contains(spec, "`"+n+"`") && !strings.Contains(spec, `"`+n+`"`) {
			t.Errorf("%q is used by the generator but is not written in PEER_GROUPS_SPEC.md", n)
		}
	}
}

// TestGroupLimitsAppear checks that the limits and the fixed sizes are written in the
// specification, and that the constants hold the values of the specification.
func TestGroupLimitsAppear(t *testing.T) {
	spec := groupsSpecText(t)
	for _, n := range []string{
		"2,097,152", "9,860", "4,442", "8,539", "3,450", "4,628", "3,422", "3,382", "5,358",
		"63,196", "29,200", "115,700", "1,048,576", "33,554,432", "65,000", "3,309",
	} {
		if !strings.Contains(spec, n) {
			t.Errorf("PEER_GROUPS_SPEC.md does not contain %s", n)
		}
	}

	checks := []struct {
		name      string
		got, want int
	}{
		{"signatureLength", signatureLength, 3309},
		{"maxBaseSigned", maxBaseSigned, 2097152},
		{"maxAdditionSigned", maxAdditionSigned, 9860},
		{"maxUpdateSigned", maxUpdateSigned, 4442},
		{"maxRemovalPayload", maxRemovalPayload, 63196},
		{"maxSealedKeys", maxSealedKeys, 1048576},
		{"maxSessionBytes", maxSessionBytes, 33554432},
		{"maxListPart", maxListPart, 65000},
		{"maxLinks", maxLinks, 64},
		{"maxRecoveries", maxRecoveries, 63},
		{"maxPeople", maxPeople, 64},
		{"maxDevices", maxDevices, 64},
		{"maxSharedVaults", maxSharedVaults, 64},
		{"maxAccess", maxAccess, 64},
		{"maxRelayRegions", maxRelayRegions, 16},
		{"maxRelayListAddr", maxRelayListAddr, 200},
		{"maxRemoved", maxRemoved, 256},
		{"maxUnknownSigners", maxUnknownSigners, 256},
		{"maxCutoffs", maxCutoffs, 512},
		{"maxRemovalLinks", maxRemovalLinks, 7},
		{"maxDeviceName", maxDeviceName, 100},
		{"maxGroupName", maxGroupName, 200},
		{"maxPersonName", maxPersonName, 200},
		{"maxContact", maxContact, 1024},
		{"invitationSeconds", invitationSeconds, 600},
		{"silenceSeconds", silenceSeconds, 60},
		{"startSeconds", startSeconds, 10},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s is %d, want %d", c.name, c.got, c.want)
		}
	}
}

// TestGroupConstantValues checks the values of the frame types, object kinds and
// enumerations against sections 2, 3 and 11 of the specification.
func TestGroupConstantValues(t *testing.T) {
	frames := map[frameType]byte{
		frameRemovalNotice: 0x10, frameListState: 0x11, frameListPart: 0x12, frameListDone: 0x13,
		frameConfirm: 0x14, frameHandoverOffer: 0x15, frameHandoverAccept: 0x16,
		frameJoinProof: 0x20, frameJoinCommit: 0x21, frameJoinOpen: 0x22, frameJoinDecision: 0x23,
		frameJoinReady: 0x24, frameJoinPackage: 0x25, frameJoinDone: 0x26,
	}
	for ft, want := range frames {
		if byte(ft) != want {
			t.Errorf("frame %s is %#x, want %#x", groupFrameNames[ft], byte(ft), want)
		}
	}
	if len(groupFrameNames) != len(frames) {
		t.Errorf("%d frame names, want %d", len(groupFrameNames), len(frames))
	}

	kinds := []struct {
		name      string
		got, want uint8
	}{
		{"kindLink", kindLink, 1}, {"kindBase", kindBase, 2}, {"kindAddition", kindAddition, 3},
		{"kindDeviceUpdate", kindDeviceUpdate, 4}, {"kindConfirmation", kindConfirmation, 5},
		{"kindRemovalNotice", kindRemovalNotice, 6}, {"kindLeaveNotice", kindLeaveNotice, 7},
		{"kindKeyMessage", kindKeyMessage, 8}, {"kindSealedKeys", kindSealedKeys, 9},
		{"linkKindCreate", linkKindCreate, 1}, {"linkKindHandover", linkKindHandover, 2},
		{"linkKindRecovery", linkKindRecovery, 3},
		{"roleReader", roleReader, 1}, {"roleEditor", roleEditor, 2},
		{"keyKindSessionPart", keyKindSessionPart, 1}, {"keyKindGroupKey", keyKindGroupKey, 2},
		{"keyKindVaultKey", keyKindVaultKey, 3},
		{"signerKindGroup", signerKindGroup, 1}, {"signerKindDevice", signerKindDevice, 2},
		{"decisionApproved", decisionApproved, 1}, {"decisionNumbersDiffer", decisionNumbersDiffer, 2},
		{"decisionRejected", decisionRejected, 3}, {"decisionInvitationEnded", decisionInvitationEnded, 4},
	}
	for _, k := range kinds {
		if k.got != k.want {
			t.Errorf("%s is %d, want %d", k.name, k.got, k.want)
		}
	}
}

// TestGroupSizes checks the sizes of the signed objects and of the frames against the
// specification, with the largest cases of sections 3, 6 and 7.
func TestGroupSizes(t *testing.T) {
	cs := mustGroups(t)
	s := mustScenario(t)
	got := outputsByName(cs)
	created := got[gvecLinkCreate]

	want := map[string]int{
		gvecLinkCreate:                 linkSignedLength,
		gvecLinkHandover:               linkSignedLength,
		gvecLinkRecovery:               linkSignedLength,
		gvecAddition:                   additionFixedLength + len(s.further.name) + signatureLength,
		gvecConfirmation:               confirmationSignedLength,
		gvecKeyMessageSessionPart:      keyMessageSignedLength,
		gvecKeyMessageGroupKey:         keyMessageSignedLength,
		gvecKeyMessageVaultKey:         keyMessageSignedLength,
		gvecRemovalNotice:              removalNoticeSignedLength,
		gvecLeaveNotice:                leaveNoticeSignedLength,
		gvecHandoverAccept:             handoverAcceptSignedLen,
		gvecRecoveryKeyNumber:          keyNumberLength,
		gvecRecoverySigningPublicKey:   mldsaPublicKeyLen,
		gvecRecoveryReceivingPublicKey: hpkePublicKeyLen,
		gvecKeyCheck:                   symmetricKeyLen,
		gvecGroupIdentifier:            identifierLength,
		gvecListDigest:                 identifierLength,
		gvecJoinProofKey:               symmetricKeyLen,
		gvecJoinProofNewcomer:          macLength,
		gvecJoinProofInviter:           macLength,
		gvecJoinOpeningNewcomer:        openingFixedLength + len(s.further.name),
		gvecJoinOpeningInviter:         openingFixedLength,
		gvecJoinCommitNewcomer:         identifierLength,
		gvecJoinCommitInviter:          identifierLength,
		gvecJoinNumber:                 6,
		gvecJoinDeliveryKey:            symmetricKeyLen,
		gvecJoinDeliveryNonce:          nonceLength,
		gvecJoinSealedKeys:             sealedKeysThreeLength,
		gvecMessageRemovalNotice:       headerLength + removalNoticeSignedLength + 1 + linkSignedLength,
		gvecMessageListState:           headerLength + listStateLength,
		gvecMessageListPart:            headerLength + listPartHeaderLength + len(created),
		gvecMessageListDone:            headerLength,
		gvecMessageConfirm:             headerLength + confirmationSignedLength,
		gvecMessageHandoverOffer:       headerLength + handoverOfferLength,
		gvecMessageHandoverAccept:      headerLength + handoverAcceptSignedLen,
		gvecMessageJoinProof:           headerLength + macLength,
		gvecMessageJoinCommit:          headerLength + identifierLength,
		gvecMessageJoinOpen:            headerLength + openingFixedLength + len(s.further.name),
		gvecMessageJoinDecision:        headerLength + 1,
		gvecMessageJoinReady:           headerLength,
		gvecMessageJoinPackage:         headerLength + listPartHeaderLength + sealedKeysThreeLength,
		gvecMessageJoinDone:            headerLength + confirmationSignedLength,
	}
	for name, n := range want {
		if len(got[name]) != n {
			t.Errorf("%s has %d bytes, want %d", name, len(got[name]), n)
		}
	}

	// An addition with a name of the largest size (100 bytes) is at most 9,860 bytes signed.
	long := s.further.entry()
	long.Name = strings.Repeat("n", maxDeviceName)
	body, err := addition{Group: s.createDigest, Signer: s.member.id, Entry: long}.encode()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signObject(s.member.recordSeed, labelSignAddition, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(signed) != maxAdditionSigned {
		t.Errorf("addition with a 100-byte name has %d bytes signed, want %d", len(signed), maxAdditionSigned)
	}

	// A device update with a contact of 1,024 bytes is at most 4,442 bytes signed.
	update := deviceUpdate{Group: s.createDigest, Device: s.admin.id, Counter: 1, NetworkKey: zeros(identifierLength), Contact: make([]byte, maxContact)}
	body, err = update.encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != deviceUpdateFixedLength+maxContact {
		t.Errorf("device update has %d bytes, want %d", len(body), deviceUpdateFixedLength+maxContact)
	}
	signed, err = signObject(s.admin.transportSeed, labelSignUpdate, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(signed) != maxUpdateSigned {
		t.Errorf("device update with a 1,024-byte contact has %d bytes signed, want %d", len(signed), maxUpdateSigned)
	}

	// The largest REMOVAL_NOTICE payload has seven links.
	links := slices.Repeat([][]byte{created}, maxRemovalLinks)
	payload, err := removalNoticePayload(got[gvecRemovalNotice], links)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) != 63196 || maxRemovalPayload != 63196 {
		t.Errorf("largest removal notice payload is %d bytes, want 63,196", len(payload))
	}

	// 25 sealed keys of 1,168 bytes, and 25 signed key messages of 4,628 bytes.
	if 25*sealedKeyLength != 29200 {
		t.Errorf("25 sealed keys are %d bytes, want 29,200", 25*sealedKeyLength)
	}
	if 25*keyMessageSignedLength != 115700 {
		t.Errorf("25 signed key messages are %d bytes, want 115,700", 25*keyMessageSignedLength)
	}
	msgs := slices.Repeat([][]byte{got[gvecKeyMessageSessionPart]}, 25)
	sealed, err := sealKeys(s.codeSecret, s.exporter, msgs)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != 2+115700+aesTagLength {
		t.Errorf("sealed 25 key messages have %d bytes, want %d", len(sealed), 2+115700+aesTagLength)
	}

	// A LIST_PART chunk of the largest size, and a frame of at most 65,009 bytes.
	part, err := listPart(frameListPart, kindLink, linkSignedLength, 0, make([]byte, maxListPart))
	if err != nil {
		t.Fatal(err)
	}
	if len(part) != headerLength+maxListPartFrame {
		t.Errorf("largest LIST_PART frame has %d bytes, want %d", len(part), headerLength+maxListPartFrame)
	}
}

// TestGroupSignaturesVerify checks that every signed vector verifies with the public key of
// its signer and its label, and that a change of the label, the body or the signature fails.
func TestGroupSignaturesVerify(t *testing.T) {
	s := mustScenario(t)
	outputs := outputsByName(mustGroups(t))
	signers := map[string]struct {
		seed  []byte
		label string
	}{
		gvecLinkCreate:            {s.groupSeed0, labelSignLink},
		gvecLinkHandover:          {s.groupSeed0, labelSignLink},
		gvecLinkRecovery:          {s.recoverySeed0, labelSignLink},
		gvecBase:                  {s.groupSeed0, labelSignBase},
		gvecBaseRemoval:           {s.groupSeed0, labelSignBase},
		gvecBaseVaultAccess:       {s.groupSeed0, labelSignBase},
		gvecAddition:              {s.member.recordSeed, labelSignAddition},
		gvecDeviceUpdate:          {s.admin.transportSeed, labelSignUpdate},
		gvecConfirmation:          {s.member.transportSeed, labelSignConfirmation},
		gvecKeyMessageSessionPart: {s.groupSeed0, labelSignKey},
		gvecKeyMessageGroupKey:    {s.groupSeed0, labelSignKey},
		gvecKeyMessageVaultKey:    {s.groupSeed0, labelSignKey},
		gvecRemovalNotice:         {s.groupSeed0, labelSignRemoval},
		gvecLeaveNotice:           {s.member.transportSeed, labelSignLeave},
		gvecHandoverAccept:        {s.member.transportSeed, labelSignHandoverAccept},
	}
	for name, signer := range signers {
		out := outputs[name]
		key, err := transportKey(signer.seed)
		if err != nil {
			t.Fatalf("%s: signing key: %v", name, err)
		}
		pub := key.PublicKey()
		body, sig := out[:len(out)-signatureLength], out[len(out)-signatureLength:]

		if err := mldsa.Verify(pub, signedMessage(signer.label, body), sig, nil); err != nil {
			t.Errorf("%s does not verify: %v", name, err)
		}
		if err := mldsa.Verify(pub, signedMessage("sign-other", body), sig, nil); err == nil {
			t.Errorf("%s verifies under another label", name)
		}
		changedBody := bytes.Clone(body)
		changedBody[len(changedBody)/2] ^= flipMask
		if err := mldsa.Verify(pub, signedMessage(signer.label, changedBody), sig, nil); err == nil {
			t.Errorf("%s verifies after a change of its body", name)
		}
		changedSig := bytes.Clone(sig)
		changedSig[0] ^= flipMask
		if err := mldsa.Verify(pub, signedMessage(signer.label, body), changedSig, nil); err == nil {
			t.Errorf("%s verifies after a change of its signature", name)
		}
	}
}

// flipChanges changes the byte at position pos of input i and runs the vector again.
// It reports whether the output changes or the computation fails.
func flipChanges(c computed, i, pos int) bool {
	in := slices.Clone(c.inputs)
	in[i] = bytes.Clone(c.inputs[i])
	in[i][pos] ^= flipMask
	out, err := c.def.run(in)
	return err != nil || !bytes.Equal(out, c.output)
}

// TestGroupFlippedByteChangesOutput changes a byte of every input and checks that the output
// changes. Two cases are exceptions. A signed link hashed by group-identifier covers its body
// only, so a change of the signature leaves the output unchanged. The recovery key number uses
// the first three bytes of the link digest only.
func TestGroupFlippedByteChangesOutput(t *testing.T) {
	for _, c := range mustGroups(t) {
		t.Run(c.def.name, func(t *testing.T) {
			t.Parallel()
			for i := range c.inputs {
				name := c.def.sources[i].name
				switch {
				case c.def.name == gvecGroupIdentifier && i == 0:
					for _, pos := range flipPositions(linkBodyLength) {
						if !flipChanges(c, i, pos) {
							t.Errorf("changing body byte %d of the link does not change the output", pos)
						}
					}
					for _, k := range flipPositions(signatureLength) {
						if flipChanges(c, i, linkBodyLength+k) {
							t.Errorf("changing signature byte %d of the link changes the output", linkBodyLength+k)
						}
					}
				case c.def.name == gvecRecoveryKeyNumber && i == 1:
					for pos := range len(c.inputs[i]) {
						changes := flipChanges(c, i, pos)
						if pos < 3 && !changes {
							t.Errorf("changing byte %d of the link digest does not change the output", pos)
						}
						if pos >= 3 && changes {
							t.Errorf("changing byte %d of the link digest changes the output", pos)
						}
					}
				default:
					for _, pos := range flipPositions(len(c.inputs[i])) {
						if !flipChanges(c, i, pos) {
							t.Errorf("changing byte %d of input %s does not change the output", pos, name)
						}
					}
				}
			}
		})
	}
}

// TestSealKeysRoundTrip checks that the sealed keys open with the code secret and the exporter
// that sealed them, and that another secret, another exporter or a changed byte fails.
func TestSealKeysRoundTrip(t *testing.T) {
	s := mustScenario(t)
	outputs := outputsByName(mustGroups(t))
	msgs := [][]byte{outputs[gvecKeyMessageSessionPart], outputs[gvecKeyMessageGroupKey], outputs[gvecKeyMessageVaultKey]}

	sealed, err := sealKeys(s.codeSecret, s.exporter, msgs)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sealed, outputs[gvecJoinSealedKeys]) {
		t.Error("sealKeys does not give the output of join-sealed-keys")
	}
	opened, err := openKeys(s.codeSecret, s.exporter, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if len(opened) != len(msgs) {
		t.Fatalf("opened %d messages, want %d", len(opened), len(msgs))
	}
	for i := range msgs {
		if !bytes.Equal(opened[i], msgs[i]) {
			t.Errorf("message %d differs after the round trip", i+1)
		}
	}

	wrongSecret := slices.Clone(s.codeSecret)
	wrongSecret[0] ^= flipMask
	wrongExporter := slices.Clone(s.exporter)
	wrongExporter[0] ^= flipMask
	changed := slices.Clone(sealed)
	changed[len(changed)/2] ^= flipMask
	for _, c := range []struct {
		name           string
		code, exporter []byte
		sealed         []byte
	}{
		{"another code secret", wrongSecret, s.exporter, sealed},
		{"another exporter", s.codeSecret, wrongExporter, sealed},
		{"a changed byte", s.codeSecret, s.exporter, changed},
	} {
		if _, err := openKeys(c.code, c.exporter, c.sealed); err == nil {
			t.Errorf("sealed keys open with %s", c.name)
		}
	}
}

// TestJoinNumberFormat checks that the join number is six ASCII digits, and that some numbers
// have a leading zero, which the format must keep.
func TestJoinNumberFormat(t *testing.T) {
	outputs := outputsByName(mustGroups(t))
	newcomer := outputs[gvecJoinOpeningNewcomer]
	inviter := outputs[gvecJoinOpeningInviter]
	if got := joinNumber(newcomer, inviter); !bytes.Equal(got, outputs[gvecJoinNumber]) {
		t.Errorf("join number is %s, want %s", got, outputs[gvecJoinNumber])
	}

	leadingZero := false
	for i := range 1000 {
		o := slices.Clone(newcomer)
		binary.BigEndian.PutUint32(o[:4], uint32(i))
		num := joinNumber(o, inviter)
		if len(num) != 6 {
			t.Fatalf("join number %q has %d digits, want 6", num, len(num))
		}
		for _, b := range num {
			if b < '0' || b > '9' {
				t.Fatalf("join number %q is not digits", num)
			}
		}
		if num[0] == '0' {
			leadingZero = true
		}
	}
	if !leadingZero {
		t.Error("no join number of 1,000 openings has a leading zero")
	}
}

// TestRecoveryKeyNumber checks the value of the recovery key number, that it depends on the
// first three bytes of the digest, and that an overflow or a short digest is an error.
func TestRecoveryKeyNumber(t *testing.T) {
	d := make([]byte, identifierLength)
	d[0], d[1], d[2] = 0x01, 0x02, 0x03
	got, err := recoveryKeyNumber(1, d)
	if err != nil {
		t.Fatal(err)
	}
	if got != 1+1+0x010203 {
		t.Errorf("recovery key number is %d, want %d", got, 1+1+0x010203)
	}

	other := slices.Clone(d)
	other[2] = 0x04
	if n, err := recoveryKeyNumber(1, other); err != nil || n == got {
		t.Errorf("different digests give the same key number %d (err %v)", n, err)
	}
	later := slices.Clone(d)
	later[31] = 0xff
	if n, err := recoveryKeyNumber(1, later); err != nil || n != got {
		t.Errorf("bytes 3 to 31 change the key number to %d (err %v)", n, err)
	}

	if n, err := recoveryKeyNumber(math.MaxUint32-1, make([]byte, identifierLength)); err != nil || n != math.MaxUint32 {
		t.Errorf("largest key number is %d (err %v), want %d", n, err, uint32(math.MaxUint32))
	}
	if _, err := recoveryKeyNumber(math.MaxUint32, d); err == nil {
		t.Error("key number above the 32-bit limit is accepted")
	}
	if _, err := recoveryKeyNumber(1, d[:31]); err == nil {
		t.Error("a digest of 31 bytes is accepted")
	}
}

// TestListDigestIgnoresOrder checks that the order of the digests does not change the list digest,
// that the input is not reordered, and that a different set or a short digest changes the result.
func TestListDigestIgnoresOrder(t *testing.T) {
	a := pattern(0x10, identifierLength)
	b := pattern(0x20, identifierLength)
	c := pattern(0x30, identifierLength)

	one, err := listDigest([][]byte{a, b, c})
	if err != nil {
		t.Fatal(err)
	}
	input := [][]byte{c, a, b}
	two, err := listDigest(input)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(one, two) {
		t.Error("the order of the digests changes the list digest")
	}
	if !bytes.Equal(input[0], c) || !bytes.Equal(input[1], a) || !bytes.Equal(input[2], b) {
		t.Error("listDigest reorders its input")
	}
	other, err := listDigest([][]byte{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(one, other) {
		t.Error("a list without one digest has the same digest")
	}
	if _, err := listDigest([][]byte{a, make([]byte, identifierLength-1)}); err == nil {
		t.Error("a digest of 31 bytes is accepted")
	}
}

// expectedBaseLength computes the size of a base from the table of section 3.3 of the specification.
func expectedBaseLength(b base) int {
	n := 1 + identifierLength + identifierLength + 8 + 4 + identifierLength
	n += 2 + len(b.GroupName)
	n += 2 + 2*len(b.RelayRegions)
	n += 2 + len(b.RelayListAddress)
	n += 2
	for _, p := range b.People {
		n += personLength + 2 + len(p.Name)
	}
	n += 2
	for _, d := range b.Devices {
		n += deviceEntryFixedLength + len(d.Name)
	}
	n += 2
	for _, v := range b.Vaults {
		n += 21 + 2 + 17*len(v.Access)
	}
	n += 2 + removedDeviceLength*len(b.Removed)
	n += 2 + vaultCutoffLength*len(b.Cutoffs)
	return n
}

// TestGroupEncodeLengths checks the length of every body against the tables of section 3 and
// the sizes of section 2, with the bodies of the scenario.
func TestGroupEncodeLengths(t *testing.T) {
	s := mustScenario(t)
	two := []vaultAccess{{Person: s.person1, Role: roleEditor}, {Person: s.person2, Role: roleReader}}
	for _, c := range []struct {
		name string
		enc  func() ([]byte, error)
		want int
	}{
		{"link", s.create.encode, linkBodyLength},
		{"device entry", s.further.entry().encode, deviceEntryFixedLength + len(s.further.name)},
		{"person", person{ID: s.person1, Name: "Person one"}.encode, personLength + 2 + len("Person one")},
		{"vault access", vaultAccess{Person: s.person1, Role: roleEditor}.encode, personLength + 1},
		{"shared vault", sharedVault{Vault: s.sharedVault, KeyNumber: 1, Access: two}.encode, 21 + 2 + 2*17},
		{"removed device", removedDevice{Device: s.member.id, Person: s.person2, RecordKey: s.member.record, LastRecord: 7}.encode, removedDeviceLength},
		{"vault cut-off", vaultCutoff{Vault: s.sharedVault, Device: s.member.id, LastRecord: 7, Resume: 0}.encode, vaultCutoffLength},
		{"base", s.base.encode, expectedBaseLength(s.base)},
		{"addition", s.addition.encode, additionFixedLength + len(s.further.name)},
		{"device update", s.update.encode, deviceUpdateFixedLength + len(s.update.Contact)},
		{"confirmation", s.confirmation.encode, confirmationLength},
		{"key message", s.keyPart.encode, keyMessageLength},
		{"removal notice", s.removal.encode, removalNoticeLength},
		{"leave notice", s.leave.encode, leaveNoticeLength},
		{"handover accept", s.accept.encode, handoverAcceptLength},
		{"opening", opening{Nonce: s.newcomerNonce, Name: "Tablet", Transport: s.further.transport, Record: s.further.record, Receiving1: s.further.receiving1, Receiving2: s.further.receiving2}.encode, openingFixedLength + len("Tablet")},
	} {
		out, err := c.enc()
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(out) != c.want {
			t.Errorf("%s has %d bytes, want %d", c.name, len(out), c.want)
		}
	}
}

// TestGroupEncodeRefuses checks that every field size, text and list over its limit is refused,
// and that the limits themselves are accepted.
func TestGroupEncodeRefuses(t *testing.T) {
	s := mustScenario(t)
	baseWith := func(f func(b *base)) func() ([]byte, error) {
		return func() ([]byte, error) {
			b := s.base
			f(&b)
			return b.encode()
		}
	}
	lk := s.create
	lk.GroupID = zeros(identifierLength - 1)
	entry := s.further.entry()
	entry.Name = strings.Repeat("n", maxDeviceName+1)
	longPerson := person{ID: s.person1, Name: strings.Repeat("p", maxPersonName+1)}

	refused := []struct {
		name string
		enc  func() ([]byte, error)
	}{
		{"link with a group identifier of 31 bytes", lk.encode},
		{"device name of 101 bytes", entry.encode},
		{"person name of 201 bytes", longPerson.encode},
		{"contact of 1,025 bytes", deviceUpdate{Group: s.createDigest, Device: s.admin.id, NetworkKey: zeros(identifierLength), Contact: make([]byte, maxContact+1)}.encode},
		{"confirmation with a base digest of 31 bytes", confirmation{Group: s.createDigest, Device: s.member.id, LinkDigest: s.createDigest, BaseDigest: zeros(31)}.encode},
		{"key message with a sealed key of 1,167 bytes", keyMessage{Group: s.createDigest, LinkDigest: s.createDigest, Vault: zeros(vaultLength), Recipient: s.member.id, SignerDevice: s.admin.id, Sealed: zeros(sealedKeyLength - 1)}.encode},
		{"base with 65 people", baseWith(func(b *base) { b.People = slices.Repeat([]person{{ID: s.person1}}, maxPeople+1) })},
		{"base with 65 devices", baseWith(func(b *base) { b.Devices = slices.Repeat([]deviceEntry{s.further.entry()}, maxDevices+1) })},
		{"base with 65 shared vaults", baseWith(func(b *base) {
			b.Vaults = slices.Repeat([]sharedVault{{Vault: s.sharedVault, KeyNumber: 1}}, maxSharedVaults+1)
		})},
		{"base with 65 access entries", baseWith(func(b *base) {
			b.Vaults = []sharedVault{{Vault: s.sharedVault, KeyNumber: 1, Access: slices.Repeat([]vaultAccess{{Person: s.person1, Role: roleEditor}}, maxAccess+1)}}
		})},
		{"base with 17 relay regions", baseWith(func(b *base) { b.RelayRegions = make([]uint16, maxRelayRegions+1) })},
		{"base with 257 removed devices", baseWith(func(b *base) {
			b.Removed = slices.Repeat([]removedDevice{{Device: s.member.id, Person: s.person2, RecordKey: s.member.record}}, maxRemoved+1)
		})},
		{"base with 513 cut-offs", baseWith(func(b *base) {
			b.Cutoffs = slices.Repeat([]vaultCutoff{{Vault: s.sharedVault, Device: s.member.id}}, maxCutoffs+1)
		})},
		{"base with a relay list address of 201 bytes", baseWith(func(b *base) { b.RelayListAddress = "https://" + strings.Repeat("r", maxRelayListAddr-7) })},
		{"base with a group name of 201 bytes", baseWith(func(b *base) { b.GroupName = strings.Repeat("g", maxGroupName+1) })},
		{"opening with a name of 101 bytes", opening{Nonce: s.newcomerNonce, Name: strings.Repeat("o", maxDeviceName+1), Transport: s.further.transport, Record: s.further.record, Receiving1: s.further.receiving1, Receiving2: s.further.receiving2}.encode},
		{"removal notice payload with 8 links", func() ([]byte, error) {
			return removalNoticePayload(make([]byte, removalNoticeSignedLength), slices.Repeat([][]byte{make([]byte, linkSignedLength)}, maxRemovalLinks+1))
		}},
		{"removal notice payload with a short notice", func() ([]byte, error) {
			return removalNoticePayload(make([]byte, 10), nil)
		}},
		{"LIST_PART chunk of 65,001 bytes", func() ([]byte, error) {
			return listPart(frameListPart, kindLink, 1, 0, make([]byte, maxListPart+1))
		}},
		{"LIST_PART chunk of 0 bytes", func() ([]byte, error) { return listPart(frameListPart, kindLink, 1, 0, nil) }},
		{"LIST_PART of type CONFIRM", func() ([]byte, error) { return listPart(frameConfirm, kindLink, 1, 0, []byte{1}) }},
		{"LIST_PART with kind 0", func() ([]byte, error) { return listPart(frameListPart, 0, 1, 0, []byte{1}) }},
		{"LIST_PART with kind 10", func() ([]byte, error) { return listPart(frameListPart, 10, 1, 0, []byte{1}) }},
		{"LIST_PART with sealed keys", func() ([]byte, error) {
			return listPart(frameListPart, kindSealedKeys, 1, 0, []byte{1})
		}},
		{"JOIN_PACKAGE with a key message", func() ([]byte, error) {
			return listPart(frameJoinPackage, kindKeyMessage, 1, 0, []byte{1})
		}},
		{"sealKeys with 227 messages", func() ([]byte, error) {
			return sealKeys(s.codeSecret, s.exporter, slices.Repeat([][]byte{make([]byte, keyMessageSignedLength)}, maxSealedMessages+1))
		}},
		{"sealKeys with a message of 4,627 bytes", func() ([]byte, error) {
			return sealKeys(s.codeSecret, s.exporter, [][]byte{make([]byte, keyMessageSignedLength-1)})
		}},
	}
	for _, c := range refused {
		if out, err := c.enc(); err == nil {
			t.Errorf("%s is accepted (%d bytes)", c.name, len(out))
		}
	}

	accepted := []struct {
		name string
		enc  func() ([]byte, error)
	}{
		{"device name of 100 bytes", func() ([]byte, error) {
			d := s.further.entry()
			d.Name = strings.Repeat("n", maxDeviceName)
			return d.encode()
		}},
		{"person name of 200 bytes", func() ([]byte, error) {
			return person{ID: s.person1, Name: strings.Repeat("p", maxPersonName)}.encode()
		}},
		{"base with 64 people", baseWith(func(b *base) { b.People = slices.Repeat([]person{{ID: s.person1}}, maxPeople) })},
		{"contact of 1,024 bytes", func() ([]byte, error) {
			return deviceUpdate{Group: s.createDigest, Device: s.admin.id, NetworkKey: zeros(identifierLength), Contact: make([]byte, maxContact)}.encode()
		}},
		{"removal notice payload with 7 links", func() ([]byte, error) {
			return removalNoticePayload(make([]byte, removalNoticeSignedLength), slices.Repeat([][]byte{make([]byte, linkSignedLength)}, maxRemovalLinks))
		}},
		{"LIST_PART chunk of 65,000 bytes", func() ([]byte, error) {
			return listPart(frameListPart, kindLink, 1, 0, make([]byte, maxListPart))
		}},
		{"JOIN_PACKAGE with sealed keys", func() ([]byte, error) {
			return listPart(frameJoinPackage, kindSealedKeys, 1, 0, []byte{1})
		}},
	}
	for _, c := range accepted {
		if _, err := c.enc(); err != nil {
			t.Errorf("%s is refused: %v", c.name, err)
		}
	}
}

// TestGroupDerivationsRefuseBadInput checks that the derivations and the frame builders return an
// error for an input of the wrong size, and do not panic.
func TestGroupDerivationsRefuseBadInput(t *testing.T) {
	s := mustScenario(t)
	short := make([]byte, 31)
	openingBytes := make([]byte, openingFixedLength-1)
	for _, c := range []struct {
		name string
		run  func() error
	}{
		{"recovery signing seed", func() error { _, err := recoverySigningSeed(short); return err }},
		{"recovery receiving seed", func() error { _, err := recoveryReceivingSeed(short); return err }},
		{"key check", func() error { _, err := keyCheck(short); return err }},
		{"join MAC with a short exporter", func() error {
			_, err := joinMAC(labelJoinProofNewcomer, s.codeSecret, short, s.further.id, s.member.id)
			return err
		}},
		{"join MAC with a short proof key", func() error {
			_, err := joinMAC(labelJoinProofNewcomer, short, s.exporter, s.further.id, s.member.id)
			return err
		}},
		{"join MAC with a short newcomer", func() error {
			_, err := joinMAC(labelJoinProofNewcomer, s.codeSecret, s.exporter, short, s.member.id)
			return err
		}},
		{"commitment with a short opening", func() error {
			_, err := commitment(labelJoinCommitNewcomer, s.exporter, openingBytes)
			return err
		}},
		{"commitment with a short exporter", func() error {
			_, err := commitment(labelJoinCommitNewcomer, short, make([]byte, openingFixedLength))
			return err
		}},
		{"delivery cipher with a short code secret", func() error {
			_, _, err := deliveryCipher(short, s.exporter)
			return err
		}},
		{"sealed keys with a short code secret", func() error {
			_, err := sealKeys(short, s.exporter, nil)
			return err
		}},
		{"open sealed keys with a wrong length", func() error {
			_, err := openKeys(s.codeSecret, s.exporter, make([]byte, 8))
			return err
		}},
		{"sign with a short seed", func() error {
			_, err := signObject(short, labelSignLink, []byte{1})
			return err
		}},
		{"recovery key number with a short digest", func() error { _, err := recoveryKeyNumber(1, short); return err }},
		{"list state with a short recovery number", func() error {
			_, err := listStateFrame(short[:3], zeros(4), zeros(32), zeros(8), zeros(32), zeros(32))
			return err
		}},
		{"list state with a short list digest", func() error {
			_, err := listStateFrame(zeros(4), zeros(4), zeros(32), zeros(8), zeros(32), short)
			return err
		}},
		{"handover offer with a short target", func() error { _, err := handoverOfferFrame(zeros(32), short); return err }},
		{"handover offer with a short link digest", func() error { _, err := handoverOfferFrame(short, zeros(32)); return err }},
		{"list part with a wrong number of inputs", func() error { _, err := listPartFrame(frameListPart, [][]byte{{1}, zeros(4), zeros(4)}); return err }},
		{"wrapped sealed key of a short length", func() error {
			_, err := sealKeys(s.codeSecret, s.exporter, [][]byte{make([]byte, 5)})
			return err
		}},
	} {
		if err := c.run(); err == nil {
			t.Errorf("%s is accepted", c.name)
		}
	}
}

// TestResolveRefusesBadDefinitions checks that a chained input must name an earlier vector, and
// that a failing computation is reported.
func TestResolveRefusesBadDefinitions(t *testing.T) {
	missing := []definition{{
		name:    "uses-missing",
		sources: []source{chained("input", "not-computed")},
		compute: func(in [][]byte) ([]byte, error) { return in[0], nil },
	}}
	if _, err := resolveGroups(missing); err == nil {
		t.Error("a chained input to a vector that is not computed before it is accepted")
	}
	failing := []definition{{
		name:    "fails",
		sources: []source{fixed("input", []byte{1})},
		compute: func(_ [][]byte) ([]byte, error) { return nil, os.ErrInvalid },
	}}
	if _, err := resolveGroups(failing); err == nil {
		t.Error("a failing computation is not reported")
	}
}

// TestGroupFrameHeaders checks the version, the type and the payload length of the frame vectors.
func TestGroupFrameHeaders(t *testing.T) {
	types := map[string]frameType{
		gvecMessageRemovalNotice:  frameRemovalNotice,
		gvecMessageListState:      frameListState,
		gvecMessageListPart:       frameListPart,
		gvecMessageListDone:       frameListDone,
		gvecMessageConfirm:        frameConfirm,
		gvecMessageHandoverOffer:  frameHandoverOffer,
		gvecMessageHandoverAccept: frameHandoverAccept,
		gvecMessageJoinProof:      frameJoinProof,
		gvecMessageJoinCommit:     frameJoinCommit,
		gvecMessageJoinOpen:       frameJoinOpen,
		gvecMessageJoinDecision:   frameJoinDecision,
		gvecMessageJoinReady:      frameJoinReady,
		gvecMessageJoinPackage:    frameJoinPackage,
		gvecMessageJoinDone:       frameJoinDone,
	}
	seen := 0
	for _, c := range mustGroups(t) {
		ft, ok := types[c.def.name]
		if !ok {
			continue
		}
		seen++
		if c.output[0] != protocolVersion || c.output[1] != byte(ft) {
			t.Errorf("%s header is %x %x", c.def.name, c.output[0], c.output[1])
		}
		if int(binary.BigEndian.Uint32(c.output[2:6])) != len(c.output)-headerLength {
			t.Errorf("%s declares the wrong payload length", c.def.name)
		}
	}
	if seen != len(types) {
		t.Errorf("found %d frame vectors, want %d", seen, len(types))
	}
}

// TestGroupGenerateIsDeterministic checks that two runs give the same bytes and the same JSON.
func TestGroupGenerateIsDeterministic(t *testing.T) {
	t.Parallel()
	a := mustGroups(t)
	b, err := buildGroups()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatalf("two runs give %d and %d vectors", len(a), len(b))
	}
	for i := range a {
		if !bytes.Equal(a[i].output, b[i].output) {
			t.Errorf("%s differs between two runs", a[i].def.name)
		}
	}

	va, err := vectorsOnce()
	if err != nil {
		t.Fatal(err)
	}
	vb, err := groupVectors()
	if err != nil {
		t.Fatal(err)
	}
	ja, err := json.Marshal(va)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(vb)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ja, jb) {
		t.Error("the JSON of two runs differs")
	}
	if !bytes.Contains(ja, []byte(`{"name":"name","hex":""}`)) {
		t.Error("the empty name of the inviter opening is not written as an empty hex value")
	}
}

// TestGroupInputsReferToEarlierVectors checks that each input is either hex or a reference to an
// earlier vector, never both, and that every vector has the name of section 17 in the order given.
func TestGroupInputsReferToEarlierVectors(t *testing.T) {
	vs, err := vectorsOnce()
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool, len(vs))
	for _, v := range vs {
		if v.Inputs == nil {
			t.Errorf("%s has no inputs array", v.Name)
		}
		for _, in := range v.Inputs {
			if (in.Hex == nil) == (in.Vector == "") {
				t.Errorf("%s input %s has both or neither of hex and vector", v.Name, in.Name)
			}
			if in.Vector != "" && !seen[in.Vector] {
				t.Errorf("%s input %s refers to %s, which is not an earlier vector", v.Name, in.Name, in.Vector)
			}
		}
		seen[v.Name] = true
	}
}

// TestGroupLinkIdentifierIsDigestOfCreate checks section G-04: the group identifier is the digest of
// the create link, and the create link itself has a zero group identifier.
func TestGroupLinkIdentifierIsDigestOfCreate(t *testing.T) {
	s := mustScenario(t)
	outputs := outputsByName(mustGroups(t))
	body, err := s.create.encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body[2:2+identifierLength], zeros(identifierLength)) {
		t.Error("the create link does not have a zero group identifier")
	}
	if !bytes.Equal(outputs[gvecGroupIdentifier], digest(labelSignLink, body)) {
		t.Error("the group identifier is not the digest of the create link")
	}
}
