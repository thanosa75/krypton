package peer

// Inputs: the valid links and the invalid link cases of doc/vectors/groups.json (read by the
// helpers of decode_test.go and memberlist_test.go), PEER_GROUPS_SPEC.md, and the links that
// these tests build with fixed seeds. Outputs: pass or fail of each test. Calls: parseObject,
// parseLink, seal and check of memberlist_test.go, listCasesOnce, vectorOf, fixturePrivateKey,
// wantRefusal and readSpec, and chain.follow, chain.group and chooseChain of chain.go. Nothing
// here uses the network or a real account, no test sleeps, and no test runs in parallel,
// because the signed objects keep their verification results. The obligations C-1 to C-11 of
// chain.go are named in the comment of each test.

import (
	"crypto/mldsa"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// anchorOf returns the first link of a chain for a signed link object.
func anchorOf(o *signedObject) chainLink {
	return chainLink{digest: o.digest, link: *o.link, object: o}
}

// vectorLink returns the signed link object of a vector of groups.json.
func vectorLink(t *testing.T, name string) *signedObject {
	t.Helper()
	o, err := parseObject(ObjectLink, vectorOf(t, groupsDocument, name).output(t))
	check(t, err)
	return o
}

// createAnchor returns the create link of the vectors as the first link of a chain.
func createAnchor(t *testing.T) chainLink {
	t.Helper()
	return anchorOf(vectorLink(t, "link-create"))
}

// vectorGroupKey returns the group signing key of the vectors, the key of the create link.
func vectorGroupKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	return fixturePrivateKey(t, vectorOf(t, groupsDocument, "link-create").input(t, "seed"))
}

// signingKeyOf returns the ML-DSA-65 key of a fixed seed of these tests.
func signingKeyOf(t *testing.T, seed byte) *mldsa.PrivateKey {
	t.Helper()
	return fixturePrivateKey(t, pattern(seed, seedLength))
}

// receivingKeyOf returns a receiving public key of the length of a link, from a fixed seed byte.
func receivingKeyOf(seed byte) []byte {
	return pattern(seed, receivingPublicKeyLength)
}

// digestOf returns a digest that is made of one byte.
func digestOf(b byte) [identifierLength]byte {
	var d [identifierLength]byte
	for i := range d {
		d[i] = b
	}
	return d
}

// deviceIDOf returns a device identifier that is distinct for each byte.
func deviceIDOf(b byte) DeviceID {
	var id DeviceID
	id[0] = b
	return id
}

// linkFields are the fields of a link body that these tests set.
type linkFields struct {
	kind                                             uint8
	group, prev                                      [identifierLength]byte
	serial, number, lastKey                          uint32
	admin                                            DeviceID
	groupSigning, recoverySigning, recoveryReceiving []byte
}

// body returns the body of the link with the fields, in the layout of section 3.1.
func (f linkFields) body() []byte {
	body := []byte{objectFormat, f.kind}
	body = append(body, f.group[:]...)
	body = append(body, f.prev[:]...)
	body = binary.BigEndian.AppendUint32(body, f.serial)
	body = binary.BigEndian.AppendUint32(body, f.number)
	body = binary.BigEndian.AppendUint32(body, f.lastKey)
	body = append(body, f.admin[:]...)
	body = append(body, f.groupSigning...)
	body = append(body, f.recoverySigning...)
	body = append(body, f.recoveryReceiving...)
	return body
}

// unsignedLink returns the chain link of a body that has no signed object, as an anchor whose
// content is known. Its digest is that of the body.
func unsignedLink(t *testing.T, body []byte) chainLink {
	t.Helper()
	l, err := parseLink(body)
	check(t, err)
	return chainLink{digest: objectDigest(kindLabel(ObjectLink), body), link: *l}
}

// unsignedObject returns a link object with a zero signature. The checks that come before the
// signature see its fields, and no signature check can pass with it.
func unsignedObject(t *testing.T, body []byte) *signedObject {
	t.Helper()
	o, err := parseObject(ObjectLink, slices.Concat(body, make([]byte, signatureLength)))
	check(t, err)
	return o
}

// signedLink returns the link object of a body signed with the key.
func signedLink(t *testing.T, key *mldsa.PrivateKey, body []byte) *signedObject {
	t.Helper()
	o, err := seal(ObjectLink, key, body)
	check(t, err)
	return o
}

// fakeLink returns a chain link with the digest byte d and the kind, serial and recovery number
// given. chooseChain reads only these fields, so no keys are needed.
func fakeLink(d byte, kind uint8, serial, number uint32) chainLink {
	var digest [identifierLength]byte
	digest[0] = d
	return chainLink{digest: digest, link: groupLink{kind: kind, serial: serial, recoveryNumber: number}}
}

// chooseBothOrders returns the winner of two chains and checks that the order of the arguments
// does not change it: the same chain wins and the same report is made (C-10).
func chooseBothOrders(t *testing.T, a, b chain) (chain, bool) {
	t.Helper()
	winA, repA := chooseChain(a, b)
	winB, repB := chooseChain(b, a)
	if !isPrefix(winA, winB) || !isPrefix(winB, winA) || repA != repB {
		t.Fatalf("chooseChain depends on the order: winner ends %#x and %#x, reported %v and %v",
			winA.last().digest[0], winB.last().digest[0], repA, repB)
	}
	return winA, repA
}

// TestValidLinkVectors checks that the create link of the vectors is a chain of one link, whose
// group is its digest (C-4), and that the handover and the recovery of the vectors follow it
// (C-6, C-7, C-9).
func TestValidLinkVectors(t *testing.T) {
	anchor := createAnchor(t)
	if got := (chain{anchor}).group(); got != anchor.digest {
		t.Fatalf("group of the create link is %x, want its digest %x", got, anchor.digest)
	}
	if err := anchor.object.verify(anchor.link.groupSigning); err != nil {
		t.Fatalf("the create link is not signed by its own group signing key (G-04): %v", err)
	}
	for _, name := range []string{"link-handover", "link-recovery"} {
		t.Run(name, func(t *testing.T) {
			o := vectorLink(t, name)
			next, err := chain{anchor}.follow(o)
			check(t, err)
			if len(next) != 2 || next.last().digest != o.digest || next.last().object != o {
				t.Fatalf("chain of %s has %d links, last digest %x", name, len(next), next.last().digest)
			}
		})
	}
}

// TestCreateLinkFollowsNothing checks that a create link is refused after a link (C-3).
func TestCreateLinkFollowsNothing(t *testing.T) {
	_, err := chain{createAnchor(t)}.follow(vectorLink(t, "link-create"))
	wantRefusal(t, err, BrokenChain)
}

// TestFollowRefusesWhatIsNotAChainLink checks the refusals of C-1 (the object is not a link),
// C-4 (another group) and C-6 (the previous digest, the serial or the recovery number).
func TestFollowRefusesWhatIsNotAChainLink(t *testing.T) {
	anchor := createAnchor(t)
	f := linkFields{
		kind:              linkKindHandover,
		group:             anchor.digest,
		prev:              anchor.digest,
		serial:            2,
		admin:             deviceIDOf(0xb1),
		groupSigning:      signingKeyOf(t, 0x61).PublicKey().Bytes(),
		recoverySigning:   anchor.link.recoverySigning,
		recoveryReceiving: anchor.link.recoveryReceiving,
	}
	other := f
	other.group = digestOf(0x77)
	badPrev := f
	badPrev.prev = digestOf(0x78)
	badSerial := f
	badSerial.serial = 3
	badNumber := f
	badNumber.number = 1

	tests := []struct {
		name string
		o    *signedObject
		want Code
	}{
		{"not a link", &signedObject{kind: ObjectBase}, CodeInvalidArgument},
		{"another group", unsignedObject(t, other.body()), WrongGroup},
		{"previous digest is not the last link", unsignedObject(t, badPrev.body()), BrokenChain},
		{"serial is not the next", unsignedObject(t, badSerial.body()), BrokenChain},
		{"handover raises the recovery number", unsignedObject(t, badNumber.body()), BrokenChain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := chain{anchor}.follow(tt.o)
			wantRefusal(t, err, tt.want)
		})
	}
	// A chain is never empty (the contract of chain.go), so an empty one is a caller's error.
	_, err := chain{}.follow(vectorLink(t, "link-handover"))
	wantRefusal(t, err, CodeInvalidArgument)
}

// TestRefusedLinkVectors checks each refused link case of groups.json with the rule that names
// it (C-6, C-7, C-8, C-9). The inputs are followed in their order, and the input named link is
// the refused one.
func TestRefusedLinkVectors(t *testing.T) {
	cases, err := listCasesOnce()
	check(t, err)
	names := []string{
		"recovery-signed-with-the-group-key",
		"handover-with-raised-recovery-number",
		"handover-keeps-the-signing-key",
		"handover-keeps-the-admin",
		"recovery-by-another-device-keeps-the-signing-key",
		"handover-changes-recovery-keys",
		"recovery-reuses-a-recovery-key",
		"recovery-with-a-replaced-kit",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			c, ok := cases[name]
			if !ok {
				t.Fatalf("case %s is not in groups.json", name)
			}
			var ch chain
			for _, in := range c.Inputs {
				o, err := parseObject(ObjectLink, in.data(t))
				check(t, err)
				switch in.Name {
				case "link_create":
					ch = chain{anchorOf(o)}
				case "link":
					_, err := ch.follow(o)
					wantRefusal(t, err, Code(c.Rule))
				default:
					ch, err = ch.follow(o)
					check(t, err)
				}
			}
		})
	}
}

// TestRecoveryWithTheHigherDigest checks that two valid recoveries with the same number are
// compared by the digest of their last recovery link (C-10, rule b). The lower digest wins in
// both argument orders, and the other chain is reported.
func TestRecoveryWithTheHigherDigest(t *testing.T) {
	cases, err := listCasesOnce()
	check(t, err)
	var recovery, other *signedObject
	for _, in := range cases["recovery-with-the-higher-digest"].Inputs {
		switch in.Name {
		case "link_recovery":
			recovery, err = parseObject(ObjectLink, in.data(t))
		case "other_link":
			other, err = parseObject(ObjectLink, in.data(t))
		}
		check(t, err)
	}
	if recovery == nil || other == nil {
		t.Fatal("the case has no link_recovery or no other_link")
	}
	base := chain{createAnchor(t)}
	won, err := base.follow(recovery)
	check(t, err)
	lost, err := base.follow(other)
	check(t, err)
	winner, reported := chooseBothOrders(t, won, lost)
	if winner.last().digest != won.last().digest {
		t.Errorf("winner is %x, want the link_recovery %x", winner.last().digest, won.last().digest)
	}
	if !reported {
		t.Error("the other recovery is not reported")
	}
}

// TestChooseChainRules checks order rule 1 (C-10) on constructed chains, in both argument
// orders: the higher recovery number wins (a); at one number the lower digest of the last
// recovery link wins (b); with the same last recovery link, or with none, the lower digest at
// the first differing handover wins (c); a prefix is not reported; and a take-over that names
// the create link or the last recovery link wins over the handovers after it. It also checks
// isPrefix itself (C-11): a chain is a prefix of itself and of a longer chain with the same
// links, not of a shorter one, and not of one with another link.
func TestChooseChainRules(t *testing.T) {
	const (
		create   = linkKindCreate
		recovery = linkKindRecovery
		handover = linkKindHandover
	)
	anchor := fakeLink(0x01, create, 1, 0)
	short := chain{anchor, fakeLink(0x40, recovery, 2, 1)}
	long := chain{anchor, fakeLink(0x40, recovery, 2, 1), fakeLink(0x50, handover, 3, 1)}
	differs := chain{anchor, fakeLink(0x41, recovery, 2, 1), fakeLink(0x50, handover, 3, 1)}
	prefixes := []struct {
		name string
		a, b chain
		want bool
	}{
		{"a chain and itself", short, short, true},
		{"a shorter chain and a longer one", short, long, true},
		{"a longer chain and a shorter one", long, short, false},
		{"a chain with a differing link", short, differs, false},
	}
	for _, p := range prefixes {
		if got := isPrefix(p.a, p.b); got != p.want {
			t.Errorf("isPrefix of %s = %v, want %v", p.name, got, p.want)
		}
	}
	tests := []struct {
		name       string
		a, b       chain
		wantDigest byte
		reported   bool
	}{
		{
			name:       "(a) a higher recovery number wins over a higher digest",
			a:          chain{anchor, fakeLink(0x20, recovery, 2, 1)},
			b:          chain{anchor, fakeLink(0x10, recovery, 2, 1), fakeLink(0x30, recovery, 3, 2)},
			wantDigest: 0x30,
			reported:   true,
		},
		{
			name:       "(b) at one number the lower digest of the last recovery wins, not the last link",
			a:          chain{anchor, fakeLink(0x40, recovery, 2, 1), fakeLink(0x01, handover, 3, 1)},
			b:          chain{anchor, fakeLink(0x30, recovery, 2, 1)},
			wantDigest: 0x30,
			reported:   true,
		},
		{
			name: "(c) with the same last recovery, the lower digest at the first differing handover wins",
			a: chain{anchor, fakeLink(0x40, recovery, 2, 1), fakeLink(0x50, handover, 3, 1),
				fakeLink(0x60, handover, 4, 1)},
			b:          chain{anchor, fakeLink(0x40, recovery, 2, 1), fakeLink(0x20, handover, 3, 1)},
			wantDigest: 0x20,
			reported:   true,
		},
		{
			name:       "(c) with no recovery link, the lower digest at the first differing handover wins",
			a:          chain{anchor, fakeLink(0x20, handover, 2, 0)},
			b:          chain{anchor, fakeLink(0x30, handover, 2, 0), fakeLink(0x70, handover, 3, 0)},
			wantDigest: 0x20,
			reported:   true,
		},
		{
			name:       "a prefix is not reported, and the longer chain wins",
			a:          chain{anchor, fakeLink(0x40, recovery, 2, 1)},
			b:          chain{anchor, fakeLink(0x40, recovery, 2, 1), fakeLink(0x01, handover, 3, 1)},
			wantDigest: 0x01,
			reported:   false,
		},
		{
			name:       "a take-over that names the create link skips the handovers after it",
			a:          chain{anchor, fakeLink(0x02, handover, 2, 0), fakeLink(0x03, handover, 3, 0)},
			b:          chain{anchor, fakeLink(0x90, recovery, 2, 1)},
			wantDigest: 0x90,
			reported:   true,
		},
		{
			name:       "a take-over that names the last recovery skips the handover after it",
			a:          chain{anchor, fakeLink(0x40, recovery, 2, 1), fakeLink(0x01, handover, 3, 1)},
			b:          chain{anchor, fakeLink(0x40, recovery, 2, 1), fakeLink(0x90, recovery, 3, 2)},
			wantDigest: 0x90,
			reported:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			winner, reported := chooseBothOrders(t, tt.a, tt.b)
			if got := winner.last().digest[0]; got != tt.wantDigest {
				t.Errorf("winner ends with %#x, want %#x", got, tt.wantDigest)
			}
			if reported != tt.reported {
				t.Errorf("reported = %v, want %v", reported, tt.reported)
			}
		})
	}
}

// TestMaxLinksAgreesWithSpecification checks that the limits of chain.go and memberlist.go are the
// numbers of rule G-04 of PEER_GROUPS_SPEC.md (C-2, C-5).
func TestMaxLinksAgreesWithSpecification(t *testing.T) {
	spec := readSpec(t, "PEER_GROUPS_SPEC.md")
	if want := fmt.Sprintf("A chain has at most %d links", maxLinks); !strings.Contains(spec, want) {
		t.Errorf("the specification does not say %q", want)
	}
	if want := fmt.Sprintf("A chain holds at most %d recoveries", maxRecoveries); !strings.Contains(spec, want) {
		t.Errorf("the specification does not say %q", want)
	}
}

// chainWithLinkAt returns a chain of the create link and one constructed handover of the serial
// and recovery number given. The handover is signed by no one, so it only takes part in checks
// that come before the signature. Its group signing key is the one of the vectors, so a handover
// signed with that key follows it.
func chainWithLinkAt(t *testing.T, serial, number uint32) chain {
	t.Helper()
	anchor := createAnchor(t)
	body := linkFields{
		kind:              linkKindHandover,
		group:             anchor.digest,
		prev:              digestOf(0x66),
		serial:            serial,
		number:            number,
		admin:             deviceIDOf(0xa1),
		groupSigning:      anchor.link.groupSigning,
		recoverySigning:   anchor.link.recoverySigning,
		recoveryReceiving: anchor.link.recoveryReceiving,
	}.body()
	return chain{anchor, unsignedLink(t, body)}
}

// TestLinkLimit checks that a chain holds 64 links and that the 65th is refused (C-2). The 64th
// link is a handover signed with the group signing key of the vectors. The chain before it holds
// a constructed link of serial 63, so no 64 links are signed.
func TestLinkLimit(t *testing.T) {
	ch := chainWithLinkAt(t, 63, 0)
	handover := linkFields{
		kind:              linkKindHandover,
		group:             ch.group(),
		prev:              ch.last().digest,
		serial:            64,
		admin:             deviceIDOf(0xb2),
		groupSigning:      signingKeyOf(t, 0x62).PublicKey().Bytes(),
		recoverySigning:   ch.last().link.recoverySigning,
		recoveryReceiving: ch.last().link.recoveryReceiving,
	}
	full, err := ch.follow(signedLink(t, vectorGroupKey(t), handover.body()))
	check(t, err)
	if got := full.last().link.serial; got != maxLinks {
		t.Fatalf("the chain holds the link of serial %d, want %d", got, maxLinks)
	}

	next := handover
	next.serial = 65
	next.prev = full.last().digest
	_, err = full.follow(unsignedObject(t, next.body()))
	wantRefusal(t, err, LimitExceeded)
}

// TestRecoveryLimit checks that a chain holds 63 recoveries and that the 64th is refused (C-5).
// The last link before the 63rd recovery is a constructed recovery of number 62, whose recovery
// key signs the 63rd.
func TestRecoveryLimit(t *testing.T) {
	anchor := createAnchor(t)
	recoveryKey := signingKeyOf(t, 0x51)
	before := linkFields{
		kind:              linkKindRecovery,
		group:             anchor.digest,
		prev:              anchor.digest,
		serial:            10,
		number:            62,
		admin:             deviceIDOf(0xa1),
		groupSigning:      anchor.link.groupSigning,
		recoverySigning:   recoveryKey.PublicKey().Bytes(),
		recoveryReceiving: receivingKeyOf(0x52),
	}
	ch := chain{anchor, unsignedLink(t, before.body())}

	next := before
	next.serial = 11
	next.prev = ch.last().digest
	next.number = 63
	next.recoverySigning = signingKeyOf(t, 0x53).PublicKey().Bytes()
	next.recoveryReceiving = receivingKeyOf(0x54)
	full, err := ch.follow(signedLink(t, recoveryKey, next.body()))
	check(t, err)
	if got := full.last().link.recoveryNumber; got != maxRecoveries {
		t.Fatalf("the chain holds recovery %d, want %d", got, maxRecoveries)
	}

	// The decoder refuses recovery number 64 when it parses the body (decode.go), so the body is
	// parsed with 63 and its parsed number is raised, to reach the check of follow.
	over := next
	over.serial = 12
	over.prev = full.last().digest
	overObj := unsignedObject(t, over.body())
	overObj.link.recoveryNumber = maxRecoveries + 1
	_, err = full.follow(overObj)
	wantRefusal(t, err, LimitExceeded)

	over.number = maxRecoveries + 1
	_, err = parseObject(ObjectLink, slices.Concat(over.body(), make([]byte, signatureLength)))
	wantRefusal(t, err, LimitExceeded)
}

// TestKeyNumberCeiling checks the ceiling of the last key number (C-8). A handover with recovery
// number 0 may name the key number 2^31 and not 2^31 + 1. A recovery to number 2 may name the key
// number ceiling(1) = 2^31 + 2^25, and not one more.
func TestKeyNumberCeiling(t *testing.T) {
	anchor := createAnchor(t)
	handover := linkFields{
		kind:              linkKindHandover,
		group:             anchor.digest,
		prev:              anchor.digest,
		serial:            2,
		admin:             deviceIDOf(0xb3),
		groupSigning:      signingKeyOf(t, 0x63).PublicKey().Bytes(),
		recoverySigning:   anchor.link.recoverySigning,
		recoveryReceiving: anchor.link.recoveryReceiving,
	}
	groupKey := vectorGroupKey(t)
	atCeiling := handover
	atCeiling.lastKey = 1 << 31
	_, err := chain{anchor}.follow(signedLink(t, groupKey, atCeiling.body()))
	check(t, err)
	above := handover
	above.lastKey = 1<<31 + 1
	_, err = chain{anchor}.follow(signedLink(t, groupKey, above.body()))
	wantRefusal(t, err, LimitExceeded)

	recoveryKey := signingKeyOf(t, 0x71)
	before := linkFields{
		kind:              linkKindRecovery,
		group:             anchor.digest,
		prev:              anchor.digest,
		serial:            2,
		number:            1,
		admin:             deviceIDOf(0xa1),
		groupSigning:      anchor.link.groupSigning,
		recoverySigning:   recoveryKey.PublicKey().Bytes(),
		recoveryReceiving: receivingKeyOf(0x72),
	}
	ch := chain{anchor, unsignedLink(t, before.body())}
	recovery := before
	recovery.serial = 3
	recovery.prev = ch.last().digest
	recovery.number = 2
	recovery.recoverySigning = signingKeyOf(t, 0x73).PublicKey().Bytes()
	recovery.recoveryReceiving = receivingKeyOf(0x74)
	recovery.lastKey = 1<<31 + 1<<25
	_, err = ch.follow(signedLink(t, recoveryKey, recovery.body()))
	check(t, err)
	recovery.lastKey++
	_, err = ch.follow(signedLink(t, recoveryKey, recovery.body()))
	wantRefusal(t, err, LimitExceeded)
}

// TestRecoveryKeyTriesKeepTheirResults checks that one object, checked with several recovery keys
// and again, gives the right answer each time (C-7). A recovery signed by the key of an earlier
// link is ReplacedRecoveryKey on every check, and the same kind of recovery signed by the key of
// the last link is accepted.
func TestRecoveryKeyTriesKeepTheirResults(t *testing.T) {
	groupID := digestOf(0x90)
	earlierKey := signingKeyOf(t, 0x81)
	lastKey := signingKeyOf(t, 0x82)
	first := unsignedLink(t, linkFields{
		kind:              linkKindRecovery,
		group:             groupID,
		serial:            1,
		number:            1,
		admin:             deviceIDOf(0xa1),
		groupSigning:      signingKeyOf(t, 0x83).PublicKey().Bytes(),
		recoverySigning:   earlierKey.PublicKey().Bytes(),
		recoveryReceiving: receivingKeyOf(0x84),
	}.body())
	mid := unsignedLink(t, linkFields{
		kind:              linkKindRecovery,
		group:             groupID,
		prev:              first.digest,
		serial:            2,
		number:            2,
		admin:             deviceIDOf(0xa1),
		groupSigning:      signingKeyOf(t, 0x83).PublicKey().Bytes(),
		recoverySigning:   lastKey.PublicKey().Bytes(),
		recoveryReceiving: receivingKeyOf(0x85),
	}.body())
	ch := chain{first, mid}
	next := linkFields{
		kind:              linkKindRecovery,
		group:             groupID,
		prev:              mid.digest,
		serial:            3,
		number:            3,
		admin:             deviceIDOf(0xa1),
		groupSigning:      signingKeyOf(t, 0x83).PublicKey().Bytes(),
		recoverySigning:   signingKeyOf(t, 0x86).PublicKey().Bytes(),
		recoveryReceiving: receivingKeyOf(0x87),
	}
	o := signedLink(t, earlierKey, next.body())
	for range 2 {
		_, err := ch.follow(o)
		wantRefusal(t, err, ReplacedRecoveryKey)
	}
	o = signedLink(t, lastKey, next.body())
	if _, err := ch.follow(o); err != nil {
		t.Fatalf("a recovery signed by the key of the last link: %v", err)
	}
}

// TestFollowLeavesTheChainAlone checks that follow does not change the chain it is called on,
// and that two results made from it keep their own links (C-6).
func TestFollowLeavesTheChainAlone(t *testing.T) {
	ch := chain{createAnchor(t)}
	before := ch.last().digest
	handoverObj := vectorLink(t, "link-handover")
	recoveryObj := vectorLink(t, "link-recovery")
	handover, err := ch.follow(handoverObj)
	check(t, err)
	recovery, err := ch.follow(recoveryObj)
	check(t, err)
	if len(ch) != 1 || ch.last().digest != before {
		t.Fatalf("follow changed the chain: %d links", len(ch))
	}
	if handover.last().digest != handoverObj.digest {
		t.Error("the handover result lost its link")
	}
	if recovery.last().digest != recoveryObj.digest {
		t.Error("the recovery result lost its link")
	}
	if &handover[0] == &recovery[0] {
		t.Error("the two results share their array")
	}
}
