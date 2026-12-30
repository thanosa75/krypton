package peer

// Inputs: a chain of links of one group, held as chainLink values from the anchor to the
// last link, and the signed object of a link that arrives after the last link (signedObject,
// from parseObject, with its parsed groupLink). Outputs: for follow, a new chain with the
// link appended, which never shares its array with the chain it was made from, or an error
// with the refusal code of section 14; for chooseChain, the chain that wins between two
// chains of one group, and whether the other one is reported as rejected. Calls: groupLink
// and parseLink of decode.go, signedObject.verify, keyNumberCeiling and maxRecoveries
// (memberlist.go and object.go), invalid of object.go, and bytes and fmt. Nothing here does
// I/O, writes a log or panics: a chain is non-empty
// by the contract of its callers, and follow refuses an empty one. signedObject.verify keeps
// its results in the object, so these functions are not safe for concurrent use on one object.
//
// Obligations, each pinned by a test in chain_test.go (named in the test text):
//   C-1  A link is a parsed link object; anything else is CodeInvalidArgument.
//   C-2  A chain holds at most maxLinks links: a link after the link of serial maxLinks is LimitExceeded.
//   C-3  A create link follows no link: BrokenChain.
//   C-4  A link names the group of the chain: WrongGroup.
//   C-5  A chain holds at most maxRecoveries recoveries: a recovery above it is LimitExceeded.
//   C-6  A link names the digest of the last link, the serial after it, and the recovery number:
//        the last plus one for a recovery, the same for a handover. Otherwise BrokenChain.
//   C-7  A handover is signed by the group signing key of the last link. A recovery is signed by
//        the recovery signing key of the last link; when it is signed by the recovery key of an
//        earlier link of the chain, the result is ReplacedRecoveryKey (G-11); any other signature
//        is BadSignature.
//   C-8  The last key number of a handover is at most ceiling(r), and of a recovery at most
//        ceiling(r-1), where r is the recovery number of the link. Otherwise LimitExceeded (G-04).
//   C-9  A handover keeps both recovery public keys (RecoveryKeyChanged), and changes both the admin
//        and the group signing key (BrokenChain). A recovery changes both recovery public keys
//        (RecoveryKeyReused), and one that names another admin does not keep the group signing key
//        (BrokenChain).
//   C-10 Between two valid chains of one group (G-10): the higher recovery number wins; at one number,
//        the lower digest of the last recovery link wins; with the same last recovery link, the longer
//        chain wins when it contains the other, and otherwise the lower digest at the first differing
//        link wins. The other chain is reported, except when it is a prefix of the winner. The result
//        does not depend on the order of the two chains.
//   C-11 A chain a is a prefix of a chain b, and b contains a, when every link of a is the link of b
//        at the same place, compared by digest (isPrefix).

import (
	"bytes"
	"fmt"
)

// maxLinks is the number of links that a chain may hold, counted from the create link (G-04).
const maxLinks = 64

// chainLink is a link of a chain with its digest. object is nil for an anchor whose content
// is known but whose signed object is not (C-1 does not apply to it).
type chainLink struct {
	digest [identifierLength]byte
	link   groupLink
	object *signedObject
}

// chain is a non-empty list of links of one group, from the anchor to the last link.
type chain []chainLink

// last returns the last link of the chain. The chain must not be empty.
func (c chain) last() chainLink {
	return c[len(c)-1]
}

// group returns the group identifier of the chain: the digest of the create link (G-04).
// A create link keeps its group field zero, so its digest is the identifier.
func (c chain) group() [identifierLength]byte {
	if c[0].link.kind == linkKindCreate {
		return c[0].digest
	}
	return c[0].link.group
}

// lastRecovery returns the index of the last recovery link of the chain, or 0 when there is none.
// The anchor at index 0 is never counted.
func (c chain) lastRecovery() int {
	for i := len(c) - 1; i > 0; i-- {
		if c[i].link.kind == linkKindRecovery {
			return i
		}
	}
	return 0
}

// follow checks that the link o follows the last link of c (C-1 to C-9) and returns the chain
// with o appended. It does not change c. The checks run in the order of the obligations.
func (c chain) follow(o *signedObject) (chain, error) {
	if len(c) == 0 {
		return nil, invalid("a chain is not empty")
	}
	if o == nil || o.kind != ObjectLink || o.link == nil {
		return nil, invalid("the object is not a parsed link")
	}
	last := c.last()
	if last.link.serial >= maxLinks {
		return nil, refuse(LimitExceeded, "a chain has at most %d links", maxLinks)
	}
	l := o.link
	if l.kind == linkKindCreate {
		return nil, refuse(BrokenChain, "a create link follows no link")
	}
	if l.group != c.group() {
		return nil, refuse(WrongGroup, "link of another group")
	}
	recovery := last.link.recoveryNumber
	if l.kind == linkKindRecovery {
		recovery++
	}
	if recovery > maxRecoveries {
		return nil, refuse(LimitExceeded, "a chain holds at most %d recoveries", maxRecoveries)
	}
	if l.prev != last.digest || l.serial != last.link.serial+1 || l.recoveryNumber != recovery {
		return nil, refuse(BrokenChain, "the link does not follow its previous link")
	}
	if err := c.checkSignature(o); err != nil {
		return nil, err
	}
	// The ceiling of a recovery is the one of the recovery number before it (G-04). recovery is at
	// least 1 here, because the number of a recovery is one more than the last one.
	ceilingOf := l.recoveryNumber
	if l.kind == linkKindRecovery {
		ceilingOf--
	}
	if uint64(l.lastKeyNumber) > keyNumberCeiling(ceilingOf) {
		return nil, refuse(LimitExceeded, "key number is over the ceiling of the recovery number")
	}
	if l.kind == linkKindHandover {
		if err := checkHandoverKeys(last.link, *l); err != nil {
			return nil, err
		}
	} else if err := checkRecoveryKeys(last.link, *l); err != nil {
		return nil, err
	}
	return c.extend(o), nil
}

// checkSignature checks the signature of the link o (C-7). A recovery signed by the recovery key
// of an earlier link of the chain is ReplacedRecoveryKey. verify keeps one result per key, so each
// key is tried once.
func (c chain) checkSignature(o *signedObject) error {
	last := c.last()
	if o.link.kind == linkKindHandover {
		return o.verify(last.link.groupSigning)
	}
	err := o.verify(last.link.recoverySigning)
	if err == nil {
		return nil
	}
	for _, earlier := range c[:len(c)-1] {
		if o.verify(earlier.link.recoverySigning) == nil {
			return refuse(ReplacedRecoveryKey, "the link is signed with the recovery key of an earlier link")
		}
	}
	return err
}

// checkHandoverKeys checks the keys of a handover against the last link (C-9).
func checkHandoverKeys(last, l groupLink) error {
	if !bytes.Equal(l.recoverySigning, last.recoverySigning) || !bytes.Equal(l.recoveryReceiving, last.recoveryReceiving) {
		return refuse(RecoveryKeyChanged, "a handover keeps the recovery keys")
	}
	if l.admin == last.admin || bytes.Equal(l.groupSigning, last.groupSigning) {
		return refuse(BrokenChain, "a handover changes the admin and the group signing key")
	}
	return nil
}

// checkRecoveryKeys checks the keys of a recovery against the last link (C-9).
func checkRecoveryKeys(last, l groupLink) error {
	if bytes.Equal(l.recoverySigning, last.recoverySigning) || bytes.Equal(l.recoveryReceiving, last.recoveryReceiving) {
		return refuse(RecoveryKeyReused, "a recovery changes both recovery keys")
	}
	if l.admin != last.admin && bytes.Equal(l.groupSigning, last.groupSigning) {
		return refuse(BrokenChain, "a recovery to another admin keeps the group signing key")
	}
	return nil
}

// extend returns a new chain with the link o appended. The array of c is not shared.
func (c chain) extend(o *signedObject) chain {
	next := make(chain, 0, len(c)+1)
	next = append(next, c...)
	return append(next, chainLink{digest: o.digest, link: *o.link, object: o})
}

// refuse returns the refusal of a link with the code and the text, which never holds a secret.
func refuse(code Code, format string, args ...any) error {
	return &Error{Code: code, Err: fmt.Errorf(format, args...)}
}

// isPrefix reports whether a is b or the beginning of b, compared by digest (C-11).
func isPrefix(a, b chain) bool {
	if len(a) > len(b) {
		return false
	}
	for i := range a {
		if a[i].digest != b[i].digest {
			return false
		}
	}
	return true
}

// chooseChain returns the winner of two valid chains of one group (C-10). reported is false
// when the loser is a prefix of the winner, and true when the loser is rejected.
func chooseChain(a, b chain) (winner chain, reported bool) {
	switch {
	case isPrefix(a, b):
		return b, false
	case isPrefix(b, a):
		return a, false
	}
	if ra, rb := a.last().link.recoveryNumber, b.last().link.recoveryNumber; ra != rb {
		return pickWinner(a, b, ra > rb)
	}
	i, j := a.lastRecovery(), b.lastRecovery()
	if c := bytes.Compare(a[i].digest[:], b[j].digest[:]); c != 0 {
		return pickWinner(a, b, c < 0)
	}
	// The last recovery links are the same, so the chains agree up to there. They are not prefixes
	// of each other, so they differ at some link after it.
	for k := range min(len(a), len(b)) {
		if c := bytes.Compare(a[k].digest[:], b[k].digest[:]); c != 0 {
			return pickWinner(a, b, c < 0)
		}
	}
	return b, false
}

// pickWinner returns a when aWins is true, otherwise b, and reports the other chain as rejected.
func pickWinner(a, b chain, aWins bool) (chain, bool) {
	if aWins {
		return a, true
	}
	return b, true
}
