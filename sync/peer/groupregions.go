package peer

// Inputs: the Group and its store, the new relay regions of the caller in the order of the group,
// the group signing seed of the store (OnlyOpen), and the base in force of the member list.
// Outputs: nil when the regions are already those of the base in force; otherwise nil once the new
// signed base is in force and stored; the errors of the calls, with codes of error.go. Calls:
// checkRelayRegions (group.go), readItem and nameOf (store.go, identity.go), publicHalf
// (identity.go), baseBody.encode and signObject (object.go), parseObject (decode.go) and
// mergeLocked and commit (grouplist.go), which are the one merge and store path that Apply uses. Nothing
// here writes to a log. The seed is overwritten after use.

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"fmt"
	"slices"
)

// SetRelayRegions stores new relay regions of the group in a new signed base (N-29). The base
// is signed with the group signing key, has the version after the base in force, and keeps every
// other field. Only the administering device holds that key, so other devices refuse the base.
// The regions are checked as CreateGroup checks them. Equal regions give nil and write nothing.
// A locked store gives CodeLocked, and a failed store write leaves the list in memory unchanged.
func (g *Group) SetRelayRegions(ctx context.Context, regions []uint16) error {
	if err := g.usable(); err != nil {
		return err
	}
	clean, err := checkRelayRegions(regions)
	if err != nil {
		return err
	}

	g.list.mu.Lock()
	defer g.list.mu.Unlock()
	cur := g.list.state
	if cur.base == nil {
		return mismatchError(baseName, errBaseNotInForce)
	}
	if slices.Equal(cur.base.base.relayRegions, clean) {
		return nil
	}

	signingName := nameOf(KeyGroupSigning, false, 0)
	seed, err := readItem(ctx, g.store, signingName, seedLength)
	if err != nil {
		return err
	}
	defer clear(seed)
	public, err := publicHalf(KeyGroupSigning, seed)
	if err != nil {
		return mismatchError(signingName, err)
	}
	if !bytes.Equal(public, cur.link.groupSigning) {
		return mismatchError(signingName, errGroupSigningKey)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("group signing key: %w", err)}
	}

	body := *cur.base.base
	body.head.version++
	body.relayRegions = clean
	encoded, err := body.encode()
	if err != nil {
		return err
	}
	signed, err := signObject(key, labelSignBase, encoded)
	if err != nil {
		return err
	}
	base, err := parseObject(ObjectBase, signed)
	if err != nil {
		return err
	}
	next, refusals, err := g.mergeLocked([]*signedObject{base})
	if err != nil {
		return err
	}
	if next.base == nil || next.base.digest != base.digest {
		return refusedBase(refusals, base)
	}
	return g.commit(ctx, cur, next)
}
