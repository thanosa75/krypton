// groups_invalid.go builds the invalid examples of groups.json and the file itself.
// Each example is a set of inputs that the checks of groups_check.go must refuse
// with the named rule. The file holds at least one example for each of the 41
// refusal names. A check reads only its inputs, so that a second program can
// repeat the case from the file.
//
// Inputs: the scenario of groups.go and the valid vectors. Outputs: groups.json,
// indented by two spaces, with a final newline. Calls: groupVectors, newScenario
// and the checks of groups_check.go.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
)

// invalidExample is one refused case in groups.json.
type invalidExample struct {
	Name   string       `json:"name"`
	Rule   string       `json:"rule"`
	Inputs []groupInput `json:"inputs"`
}

// invalidCase is an example together with the check that must refuse it.
type invalidCase struct {
	name   string
	rule   refusal
	inputs []source
	check  func(in [][]byte) error
}

// groupsDocument is the top level of groups.json.
type groupsDocument struct {
	Spec    string           `json:"spec"`
	Version int              `json:"version"`
	Vectors []groupVector    `json:"vectors"`
	Invalid []invalidExample `json:"invalid"`
}

// signer signs the changed objects of the cases and keeps the first error.
type signer struct{ err error }

func (g *signer) sign(seed []byte, label string, encode func() ([]byte, error)) []byte {
	if g.err != nil {
		return nil
	}
	body, err := encode()
	if err != nil {
		g.err = err
		return nil
	}
	out, err := signObject(seed, label, body)
	g.err = err
	return out
}

func (g *signer) keep(b []byte, err error) []byte {
	if g.err == nil {
		g.err = err
	}
	return b
}

// bodyDigest is the digest of a signed object.
func bodyDigest(label string, signed []byte) []byte {
	return digest(label, signed[:len(signed)-signatureLength])
}

// chainBase checks in[0..n-2] as a chain and in[n-1] as a base under it.
func chainBase(links [][]byte, raw []byte) (chain, *signedBase, error) {
	c, err := checkChain(links)
	if err != nil {
		return nil, nil, err
	}
	b, err := checkBase(c, raw)
	return c, b, err
}

// checkLinks checks the inputs as one chain.
func checkLinks(in [][]byte) error {
	_, err := checkChain(in)
	return err
}

// checkLastBase checks the last input as a base under the chain of the others.
func checkLastBase(in [][]byte) error {
	_, _, err := chainBase(in[:len(in)-1], in[len(in)-1])
	return err
}

// checkAdditionSet takes the inputs create link, base and additions, and returns
// the refusal of the last addition.
func checkAdditionSet(in [][]byte) error {
	_, b, err := chainBase(in[:1], in[1])
	if err != nil {
		return err
	}
	var additions []*signedAddition
	for _, raw := range in[2:] {
		a, err := parseAddition(raw)
		if err != nil {
			return err
		}
		additions = append(additions, a)
	}
	_, results := evaluate(b, additions)
	if rule, ok := results[hex.EncodeToString(additions[len(additions)-1].digest)]; ok {
		return refuse(rule, "addition has no effect")
	}
	return nil
}

// checkKeyInputs takes the inputs links, base, recipient and message.
func checkKeyInputs(in [][]byte) error {
	n := len(in)
	c, b, err := chainBase(in[:n-3], in[n-3])
	if err != nil {
		return err
	}
	_, _, err = checkKeyMessage(c, b, b.Devices, in[n-2], in[n-1])
	return err
}

// checkRecord takes the inputs create link, base, vault, device and number (8).
func checkRecord(in [][]byte) error {
	_, b, err := chainBase(in[:1], in[1])
	if err != nil {
		return err
	}
	if err := need("record number", in[4], 8); err != nil {
		return err
	}
	return recordAllowed(b, in[2], in[3], binary.BigEndian.Uint64(in[4]))
}

// checkInvitationInputs takes created and now (8 each), failures, used and
// cancelled (1 each).
func checkInvitationInputs(in [][]byte) error {
	for i, n := range []int{8, 8, 1, 1, 1} {
		if err := need("invitation input", in[i], n); err != nil {
			return err
		}
	}
	return checkInvitation(binary.BigEndian.Uint64(in[0]), binary.BigEndian.Uint64(in[1]), in[2][0], in[3][0], in[4][0])
}

// checkFrameInputs takes the allowed frame types (one byte each) and the frame.
func checkFrameInputs(in [][]byte) error {
	allowed := map[frameType]bool{}
	for _, t := range in[0] {
		allowed[frameType(t)] = true
	}
	_, _, err := checkGroupFrame(in[1], allowed)
	return err
}

// invalidCases returns the invalid examples, in the order of groups.json.
func invalidCases(s *scenario) ([]invalidCase, error) {
	var g signer
	var cases []invalidCase
	add := func(name string, rule refusal, check func([][]byte) error, inputs ...source) {
		cases = append(cases, invalidCase{name: name, rule: rule, check: check, inputs: inputs})
	}
	create := chained("link_create", gvecLinkCreate)
	handover := chained("link_handover", gvecLinkHandover)
	recovery := chained("link_recovery", gvecLinkRecovery)
	baseOne := chained("base", gvecBase)
	baseRemoval := chained("base", gvecBaseRemoval)
	baseAccess := chained("base", gvecBaseVaultAccess)

	createSigned := g.sign(s.groupSeed0, labelSignLink, s.create.encode)
	handoverSigned := g.sign(s.groupSeed0, labelSignLink, s.handover.encode)
	removalBaseSigned := g.sign(s.groupSeed0, labelSignBase, s.baseRemoval.encode)
	accessBaseSigned := g.sign(s.groupSeed0, labelSignBase, s.baseVaultAccess.encode)
	partSigned := g.sign(s.groupSeed0, labelSignKey, s.keyPart.encode)
	if g.err != nil {
		return nil, g.err
	}
	group2, err := transportPublicKey(s.groupSeed2)
	if err != nil {
		return nil, err
	}

	// Objects: format, structure and limits.
	badFormat := bytes.Clone(createSigned)
	badFormat[0] = objectFormat + 1
	add("link-unknown-format", refusalUnknownFormat, checkLinks, fixed("link", badFormat))
	createKeyNumber := s.create
	createKeyNumber.LastKeyNumber = 1
	add("link-create-with-key-number", refusalMalformedObject, checkLinks,
		fixed("link", g.sign(s.groupSeed0, labelSignLink, createKeyNumber.encode)))

	vaultSet := s.keyGroup
	vaultSet.Vault = s.sharedVault
	add("group-key-with-a-vault", refusalMalformedObject, checkKeyInputs, create, baseOne,
		fixed("recipient", s.member.id), fixed("key_message", g.sign(s.groupSeed0, labelSignKey, vaultSet.encode)))
	add("base-with-trailing-byte", refusalMalformedObject, checkLastBase, create,
		fixed("base", g.sign(s.groupSeed0, labelSignBase, func() ([]byte, error) {
			body, err := s.base.encode()
			return append(body, 0), err
		})))
	add("addition-over-limit", refusalLimitExceeded, checkAdditionSet, create, baseOne,
		fixed("addition", make([]byte, maxAdditionSigned+1)))

	wrongGroup := s.base
	wrongGroup.Group = pattern(0x99, identifierLength)
	add("base-of-another-group", refusalWrongGroup, checkLastBase, create,
		fixed("base", g.sign(s.groupSeed0, labelSignBase, wrongGroup.encode)))

	// Signatures.
	add("base-signed-with-another-key", refusalBadSignature, checkLastBase, create,
		fixed("base", g.sign(s.groupSeed1, labelSignBase, s.base.encode)))
	add("recovery-signed-with-the-group-key", refusalBadSignature, checkLinks, create,
		fixed("link", g.sign(s.groupSeed0, labelSignLink, s.recovery.encode)))
	add("removal-signed-by-a-member", refusalBadSignature, func(in [][]byte) error {
		c, err := checkChain(in[:1])
		if err != nil {
			return err
		}
		return checkRemovalNotice(c, in[1], in[2])
	}, create, fixed("own_device", s.member.id), fixed("payload",
		g.keep(removalNoticePayload(g.sign(s.member.recordSeed, labelSignRemoval, s.removal.encode), nil))))

	// Chain rules.
	linkCase := func(name string, rule refusal, seed []byte, base link, change func(*link)) {
		change(&base)
		add(name, rule, checkLinks, create, fixed("link", g.sign(seed, labelSignLink, base.encode)))
	}
	linkCase("handover-with-raised-recovery-number", refusalBrokenChain, s.groupSeed0, s.handover,
		func(l *link) { l.RecoveryNumber = 1 })
	linkCase("handover-keeps-the-signing-key", refusalBrokenChain, s.groupSeed0, s.handover,
		func(l *link) { l.GroupSigningPublic = s.create.GroupSigningPublic })
	linkCase("handover-keeps-the-admin", refusalBrokenChain, s.groupSeed0, s.handover,
		func(l *link) { l.AdminID = s.admin.id })
	linkCase("recovery-by-another-device-keeps-the-signing-key", refusalBrokenChain, s.recoverySeed0, s.recovery,
		func(l *link) { l.AdminID, l.GroupSigningPublic = s.member.id, s.create.GroupSigningPublic })
	linkCase("handover-changes-recovery-keys", refusalRecoveryKeyChanged, s.groupSeed0, s.handover,
		func(l *link) {
			l.RecoverySigningPublic, l.RecoveryReceivingPublic = s.recovery.RecoverySigningPublic, s.recovery.RecoveryReceivingPublic
		})
	linkCase("recovery-reuses-a-recovery-key", refusalRecoveryKeyReused, s.recoverySeed0, s.recovery,
		func(l *link) { l.RecoveryReceivingPublic = s.create.RecoveryReceivingPublic })

	secret2 := pattern(0x0f, recoverySecretLength)
	signingSeed2, err := recoverySigningSeed(secret2)
	if err != nil {
		return nil, err
	}
	receivingSeed2, err := recoveryReceivingSeed(secret2)
	if err != nil {
		return nil, err
	}
	second := s.recovery
	second.PrevDigest, second.Serial, second.RecoveryNumber = s.recoveryDigest, 3, 2
	if second.RecoverySigningPublic, err = transportPublicKey(signingSeed2); err != nil {
		return nil, err
	}
	if second.RecoveryReceivingPublic, err = hpkePublicKey(receivingSeed2); err != nil {
		return nil, err
	}
	add("recovery-with-a-replaced-kit", refusalReplacedRecoveryKey, checkLinks, create, recovery,
		fixed("link", g.sign(s.recoverySeed0, labelSignLink, second.encode)))

	rival := s.recovery
	rival.LastKeyNumber = 2
	rivalSigned := g.sign(s.recoverySeed0, labelSignLink, rival.encode)
	if g.err != nil {
		return nil, g.err
	}
	winner, loser := recovery, fixed("other_link", rivalSigned)
	if bytes.Compare(bodyDigest(labelSignLink, rivalSigned), s.recoveryDigest) < 0 {
		winner, loser = fixed("held_link", rivalSigned), chained("other_link", gvecLinkRecovery)
	}
	add("recovery-with-the-higher-digest", refusalLostFork, func(in [][]byte) error {
		held, err := checkChain([][]byte{in[0], in[1]})
		if err != nil {
			return err
		}
		other, err := checkChain([][]byte{in[0], in[2]})
		if err != nil {
			return err
		}
		return checkFork(held, other)
	}, create, winner, loser)

	// Stale links.
	add("base-under-the-old-key-after-handover", refusalStaleLink, checkLastBase, create, handover, baseOne)

	afterHandover := s.base
	afterHandover.LinkDigest, afterHandover.Version = bodyDigest(labelSignLink, handoverSigned), 2
	handoverBaseSigned := g.sign(s.groupSeed1, labelSignBase, afterHandover.encode)
	add("session-part-under-the-link-before-handover", refusalStaleLink, checkKeyInputs, create, handover,
		fixed("base", handoverBaseSigned), fixed("recipient", s.member.id),
		chained("key_message", gvecKeyMessageSessionPart))
	add("group-key-under-the-link-before-handover", refusalStaleLink, checkKeyInputs, create, handover,
		fixed("base", handoverBaseSigned), fixed("recipient", s.member.id),
		chained("key_message", gvecKeyMessageGroupKey))

	afterRecovery := s.base
	afterRecovery.LinkDigest, afterRecovery.Version = s.recoveryDigest, 2
	if afterRecovery.KeyNumber, err = recoveryKeyNumber(1, s.recoveryDigest); err != nil {
		return nil, err
	}
	recoveryBaseSigned := g.sign(s.groupSeed2, labelSignBase, afterRecovery.encode)
	add("vault-key-under-the-link-before-recovery", refusalStaleLink, checkKeyInputs, create, recovery,
		fixed("base", recoveryBaseSigned), fixed("recipient", s.member.id),
		chained("key_message", gvecKeyMessageVaultKey))

	// Base rules.
	baseChoice := func(in [][]byte) error {
		c, held, err := chainBase(in[:1], in[1])
		if err != nil {
			return err
		}
		next, err := checkBase(c, in[2])
		if err != nil {
			return err
		}
		_, err = chooseBase(held, next)
		return err
	}
	add("base-with-a-lower-version", refusalOlderVersion, baseChoice, create,
		chained("held_base", gvecBaseRemoval), chained("next_base", gvecBase))
	low, high := chained("held_base", gvecBaseRemoval), chained("next_base", gvecBaseVaultAccess)
	if bytes.Compare(bodyDigest(labelSignBase, removalBaseSigned), bodyDigest(labelSignBase, accessBaseSigned)) > 0 {
		low, high = chained("held_base", gvecBaseVaultAccess), chained("next_base", gvecBaseRemoval)
	}
	add("base-with-the-same-version-and-higher-digest", refusalSameVersionLost, baseChoice, create, low, high)

	tooLow := afterRecovery
	tooLow.KeyNumber = 2
	add("base-after-recovery-with-a-low-key-number", refusalKeyNumberTooLow, checkLastBase, create, recovery,
		fixed("base", g.sign(s.groupSeed2, labelSignBase, tooLow.encode)))

	// Key numbers over the ceiling of the recovery number 0 (G-04, R-24): correctly
	// signed bases under the create link.
	overKey := s.base
	overKey.KeyNumber = 1<<31 + 1
	add("base-key-number-over-limit", refusalLimitExceeded, checkLastBase, create,
		fixed("base", g.sign(s.groupSeed0, labelSignBase, overKey.encode)))

	overVault := s.base
	overVault.Vaults = slices.Clone(s.base.Vaults)
	overVault.Vaults[0].KeyNumber = 1<<31 + 1
	add("base-vault-key-number-over-limit", refusalLimitExceeded, checkLastBase, create,
		fixed("base", g.sign(s.groupSeed0, labelSignBase, overVault.encode)))

	noAdmin := s.base
	noAdmin.Devices = []deviceEntry{s.member.entry()}
	add("base-without-the-admin", refusalAdminMissing, checkLastBase, create,
		fixed("base", g.sign(s.groupSeed0, labelSignBase, noAdmin.encode)))

	both := s.baseRemoval
	both.Devices = sortedBy([]deviceEntry{s.admin.entry(), s.member.entry(), s.further.entry()},
		func(d deviceEntry) []byte { return d.Device })
	add("base-lists-a-removed-device", refusalRemovedDevice, checkLastBase, create,
		fixed("base", g.sign(s.groupSeed0, labelSignBase, both.encode)))

	// Additions.
	additionOf := func(seed []byte, signerID []byte, entry deviceEntry) []byte {
		a := addition{Group: s.createDigest, Signer: signerID, Entry: entry}
		return g.sign(seed, labelSignAddition, a.encode)
	}
	add("addition-of-a-removed-device", refusalRemovedDevice, checkAdditionSet, create, baseRemoval,
		fixed("addition", additionOf(s.further.recordSeed, s.further.id, s.member.entry())))
	add("addition-by-an-unknown-signer", refusalUnknownSigner, checkAdditionSet, create, baseOne,
		fixed("addition", additionOf(s.outsider.recordSeed, s.outsider.id, s.further.entry())))

	dEntry := s.outsider.entry()
	dEntry.Person, dEntry.Name = s.person2, "Device D"
	add("addition-by-a-removed-device", refusalAdditionByRemoved, checkAdditionSet, create, baseRemoval,
		fixed("addition", additionOf(s.member.recordSeed, s.member.id, dEntry)))
	// The same with a digest below that of the genuine addition of C.
	genuine := g.sign(s.member.recordSeed, labelSignAddition, s.addition.encode)
	if g.err != nil {
		return nil, g.err
	}
	for i := 0; ; i++ {
		e := dEntry
		e.Name = fmt.Sprintf("Device D %d", i)
		a := addition{Group: s.createDigest, Signer: s.member.id, Entry: e}
		body, err := a.encode()
		if err != nil {
			return nil, err
		}
		if bytes.Compare(digest(labelSignAddition, body), bodyDigest(labelSignAddition, genuine)) < 0 {
			add("addition-by-a-removed-device-with-a-lower-digest", refusalAdditionByRemoved, checkAdditionSet,
				create, baseRemoval, fixed("addition", g.sign(s.member.recordSeed, labelSignAddition, a.encode)))
			break
		}
	}
	add("addition-for-another-person", refusalOtherPerson, checkAdditionSet, create, baseOne,
		fixed("addition", additionOf(s.member.recordSeed, s.member.id, s.outsider.entry())))

	renamed := s.further.entry()
	renamed.Name = "Tablet two"
	conflicting := [][]byte{genuine, additionOf(s.member.recordSeed, s.member.id, renamed)}
	if g.err != nil {
		return nil, g.err
	}
	slices.SortFunc(conflicting, func(a, b []byte) int {
		return bytes.Compare(bodyDigest(labelSignAddition, a), bodyDigest(labelSignAddition, b))
	})
	add("two-additions-for-one-device", refusalAdditionConflict, checkAdditionSet, create, baseOne,
		fixed("first_addition", conflicting[0]), fixed("second_addition", conflicting[1]))

	// Updates.
	newer := s.update
	newer.Counter = 2
	add("update-with-an-old-counter", refusalOldCounter, func(in [][]byte) error {
		_, b, err := chainBase(in[:1], in[1])
		if err != nil {
			return err
		}
		held, err := checkUpdate(b.Group, b.Devices, nil, in[2])
		if err != nil {
			return err
		}
		_, err = checkUpdate(b.Group, b.Devices, held, in[3])
		return err
	}, create, baseOne, fixed("held_update", g.sign(s.admin.transportSeed, labelSignUpdate, newer.encode)),
		chained("next_update", gvecDeviceUpdate))

	// Key messages.
	add("key-message-for-another-device", refusalWrongRecipient, checkKeyInputs, create, baseAccess,
		fixed("recipient", s.further.id), chained("key_message", gvecKeyMessageSessionPart))
	noAccess := s.keyVault
	noAccess.KeyNumber = 2
	add("vault-key-without-access", refusalNoAccess, checkKeyInputs, create, baseAccess,
		fixed("recipient", s.member.id), fixed("key_message", g.sign(s.groupSeed0, labelSignKey, noAccess.encode)))
	fromRemoved := s.keyVault
	fromRemoved.Recipient, fromRemoved.SignerKind, fromRemoved.SignerDevice = s.further.id, signerKindDevice, s.member.id
	add("key-message-of-a-removed-signer", refusalUnknownSigner, checkKeyInputs, create, baseRemoval,
		fixed("recipient", s.further.id), fixed("key_message", g.sign(s.member.recordSeed, labelSignKey, fromRemoved.encode)))
	early := s.keyPart
	early.KeyNumber = 2
	add("session-part-with-another-number", refusalWrongKeyNumber, checkKeyInputs, create, baseOne,
		fixed("recipient", s.member.id), fixed("key_message", g.sign(s.groupSeed0, labelSignKey, early.encode)))
	add("key-message-opened-with-another-key", refusalKeyNotOpened, func(in [][]byte) error {
		c, b, err := chainBase(in[:1], in[1])
		if err != nil {
			return err
		}
		m, _, err := checkKeyMessage(c, b, b.Devices, in[2], in[3])
		if err != nil {
			return err
		}
		_, err = openKeyMessage(in[4], m)
		return err
	}, create, baseOne, fixed("recipient", s.member.id), fixed("key_message", partSigned),
		fixed("receiving_seed", s.further.receiving1Seed))
	add("session-part-fails-the-key-check", refusalKeyCheckFailed, func(in [][]byte) error {
		return checkSessionPart(in[0], in[1])
	}, fixed("session_part", s.groupKey2), chained("key_check", gvecKeyCheck))
	add("new-key-without-messages", refusalKeysMissing, func(in [][]byte) error {
		_, b, err := chainBase(in[:1], in[1])
		if err != nil {
			return err
		}
		return keysComplete(b, in[2], nil)
	}, create, baseRemoval, chained("held_key_check", gvecKeyCheck))

	// Lists, records and roles.
	other := s.confirmation
	other.KeyNumber = 2
	add("confirmations-differ", refusalListDiffers, func(in [][]byte) error {
		c, b, err := chainBase(in[:1], in[1])
		if err != nil {
			return err
		}
		x, err := checkConfirmation(c, b.Devices, in[2])
		if err != nil {
			return err
		}
		y, err := checkConfirmation(c, b.Devices, in[3])
		if err != nil {
			return err
		}
		return sameList(x, y)
	}, create, baseOne, chained("own_confirmation", gvecConfirmation),
		fixed("other_confirmation", g.sign(s.member.transportSeed, labelSignConfirmation, other.encode)))

	record := func(name string, b source, device []byte, number uint64) {
		add(name, refusalRecordAfterCutoff, checkRecord, create, b, fixed("vault", s.sharedVault),
			fixed("device", device), fixed("number", binary.BigEndian.AppendUint64(nil, number)))
	}
	record("record-above-the-cut-off", baseAccess, s.member.id, 8)
	record("record-of-the-other-device-above-the-cut-off", baseAccess, s.further.id, 4)
	record("record-of-a-removed-device", baseRemoval, s.member.id, 8)

	add("handover-offer-by-a-member", refusalNotAdmin, func(in [][]byte) error {
		c, err := checkChain(in[:1])
		if err != nil {
			return err
		}
		return checkHandoverOffer(c, in[1])
	}, create, fixed("sender", s.member.id))

	// Removal notice whose links do not connect.
	orphan := s.handover
	orphan.PrevDigest = pattern(0x77, identifierLength)
	add("removal-notice-links-do-not-connect", refusalBrokenChain, func(in [][]byte) error {
		c, err := checkChain(in[:1])
		if err != nil {
			return err
		}
		return checkRemovalNotice(c, in[1], in[2])
	}, create, fixed("own_device", s.member.id), fixed("payload", g.keep(removalNoticePayload(
		g.sign(s.groupSeed0, labelSignRemoval, s.removal.encode),
		[][]byte{g.sign(s.groupSeed0, labelSignLink, orphan.encode)}))))

	// Joining.
	proofKey, err := deriveContext(s.codeSecret, labelJoinProofKey, nil)
	if err != nil {
		return nil, err
	}
	wrongKey, err := deriveContext(pattern(0x1f, joinSecretLength), labelJoinProofKey, nil)
	if err != nil {
		return nil, err
	}
	add("join-proof-with-a-wrong-code", refusalWrongCode, func(in [][]byte) error {
		return checkJoinProof(labelJoinProofNewcomer, in[0], in[1], in[2], in[3], in[4])
	}, chained("proof_key", gvecJoinProofKey), fixed("exporter", s.exporter), fixed("newcomer_id", s.further.id),
		fixed("inviter_id", s.member.id), fixed("mac", g.keep(joinMAC(labelJoinProofNewcomer, wrongKey,
			s.exporter, s.further.id, s.member.id))))
	if g.err == nil && bytes.Equal(proofKey, wrongKey) {
		return nil, fmt.Errorf("the wrong code gives the right proof key")
	}
	openingCheck := func(in [][]byte) error {
		return checkOpening(labelJoinCommitNewcomer, in[0], in[1], in[2], in[3])
	}
	add("opening-does-not-match-commitment", refusalCommitmentMismatch, openingCheck,
		fixed("exporter", s.exporter), chained("commitment", gvecJoinCommitInviter),
		chained("opening", gvecJoinOpeningNewcomer), fixed("certificate_key", s.further.transport))
	add("opening-with-another-transport-key", refusalIdentityMismatch, openingCheck,
		fixed("exporter", s.exporter), chained("commitment", gvecJoinCommitNewcomer),
		chained("opening", gvecJoinOpeningNewcomer), fixed("certificate_key", group2))
	add("numbers-differ", refusalNumbersDiffer, func(in [][]byte) error {
		return compareNumbers(in[0], in[1])
	}, chained("own_number", gvecJoinNumber), fixed("other_number", []byte("abcdef")))

	invitation := func(name string, rule refusal, now uint64, failures, used, cancelled byte) {
		add(name, rule, checkInvitationInputs,
			fixed("created_ms", binary.BigEndian.AppendUint64(nil, minTimeMs)),
			fixed("now_ms", binary.BigEndian.AppendUint64(nil, minTimeMs+now)),
			fixed("failures", []byte{failures}), fixed("used", []byte{used}), fixed("cancelled", []byte{cancelled}))
	}
	invitation("invitation-used-twice", refusalInvitationUsed, 1000, 0, 1, 0)
	invitation("invitation-after-ten-minutes", refusalInvitationExpired, invitationMs, 0, 0, 0)
	invitation("invitation-after-five-failures", refusalTooManyAttempts, 1000, invitationFailures, 0, 0)
	invitation("invitation-cancelled", refusalInvitationCancelled, 1000, 0, 0, 1)

	// Frames.
	frameCase := func(name string, rule refusal, frameBytes []byte, allowed ...frameType) {
		types := make([]byte, 0, len(allowed))
		for _, t := range allowed {
			types = append(types, byte(t))
		}
		add(name, rule, checkFrameInputs, fixed("allowed_types", types), fixed("frame", frameBytes))
	}
	listDone := []byte{protocolVersion, byte(frameListDone), 0, 0, 0, 0}
	frameCase("frame-over-limit", refusalMessageTooLong,
		[]byte{protocolVersion, byte(frameListDone), 0, 0, 0, 1, 0}, frameListDone)
	oldKey := []frameType{frameRemovalNotice, frameListState, frameListPart, frameListDone, frameConfirm}
	frameCase("handover-offer-in-an-old-key-session", refusalMessageOutOfOrder,
		g.keep(handoverOfferFrame(s.createDigest, s.member.id)), oldKey...)
	frameCase("join-package-before-approval", refusalMessageOutOfOrder,
		g.keep(listPart(frameJoinPackage, kindSealedKeys, 1, 0, []byte{0})), frameJoinDecision)
	frameCase("frame-unknown-type", refusalMalformedMessage, []byte{protocolVersion, 0x17, 0, 0, 0, 0}, frameListDone)
	frameCase("frame-short-header", refusalMalformedMessage, listDone[:2], frameListDone)
	frameCase("frame-wrong-length", refusalMalformedMessage,
		[]byte{protocolVersion, byte(frameJoinProof), 0, 0, 0, 0}, frameJoinProof)
	frameCase("frame-header-length", refusalMalformedMessage,
		[]byte{protocolVersion, byte(frameJoinDecision), 0, 0, 0, 1}, frameJoinDecision)

	return cases, g.err
}

// invalidExamples builds the examples of groups.json and checks that each one is
// refused by the rule it names. It fails when a check does not refuse its input.
func invalidExamples(s *scenario) ([]invalidExample, error) {
	cases, err := invalidCases(s)
	if err != nil {
		return nil, err
	}
	defs, err := groupDefinitions(s)
	if err != nil {
		return nil, err
	}
	vectors, err := resolveGroups(defs)
	if err != nil {
		return nil, err
	}
	outputs := make(map[string][]byte, len(vectors))
	for _, v := range vectors {
		outputs[v.def.name] = v.output
	}
	out := make([]invalidExample, 0, len(cases))
	for _, c := range cases {
		in := make([][]byte, len(c.inputs))
		e := invalidExample{Name: c.name, Rule: string(c.rule), Inputs: make([]groupInput, len(c.inputs))}
		for i, src := range c.inputs {
			e.Inputs[i] = groupInput{Name: src.name, Vector: src.from}
			if src.from == "" {
				in[i] = src.value
				h := hex.EncodeToString(src.value)
				e.Inputs[i].Hex = &h
				continue
			}
			v, ok := outputs[src.from]
			if !ok {
				return nil, fmt.Errorf("invalid example %s: no vector %s", c.name, src.from)
			}
			in[i] = v
		}
		err := c.check(in)
		if err == nil {
			return nil, fmt.Errorf("invalid example %s: accepted, want %s", c.name, c.rule)
		}
		if got, ok := refusalOf(err); !ok || got != c.rule {
			return nil, fmt.Errorf("invalid example %s: want %s: %w", c.name, c.rule, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// generateGroups returns groups.json: indented by two spaces, with a final newline.
func generateGroups() ([]byte, error) {
	vs, err := groupVectors()
	if err != nil {
		return nil, err
	}
	s, err := newScenario()
	if err != nil {
		return nil, err
	}
	invalid, err := invalidExamples(s)
	if err != nil {
		return nil, err
	}
	doc := groupsDocument{Spec: groupsSpecPath, Version: groupsSpecVersion, Vectors: vs, Invalid: invalid}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode groups.json: %w", err)
	}
	return append(data, '\n'), nil
}
