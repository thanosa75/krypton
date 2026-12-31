package peer

// The tests of joinnumber.go and of the number of the join in joinsession.go. Each test names the obligation
// JN-n of joinnumber.go or JS-n of joinsession.go that it pins in its comment.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	mrand "math/rand/v2"
)

// errOtherHook is a failure of the new device's screen that is not about the number.
var errOtherHook = errors.New("the screen of the new device closed")

// openSent returns the payload of the first JOIN_OPEN that the recorder saw sent.
func openSent(t *testing.T, rec *frameRecorder) []byte {
	t.Helper()
	for i, kind := range rec.kinds {
		if kind == frameJoinOpen {
			return rec.bodies[i]
		}
	}
	t.Fatal("no JOIN_OPEN was sent")
	return nil
}

// withRecordingKey returns the opening b with its record signing key replaced by key. The nonce, the name and the
// transport key stay, so that only the record signing key differs (JS-5).
func withRecordingKey(t *testing.T, b, key []byte) []byte {
	t.Helper()
	o, err := parseJoinOpening(b)
	check(t, err)
	o.recordSigning = key
	out, err := o.encode()
	check(t, err)
	return out
}

// requireNumbersDiffered checks the end of a join that the numbers have ended (JS-9): both sides have
// NUMBERS_DIFFER, the invitation is used up, and neither store has changed.
func requireNumbersDiffered(t *testing.T, rig *joinRig, newcomer <-chan joinOutcome, r *JoinRequest, before, adminBefore map[Name][]byte) {
	t.Helper()
	checkCode(t, within(t, newcomer, networkLimit).err, NumbersDiffer)
	checkCode(t, requireEnded(t, r), NumbersDiffer)
	checkCode(t, rig.inv.Err(), InvitationUsed)
	requireUnchanged(t, rig.c.store, before)
	requireUnchanged(t, rig.c.adminStore, adminBefore)
}

// answerDecisionThenClose reads the frames of tc until JOIN_DECISION, then closes tc, as a peer does after it
// has answered NUMBERS_DIFFER. The device that refused waits for the close (closeLimit), and the fake clock of
// these tests does not run on its own, so the close has to come from this side.
func answerDecisionThenClose(tc *tls.Conn) {
	go func() {
		defer func() { _ = tc.Close() }()
		for {
			f, err := readFrame(tc, joinWire)
			if err != nil || f.kind == frameJoinDecision {
				return
			}
		}
	}()
}

// JN-1: the number of the vector of groups.json, made from the two opening vectors.
func TestJoinNumberVector(t *testing.T) {
	t.Parallel()
	vectors := joinTestReadVectors(t, false)
	v := vectors["join-number"]
	n := newJoinNumber(
		joinMessageInput(t, vectors, v, "newcomer_opening"),
		joinMessageInput(t, vectors, v, "inviter_opening"),
	)
	if got := n.Digits(); got != "357224" {
		t.Fatalf("Digits() = %q, want 357224", got)
	}
}

// JN-1: a number below 100 000 keeps its leading zero, so that it has six digits. The value is computed here with
// crypto/sha256 from the text of the derivation: the label and a zero byte, then the two openings.
func TestJoinNumberLeadingZeros(t *testing.T) {
	t.Parallel()
	a := []byte("newcomer opening")
	found := false
	for i := range uint32(1000) {
		b := binary.BigEndian.AppendUint32(nil, i)
		input := slices.Concat([]byte("krypton/v1/join-number\x00"), a, b)
		sum := sha256.Sum256(input)
		value := binary.BigEndian.Uint64(sum[:8]) % 1_000_000
		if value >= 100_000 {
			continue
		}
		want := fmt.Sprintf("%06d", value)
		if got := newJoinNumber(a, b).Digits(); got != want {
			t.Fatalf("Digits() = %q, want %q", got, want)
		}
		if want[0] != '0' || len(want) != joinNumberDigits {
			t.Fatalf("the test value %q has no leading zero", want)
		}
		found = true
		break
	}
	if !found {
		t.Fatal("no value below 100 000 among the first 1000 counters")
	}
}

// JN-2: Digits of the zero JoinNumber is empty, and the digits of a number have six characters.
func TestJoinNumberZeroValue(t *testing.T) {
	t.Parallel()
	if got := (JoinNumber{}).Digits(); got != "" {
		t.Fatalf("zero JoinNumber has digits %q", got)
	}
	if got := newJoinNumber([]byte("a"), []byte("b")).Digits(); len(got) != joinNumberDigits {
		t.Fatalf("Digits() = %q, want six digits", got)
	}
}

// JS-15, JN-1: both sides show the same number, the inviter's request has it before the approval, and the
// approval needs the confirmed number. The hook of the new device waits until the decision has come.
func TestJoinNumberSameOnBothSides(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		shown := make(chan JoinNumber, 1)
		s := rig.setup()
		s.opts.Number = func(ctx context.Context, n JoinNumber) error {
			shown <- n
			<-ctx.Done()
			return nil
		}
		before := groupSnapshot(rig.c.adminStore)
		nc, ac := rig.run(s)
		r := awaitRequest(t, ac)
		newDigits := (<-shown).Digits()
		if len(newDigits) != joinNumberDigits {
			t.Fatalf("the new device shows %q", newDigits)
		}
		if got := r.Number().Digits(); got != newDigits {
			t.Fatalf("the inviter shows %q, the new device %q", got, newDigits)
		}
		requireOpen(t, r)

		bad := okApproval()
		bad.NumberConfirmed = false
		checkCode(t, r.Approve(rig.ctx, bad), CodeInvalidArgument)
		requireOpen(t, r)
		requireUnchanged(t, rig.c.adminStore, before)

		check(t, r.Approve(rig.ctx, okApproval()))
		check(t, within(t, nc, networkLimit).err)
		check(t, requireEnded(t, r))
	})
}

// JS-9, JS-15: the numbers differ, and either person answers so. Both sides learn NUMBERS_DIFFER, the invitation
// is used up, and nothing is stored on either side.
func TestJoinNumbersDiffer(t *testing.T) {
	t.Parallel()
	t.Run("inviting side answers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			before := groupSnapshot(rig.c.store)
			adminBefore := groupSnapshot(rig.c.adminStore)
			nc, ac := rig.run(rig.setup())
			r := awaitRequest(t, ac)
			check(t, r.NumbersDiffer(rig.ctx))
			requireNumbersDiffered(t, rig, nc, r, before, adminBefore)
			checkCode(t, r.Approve(rig.ctx, okApproval()), CodeInvalidArgument)
		})
	})
	t.Run("new device answers", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			before := groupSnapshot(rig.c.store)
			adminBefore := groupSnapshot(rig.c.adminStore)
			s := rig.setup()
			s.opts.Number = func(context.Context, JoinNumber) error {
				return fmt.Errorf("the person answered: %w", ErrNumbersDiffer)
			}
			nc, ac := rig.run(s)
			r := awaitRequest(t, ac)
			requireNumbersDiffered(t, rig, nc, r, before, adminBefore)
		})
	})
	t.Run("new device answers after the approval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			before := groupSnapshot(rig.c.store)
			adminBefore := groupSnapshot(rig.c.adminStore)
			s := rig.setup()
			s.opts.Number = func(ctx context.Context, _ JoinNumber) error {
				<-ctx.Done()
				return ErrNumbersDiffer
			}
			nc, ac := rig.run(s)
			r := awaitRequest(t, ac)
			approve := async(func() error { return r.Approve(rig.ctx, okApproval()) })
			checkCode(t, within(t, approve, networkLimit), NumbersDiffer)
			requireNumbersDiffered(t, rig, nc, r, before, adminBefore)
		})
	})
}

// JS-15: the number is asked for on a join over TCP too. The approval is refused before the new device has
// answered, and then the new device's answer ends the join with NUMBERS_DIFFER on both sides.
func TestJoinNumbersDifferOverTCP(t *testing.T) {
	t.Parallel()
	rig := newJoinRig(t)
	defer rig.cancel()
	ln := loopbackListener(t)
	accepting := async(func() requestOutcome {
		conn, err := ln.Accept()
		if err != nil {
			return requestOutcome{err: err}
		}
		r, err := acceptJoin(rig.ctx, conn, rig.c.admin, rig.inv, nil)
		return requestOutcome{r: r, err: err}
	})
	conn, err := (&net.Dialer{}).DialContext(rig.ctx, "tcp", ln.Addr().String())
	check(t, err)
	release := make(chan error, 1)
	o := rig.opts()
	o.Number = func(ctx context.Context, _ JoinNumber) error {
		select {
		case err := <-release:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	before := groupSnapshot(rig.c.store)
	adminBefore := groupSnapshot(rig.c.adminStore)
	joining := rig.joinOn(conn, o, nil)
	r := awaitRequest(t, accepting)

	early := Approval{PersonName: "Person two"}
	checkCode(t, r.Approve(rig.ctx, early), CodeInvalidArgument)
	requireOpen(t, r)

	release <- fmt.Errorf("the person answered: %w", ErrNumbersDiffer)
	checkCode(t, within(t, joining, networkLimit).err, NumbersDiffer)
	checkCode(t, requireEnded(t, r), NumbersDiffer)
	checkCode(t, rig.inv.Err(), InvitationUsed)
	requireUnchanged(t, rig.c.store, before)
	requireUnchanged(t, rig.c.adminStore, adminBefore)
}

// JS-15: the hook of the new device, with the ends it can meet. Another error ends the join as a local error and
// stores nothing. A rejection ends the hook's wait. A context.Canceled after the approval does not stop the join.
func TestJoinNumberHookErrors(t *testing.T) {
	t.Parallel()
	t.Run("other error before the decision", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			before := groupSnapshot(rig.c.store)
			s := rig.setup()
			s.opts.Number = func(context.Context, JoinNumber) error { return errOtherHook }
			nc, ac := rig.run(s)
			r := awaitRequest(t, ac)
			if err := within(t, nc, networkLimit).err; !errors.Is(err, errOtherHook) {
				t.Fatalf("the join ended with %v, want the hook's error", err)
			}
			if err := requireEnded(t, r); err == nil {
				t.Fatal("the request did not end with the lost join")
			}
			requireUnchanged(t, rig.c.store, before)
		})
	})
	t.Run("rejected while the hook waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			before := groupSnapshot(rig.c.store)
			s := rig.setup()
			release := make(chan struct{})
			s.opts.Number = func(ctx context.Context, _ JoinNumber) error {
				<-ctx.Done()
				<-release
				return ctx.Err()
			}
			nc, ac := rig.run(s)
			r := awaitRequest(t, ac)
			check(t, r.Reject(rig.ctx))
			// JS-15: JoinGroup waits for the hook to return, so it has not returned while the hook is blocked.
			synctest.Wait()
			select {
			case o := <-nc:
				t.Fatalf("JoinGroup returned before the hook did: %v", o.err)
			default:
			}
			close(release)
			checkCode(t, within(t, nc, networkLimit).err, JoinRejected)
			checkCode(t, requireEnded(t, r), JoinRejected)
			requireUnchanged(t, rig.c.store, before)
		})
	})
	t.Run("canceled after the approval", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rig := newJoinRig(t)
			defer rig.cancel()
			s := rig.setup()
			s.opts.Number = func(ctx context.Context, _ JoinNumber) error {
				<-ctx.Done()
				return context.Canceled
			}
			g, r := rig.joinAndApprove(t, s)
			if g == nil {
				t.Fatal("the join completed without a group")
			}
			check(t, requireEnded(t, r))
		})
	})
}

// JS-5, JS-6: two openings with the same nonce, name and transport key, and a different record signing key, do not
// pass the commitment. Both sides end with COMMITMENT_MISMATCH, the invitation is used up, and nothing is stored.
// The number hook of the new device is never called.
func TestJoinOtherKeyThanCommitted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		other, _ := freshNewcomer(t, 0x38)
		otherKey := other.PublicKey(KeyRecordSigning)
		before := groupSnapshot(rig.c.store)
		adminBefore := groupSnapshot(rig.c.adminStore)

		// The inviting side: the newcomer commits to its opening, then sends one with another record signing key.
		honest := openingBytes(t, rig.c.newcomer, "Laptop 2")
		nc, ic := net.Pipe()
		ac := rig.acceptOn(ic)
		tc, _ := newcomerUpToOpen(t, nc, rig.c.newcomer, rig.code, withRecordingKey(t, honest, otherKey), honest)
		drain(tc)
		checkCode(t, within(t, ac, networkLimit).err, CommitmentMismatch)
		checkCode(t, rig.inv.Err(), InvitationUsed)
		requireUnchanged(t, rig.c.adminStore, adminBefore)

		// The new device: the inviter commits to its opening, then sends one with another record signing key.
		var calls atomic.Int32
		o := rig.opts()
		o.Number = func(context.Context, JoinNumber) error {
			calls.Add(1)
			return nil
		}
		adminOpening := openingBytes(t, rig.c.admin.Identity(), "")
		nc2, ic2 := net.Pipe()
		nh := rig.joinOn(nc2, o, nil)
		atc := scriptedInviter(t, ic2, rig.c.admin.Identity(), rig.code, withRecordingKey(t, adminOpening, otherKey), adminOpening)
		drain(atc)
		checkCode(t, within(t, nh, networkLimit).err, CommitmentMismatch)
		if n := calls.Load(); n != 0 {
			t.Fatalf("the number hook was called %d times", n)
		}
		requireUnchanged(t, rig.c.store, before)
	})
}

// JS-15, JN-1: an interceptor that knows the code sits between the two devices and gives each honest side a different
// opening. Each honest side shows the number of the openings that it saw on its own connection, and the two numbers
// differ, so the people see that they differ. The real inviter's request is then answered with NUMBERS_DIFFER.
func TestJoinInterceptor(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rig := newJoinRig(t)
		defer rig.cancel()
		attacker, _ := freshNewcomer(t, 0x37)
		attackerToNew := openingBytes(t, attacker, "")          // the inviter's opening that the new device sees
		attackerToAdmin := openingBytes(t, attacker, "Mallory") // the newcomer's opening that the real inviter sees
		before := groupSnapshot(rig.c.store)
		adminBefore := groupSnapshot(rig.c.adminStore)

		// The new device joins the attacker, which plays the inviter with its own opening.
		newSent := &frameRecorder{sent: true}
		numbers := make(chan JoinNumber, 1)
		o := rig.opts()
		o.Inviter = attacker.DeviceID()
		o.Number = func(_ context.Context, n JoinNumber) error {
			numbers <- n
			return ErrNumbersDiffer
		}
		nc, ic := net.Pipe()
		nh := rig.joinOn(nc, o, newSent.hook)
		atc := scriptedInviter(t, ic, attacker, rig.code, attackerToNew, nil)
		answerDecisionThenClose(atc)

		// The attacker joins the real inviter with another opening of its own.
		adminSent := &frameRecorder{sent: true}
		nc2, ic2 := net.Pipe()
		ac := async(func() requestOutcome {
			r, err := acceptJoin(rig.ctx, ic2, rig.c.admin, rig.inv, adminSent.hook)
			return requestOutcome{r: r, err: err}
		})
		ntc, _ := newcomerUpToOpen(t, nc2, attacker, rig.code, attackerToAdmin, nil)
		readFrameOf(t, ntc, frameJoinOpen)
		answerDecisionThenClose(ntc)
		r := awaitRequest(t, ac)

		checkCode(t, within(t, nh, networkLimit).err, NumbersDiffer)
		honest := (<-numbers).Digits()
		if want := newJoinNumber(openSent(t, newSent), attackerToNew).Digits(); honest != want {
			t.Fatalf("the new device shows %q, the number of the openings it saw is %q", honest, want)
		}
		inviter := r.Number().Digits()
		if want := newJoinNumber(attackerToAdmin, openSent(t, adminSent)).Digits(); inviter != want {
			t.Fatalf("the inviter shows %q, the number of the openings it saw is %q", inviter, want)
		}
		if honest == inviter {
			t.Fatal("the interception gave both sides the same number")
		}
		check(t, r.NumbersDiffer(rig.ctx))
		checkCode(t, requireEnded(t, r), NumbersDiffer)
		checkCode(t, rig.inv.Err(), InvitationUsed)
		requireUnchanged(t, rig.c.store, before)
		requireUnchanged(t, rig.c.adminStore, adminBefore)
	})
}

// JN-1, JS-15: an attacker that knows the code takes both ends of a join with its own keys. It fixes and commits to
// both of its openings before it is given an honest opening of the round, so it cannot choose them after seeing the
// honest ones (G-52). The honest openings come from the vectors. All nonces come from a fixed ChaCha8 stream, so
// every run is the same. In each round the new device computes f(N, A') and the real inviter computes f(N', A).
// More than one match in 10 000 rounds fails the test; the chance of one match is about 1 in a million per round.
func TestJoinInterceptionsRarelyMatch(t *testing.T) {
	t.Parallel()
	vectors := joinTestReadVectors(t, false)
	honestNewcomer := joinMessageOpening(t, vectors, vectors["join-opening-newcomer"])
	honestInviter := joinMessageOpening(t, vectors, vectors["join-opening-inviter"])
	attacker, _ := freshNewcomer(t, 0x39)
	asInviter, err := parseJoinOpening(openingBytes(t, attacker, ""))
	check(t, err)
	asNewcomer, err := parseJoinOpening(openingBytes(t, attacker, "Mallory"))
	check(t, err)
	stream := mrand.NewChaCha8([32]byte{'k', 'r', 'y', 'p', 't', 'o', 'n', '-', 'j', 'o', 'i', 'n'}) //nolint:gosec // a fixed seed on purpose, so that the rounds repeat
	exporter := [joinIdentifierLen]byte{0x42}
	with := func(o joinOpening, n [32]byte) []byte {
		o.nonce = n
		b, err := o.encode()
		if err != nil {
			t.Error("encode:", err)
		}
		return b
	}
	const rounds = 10_000
	// The nonces are drawn in a fixed order, four per round: the attacker's two openings, then the two honest ones.
	nonces := make([][32]byte, 4*rounds)
	for i := range nonces {
		_, _ = stream.Read(nonces[i][:])
	}
	// The rounds are independent, so the workers share them. Hashing the 6 KB openings is most of the cost.
	workers := runtime.GOMAXPROCS(0)
	var matches atomic.Int64
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for r := w; r < rounds; r += workers {
				k := nonces[4*r : 4*r+4]
				// The attacker fixes both of its openings and commits to each one before any honest opening.
				ap := with(*asInviter, k[0])  // shown to the new device as the inviter
				np := with(*asNewcomer, k[1]) // shown to the real inviter as the newcomer
				commitAP := joinCommitment(labelJoinCommitInviter, exporter, ap)
				commitNP := joinCommitment(labelJoinCommitNewcomer, exporter, np)
				// Only now come the honest openings of the round.
				n := with(honestNewcomer, k[2])
				a := with(honestInviter, k[3])
				// The attacker opens. Each honest side checks what it received against the commitment it holds.
				openedAP := joinCommitment(labelJoinCommitInviter, exporter, ap)
				openedNP := joinCommitment(labelJoinCommitNewcomer, exporter, np)
				if !hmac.Equal(openedAP[:], commitAP[:]) || !hmac.Equal(openedNP[:], commitNP[:]) {
					t.Error("an opened opening differs from its commitment")
					return
				}
				seenByNew := newJoinNumber(n, ap).Digits()
				seenByAdmin := newJoinNumber(np, a).Digits()
				if seenByNew == seenByAdmin {
					matches.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if m := matches.Load(); m > 1 {
		t.Fatalf("%d of %d interceptions gave both sides the same number", m, rounds)
	}
}

// JN-2, JS-13: no log attribute, error text or verb shows the digits of the number, or the options and the request.
func TestJoinNumberNotShown(t *testing.T) {
	savedDefault := slog.Default()
	savedWriter := log.Writer()
	savedFlags := log.Flags()
	defer func() {
		slog.SetDefault(savedDefault)
		log.SetOutput(savedWriter)
		log.SetFlags(savedFlags)
	}()
	var buf safeBuffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey && len(groups) == 0 {
				return slog.Attr{}
			}
			return a
		},
	})))
	log.SetOutput(&buf)
	log.SetFlags(0)

	synctest.Test(t, func(t *testing.T) {
		// A join that completes.
		rig := newJoinRig(t)
		defer rig.cancel()
		s := rig.setup()
		_, r := rig.joinAndApprove(t, s)
		completed := r.Number()
		slog.Info("join completed", "options", s.opts, "request", r, "number", completed, "err", r.Err())

		// A join that ends with NUMBERS_DIFFER, answered by the new device.
		rig2 := newJoinRig(t)
		defer rig2.cancel()
		s2 := rig2.setup()
		s2.opts.Number = func(context.Context, JoinNumber) error { return fmt.Errorf("answered: %w", ErrNumbersDiffer) }
		nc, ac := rig2.run(s2)
		r2 := awaitRequest(t, ac)
		differed := r2.Number()
		newErr := within(t, nc, networkLimit).err
		checkCode(t, newErr, NumbersDiffer)
		checkCode(t, requireEnded(t, r2), NumbersDiffer)
		inviterErr := r2.Err()
		slog.Error("join ended", "newcomer", newErr, "inviter", inviterErr, "options", s2.opts, "request", r2, "number", differed)

		out := buf.String()
		if out == "" {
			t.Fatal("nothing was logged")
		}
		texts := []string{out, newErr.Error(), inviterErr.Error()}
		holderVerbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"}
		for _, n := range []JoinNumber{completed, differed} {
			digits := n.Digits()
			if len(digits) != joinNumberDigits {
				t.Fatalf("Digits() = %q", digits)
			}
			for _, text := range texts {
				if strings.Contains(text, digits) {
					t.Fatalf("the digits %q are in %q", digits, text)
				}
			}
			for _, verb := range holderVerbs {
				if got := fmt.Sprintf(verb, n); got != joinNumberHidden {
					t.Fatalf("%s gives %q", verb, got)
				}
			}
			if got := n.LogValue().String(); got != joinNumberHidden {
				t.Fatalf("LogValue gives %q", got)
			}
			// A struct that holds the number in an unexported field: fmt does not call Format there, so the func
			// field must keep the digits out. The digits are checked as text, as hex and as a list of bytes.
			holder := struct{ n JoinNumber }{n}
			raw := []byte(digits)
			secrets := []string{digits, fmt.Sprintf("%x", raw), fmt.Sprintf("%d", raw)}
			for _, verb := range holderVerbs {
				got := fmt.Sprintf(verb, holder)
				for _, secret := range secrets {
					if strings.Contains(got, secret) {
						t.Fatalf("a holder with %s shows %q in %q", verb, secret, got)
					}
				}
			}
		}
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(verb, r2); got != joinRequestHidden {
				t.Fatalf("request with %s gives %q", verb, got)
			}
			if got := fmt.Sprintf(verb, s2.opts); got != joinOptionsHidden {
				t.Fatalf("options with %s gives %q", verb, got)
			}
		}
		if got := (JoinNumber{}).Digits(); got != "" {
			t.Fatalf("zero JoinNumber gives %q", got)
		}
	})
}

// safeBuffer is a bytes.Buffer that several goroutines may write to.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
