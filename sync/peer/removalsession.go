package peer

// Inputs: the Session of a group with its Group (withGroup), after the proof of the group key; a
// REMOVAL_NOTICE frame of the other device, as readFrame returns it (frame.go); the payload that
// Group.removalOf gives for the other device, when it is removed; the PROOF frame that a session sends
// first when it is refused at the start (session.go); and the watchers of the group (grouplist.go), which
// a commit calls with the new state. Outputs: the error that ends the session with its code (CODE_DEVICE_REMOVED
// for a removal, the refusal of a bad notice with its code, or the local error), and the registration of the
// session with the watchers. Calls: session.go (record, release, closeConns, failWith, classify, ended,
// isRemoving, setValid), group.go and grouplist.go (Group.list, watchers, watchMu), removal.go (removalOf,
// checkRemoval), memberlist.go (isRemoved), frame.go (encodeFrame, encodeRefuse, wireCode), and errors, io,
// time and sync via session.go. Nothing here writes to a log.
//
// Lock order: the list lock (list.mu), then watchMu, then the lock of a session (mu). The watcher runs under
// the first two and only marks the session and starts a goroutine. Nothing here calls release, unwatch or
// removalOf while it holds one of those locks.
//
// Obligations, each pinned by a test in removalsession_test.go (named in the test text):
//   Y-1  A session whose other device the group removes sends the REMOVAL_NOTICE of that device, when one is
//        held, then REFUSE with DEVICE_REMOVED, in one write, and then ends. It sends nothing else after the notice
//        (P-38). With no notice held it sends only REFUSE (P-37). The first two frames of a session opened
//        with a removed device are PROOF and then the notice, which comes before any other frame of stage 2.
//   Y-2  Once a removal has ended a session, Send and Receive return the removal error, and Close returns nil at
//        once while the removal finishes closing the connection. A Receive that is already blocked ends when the
//        other side closes, or when the connection is closed by the removal's timers (proofWait, then closeWait
//        after the REFUSE, P-41). The timers free every blocked read and write.
//   Y-3  A REMOVAL_NOTICE that names this device and verifies ends the session with DEVICE_REMOVED and the cause
//        ErrRemoved. It sends nothing back (P-37, P-74).
//   Y-4  A REMOVAL_NOTICE that does not verify, or that names another device, is refused as classify says. A
//        stale notice, which names another link, gives its error and sends nothing.
//   Y-5  A commit that removes the other device of an open session marks that session before the commit returns,
//        so a Send that follows fails at once. The session then sends the notice and REFUSE without any further
//        call, also when its caller is idle or blocked in Receive (P-38).
//   Y-6  A session that is closed, or whose context has ended, is removed from the watchers of its group.
//   Y-7  A removal that is in the list when a session starts is found at its start, before any DATA. A removal
//        committed during the opening is found by the check that follows the registration (Group.watch).
//   Y-8  Receive does not return a frame that arrives after the mark. A Send that checks the mark under sendMu
//        before the mark is ordered before the notice, because the notice is written under sendMu too; a Send that
//        checks after it returns the removal error and writes nothing. So no DATA follows a REMOVAL_NOTICE. The
//        watcher never waits for sendMu, since it runs under the list lock (Y-5).

import (
	"errors"
	"io"
	"time"
)

// markRemoved makes the session end for a removal. It stores the error of the removal as the final one, so
// that a Send or Receive called from now on returns it. It reports false when the session has ended already,
// has been closed, or its context has ended. Then the caller does nothing (Y-5).
func (s *Session) markRemoved() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removing || s.final != nil || s.closed || s.ctx.Err() != nil {
		return false
	}
	s.removing = true
	s.final = &Error{Code: CodeDeviceRemoved, Err: errPeerRemoved}
	return true
}

// endRemoved marks the session for a removal and runs the removal sequence (Y-1, Y-2). It is the caller of
// the sequence when the session is not yet marked. If the session is marked already, it returns the error
// that ends it, and the sequence that marked it runs on its own. It is never called while holding a lock.
func (s *Session) endRemoved(before, payload []byte) error {
	if !s.markRemoved() {
		return s.ended()
	}
	return s.finishRemoval(before, payload)
}

// finishRemoval runs the removal sequence of a session that markRemoved has marked (Y-1, Y-2). before is written
// first, and it is the PROOF of a session that is refused at the start. payload is the REMOVAL_NOTICE payload, or
// nil for a bare REFUSE. The caller must have called markRemoved, and it must call finishRemoval once. It is
// never called while holding a lock.
func (s *Session) finishRemoval(before, payload []byte) error {
	// The timer closes the connection after proofWait. It frees every read and write that is blocked, the write
	// of the notice included, when the other side does not read.
	timer := time.AfterFunc(s.proofWait, func() { _ = s.raw.Close() })
	// One goroutine reads and discards until the other side closes (P-33, P-41). It waits for the reading lock,
	// so a Receive that is running keeps it and stays the only reader. When that Receive returns, the drain goes on.
	drained := make(chan struct{})
	go func() {
		s.readMu.Lock()
		defer s.readMu.Unlock()
		_, _ = io.Copy(io.Discard, s.tls)
		close(drained)
	}()

	out := append([]byte(nil), before...)
	if payload != nil {
		out = append(out, encodeFrame(frameRemovalNotice, payload)...)
	}
	if number, ok := wireCode(CodeDeviceRemoved); ok {
		out = append(out, encodeRefuse(number)...)
	}
	// One Write for the whole sequence: tls.Conn holds its write lock for the whole call, so no other frame falls
	// between the notice and the REFUSE (Y-1). A failed write leaves the removal error as the final one.
	s.sendMu.Lock()
	_, _ = s.tls.Write(out)
	_ = s.tls.CloseWrite()
	s.sendMu.Unlock()

	// The REFUSE is sent, so the other side has closeLimit to close (P-41). A timer that has already fired
	// has closed the connection, and then Stop reports false and nothing is restarted.
	if timer.Stop() {
		timer.Reset(s.closeWait)
	}
	<-drained
	timer.Stop()
	s.closeConns()
	return s.ended()
}

// noticeArrived handles a REMOVAL_NOTICE that a read has returned (Y-3, Y-4). A notice that names this
// device and verifies is the removal of this device: the session ends with DEVICE_REMOVED and ErrRemoved in the
// chain, and nothing is sent back. Any other notice is refused by its code (classify), and a stale one, which
// names another link, ends the session with its own error and sends nothing. It always returns an error.
func (s *Session) noticeArrived(f frame) error {
	if s.isRemoving() {
		return s.ended()
	}
	err := s.group.checkRemoval(f.payload)
	if err == nil {
		final := s.record(&Error{Code: CodeDeviceRemoved, Err: ErrRemoved})
		s.release()
		return final
	}
	var pe *Error
	if errors.As(err, &pe) && pe.Code == StaleLink {
		return s.failWith(err)
	}
	return s.classify(err)
}

// watch registers the session with the watchers of its group (Y-5, Y-6), so that a commit that removes
// the other device ends it. Then it checks the list in force, so that a removal committed before the
// watch started ends the session too (Y-7). It returns the error that ends the session when the other
// device is removed, and nil otherwise.
func (g *Group) watch(s *Session) error {
	l := g.list
	// unwatch is set before the session is registered, so that a session that ends at once still finds it (Y-6).
	s.mu.Lock()
	s.unwatch = func() {
		l.watchMu.Lock()
		delete(l.watchers, s)
		l.watchMu.Unlock()
	}
	s.mu.Unlock()

	l.watchMu.Lock()
	if l.watchers == nil {
		l.watchers = make(map[*Session]func(*listState))
	}
	for w := range l.watchers {
		if w.ctx.Err() != nil {
			delete(l.watchers, w)
		}
	}
	l.watchers[s] = func(next *listState) {
		if next.base == nil || !isRemoved(next.base.base.removed, s.peer) {
			return
		}
		// The watcher runs under the list lock. It marks the session here, so that a Send that follows the commit
		// fails at once (Y-5), and it starts the sequence in its own goroutine, which may wait for the lock.
		if !s.markRemoved() {
			return
		}
		go func() {
			payload, _ := g.removalOf(s.peer)
			_ = s.finishRemoval(nil, payload)
		}()
	}
	l.watchMu.Unlock()

	// A removal committed by another session during the opening is found here (Y-7). The watcher above may
	// have marked the session already; then endRemoved returns the error that ends it, and its goroutine runs
	// the sequence.
	if payload, removed := g.removalOf(s.peer); removed {
		return s.endRemoved(nil, payload)
	}
	return nil
}
