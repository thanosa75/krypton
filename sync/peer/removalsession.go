package peer

// Inputs: the Session of a group with its Group (withGroup), after the proof of the group key; a
// REMOVAL_NOTICE frame of the other device, as readFrame returns it (frame.go); the payload that
// Group.removalOf gives for the other device, when it is removed; and the PROOF frame that
// a session sends first when it is refused at the start (session.go). Outputs: the error that
// ends the session with its code (CODE_DEVICE_REMOVED for a removal, the refusal of a bad notice
// with its code, or the local error), and the state of the watchers of the group. Calls: session.go
// (record, release, closeConns, failWith, classify, ended, isRemoving, setValid), group.go and
// grouplist.go (Group.list, watchers, isRemoved in memberlist.go), removal.go (removalOf,
// checkRemoval), frame.go (encodeFrame, encodeRefuse, wireCode, frameRemovalNotice) and errors
// and time. Nothing here writes to a log.
//
// Obligations, each pinned by a test in removalsession_test.go (named in the test text):
//   Y-1  A session that the group removes its other device from sends the REMOVAL_NOTICE of the
//        device, when one is held, and then REFUSE with DEVICE_REMOVED, and ends. It sends nothing
//        else after that (P-38). With no notice held it sends only REFUSE (P-37).
//   Y-2  Once a removal ends a session, Send, Receive and Close return at once with the removal error,
//        also while a Receive is blocked. The connection closes after the other side has closed or
//        after closeLimit (P-41).
//   Y-3  A REMOVAL_NOTICE that names this device and verifies ends the session with DEVICE_REMOVED
//        and the cause ErrRemoved. It sends nothing back (P-37, P-74).
//   Y-4  A REMOVAL_NOTICE that does not verify, or that names another device, is refused as the
//        other checks say (classify). A stale notice gives its error and sends nothing.
//   Y-5  A watcher that a commit wakes ends an open session of a removed device, and only when the
//        new state removes that device.
//   Y-6  A session that is closed is removed from the watchers of its group.
//   Y-7  A removal that is in the list when a session starts is found at its start: the PROOF, the
//        REMOVAL_NOTICE and REFUSE are sent, and the session ends.

import (
	"errors"
	"io"
	"time"
)

// markRemoved makes the session end for a removal. It stores the error of the removal as the final one, so
// that a Send or Receive called from now on returns it. It reports false when the session has ended already,
// or has been closed, or its context has ended. Then the caller does nothing.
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

// endRemoved ends the session because the other device is removed (Y-1, Y-2). before is written first, and
// it is the PROOF of a session that is refused at the start. payload is the REMOVAL_NOTICE payload, or nil for
// a bare REFUSE. All is sent in one write. The reading side takes the close of the other side, or the
// timer of closeLimit closes the connection. It returns the error that ends the session.
func (s *Session) endRemoved(before, payload []byte) error {
	if !s.markRemoved() {
		return s.ended()
	}
	// The timer starts before the write, so that a write that the other side does not read ends too.
	timer := time.AfterFunc(s.closeWait, func() { _ = s.raw.Close() })
	// The drain waits for the reading lock, so that a Receive that is blocked ends first, and then it
	// reads until the other side closes (P-41).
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
	s.sendMu.Lock()
	_, _ = s.tls.Write(out) // a failed write leaves the removal error as the final one
	_ = s.tls.CloseWrite()
	s.sendMu.Unlock()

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
		// The watcher runs under the lock of the list, so the end of the session starts in its own goroutine.
		go func() {
			payload, _ := g.removalOf(s.peer)
			_ = s.endRemoved(nil, payload)
		}()
	}
	// unwatch is set under watchMu, so that a session that ends at once still finds it (Y-6).
	s.mu.Lock()
	s.unwatch = func() {
		l.watchMu.Lock()
		delete(l.watchers, s)
		l.watchMu.Unlock()
	}
	s.mu.Unlock()
	l.watchMu.Unlock()

	if payload, removed := g.removalOf(s.peer); removed {
		return s.endRemoved(nil, payload)
	}
	return nil
}
