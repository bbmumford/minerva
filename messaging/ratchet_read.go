/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
)

// open reads a ratchet body through the session's routes in order, each on
// a copy of st: (a) the skipped-key cache; (b) the current receiving chain;
// (c) L's first-turn chain; (d) L's open first-turn slot; (e) a DH receive
// step. It returns the plaintext, the copy to keep, and whether the route
// that opened it was a session start (L's slot, or H's first receive step
// from RK0), whose ratchet public key the caller checks against the
// start record. The receiver itself is never changed.
func (st *ratchetState) open(h *ratchetHeader, hdr, body []byte, rnd io.Reader) ([]byte, ratchetState, bool, error) {
	key := skippedKey{pub: h.Pub, n: h.N}
	if mk, ok := st.skipped[key]; ok {
		if pt, err := openMsgRoot(mk, hdr, body); err == nil {
			c := st.clone()
			delete(c.skipped, key)
			c.removeSkippedFIFO(key)
			return pt, c, false, nil
		}
	}
	if st.recvChainSet && st.remotePubSet && h.Pub == st.remotePub {
		c := st.clone()
		if pt, err := c.openOn(&c.recvChain, &c.recvN, h, hdr, body); err == nil {
			return pt, c, false, nil
		}
	}
	if st.firstChainSet && h.Pub == st.firstPub {
		c := st.clone()
		if pt, err := c.openOn(&c.firstChain, &c.firstN, h, hdr, body); err == nil {
			return pt, c, false, nil
		}
	}
	if st.slotOpen && !st.firstSet {
		c := st.clone()
		if pt, err := c.openFirstTurn(h, hdr, body); err == nil {
			return pt, c, true, nil
		}
	}
	if !st.remotePubSet || h.Pub != st.remotePub {
		start := !st.remotePubSet
		c := st.clone()
		if pt, err := c.openDHStep(h, hdr, body, rnd); err == nil {
			return pt, c, start, nil
		}
	}
	return nil, ratchetState{}, false, ErrRatchetDecryptFailed
}

// openOn keeps the keys of a chain up to the header's counter, then opens
// the body with the next message key.
func (st *ratchetState) openOn(chain *[32]byte, n *uint32, h *ratchetHeader, hdr, body []byte) ([]byte, error) {
	if err := st.stash(chain, n, h.Pub, h.N); err != nil {
		return nil, err
	}
	msgRoot, next := advanceChain(*chain)
	*chain = next
	*n++
	return openMsgRoot(msgRoot, hdr, body)
}

// openFirstTurn reads a body as H's first turn: the first-turn chain from
// L's identity scalar and the header's ratchet public key, salted by RK0.
func (st *ratchetState) openFirstTurn(h *ratchetHeader, hdr, body []byte) ([]byte, error) {
	shared, err := curve25519.X25519(st.idPriv[:], h.Pub[:])
	if err != nil {
		return nil, fmt.Errorf("messaging: ratchet first-turn DH: %w", err)
	}
	ck, err := kdfFirstTurn(st.rk0, shared)
	if err != nil {
		return nil, err
	}
	st.firstPub = h.Pub
	st.firstSet = true
	st.firstChain = ck
	st.firstChainSet = true
	st.firstN = 0
	return st.openOn(&st.firstChain, &st.firstN, h, hdr, body)
}

// openDHStep reads a body under a new ratchet public key of the other
// member: the keys left on its previous sending chain (the receiving chain,
// or at L's first step its first-turn chain) are kept up to PrevN, the
// first-turn slot closes, and a receive step, a rotation and a send step
// follow.
func (st *ratchetState) openDHStep(h *ratchetHeader, hdr, body []byte, rnd io.Reader) ([]byte, error) {
	if st.recvChainSet {
		if err := st.stash(&st.recvChain, &st.recvN, st.remotePub, h.PrevN); err != nil {
			return nil, err
		}
	} else if st.firstChainSet {
		if err := st.stash(&st.firstChain, &st.firstN, st.firstPub, h.PrevN); err != nil {
			return nil, err
		}
	}
	st.firstChainSet = false
	st.slotOpen = false
	st.idPriv = [32]byte{}
	st.rk0 = [32]byte{}
	if err := st.dhRecv(h.Pub); err != nil {
		return nil, err
	}
	if err := st.rotate(rnd); err != nil {
		return nil, err
	}
	if err := st.dhSend(); err != nil {
		return nil, err
	}
	return st.openOn(&st.recvChain, &st.recvN, h, hdr, body)
}

// stash advances *chain from *n up to (not including) target, keeping each
// message key under (pub, counter) in the skipped cache.
func (st *ratchetState) stash(chain *[32]byte, n *uint32, pub [32]byte, target uint32) error {
	if target <= *n {
		return nil
	}
	gap := target - *n
	if gap > maxSkippedKeys {
		return fmt.Errorf("messaging: ratchet skipped-gap %d exceeds max %d", gap, maxSkippedKeys)
	}
	for i := *n; i < target; i++ {
		msgRoot, next := advanceChain(*chain)
		*chain = next
		k := skippedKey{pub: pub, n: i}
		st.skipped[k] = msgRoot
		st.skippedFIFO = append(st.skippedFIFO, k)
		for len(st.skippedFIFO) > maxSkippedKeys {
			old := st.skippedFIFO[0]
			st.skippedFIFO = st.skippedFIFO[1:]
			delete(st.skipped, old)
		}
	}
	*n = target
	return nil
}

// removeSkippedFIFO drops the given key from the FIFO tracker. Linear but
// maxSkippedKeys is small.
func (st *ratchetState) removeSkippedFIFO(target skippedKey) {
	for i, k := range st.skippedFIFO {
		if k == target {
			st.skippedFIFO = append(st.skippedFIFO[:i], st.skippedFIFO[i+1:]...)
			return
		}
	}
}

// open reads a ratchet body from peer: through the session's routes, then
// as the first message of a fresh session start from the identity keys and
// the header's ratchet public key, which replaces the session when it opens
// (the other member restarted). A start whose ratchet public key this
// process accepted before is refused.
func (r *ratchetRegistry) open(peer PeerID, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < ratchetHeaderLen {
		return nil, fmt.Errorf("%w: ciphertext too short", ErrRatchetDecryptFailed)
	}
	h, err := parseRatchetHeader(ciphertext[:ratchetHeaderLen])
	if err != nil {
		return nil, err
	}
	hdr, body := ciphertext[:ratchetHeaderLen], ciphertext[ratchetHeaderLen:]
	s, err := r.session(peer)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if pt, next, start, err := s.st.open(h, hdr, body, r.rand); err == nil {
		if start && !r.acceptStart(peer, h.Pub) {
			return nil, ErrRatchetStartReplayed
		}
		s.st = next
		return pt, nil
	}
	k, err := deriveStartKeys(r.own, peer)
	if err != nil {
		return nil, err
	}
	fresh, err := newStartState(k, r.rand)
	if err != nil {
		return nil, err
	}
	pt, next, start, err := fresh.open(h, hdr, body, r.rand)
	if err != nil || !start {
		return nil, ErrRatchetDecryptFailed
	}
	if !r.acceptStart(peer, h.Pub) {
		return nil, ErrRatchetStartReplayed
	}
	s.st = next
	r.logf("messaging: ratchet session with %s replaced by its fresh session start", peer)
	return pt, nil
}
