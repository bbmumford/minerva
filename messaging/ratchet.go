/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
)

const (
	// maxSkippedKeys caps skipped message keys cached per session
	// to prevent memory blowup from hostile peers or gap storms.
	maxSkippedKeys = 100

	// kdfInfoRootChain / kdfInfoMsgKey are HKDF "info" tags separating the
	// root-ratchet KDF from each message key.
	kdfInfoRootChain = "minerva/ratchet/root"
	kdfInfoMsgKey    = "minerva/ratchet/msg"

	// kdfInfoFirstTurn labels the first-turn chain of the member whose PeerID
	// is the higher: its fresh first-turn key against the other member's
	// identity key, salted by the first root key.
	kdfInfoFirstTurn = "minerva/ratchet/first-turn"

	// ratchetSeedLabel prefixes the identity agreement hashed into the first
	// root key.
	ratchetSeedLabel = "minerva/ratchet/seed"
)

// Sentinel errors exposed to callers.
var (
	// ErrRatchetSessionMissing: no session can be made with the other member
	// (its PeerID is not an Ed25519 key, or it names the member itself).
	ErrRatchetSessionMissing = errors.New("messaging: no ratchet session for peer")
	// ErrRatchetDecryptFailed: a ratchet body opened neither under the
	// session nor as the first message of a fresh session start.
	ErrRatchetDecryptFailed = errors.New("messaging: ratchet decrypt failed")
	// ErrRatchetStartReplayed: a session-start body whose ratchet public key
	// this process has already accepted from that member.
	ErrRatchetStartReplayed = errors.New("messaging: ratchet session start already accepted")
)

// ratchetState is one member's double-ratchet state with one other member.
//
// Both members make it alone from their identity keys. The member whose
// PeerID is the lower (L) starts the DH chain: a fresh ratchet key E_L
// against the other member's identity key under the first root key RK0.
// The other member (H) starts with its identity key as its DH ratchet key,
// so its first receive step answers E_L, and sends its first turn on a side
// chain from a fresh key E_H0 against L's identity key; that side chain
// never moves the root. L reads the first first-turn key that opens through
// its first-turn slot, open until L takes its first DH receive step.
//
// It is a plain value so a body is read on a copy (clone) and the copy is
// kept only when the body opens: a body that opens no way leaves the state
// as it was.
type ratchetState struct {
	// selfPriv / selfPub is the current DH ratchet key pair, rotated at each
	// DH receive step.
	selfPriv [32]byte
	selfPub  [32]byte

	// remotePub is the other member's current DH ratchet public key; unset
	// for H until its first receive step.
	remotePub    [32]byte
	remotePubSet bool

	rootKey [32]byte

	sendChain    [32]byte
	sendChainSet bool
	recvChain    [32]byte
	recvChainSet bool

	// sendN / recvN count messages within the current chains; prevSendN
	// is the length of the previous sending chain, carried in each header
	// so the receiver can keep the keys it skipped.
	sendN     uint32
	recvN     uint32
	prevSendN uint32

	// firstTurnSend marks H's sending chain as its first-turn chain, whose
	// headers carry firstTurnPub (E_H0) in place of selfPub.
	firstTurnSend bool
	firstTurnPub  [32]byte

	// L's first-turn slot: idPriv (L's identity scalar) and rk0 derive the
	// first-turn chain of the first E_H0 that opens; firstPub, firstChain
	// and firstN then read H's later first-turn messages.
	slotOpen      bool
	idPriv        [32]byte
	rk0           [32]byte
	firstPub      [32]byte
	firstSet      bool
	firstChain    [32]byte
	firstChainSet bool
	firstN        uint32

	// skipped caches message keys of messages that arrived out of order,
	// keyed by the sending ratchet public key and message counter, bounded
	// to maxSkippedKeys (oldest evicted first).
	skipped     map[skippedKey][32]byte
	skippedFIFO []skippedKey
}

// skippedKey identifies a skipped message key by remote ratchet public key
// and message counter.
type skippedKey struct {
	pub [32]byte
	n   uint32
}

// ratchetHeader is prepended to every ciphertext so the receiver can
// identify which ratchet key to use and whether a DH ratchet step is due.
type ratchetHeader struct {
	// Pub is the sender's current ratchet X25519 public key (E_H0 on H's
	// first turn).
	Pub [32]byte
	// PrevN is the number of messages the sender transmitted in the
	// previous sending chain (used for skipped-key reconstruction).
	PrevN uint32
	// N is the counter of this message within the current sending chain.
	N uint32
}

const ratchetHeaderLen = 32 + 4 + 4 // 40 bytes

func (h *ratchetHeader) marshal() []byte {
	out := make([]byte, ratchetHeaderLen)
	copy(out[0:32], h.Pub[:])
	binary.BigEndian.PutUint32(out[32:36], h.PrevN)
	binary.BigEndian.PutUint32(out[36:40], h.N)
	return out
}

func parseRatchetHeader(buf []byte) (*ratchetHeader, error) {
	if len(buf) < ratchetHeaderLen {
		return nil, fmt.Errorf("messaging: ratchet header too short: %d bytes", len(buf))
	}
	h := &ratchetHeader{}
	copy(h.Pub[:], buf[0:32])
	h.PrevN = binary.BigEndian.Uint32(buf[32:36])
	h.N = binary.BigEndian.Uint32(buf[36:40])
	return h, nil
}

// clone returns a copy of st whose skipped-key cache is its own.
func (st *ratchetState) clone() ratchetState {
	c := *st
	c.skipped = make(map[skippedKey][32]byte, len(st.skipped))
	for k, v := range st.skipped {
		c.skipped[k] = v
	}
	c.skippedFIFO = append([]skippedKey(nil), st.skippedFIFO...)
	return c
}

// ratchetSession guards one member's state with one other member.
type ratchetSession struct {
	mu sync.Mutex
	st ratchetState
}

// ratchetRegistry makes and holds the Messenger's double-ratchet sessions,
// one per other member of a two-member conversation, and the session-start
// ratchet public keys this process has accepted from each member. Sessions
// and the start record live in memory only.
type ratchetRegistry struct {
	own ed25519.PrivateKey
	// rand supplies fresh ratchet keys: crypto/rand.Reader, or fixed bytes
	// in the vector tests.
	rand io.Reader
	// logf records a session replaced by the other member's fresh start.
	logf func(format string, args ...any)

	mu       sync.Mutex
	sessions map[PeerID]*ratchetSession
	starts   map[PeerID]map[[32]byte]bool
}

func newRatchetRegistry(own ed25519.PrivateKey) *ratchetRegistry {
	return &ratchetRegistry{
		own:      own,
		rand:     rand.Reader,
		logf:     log.Printf,
		sessions: make(map[PeerID]*ratchetSession),
		starts:   make(map[PeerID]map[[32]byte]bool),
	}
}

// session returns the session with peer, making it from the identity keys
// the first time.
func (r *ratchetRegistry) session(peer PeerID) (*ratchetSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[peer]; ok {
		return s, nil
	}
	k, err := deriveStartKeys(r.own, peer)
	if err != nil {
		return nil, err
	}
	st, err := newStartState(k, r.rand)
	if err != nil {
		return nil, err
	}
	s := &ratchetSession{st: st}
	r.sessions[peer] = s
	return s, nil
}

// acceptStart records pub as a session start accepted from peer; false when
// this process has accepted it before.
func (r *ratchetRegistry) acceptStart(peer PeerID, pub [32]byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	set := r.starts[peer]
	if set == nil {
		set = make(map[[32]byte]bool)
		r.starts[peer] = set
	}
	if set[pub] {
		return false
	}
	set[pub] = true
	return true
}

// seal encrypts plaintext for peer on its session.
func (r *ratchetRegistry) seal(peer PeerID, plaintext []byte) ([]byte, error) {
	s, err := r.session(peer)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.st.clone()
	out, err := c.seal(plaintext, r.rand)
	if err != nil {
		return nil, err
	}
	s.st = c
	return out, nil
}
