/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
)

// startKeys are the values a member derives alone for a session with one
// other member: its role, its identity scalar, the other member's identity
// X25519 public key and the first root key RK0.
type startKeys struct {
	low     bool
	ownX    [32]byte
	remoteX [32]byte
	rk0     [32]byte
}

// deriveStartKeys derives the start keys from the member's own Ed25519 key
// and the other member's PeerID. L is the member whose PeerID (lowercase hex)
// is the lower; a session with oneself is refused.
func deriveStartKeys(own ed25519.PrivateKey, peer PeerID) (startKeys, error) {
	var k startKeys
	if len(own) != ed25519.PrivateKeySize {
		return k, fmt.Errorf("%w: no identity key", ErrRatchetSessionMissing)
	}
	remoteEd, err := peerIDFromHex(peer)
	if err != nil {
		return k, fmt.Errorf("%w: %v", ErrRatchetSessionMissing, err)
	}
	ownHex := hex.EncodeToString(own.Public().(ed25519.PublicKey))
	remoteHex := hex.EncodeToString(remoteEd)
	if ownHex == remoteHex {
		return k, fmt.Errorf("%w: a session with oneself", ErrRatchetSessionMissing)
	}
	ownX, err := ed25519PrivateToX25519(own)
	if err != nil {
		return k, fmt.Errorf("%w: %v", ErrRatchetSessionMissing, err)
	}
	remoteX, err := ed25519PublicToX25519(ed25519.PublicKey(remoteEd))
	if err != nil {
		return k, fmt.Errorf("%w: %v", ErrRatchetSessionMissing, err)
	}
	shared, err := sharedSecret(own, ed25519.PublicKey(remoteEd))
	if err != nil {
		return k, fmt.Errorf("%w: identity agreement: %v", ErrRatchetSessionMissing, err)
	}
	k.low = ownHex < remoteHex
	k.ownX = *ownX
	k.remoteX = *remoteX
	k.rk0 = sha256.Sum256(append([]byte(ratchetSeedLabel), shared...))
	return k, nil
}

// newStartState makes a member's start state: L's E_L and first sending
// chain with an open first-turn slot, or H's identity ratchet key and its
// first-turn chain from a fresh E_H0. rnd supplies the fresh ratchet keys.
func newStartState(k startKeys, rnd io.Reader) (ratchetState, error) {
	st := ratchetState{rootKey: k.rk0, skipped: make(map[skippedKey][32]byte)}
	if k.low {
		if err := st.rotate(rnd); err != nil {
			return ratchetState{}, err
		}
		st.remotePub = k.remoteX
		st.remotePubSet = true
		if err := st.dhSend(); err != nil {
			return ratchetState{}, err
		}
		st.slotOpen = true
		st.idPriv = k.ownX
		st.rk0 = k.rk0
		return st, nil
	}
	st.selfPriv = k.ownX
	pub, err := curve25519.X25519(st.selfPriv[:], curve25519.Basepoint)
	if err != nil {
		return ratchetState{}, fmt.Errorf("messaging: ratchet identity pub: %w", err)
	}
	copy(st.selfPub[:], pub)
	var first [32]byte
	if err := clampedKey(rnd, &first); err != nil {
		return ratchetState{}, err
	}
	firstPub, err := curve25519.X25519(first[:], curve25519.Basepoint)
	if err != nil {
		return ratchetState{}, fmt.Errorf("messaging: ratchet first-turn pub: %w", err)
	}
	shared, err := curve25519.X25519(first[:], k.remoteX[:])
	if err != nil {
		return ratchetState{}, fmt.Errorf("messaging: ratchet first-turn DH: %w", err)
	}
	ck, err := kdfFirstTurn(k.rk0, shared)
	if err != nil {
		return ratchetState{}, err
	}
	st.sendChain = ck
	st.sendChainSet = true
	st.firstTurnSend = true
	copy(st.firstTurnPub[:], firstPub)
	return st, nil
}

// clampedKey reads a fresh X25519 scalar from rnd, clamped per RFC 7748.
func clampedKey(rnd io.Reader, out *[32]byte) error {
	if _, err := io.ReadFull(rnd, out[:]); err != nil {
		return fmt.Errorf("messaging: ratchet keygen: %w", err)
	}
	out[0] &= 248
	out[31] &= 127
	out[31] |= 64
	return nil
}

// rotate draws a fresh DH ratchet key pair from rnd.
func (st *ratchetState) rotate(rnd io.Reader) error {
	if err := clampedKey(rnd, &st.selfPriv); err != nil {
		return err
	}
	pub, err := curve25519.X25519(st.selfPriv[:], curve25519.Basepoint)
	if err != nil {
		return fmt.Errorf("messaging: ratchet derive pub: %w", err)
	}
	copy(st.selfPub[:], pub)
	return nil
}

// dhSend takes a DH send step: the current key pair against the other
// member's current ratchet public key under the root key gives the next
// root key and a new sending chain.
func (st *ratchetState) dhSend() error {
	if !st.remotePubSet {
		return fmt.Errorf("messaging: ratchet send DH: remote pub unset")
	}
	shared, err := curve25519.X25519(st.selfPriv[:], st.remotePub[:])
	if err != nil {
		return fmt.Errorf("messaging: ratchet send DH: %w", err)
	}
	newRoot, newChain, err := kdfRootStep(st.rootKey[:], shared)
	if err != nil {
		return err
	}
	st.rootKey = newRoot
	st.sendChain = newChain
	st.sendChainSet = true
	st.firstTurnSend = false
	st.prevSendN = st.sendN
	st.sendN = 0
	return nil
}

// dhRecv takes a DH receive step on the other member's new ratchet public
// key: a new root key and receiving chain.
func (st *ratchetState) dhRecv(remotePub [32]byte) error {
	shared, err := curve25519.X25519(st.selfPriv[:], remotePub[:])
	if err != nil {
		return fmt.Errorf("messaging: ratchet recv DH: %w", err)
	}
	newRoot, newChain, err := kdfRootStep(st.rootKey[:], shared)
	if err != nil {
		return err
	}
	st.rootKey = newRoot
	st.recvChain = newChain
	st.recvChainSet = true
	st.recvN = 0
	st.remotePub = remotePub
	st.remotePubSet = true
	return nil
}
