/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// kdfRootStep derives a (newRootKey, chainKey) pair from the previous
// rootKey and a DH output using HKDF-SHA256.
func kdfRootStep(rootKey, dhOutput []byte) ([32]byte, [32]byte, error) {
	var outRoot, outChain [32]byte
	r := hkdf.New(sha256.New, dhOutput, rootKey, []byte(kdfInfoRootChain))
	if _, err := io.ReadFull(r, outRoot[:]); err != nil {
		return outRoot, outChain, fmt.Errorf("messaging: hkdf root: %w", err)
	}
	if _, err := io.ReadFull(r, outChain[:]); err != nil {
		return outRoot, outChain, fmt.Errorf("messaging: hkdf chain: %w", err)
	}
	return outRoot, outChain, nil
}

// kdfFirstTurn derives H's first-turn chain key from its first-turn DH output,
// salted by RK0.
func kdfFirstTurn(rk0 [32]byte, dhOutput []byte) ([32]byte, error) {
	var ck [32]byte
	r := hkdf.New(sha256.New, dhOutput, rk0[:], []byte(kdfInfoFirstTurn))
	if _, err := io.ReadFull(r, ck[:]); err != nil {
		return ck, fmt.Errorf("messaging: hkdf first turn: %w", err)
	}
	return ck, nil
}

// advanceChain advances a symmetric chain key one step and returns the
// resulting (messageKey, nextChainKey). Uses HMAC-SHA256 as a PRF, which
// is sufficient for forward secrecy: given the chain key at step N, an
// attacker cannot recover the chain key at step N-1.
func advanceChain(chainKey [32]byte) (msgKey, nextChain [32]byte) {
	// msgKey = HMAC(chainKey, 0x01)
	m := hmac.New(sha256.New, chainKey[:])
	m.Write([]byte{0x01})
	copy(msgKey[:], m.Sum(nil))
	// nextChain = HMAC(chainKey, 0x02)
	m = hmac.New(sha256.New, chainKey[:])
	m.Write([]byte{0x02})
	copy(nextChain[:], m.Sum(nil))
	return
}

// deriveMsgKey expands a 32-byte symmetric-ratchet output into a
// ChaCha20-Poly1305 key + 12-byte nonce pair using HKDF.
func deriveMsgKey(msgRoot [32]byte) (key [32]byte, nonce [12]byte, err error) {
	r := hkdf.New(sha256.New, msgRoot[:], nil, []byte(kdfInfoMsgKey))
	if _, err = io.ReadFull(r, key[:]); err != nil {
		return
	}
	if _, err = io.ReadFull(r, nonce[:]); err != nil {
		return
	}
	return
}

// seal encrypts plaintext on the sending chain and returns
// ratchetHeader || AEAD ciphertext, the header as associated data.
func (st *ratchetState) seal(plaintext []byte, rnd io.Reader) ([]byte, error) {
	if !st.sendChainSet {
		if err := st.rotate(rnd); err != nil {
			return nil, err
		}
		if err := st.dhSend(); err != nil {
			return nil, err
		}
	}
	msgRoot, next := advanceChain(st.sendChain)
	st.sendChain = next
	header := &ratchetHeader{Pub: st.selfPub, PrevN: st.prevSendN, N: st.sendN}
	if st.firstTurnSend {
		header.Pub = st.firstTurnPub
	}
	st.sendN++

	key, nonce, err := deriveMsgKey(msgRoot)
	if err != nil {
		return nil, fmt.Errorf("messaging: derive msg key: %w", err)
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, fmt.Errorf("messaging: chacha20poly1305: %w", err)
	}
	hdrBytes := header.marshal()
	ct := aead.Seal(nil, nonce[:], plaintext, hdrBytes)
	out := make([]byte, 0, len(hdrBytes)+len(ct))
	out = append(out, hdrBytes...)
	return append(out, ct...), nil
}

// openMsgRoot derives the AEAD key+nonce from a 32-byte chain-advance
// result (msgRoot) and opens the ciphertext with the header as AAD.
func openMsgRoot(msgRoot [32]byte, aad, body []byte) ([]byte, error) {
	key, nonce, err := deriveMsgKey(msgRoot)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce[:], body, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRatchetDecryptFailed, err)
	}
	return pt, nil
}
