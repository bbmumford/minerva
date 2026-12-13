/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"sync"

	"github.com/ORBTR/aether"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/swarm"
)

// MarketNode is the node a host shares across the marketplace: minerva's
// broadcasts, plutus's and mercury's topics, and mercury's storage requests
// all go through it. The node swarm.New returns implements it.
type MarketNode interface {
	swarm.Node
	swarm.Broadcaster
	swarm.Requester
}

// ComposeSwarmNode builds a browser's marketplace node over t, the browser's
// connection to its relay. A browser has no device key, so the node is keyed
// by the minerva identity kp. Its trust check is VerifiedRecordTrust: it
// admits any record whose signature and key binding verify, whoever signed
// it, as a host's marketplace does; authorship is proved by the signature
// every marketplace payload carries, which the payload's handler verifies.
// The relay is the browser's only peer (t sends only to the peer its hello
// proved), so every record arrives through it. The caller starts the node
// and runs t (JoinRelay does both). kp and t are required, and t must be
// keyed by kp: its hello proves kp's NodeID, which is the node's.
func ComposeSwarmNode(kp *identity.Keypair, t *ConnTransport) (MarketNode, error) {
	if kp == nil || len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("minerva: a browser's swarm node needs the minerva identity key")
	}
	if t == nil {
		return nil, errors.New("minerva: a browser's swarm node needs its relay connection")
	}
	id, err := nodeIDOf(kp.PrivateKey.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	if t.LocalID() != id {
		return nil, fmt.Errorf("minerva: the relay connection is keyed for %s, not the identity's node %s", t.LocalID(), id)
	}
	n, err := swarm.New(swarm.Config{PrivKey: kp.PrivateKey, TrustCheck: VerifiedRecordTrust})
	if err != nil {
		return nil, err
	}
	mn, ok := n.(MarketNode)
	if !ok {
		return nil, errors.New("minerva: the swarm node does not broadcast and answer requests")
	}
	if err := swarm.Wire(n, t); err != nil {
		return nil, err
	}
	return mn, nil
}

// nodeIDOf returns the swarm NodeID of pub: its aether NodeID, which swarm
// binds every record's NodeID to.
func nodeIDOf(pub ed25519.PublicKey) (swarm.NodeID, error) {
	id, err := aether.NewNodeID(pub)
	if err != nil {
		return "", fmt.Errorf("minerva: the key has no NodeID: %w", err)
	}
	return swarm.NodeID(id), nil
}

// isNilInterface reports whether v is nil or an interface holding a nil
// pointer, map, slice, func or channel: a typed nil passes a v == nil check,
// and the first method call on it dereferences nil.
func isNilInterface(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return rv.IsNil()
	}
	return false
}

// maxConnFrame bounds one frame a ConnTransport reads; a longer length prefix
// ends the connection rather than allocating it.
const maxConnFrame = 1 << 20

// The hello. Each side sends an offer: helloVersion, its 32-byte public key,
// a fresh 32-byte nonce and the NodeID it claims. Each side then sends a
// proof: its signature over helloDomain, the peer's nonce, its own nonce, its
// own key and the peer's key. A side accepts the peer only when the claimed
// NodeID is the NodeID of the offered key and the proof verifies under that
// key over this connection's two nonces, so the peer has shown it holds the
// key its NodeID names, now: a proof recorded from another connection signs
// another nonce of ours.
const (
	helloVersion   = 1
	helloNonceSize = 32
	// maxHelloBytes bounds an offer: version, key, nonce and a NodeID.
	maxHelloBytes = 1 + ed25519.PublicKeySize + helloNonceSize + 256
	helloDomain   = "minerva/swarm-conn-hello/v1"
)

var (
	// ErrNotThePeer is returned by ConnTransport.Send for a NodeID other than
	// the connection's peer.
	ErrNotThePeer = errors.New("minerva: the connection does not reach that node")
	// ErrHelloForged is returned by Run when the peer's offer names a NodeID
	// that is not its key's, or offers this node's own key.
	ErrHelloForged = errors.New("minerva: the peer's hello claims a NodeID its key does not name")
	// ErrHelloUnproved is returned by Run when the peer's proof does not
	// verify over this connection's nonces under the key it offered.
	ErrHelloUnproved = errors.New("minerva: the peer's hello proof does not verify")
	// ErrUnverifiedRecord is returned by VerifiedRecordTrust for a record
	// whose signature or key binding does not verify.
	ErrUnverifiedRecord = errors.New("minerva: the record's signature or key binding does not verify")
)

// VerifiedRecordTrust is a browser node's swarm trust check: it admits a
// record exactly when swarm.VerifyRecord does (signed by the key its NodeID,
// or for an observer attestation its ObserverNodeID, names) and refuses every
// other. swarm's inbound gate applies the same check before any trust check;
// this one states the browser's rule itself, so the rule does not depend on
// the gate's order. Who wrote a marketplace payload is the payload's own
// signature's to prove, checked by the handler that decodes it.
func VerifiedRecordTrust(rec swarm.Record) error {
	if !swarm.VerifyRecord(rec) {
		return ErrUnverifiedRecord
	}
	return nil
}

// ConnTransport is a swarm.Transport over one connection to one peer: a
// browser's WebSocket to the relay node it reaches the mesh through, or one
// browser's connection on the relay (RelayTransport). Every frame travels as
// a 4-byte big-endian length and the frame's bytes. Run first exchanges the
// hello, which authenticates the peer; the peer is published (Peers,
// OnPeerJoin, Authenticated) and frames are read only after that.
type ConnTransport struct {
	priv  ed25519.PrivateKey
	local swarm.NodeID
	conn  net.Conn

	wmu sync.Mutex // one frame on the wire at a time

	mu      sync.RWMutex
	peer    swarm.NodeID
	onRecv  func(from swarm.NodeID, frame []byte)
	onJoin  func(id swarm.NodeID)
	onLeave func(id swarm.NodeID)

	authOnce sync.Once
	authed   chan struct{}
}

// NewConnTransport returns the transport over conn for the node keyed by
// priv: its hello proves priv's NodeID. Wire it to the node (swarm.Wire),
// then run Run.
func NewConnTransport(priv ed25519.PrivateKey, conn net.Conn) (*ConnTransport, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("minerva: a connection transport needs the node's private key")
	}
	if isNilInterface(conn) {
		return nil, errors.New("minerva: a connection transport needs a connection")
	}
	id, err := nodeIDOf(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	return &ConnTransport{priv: priv, local: id, conn: conn, authed: make(chan struct{})}, nil
}

// Run exchanges the hello and, once it has authenticated the peer, reports
// the peer joined and delivers every frame it reads until the connection
// ends, when it reports the peer gone and returns the reason. A hello that
// fails ends the connection with ErrHelloForged or ErrHelloUnproved, and the
// peer is never published.
func (t *ConnTransport) Run() error {
	peer, err := t.hello()
	if err != nil {
		_ = t.conn.Close()
		return err
	}
	t.mu.Lock()
	t.peer = peer
	join := t.onJoin
	t.mu.Unlock()
	t.authOnce.Do(func() { close(t.authed) })
	if join != nil {
		join(peer)
	}
	defer func() {
		t.mu.Lock()
		t.peer = ""
		leave := t.onLeave
		t.mu.Unlock()
		if leave != nil {
			leave(peer)
		}
	}()
	for {
		frame, err := t.read(maxConnFrame)
		if err != nil {
			return err
		}
		t.mu.RLock()
		recv := t.onRecv
		t.mu.RUnlock()
		if recv != nil {
			recv(peer, frame)
		}
	}
}

// hello runs both halves of the hello and returns the peer it proved.
func (t *ConnTransport) hello() (swarm.NodeID, error) {
	pub := t.priv.Public().(ed25519.PublicKey)
	nonce := make([]byte, helloNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("minerva: hello nonce: %w", err)
	}
	offer, err := t.exchange(helloOffer(pub, nonce, t.local), maxHelloBytes)
	if err != nil {
		return "", err
	}
	peerPub, peerNonce, peer, err := parseHelloOffer(offer)
	if err != nil {
		return "", err
	}
	if bytes.Equal(peerPub, pub) {
		return "", ErrHelloForged
	}
	if want, err := nodeIDOf(peerPub); err != nil || want != peer {
		return "", ErrHelloForged
	}
	proof, err := t.exchange(ed25519.Sign(t.priv, helloProofMessage(peerNonce, nonce, pub, peerPub)), ed25519.SignatureSize)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(peerPub, helloProofMessage(nonce, peerNonce, peerPub, pub), proof) {
		return "", ErrHelloUnproved
	}
	return peer, nil
}

// exchange writes out while it reads the peer's frame: on an unbuffered
// connection both sides writing first would wait on each other.
func (t *ConnTransport) exchange(out []byte, limit int) ([]byte, error) {
	sent := make(chan error, 1)
	go func() { sent <- t.write(out) }()
	in, err := t.read(limit)
	if err != nil {
		return nil, err
	}
	if err := <-sent; err != nil {
		return nil, err
	}
	return in, nil
}

// helloOffer encodes one side's offer.
func helloOffer(pub ed25519.PublicKey, nonce []byte, id swarm.NodeID) []byte {
	b := make([]byte, 0, 1+len(pub)+len(nonce)+len(id))
	b = append(b, helloVersion)
	b = append(b, pub...)
	b = append(b, nonce...)
	return append(b, id...)
}

// parseHelloOffer decodes a peer's offer.
func parseHelloOffer(b []byte) (ed25519.PublicKey, []byte, swarm.NodeID, error) {
	const fixed = 1 + ed25519.PublicKeySize + helloNonceSize
	if len(b) <= fixed || b[0] != helloVersion {
		return nil, nil, "", fmt.Errorf("minerva: the peer's hello is not a version %d offer", helloVersion)
	}
	pub := ed25519.PublicKey(append([]byte(nil), b[1:1+ed25519.PublicKeySize]...))
	nonce := append([]byte(nil), b[1+ed25519.PublicKeySize:fixed]...)
	return pub, nonce, swarm.NodeID(b[fixed:]), nil
}

// helloProofMessage is what a side signs: the domain, the nonce its peer
// sent (the challenge), its own nonce, its own key and its peer's key.
func helloProofMessage(challenge, ownNonce []byte, ownPub, peerPub ed25519.PublicKey) []byte {
	m := make([]byte, 0, len(helloDomain)+len(challenge)+len(ownNonce)+len(ownPub)+len(peerPub))
	m = append(m, helloDomain...)
	m = append(m, challenge...)
	m = append(m, ownNonce...)
	m = append(m, ownPub...)
	return append(m, peerPub...)
}

// Authenticated is closed once the hello has proved the peer.
func (t *ConnTransport) Authenticated() <-chan struct{} { return t.authed }

// Peer returns the NodeID the hello proved, or "" before it has or after the
// connection ended.
func (t *ConnTransport) Peer() swarm.NodeID {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.peer
}

// Close ends the connection; Run then returns.
func (t *ConnTransport) Close() error { return t.conn.Close() }

func (t *ConnTransport) write(frame []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	buf := make([]byte, 4+len(frame))
	binary.BigEndian.PutUint32(buf, uint32(len(frame)))
	copy(buf[4:], frame)
	_, err := t.conn.Write(buf)
	return err
}

func (t *ConnTransport) read(limit int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(t.conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if int64(n) > int64(limit) {
		return nil, fmt.Errorf("minerva: a %d-byte frame exceeds the %d-byte bound", n, limit)
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(t.conn, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

// LocalID implements swarm.Transport.
func (t *ConnTransport) LocalID() swarm.NodeID { return t.local }

// Send implements swarm.Transport: it writes frame to the peer, and refuses
// any other NodeID and a peer the hello has not authenticated.
func (t *ConnTransport) Send(to swarm.NodeID, frame []byte) error {
	t.mu.RLock()
	peer := t.peer
	t.mu.RUnlock()
	if peer == "" || to != peer {
		return ErrNotThePeer
	}
	return t.write(frame)
}

// Broadcast implements swarm.Transport: the one peer is every peer.
func (t *ConnTransport) Broadcast(frame []byte) error {
	t.mu.RLock()
	peer := t.peer
	t.mu.RUnlock()
	if peer == "" {
		return nil
	}
	return t.write(frame)
}

// Peers implements swarm.Transport.
func (t *ConnTransport) Peers() []swarm.NodeID {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.peer == "" {
		return nil
	}
	return []swarm.NodeID{t.peer}
}

// OnReceive implements swarm.Transport.
func (t *ConnTransport) OnReceive(fn func(from swarm.NodeID, frame []byte)) {
	t.mu.Lock()
	t.onRecv = fn
	t.mu.Unlock()
}

// OnPeerJoin implements swarm.Transport.
func (t *ConnTransport) OnPeerJoin(fn func(id swarm.NodeID)) {
	t.mu.Lock()
	t.onJoin = fn
	t.mu.Unlock()
}

// OnPeerLeave implements swarm.Transport.
func (t *ConnTransport) OnPeerLeave(fn func(id swarm.NodeID)) {
	t.mu.Lock()
	t.onLeave = fn
	t.mu.Unlock()
}

var _ swarm.Transport = (*ConnTransport)(nil)
