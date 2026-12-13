/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package gossip

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"

	gossippb "github.com/bbmumford/minerva/gossip/proto"
	"github.com/bbmumford/minerva/identity"
)

// deltaDomain separates a delta's signature from every other signature a
// minerva identity makes.
const deltaDomain = "minerva/crdt-delta/v1"

var (
	// errNoWriter is returned by SyncManager.Start and RumorPusher.Start
	// without the writer identity every pushed delta is signed by.
	errNoWriter = errors.New("gossip: pushing deltas needs the writer's minerva identity key")
	// errDeltaUnsigned refuses a delta that carries no writer key or no
	// signature.
	errDeltaUnsigned = errors.New("gossip: the delta carries no writer signature")
	// errDeltaForged refuses a delta whose signature does not verify under
	// the writer key it carries, for the app its envelope names.
	errDeltaForged = errors.New("gossip: the delta's signature does not verify under its writer's key")
)

// checkWriter reports whether kp can sign deltas.
func checkWriter(kp *identity.Keypair) error {
	if kp == nil || len(kp.PrivateKey) != ed25519.PrivateKeySize || len(kp.PublicKey) != ed25519.PublicKeySize {
		return errNoWriter
	}
	return nil
}

// deltaSigningBytes is what a delta's writer signs: the domain, the app the
// envelope names (so a delta does not replay into another app), and the
// delta's fields 1-8, each variable field length-prefixed so no two field
// sequences encode alike.
func deltaSigningBytes(appID string, d *gossippb.CRDTDelta) []byte {
	var b []byte
	put := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	put([]byte(deltaDomain))
	put([]byte(appID))
	put([]byte(d.GetCollection()))
	b = binary.BigEndian.AppendUint32(b, uint32(d.GetCrdtType()))
	put([]byte(d.GetKey()))
	put(d.GetValue())
	b = binary.BigEndian.AppendUint64(b, d.GetHlc())
	put([]byte(d.GetNodeId()))
	if d.GetTombstone() {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	put(d.GetWriterPubKey())
	return b
}

// signDelta names kp as d's writer and signs d for appID.
func signDelta(appID string, d *gossippb.CRDTDelta, kp *identity.Keypair) {
	d.WriterPubKey = append([]byte(nil), kp.PublicKey...)
	d.Signature = ed25519.Sign(kp.PrivateKey, deltaSigningBytes(appID, d))
}

// verifyDelta admits d only when it carries its writer's key and that key's
// signature over d for appID.
func verifyDelta(appID string, d *gossippb.CRDTDelta) error {
	if len(d.GetWriterPubKey()) != ed25519.PublicKeySize || len(d.GetSignature()) != ed25519.SignatureSize {
		return errDeltaUnsigned
	}
	if !ed25519.Verify(ed25519.PublicKey(d.GetWriterPubKey()), deltaSigningBytes(appID, d), d.GetSignature()) {
		return errDeltaForged
	}
	return nil
}
