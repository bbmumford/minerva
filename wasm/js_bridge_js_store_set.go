//go:build js && wasm

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"syscall/js"

	"github.com/bbmumford/minerva/crdt"
	"github.com/bbmumford/minerva/gossip"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/minerva/sdk"
)

func jsStoreSet(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 4 {
			return nil, fmt.Errorf("minerva: storeSet requires (nodeHandle, collectionName, key, value)")
		}
		handle := uint64(args[0].Float())
		colName := args[1].String()
		key := args[2].String()
		value := goBytes(args[3])

		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}
		ce, err := getCollectionByName(ne, colName)
		if err != nil {
			return nil, err
		}

		ce.lwwMap.Set(key, value)

		// Emit a state-change event so listeners are notified.
		ne.node.Events().Emit(sdk.Event{
			Type:       sdk.EventStateChange,
			Collection: ce.name,
			Key:        key,
			Value:      value,
		})

		return js.Undefined(), nil
	})
}

// ---------------------------------------------------------------------------
// jsStoreDelete — delete a key from a collection
// Args: (nodeHandle, collectionName, key) -> Promise<void>
// ---------------------------------------------------------------------------

func jsStoreDelete(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 3 {
			return nil, fmt.Errorf("minerva: storeDelete requires (nodeHandle, collectionName, key)")
		}
		handle := uint64(args[0].Float())
		colName := args[1].String()
		key := args[2].String()

		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}
		ce, err := getCollectionByName(ne, colName)
		if err != nil {
			return nil, err
		}

		ce.lwwMap.Delete(key)

		// Emit a state-change event for the deletion.
		ne.node.Events().Emit(sdk.Event{
			Type:       sdk.EventStateChange,
			Collection: ce.name,
			Key:        key,
			Value:      nil,
		})

		return js.Undefined(), nil
	})
}

// ---------------------------------------------------------------------------
// jsStoreAll — return all entries in a collection as a JS Map
// Args: (nodeHandle, collectionName) -> Promise<Map<string, Uint8Array>>
// ---------------------------------------------------------------------------

func jsStoreAll(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("minerva: storeAll requires (nodeHandle, collectionName)")
		}
		handle := uint64(args[0].Float())
		colName := args[1].String()

		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}
		ce, err := getCollectionByName(ne, colName)
		if err != nil {
			return nil, err
		}

		entries := ce.lwwMap.All()

		// Build a JS Map.
		jsMap := js.Global().Get("Map").New()
		for k, v := range entries {
			jsMap.Call("set", k, jsUint8Array(v))
		}

		return jsMap, nil
	})
}

// ---------------------------------------------------------------------------
// jsBroadcast — broadcast a message to all peers on a topic
// Args: (nodeHandle, topic, Uint8Array) -> Promise<void>
//
// Serialises the broadcast as a JSON envelope and emits a state-change event
// on the node's event bus. When gossip sync is wired, the SyncManager picks
// this up and pushes it to peers.
// ---------------------------------------------------------------------------

func jsBroadcast(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 3 {
			return nil, fmt.Errorf("minerva: broadcast requires (nodeHandle, topic, data)")
		}
		handle := uint64(args[0].Float())
		topic := args[1].String()
		data := goBytes(args[2])

		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}

		if !ne.node.Started() {
			return nil, fmt.Errorf("minerva: node not started")
		}

		// Wrap in a JSON envelope for peer consumption.
		envelope := struct {
			Topic  string `json:"topic"`
			PeerID string `json:"peerId"`
			Data   []byte `json:"data"`
		}{
			Topic:  topic,
			PeerID: string(ne.peerID),
			Data:   data,
		}

		payload, err := json.Marshal(envelope)
		if err != nil {
			return nil, fmt.Errorf("minerva: marshal broadcast: %w", err)
		}

		// Emit on the event bus — gossip sync picks this up for network delivery.
		ne.node.Events().Emit(sdk.Event{
			Type:       sdk.EventStateChange,
			Collection: topic,
			Key:        "__broadcast__",
			Value:      payload,
		})

		return js.Undefined(), nil
	})
}

// ---------------------------------------------------------------------------
// jsOnPeerConnect — register a JS callback for peer connect events
// Args: (nodeHandle, callback) -> void
// ---------------------------------------------------------------------------

func jsOnPeerConnect(_ js.Value, args []js.Value) interface{} {
	if len(args) < 2 {
		return js.Undefined()
	}
	handle := uint64(args[0].Float())
	callback := args[1]

	ne, err := getNode(handle)
	if err != nil {
		return js.Undefined()
	}

	ne.node.OnPeerConnect(func(peer sdk.Peer) {
		peerObj := map[string]interface{}{
			"id":      peer.ID,
			"petname": peer.Petname,
			"state":   peer.State.String(),
			"rttMs":   peer.RTTMs(),
		}
		callback.Invoke(js.ValueOf(peerObj))
	})

	return js.Undefined()
}

// ---------------------------------------------------------------------------
// jsOnPeerDisconnect — register a JS callback for peer disconnect events
// Args: (nodeHandle, callback) -> void
// ---------------------------------------------------------------------------

func jsOnPeerDisconnect(_ js.Value, args []js.Value) interface{} {
	if len(args) < 2 {
		return js.Undefined()
	}
	handle := uint64(args[0].Float())
	callback := args[1]

	ne, err := getNode(handle)
	if err != nil {
		return js.Undefined()
	}

	ne.node.OnPeerDisconnect(func(peerID string) {
		callback.Invoke(peerID)
	})

	return js.Undefined()
}

// ---------------------------------------------------------------------------
// jsOnStateChange — register a JS callback for collection state changes
// Args: (nodeHandle, collectionName, callback) -> void
// ---------------------------------------------------------------------------

func jsOnStateChange(_ js.Value, args []js.Value) interface{} {
	if len(args) < 3 {
		return js.Undefined()
	}
	handle := uint64(args[0].Float())
	collection := args[1].String()
	callback := args[2]

	ne, err := getNode(handle)
	if err != nil {
		return js.Undefined()
	}

	ne.node.OnStateChange(collection, func(key string, value []byte) {
		var jsVal js.Value
		if value != nil {
			jsVal = jsUint8Array(value)
		} else {
			jsVal = js.Null()
		}
		callback.Invoke(key, jsVal)
	})

	return js.Undefined()
}

// ---------------------------------------------------------------------------
// jsGetPeerID — return the node's peer ID string
// Args: (nodeHandle) -> string
// ---------------------------------------------------------------------------

func jsGetPeerID(_ js.Value, args []js.Value) interface{} {
	if len(args) < 1 {
		return js.Null()
	}
	handle := uint64(args[0].Float())

	ne, err := getNode(handle)
	if err != nil {
		return js.Null()
	}

	return js.ValueOf(string(ne.peerID))
}

// ---------------------------------------------------------------------------
// jsExportIdentity — export the node's identity as a 24-word mnemonic
// Args: (nodeHandle) -> Promise<string>
// ---------------------------------------------------------------------------

func jsExportIdentity(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("minerva: exportIdentity requires a node handle")
		}
		handle := uint64(args[0].Float())

		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}

		mnemonic, err := identity.ToMnemonic(ne.keypair)
		if err != nil {
			return nil, fmt.Errorf("minerva: export identity: %w", err)
		}

		return js.ValueOf(mnemonic), nil
	})
}

// ---------------------------------------------------------------------------
// jsImportIdentity — import an identity from a 24-word mnemonic and replace
// the node's current keypair.
// Args: (nodeHandle, mnemonic) -> Promise<string> (new peer ID)
// ---------------------------------------------------------------------------

func jsImportIdentity(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 2 {
			return nil, fmt.Errorf("minerva: importIdentity requires (nodeHandle, mnemonic)")
		}
		handle := uint64(args[0].Float())
		mnemonic := args[1].String()

		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}

		if ne.node.Started() {
			return nil, fmt.Errorf("minerva: cannot import identity while node is running")
		}

		kp, err := identity.FromMnemonic(mnemonic)
		if err != nil {
			return nil, fmt.Errorf("minerva: import identity: %w", err)
		}

		newPeerID := identity.PeerIDFromPublicKey(kp.PublicKey)
		ne.keypair = kp
		ne.peerID = newPeerID
		ne.hlc = crdt.NewHLC(string(newPeerID))

		return js.ValueOf(string(newPeerID)), nil
	})
}

// joinMesh joins the mesh through the first of the node's relays that
// answers: it opens the relay's WebSocket, joins through it with a node keyed
// by the bridge's identity (the browser has no device key), wires that node
// into the minerva node, and starts syncing the registered collections over
// it. Every relay failing fails the start, with each relay's reason.
func joinMesh(ctx context.Context, ne *nodeEntry) error {
	var errs []error
	for _, url := range ne.relays {
		session, err := joinRelay(ctx, ne.keypair, url)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", url, err))
			continue
		}
		sm := gossip.NewSyncManager(session.Node(), ne.appID, ne.node.Store(), ne.node.Events(), ne.keypair)
		if err := sm.Start(ctx); err != nil {
			_ = session.Close()
			return fmt.Errorf("minerva: sync over relay %s: %w", url, err)
		}
		ne.node.SetSwarmNode(session.Node())
		ne.session, ne.syncer = session, sm
		return nil
	}
	return fmt.Errorf("minerva: no relay answered: %w", errors.Join(errs...))
}

// joinRelay opens one relay's WebSocket within relayDialTimeout and joins the
// mesh through it. The session lives on ctx, the node's own (startNode's,
// cancelled by stopNode): it ends with the node or when the relay connection
// ends, never when the dial's bound passes.
func joinRelay(ctx context.Context, kp *identity.Keypair, url string) (*sdk.RelaySession, error) {
	dctx, cancel := context.WithTimeout(ctx, relayDialTimeout)
	conn, err := sdk.DialRelay(dctx, url)
	cancel()
	if err != nil {
		return nil, err
	}
	return sdk.JoinRelay(ctx, kp, conn)
}

// leaveMesh stops the collection sync, unwires the session's node from the
// minerva node and closes the session, which stops the node and ends the
// relay connection.
func leaveMesh(ne *nodeEntry) {
	if ne.syncer != nil {
		_ = ne.syncer.Stop()
		ne.syncer = nil
	}
	if ne.session != nil {
		ne.node.SetSwarmNode(nil)
		_ = ne.session.Close()
		ne.session = nil
	}
}
