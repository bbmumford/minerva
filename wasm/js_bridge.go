//go:build js && wasm

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package main

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall/js"
	"time"

	"github.com/bbmumford/minerva/crdt"
	"github.com/bbmumford/minerva/gossip"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/minerva/sdk"
)

// relayDialTimeout bounds opening one relay's WebSocket; JoinRelay bounds
// the hello that follows (sdk.RelayHelloTimeout).
const relayDialTimeout = 10 * time.Second

// handleCounter provides monotonically increasing handle IDs for node and
// collection instances exposed to JavaScript.
var handleCounter atomic.Uint64

// nodeEntry holds a node instance alongside its keypair and per-collection
// CRDT data structures.
type nodeEntry struct {
	node     *sdk.Node
	keypair  *identity.Keypair
	peerID   identity.PeerID
	hlc      *crdt.HLC
	cancel   context.CancelFunc
	colMu    sync.RWMutex
	colByID  map[uint64]*collectionEntry // handle -> collection
	colByNam map[string]*collectionEntry // name   -> collection

	// appID and relays are the config's; startNode joins the mesh through
	// the first relay that answers.
	appID  string
	relays []string
	// session is the node's place in the mesh through a relay, and syncer
	// carries the registered collections over the session's node; both
	// exist from startNode to stopNode when relays were configured.
	session *sdk.RelaySession
	syncer  *gossip.SyncManager
}

// collectionEntry wraps an LWWMap instance that backs a registered collection.
type collectionEntry struct {
	handle   uint64
	name     string
	crdtType sdk.CRDTType
	lwwMap   *crdt.LWWMap
}

var (
	nodesMu sync.RWMutex
	nodes   = make(map[uint64]*nodeEntry)
)

// nextHandle returns a unique non-zero handle.
func nextHandle() uint64 {
	return handleCounter.Add(1)
}

// registerAll exposes the Minerva API as window.Minerva in the browser.
func registerAll() {
	minerva := map[string]interface{}{
		"createNode":         js.FuncOf(jsCreateNode),
		"startNode":          js.FuncOf(jsStartNode),
		"stopNode":           js.FuncOf(jsStopNode),
		"registerCollection": js.FuncOf(jsRegisterCollection),
		"storeGet":           js.FuncOf(jsStoreGet),
		"storeSet":           js.FuncOf(jsStoreSet),
		"storeDelete":        js.FuncOf(jsStoreDelete),
		"storeAll":           js.FuncOf(jsStoreAll),
		"broadcast":          js.FuncOf(jsBroadcast),
		"onPeerConnect":      js.FuncOf(jsOnPeerConnect),
		"onPeerDisconnect":   js.FuncOf(jsOnPeerDisconnect),
		"onStateChange":      js.FuncOf(jsOnStateChange),
		"getPeerID":          js.FuncOf(jsGetPeerID),
		"exportIdentity":     js.FuncOf(jsExportIdentity),
		"importIdentity":     js.FuncOf(jsImportIdentity),
	}
	js.Global().Set("Minerva", js.ValueOf(minerva))
}

// ---------------------------------------------------------------------------
// Promise wrapper
// ---------------------------------------------------------------------------

// promiseWrapper creates a JS Promise that executes fn on a goroutine.
// The returned value is resolved with the result or rejected with the error.
func promiseWrapper(fn func() (interface{}, error)) interface{} {
	handler := js.FuncOf(func(this js.Value, args []js.Value) interface{} {
		resolve := args[0]
		reject := args[1]
		go func() {
			result, err := fn()
			if err != nil {
				reject.Invoke(err.Error())
				return
			}
			resolve.Invoke(result)
		}()
		return nil
	})
	return js.Global().Get("Promise").New(handler)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// getNode retrieves a nodeEntry by handle, returning an error if not found.
func getNode(handle uint64) (*nodeEntry, error) {
	nodesMu.RLock()
	defer nodesMu.RUnlock()
	ne, ok := nodes[handle]
	if !ok {
		return nil, fmt.Errorf("minerva: node handle %d not found", handle)
	}
	return ne, nil
}

// getCollection retrieves a collectionEntry from a node by handle.
func getCollection(ne *nodeEntry, colHandle uint64) (*collectionEntry, error) {
	ne.colMu.RLock()
	defer ne.colMu.RUnlock()
	ce, ok := ne.colByID[colHandle]
	if !ok {
		return nil, fmt.Errorf("minerva: collection handle %d not found", colHandle)
	}
	return ce, nil
}

// getCollectionByName retrieves a collectionEntry from a node by name.
func getCollectionByName(ne *nodeEntry, name string) (*collectionEntry, error) {
	ne.colMu.RLock()
	defer ne.colMu.RUnlock()
	ce, ok := ne.colByNam[name]
	if !ok {
		return nil, fmt.Errorf("minerva: collection %q not found", name)
	}
	return ce, nil
}

// parseCRDTType converts a JS string to an sdk.CRDTType.
func parseCRDTType(s string) (sdk.CRDTType, error) {
	switch s {
	case "lww_register":
		return sdk.TypeLWWRegister, nil
	case "lww_map":
		return sdk.TypeLWWMap, nil
	case "or_set":
		return sdk.TypeORSet, nil
	case "g_counter":
		return sdk.TypeGCounter, nil
	case "pn_counter":
		return sdk.TypePNCounter, nil
	default:
		return 0, fmt.Errorf("minerva: unknown CRDT type %q", s)
	}
}

// goBytes copies a JS Uint8Array into a Go byte slice.
func goBytes(v js.Value) []byte {
	length := v.Get("length").Int()
	buf := make([]byte, length)
	js.CopyBytesToGo(buf, v)
	return buf
}

// jsUint8Array copies a Go byte slice into a new JS Uint8Array.
func jsUint8Array(data []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(data))
	js.CopyBytesToJS(arr, data)
	return arr
}

// ---------------------------------------------------------------------------
// jsCreateNode — parse config from JS object, create node, return handle
// ---------------------------------------------------------------------------

func jsCreateNode(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		var opts []sdk.NodeOption
		var appID string
		var relays []string

		// Parse config if provided.
		if len(args) > 0 && !args[0].IsUndefined() && !args[0].IsNull() {
			cfg := args[0]

			if v := cfg.Get("appId"); !v.IsUndefined() && !v.IsNull() {
				appID = v.String()
				opts = append(opts, sdk.WithAppID(appID))
			}
			if v := cfg.Get("maxPeers"); !v.IsUndefined() && !v.IsNull() {
				opts = append(opts, sdk.WithMaxPeers(v.Int()))
			}
			if v := cfg.Get("persistencePath"); !v.IsUndefined() && !v.IsNull() {
				opts = append(opts, sdk.WithPersistencePath(v.String()))
			}
			if v := cfg.Get("identityPath"); !v.IsUndefined() && !v.IsNull() {
				opts = append(opts, sdk.WithIdentityPath(v.String()))
			}

			// Bootstrap relays: array of strings.
			if v := cfg.Get("relays"); !v.IsUndefined() && !v.IsNull() {
				length := v.Get("length").Int()
				for i := range length {
					relays = append(relays, v.Index(i).String())
					opts = append(opts, sdk.WithRelay(v.Index(i).String()))
				}
			}
		}

		node := sdk.NewNode(opts...)

		// Generate a keypair for this node.
		kp, err := identity.Generate()
		if err != nil {
			return nil, fmt.Errorf("minerva: generate keypair: %w", err)
		}
		peerID := identity.PeerIDFromPublicKey(kp.PublicKey)
		hlc := crdt.NewHLC(string(peerID))

		handle := nextHandle()

		ne := &nodeEntry{
			node:     node,
			keypair:  kp,
			peerID:   peerID,
			hlc:      hlc,
			colByID:  make(map[uint64]*collectionEntry),
			colByNam: make(map[string]*collectionEntry),
			appID:    appID,
			relays:   relays,
		}

		nodesMu.Lock()
		nodes[handle] = ne
		nodesMu.Unlock()

		return js.ValueOf(float64(handle)), nil
	})
}

// ---------------------------------------------------------------------------
// jsStartNode — start the node (returns Promise)
// ---------------------------------------------------------------------------

func jsStartNode(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("minerva: startNode requires a node handle")
		}
		handle := uint64(args[0].Float())
		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}

		ctx, cancel := context.WithCancel(context.Background())
		ne.cancel = cancel

		if err := ne.node.Start(ctx); err != nil {
			cancel()
			return nil, err
		}
		if len(ne.relays) > 0 {
			if err := joinMesh(ctx, ne); err != nil {
				_ = ne.node.Stop()
				cancel()
				return nil, err
			}
		}
		return js.Undefined(), nil
	})
}

// ---------------------------------------------------------------------------
// jsStopNode — stop the node (returns Promise)
// ---------------------------------------------------------------------------

func jsStopNode(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 1 {
			return nil, fmt.Errorf("minerva: stopNode requires a node handle")
		}
		handle := uint64(args[0].Float())
		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}

		leaveMesh(ne)
		if ne.cancel != nil {
			ne.cancel()
		}

		if err := ne.node.Stop(); err != nil {
			return nil, err
		}

		// Remove from handle map so resources can be collected.
		nodesMu.Lock()
		delete(nodes, handle)
		nodesMu.Unlock()

		return js.Undefined(), nil
	})
}

// ---------------------------------------------------------------------------
// jsRegisterCollection — register a named CRDT collection on a node
// Args: (nodeHandle, name, crdtTypeString) -> Promise<collectionHandle>
// ---------------------------------------------------------------------------

func jsRegisterCollection(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 3 {
			return nil, fmt.Errorf("minerva: registerCollection requires (nodeHandle, name, crdtType)")
		}
		handle := uint64(args[0].Float())
		name := args[1].String()
		crdtTypeStr := args[2].String()

		ne, err := getNode(handle)
		if err != nil {
			return nil, err
		}

		crdtType, err := parseCRDTType(crdtTypeStr)
		if err != nil {
			return nil, err
		}

		// Register in the SDK store (metadata).
		if err := ne.node.Store().Register(name, crdtType); err != nil {
			return nil, err
		}

		ne.colMu.Lock()
		defer ne.colMu.Unlock()

		// Return existing handle if already registered.
		if existing, ok := ne.colByNam[name]; ok {
			return js.ValueOf(float64(existing.handle)), nil
		}

		// Create the backing LWWMap for key-value operations.
		lwwMap := crdt.NewLWWMap(name, string(ne.peerID), ne.hlc)

		colHandle := nextHandle()
		ce := &collectionEntry{
			handle:   colHandle,
			name:     name,
			crdtType: crdtType,
			lwwMap:   lwwMap,
		}
		ne.colByID[colHandle] = ce
		ne.colByNam[name] = ce

		return js.ValueOf(float64(colHandle)), nil
	})
}

// ---------------------------------------------------------------------------
// jsStoreGet — get a value by key from a collection
// Args: (nodeHandle, collectionName, key) -> Promise<Uint8Array|null>
// ---------------------------------------------------------------------------

func jsStoreGet(_ js.Value, args []js.Value) interface{} {
	return promiseWrapper(func() (interface{}, error) {
		if len(args) < 3 {
			return nil, fmt.Errorf("minerva: storeGet requires (nodeHandle, collectionName, key)")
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

		value, ok := ce.lwwMap.Get(key)
		if !ok {
			return js.Null(), nil
		}

		return jsUint8Array(value), nil
	})
}

// ---------------------------------------------------------------------------
// jsStoreSet — set a key-value pair in a collection
// Args: (nodeHandle, collectionName, key, Uint8Array) -> Promise<void>
// ---------------------------------------------------------------------------
