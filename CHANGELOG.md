# Changelog

## [0.5.0](https://github.com/bbmumford/minerva/compare/v0.4.0...v0.5.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* minerva's services and gossip publish on the host's swarm node instead of whisper, and a native process joins the mesh through a relay with DialRelay, framing as a WebSocket client

### Features

* minerva's services and gossip publish on the host's swarm node instead of whisper, and a native process joins the mesh through a relay with DialRelay, framing as a WebSocket client ([5dbae15](https://github.com/bbmumford/minerva/commit/5dbae1570a6ba3483c6bd6d452efa6bad815f120))


### Bug Fixes

* minerva requires golang.org/x/net v0.64.0, whose idna package checks each DNS label's length before converting a hostname, so a long invalid hostname no longer costs unbounded CPU ([6799c58](https://github.com/bbmumford/minerva/commit/6799c5805f54cfb7f15fa2c5e4ec2c4d98eb221a))
* nativePRFSalt is built only where a native passkey implementation calls it (linux and darwin with cgo, windows), the relay and hello tests check every Close and the error each Run or Accept returns when its connection ends, and DialRelay and the relay's ServeHTTP declare their connection without a redundant net.Conn type ([aa0c854](https://github.com/bbmumford/minerva/commit/aa0c8543439025872923d586dd69d7c804a66422))

## [0.4.0](https://github.com/bbmumford/minerva/compare/v0.3.0...v0.4.0) (2026-12-08)


### ⚠ BREAKING CHANGES

* the ratchet is reached only through the Conversation. RatchetSession, RatchetRegistry, NewRatchetRegistry, NewRatchetSessionInitiator, NewRatchetSessionResponder, EncryptRatchet, DecryptRatchet, NewConversation, ErrRatchetDowngrade, the Messenger's Ratchet field and its BootstrapRatchet, RatchetFor, AdvertiseCapability, ObservePeerCapability and SupportsFeature methods, and the CapabilityV* constants are removed; OpenConversation opens every conversation.

### Features

* a two-member conversation always uses the double ratchet, which each member starts alone so either may send first ([2575264](https://github.com/bbmumford/minerva/commit/2575264b5194d7bec734a4197fefbb605cf2de4d))

## [0.3.0](https://github.com/bbmumford/minerva/compare/v0.2.0...v0.3.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* the double ratchet's KDF labels name minerva

### Code Refactoring

* the double ratchet's KDF labels name minerva ([8c17c5d](https://github.com/bbmumford/minerva/commit/8c17c5d6adf6b8d8d1b270059ddb88313a2c97e5))

## [0.2.0](https://github.com/bbmumford/minerva/compare/v0.1.0...v0.2.0) (2026-12-02)


### ⚠ BREAKING CHANGES

* the package github.com/bbmumford/minerva/discovery no longer exists. A native node's mDNS announcements are reach's signed TXT records (node_id, sig, addr) under _minerva._tcp.local., and a peer's address is the sender of its answer, so a node of an earlier version neither sees nor is seen by this one on the LAN. A browser node looks up the bootstrap domain's _mesh._tcp SRV records, as a native node does, and like a native node records no DNS SRV result, since one names no node ID.

### Features

* a node finds its peers through reach's discovery layers, and minerva's own discovery package is removed ([a1f775e](https://github.com/bbmumford/minerva/commit/a1f775ecc1ed86b7de215ad95cd286732a87dead))

## [0.1.0](https://github.com/bbmumford/minerva/compare/v0.0.1...v0.1.0) (2026-11-28)


### ⚠ BREAKING CHANGES

* a device-key certificate signs each capability with its length under a domain tag, and verifies only within its validity window

### Bug Fixes

* a device-key certificate signs each capability with its length under a domain tag, and verifies only within its validity window ([1cceafa](https://github.com/bbmumford/minerva/commit/1cceafadef77fc4051ab525a39a07c2a6fe250b8))
* crdt's HLC takes its stamps from swarm's HLC, so a stamp after a full counter is greater than the one before ([04ee212](https://github.com/bbmumford/minerva/commit/04ee212438ff40b5b88acb0bb19ec05fa58298c2))
* go.mod requires the released aether and ledger and keeps no replace of a sibling directory, so a checkout of this repository alone builds ([502861f](https://github.com/bbmumford/minerva/commit/502861fb2a558c07b9e0c2adb0aa8a32227dd650))
* go.mod requires whisper v0.0.19, so the module builds read-only ([06d1979](https://github.com/bbmumford/minerva/commit/06d1979da78047e20e218292a739020ddf04e265))
* gossip.proto names this module's go_package and gossip.pb.go is regenerated, so loading the gossip package no longer panics ([6ae3d3c](https://github.com/bbmumford/minerva/commit/6ae3d3c623a511c6e807c627960e32c86a4325f3))
* **gossip:** the gossip contract's field names are lowerCamelCase ([2903ee9](https://github.com/bbmumford/minerva/commit/2903ee99a26021022c5487e24968bc1fdce67c72))
* SyncManager registers no CRDT collection as a StatefulMerge topic while its store holds no records, and the store refuses what it cannot merge ([aa0a2bb](https://github.com/bbmumford/minerva/commit/aa0a2bbfa3be842639b07164d14a00a651d67f53))
* the js/wasm build starts the browser's own discoverers ([a72e8cc](https://github.com/bbmumford/minerva/commit/a72e8cccca01424f4acda78971c54aabc72eaef0))
* the passkey delegate holds an ASAuthorization, the CRDT state store answers whisper's current StateStore, and the module carries a go.sum ([53bcfa3](https://github.com/bbmumford/minerva/commit/53bcfa30369de54e40dcbf7f6ed2b0e4d9916580))
