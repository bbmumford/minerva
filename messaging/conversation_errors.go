/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"errors"
)

var (
	// ErrBadAuthorSignature: a ratchet body whose message does not carry a
	// valid signature by its author; no session is tried for it.
	ErrBadAuthorSignature = errors.New("messaging: author signature does not verify")
	// ErrOwnRatchetMessage: a ratchet message this member sent whose
	// plaintext is no longer kept (it left History, or this process did not
	// send it); a member's own ratchet body opens on no session of its own.
	ErrOwnRatchetMessage = errors.New("messaging: own ratchet message has no kept plaintext")
)
