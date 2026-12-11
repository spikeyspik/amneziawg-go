/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"testing"
	"time"
)

func TestNeedsHandshakeHonorsConfiguredRejectAfterTime(t *testing.T) {
	dev := newConfigTestDevice(t)

	peer, err := dev.NewPeer(randomPublicKey(t))
	if err != nil {
		t.Fatalf("new peer: %v", err)
	}

	if !peer.needsHandshake() {
		t.Fatalf("peer with no keypair must need handshake")
	}

	// Install a keypair created 30s ago: valid under default RejectAfterTime (180s),
	// expired under a shortened AWG reject_after_time.
	peer.keypairs.Lock()
	peer.keypairs.current = &Keypair{created: time.Now().Add(-30 * time.Second)}
	peer.keypairs.Unlock()

	if peer.needsHandshake() {
		t.Fatalf("30s-old keypair must not need handshake under default RejectAfterTime (%v)", RejectAfterTime)
	}

	if err := dev.IpcSet("reject_after_time=10\n"); err != nil {
		t.Fatalf("set reject_after_time=10: %v", err)
	}
	if !peer.needsHandshake() {
		t.Fatalf("30s-old keypair must need handshake when reject_after_time=10")
	}

	// A fresher keypair within the 10s window must not need a handshake.
	peer.keypairs.Lock()
	peer.keypairs.current = &Keypair{created: time.Now().Add(-5 * time.Second)}
	peer.keypairs.Unlock()

	if peer.needsHandshake() {
		t.Fatalf("5s-old keypair must not need handshake when reject_after_time=10")
	}

	// A range reject_after_time=1-3 has keychainExpireTime() == 3s, so the 5s-old keypair is expired.
	if err := dev.IpcSet("reject_after_time=1-3\n"); err != nil {
		t.Fatalf("set reject_after_time=1-3: %v", err)
	}
	if !peer.needsHandshake() {
		t.Fatalf("5s-old keypair must need handshake when reject_after_time=1-3")
	}
}
