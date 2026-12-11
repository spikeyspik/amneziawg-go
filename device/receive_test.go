/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestSetDataReceiveCallback(t *testing.T) {
	pair := genTestPair(t, false)

	pair[0].dev.staticIdentity.RLock()
	pub0 := pair[0].dev.staticIdentity.publicKey
	pair[0].dev.staticIdentity.RUnlock()

	pair[1].dev.staticIdentity.RLock()
	pub1 := pair[1].dev.staticIdentity.publicKey
	pair[1].dev.staticIdentity.RUnlock()

	received := make(chan NoisePublicKey, 16)
	var count atomic.Int32
	pair[0].dev.SetDataReceiveCallback(func(pk NoisePublicKey) {
		count.Add(1)
		received <- pk
	})

	// Send an actual payload packet from pair[1] -> pair[0].
	// This establishes the handshake and delivers one data packet to pair[0].
	pair.Send(t, Ping, nil)

	select {
	case got := <-received:
		if !got.Equals(pub1) {
			t.Fatalf("callback peer key = %x, want %x", got, pub1)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for data receive callback")
	}

	if got := count.Load(); got != 1 {
		t.Fatalf("callback count after first payload = %d, want 1", got)
	}

	// Send an explicit keepalive from pair[1] -> pair[0] and wait until pair[0]
	// accounts for its rxBytes in RoutineSequentialReceiver.
	peer1OnDev0 := pair[0].dev.LookupPeer(pub1)
	if peer1OnDev0 == nil {
		t.Fatal("peer1 not found on dev0")
	}
	peer0OnDev1 := pair[1].dev.LookupPeer(pub0)
	if peer0OnDev1 == nil {
		t.Fatal("peer0 not found on dev1")
	}

	rxBefore := peer1OnDev0.rxBytes.Load()
	peer0OnDev1.SendKeepalive()

	deadline := time.Now().Add(5 * time.Second)
	for peer1OnDev0.rxBytes.Load() == rxBefore {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for keepalive to be received by dev0")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if got := count.Load(); got != 1 {
		t.Fatalf("callback count after keepalive = %d, want 1 (keepalive must not trigger callback)", got)
	}

	// Clearing the callback with nil must stop future invocations.
	pair[0].dev.SetDataReceiveCallback(nil)
	pair.Send(t, Ping, nil)

	if got := count.Load(); got != 1 {
		t.Fatalf("callback count after clearing with nil = %d, want 1", got)
	}
}
