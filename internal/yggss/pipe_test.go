package yggss

import (
	"io"
	"net"
	"testing"
	"time"
)

// TestPipeCounters checks that pipe accounts traffic in the right direction:
// a is the tunnel side, b is the local side, so local -> tunnel is tx and
// tunnel -> local is rx.
func TestPipeCounters(t *testing.T) {
	// aLocal/aPeer is the tunnel side; bLocal/bPeer is the local side.
	aLocal, aPeer := net.Pipe()
	bLocal, bPeer := net.Pipe()
	defer aPeer.Close()
	defer bPeer.Close()

	rx := &tunnelCounters{}
	tx := &tunnelCounters{}
	done := make(chan struct{})
	go func() {
		pipe(aLocal, bLocal, rx, tx)
		close(done)
	}()

	// Local app -> tunnel (tx): 5 bytes must arrive at the remote peer.
	localData := []byte("hello")
	go func() { _, _ = bPeer.Write(localData) }()
	got := make([]byte, len(localData))
	_ = aPeer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(aPeer, got); err != nil {
		t.Fatalf("reading tx payload: %v", err)
	}
	if string(got) != string(localData) {
		t.Fatalf("tx payload mismatch: got %q, want %q", got, localData)
	}

	// Tunnel -> local app (rx): 3 bytes must arrive at the local app.
	peerData := []byte("abc")
	go func() { _, _ = aPeer.Write(peerData) }()
	got = make([]byte, len(peerData))
	_ = bPeer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(bPeer, got); err != nil {
		t.Fatalf("reading rx payload: %v", err)
	}
	if string(got) != string(peerData) {
		t.Fatalf("rx payload mismatch: got %q, want %q", got, peerData)
	}

	if gotRx := rx.rx; gotRx != uint64(len(peerData)) {
		t.Fatalf("rx counter = %d, want %d", gotRx, len(peerData))
	}
	if gotTx := tx.tx; gotTx != uint64(len(localData)) {
		t.Fatalf("tx counter = %d, want %d", gotTx, len(localData))
	}
	if rx.tx != 0 || tx.rx != 0 {
		t.Fatalf("counters crossed: rx.tx=%d tx.rx=%d", rx.tx, tx.rx)
	}

	// Closing one side makes pipe shut both endpoints and return.
	_ = aPeer.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pipe did not return after the tunnel side closed")
	}
}
