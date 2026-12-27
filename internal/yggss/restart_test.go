package yggss

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gologme/log"
)

// startEchoServer starts a TCP echo server standing in for the shadowsocks
// server.
func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// freeTCPAddr reserves and releases a loopback address so a restarted node
// can listen on the same address again.
func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// startMeshServer starts a yggdrasil node with the given key that listens on
// addr and serves the mesh QUIC tunnel towards dst.
func startMeshServer(t *testing.T, keyHex, addr, dst string, logger *log.Logger) *Node {
	t.Helper()
	node, err := NewNode(keyHex, "", logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := node.Listen("tcp://" + addr); err != nil {
		node.Stop()
		t.Fatal(err)
	}
	srv := &server{node: node, dst: dst, log: logger}
	go func() { _ = srv.Run() }()
	return node
}

// TestMeshRecoversAfterServerRestart checks that a mesh client keeps working
// after the server process restarts with the same node key. The cached QUIC
// connection from before the restart is dead (the new server has no QUIC
// state), but over yggdrasil it still looks alive locally: sessions, like
// UDP, have no FIN. The client must drop it when its peering goes away, so
// the next stream dials a fresh connection instead of hanging until the QUIC
// idle timeout (2 minutes).
func TestMeshRecoversAfterServerRestart(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	echoAddr, closeEcho := startEchoServer(t)
	defer closeEcho()

	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyHex := hex.EncodeToString(srvPriv)
	addr := freeTCPAddr(t)

	srv1 := startMeshServer(t, srvKeyHex, addr, echoAddr, logger)
	cliNode, err := NewNode("", "", logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cliNode.Stop()
	if err := cliNode.AddPeer("tcp://" + addr); err != nil {
		t.Fatal(err)
	}
	waitForCond(t, 10*time.Second, "initial peering", func() bool {
		return cliNode.ConnectedPeerCount() == 1 && srv1.ConnectedPeerCount() == 1
	})

	cli := &client{
		node:      cliNode,
		serverKey: srvPub,
		bind:      "127.0.0.1:0",
		timeout:   10 * time.Second,
		log:       logger,
	}
	ln, err := cli.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	if err := echoRoundTrip(ln, "before restart", 10*time.Second); err != nil {
		t.Fatalf("traffic before restart: %v", err)
	}

	// Restart the server: same node key, same address, no QUIC state.
	srv1.Stop()
	waitForCond(t, 10*time.Second, "peering down", func() bool {
		return cliNode.ConnectedPeerCount() == 0
	})
	srv2 := startMeshServer(t, srvKeyHex, addr, echoAddr, logger)
	defer srv2.Stop()
	waitForCond(t, 10*time.Second, "peering back", func() bool {
		return cliNode.ConnectedPeerCount() == 1 && srv2.ConnectedPeerCount() == 1
	})

	start := time.Now()
	waitForCond(t, 10*time.Second, "traffic after server restart", func() bool {
		return echoRoundTrip(ln, "after restart", 5*time.Second) == nil
	})
	t.Logf("traffic resumed %s after the peering came back", time.Since(start).Truncate(time.Millisecond))
}

// TestMeshRecoversAfterServerRestartViaRelay is the same scenario with the
// client peered to a relay instead of the server: the client's peering count
// never drops to zero, so the peering watcher does not drop the cached QUIC
// connection. The restarted server answers the stale connection's packets
// with a stateless reset (its reset key is derived from the node identity
// and therefore survives the restart), which makes the client close the dead
// connection immediately instead of waiting for the QUIC idle timeout.
func TestMeshRecoversAfterServerRestartViaRelay(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	echoAddr, closeEcho := startEchoServer(t)
	defer closeEcho()

	relay, err := NewNode("", "", logger)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()
	relayLn, err := relay.Listen("tcp://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayURI := "tcp://" + relayLn.Addr().String()

	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyHex := hex.EncodeToString(srvPriv)
	addr := freeTCPAddr(t)

	startServer := func() *Node {
		node := startMeshServer(t, srvKeyHex, addr, echoAddr, logger)
		if err := node.AddPeer(relayURI); err != nil {
			t.Fatal(err)
		}
		return node
	}
	srv1 := startServer()
	waitForCond(t, 10*time.Second, "server peered with relay", func() bool {
		return srv1.ConnectedPeerCount() == 1
	})

	cliNode, err := NewNode("", "", logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cliNode.Stop()
	if err := cliNode.AddPeer(relayURI); err != nil {
		t.Fatal(err)
	}
	waitForCond(t, 10*time.Second, "client peered with relay", func() bool {
		return cliNode.ConnectedPeerCount() == 1
	})

	cli := &client{
		node:      cliNode,
		serverKey: srvPub,
		bind:      "127.0.0.1:0",
		timeout:   10 * time.Second,
		log:       logger,
	}
	ln, err := cli.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	if err := echoRoundTrip(ln, "before restart", 15*time.Second); err != nil {
		t.Fatalf("traffic before restart: %v", err)
	}

	// Restart the server. The client keeps its relay peering, so its peer
	// count stays above zero.
	srv1.Stop()
	srv2 := startServer()
	defer srv2.Stop()
	waitForCond(t, 15*time.Second, "server re-peered with relay", func() bool {
		return srv2.ConnectedPeerCount() == 1
	})

	// The stale connection is reset by the restarted server as soon as it
	// receives a packet large enough for a stateless reset (quic-go skips
	// resets for packets up to 42 bytes): the first stream fails fast and
	// the next one dials a fresh connection.
	big := make([]byte, 200)
	for i := range big {
		big[i] = 'x'
	}
	start := time.Now()
	waitForCond(t, 15*time.Second, "traffic after server restart (via relay)", func() bool {
		return echoRoundTrip(ln, string(big), 5*time.Second) == nil
	})
	t.Logf("traffic resumed %s after the restart (relay topology)", time.Since(start).Truncate(time.Millisecond))
}
