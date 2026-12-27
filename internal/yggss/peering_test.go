package yggss

import (
	"io"
	"net"
	"testing"
	"time"
)

// TestDirectDroppedWithoutPeering verifies the h2/h3 invariant: the direct
// (UDP) path must never outlive the mesh peering that accompanies it. When
// the yggdrasil peering goes away, the verified direct connection looks
// alive locally (UDP has no FIN) while the server is unreachable, so the
// prober must drop it and clear the cache; otherwise new streams hang until
// the QUIC idle timeout instead of failing fast.
func TestDirectDroppedWithoutPeering(t *testing.T) {
	udpLoopbackAvailable(t)
	logger := testLogger(t)

	// Echo server stands in for the shadowsocks server.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	// Server node: mesh listener + direct UDP listener on the same port.
	srvNode, err := NewNode("", "", logger)
	if err != nil {
		t.Fatal(err)
	}
	defer srvNode.Stop()
	srvListener, err := srvNode.Listen("tcp://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, srvPort, err := net.SplitHostPort(srvListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := startDirectServer(srvNode, "tcp://127.0.0.1:"+srvPort,
		echo.Addr().String(), nil, logger); err != nil {
		t.Fatal(err)
	}
	srv := &server{
		node: srvNode,
		dst:  echo.Addr().String(),
		log:  logger,
	}
	go func() { _ = srv.Run() }()

	// Client node peered directly with the server.
	cliNode, err := NewNode("", "", logger)
	if err != nil {
		t.Fatal(err)
	}
	defer cliNode.Stop()
	peerURI := "tcp://" + srvListener.Addr().String()
	if err := cliNode.AddPeer(peerURI); err != nil {
		t.Fatal(err)
	}
	waitForCond(t, 10*time.Second, "mesh peering", func() bool {
		return cliNode.ConnectedPeerCount() == 1 && srvNode.ConnectedPeerCount() == 1
	})

	// Client with the direct path and the background prober running.
	cli := &client{
		node:      cliNode,
		serverKey: srvNode.PublicKey(),
		bind:      "127.0.0.1:0",
		timeout:   10 * time.Second,
		log:       logger,
		direct: &directClient{
			node:        cliNode,
			serverKey:   srvNode.PublicKey(),
			serverAddr:  net.JoinHostPort(udpTestHost, srvPort),
			timeout:     3 * time.Second,
			retryPeriod: 500 * time.Millisecond,
			log:         logger,
		},
	}
	cli.direct.startProber(cli)
	ln, err := cli.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// The direct path verifies and carries traffic.
	waitForCond(t, 15*time.Second, "direct path verified", func() bool {
		return cli.PathState() == pathH2H3
	})
	if err := echoRoundTrip(ln, "direct works", 10*time.Second); err != nil {
		t.Fatalf("direct round trip: %v", err)
	}

	// Drop the yggdrasil peering (the direct UDP socket stays open, so the
	// QUIC connection still looks alive locally).
	if err := cliNode.RemovePeer(peerURI); err != nil {
		t.Fatal(err)
	}
	waitForCond(t, 10*time.Second, "peering removed", func() bool {
		return cliNode.ConnectedPeerCount() == 0
	})

	// The prober must drop the verified direct path once the peering is
	// gone (h3 never exists without h2 alongside).
	waitForCond(t, 10*time.Second, "direct path dropped without peering", func() bool {
		return cli.PathState() != pathH2H3
	})

	// New streams must fail fast instead of hanging on the dead connection.
	start := time.Now()
	err = echoRoundTrip(ln, "no peering", 5*time.Second)
	if err == nil {
		t.Fatal("stream must fail when there is no peering and the direct path is dropped")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("stream error took too long (%s) - not fail-fast", elapsed)
	}
}
