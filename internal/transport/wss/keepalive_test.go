package wss

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
)

// pair returns two Conns connected over an in-process TLS WebSocket. The
// returned cleanup closes both and shuts down the test server.
func pair(t *testing.T, opts KeepaliveOpts) (client, server *Conn, cleanup func()) {
	t.Helper()
	return pairWithKeepalive(t, opts, opts)
}

func pairWithKeepalive(t *testing.T, clientOpts, serverOpts KeepaliveOpts) (client, server *Conn, cleanup func()) {
	t.Helper()
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	upgrader := websocket.Upgrader{}
	got := make(chan *websocket.Conn, 1)
	httpSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		got <- ws
		// don't close ws here — test code owns it via server *Conn
		<-r.Context().Done()
	}))
	httpSrv.TLS = srvCfg
	httpSrv.StartTLS()

	d := websocket.Dialer{TLSClientConfig: cliCfg}
	u, _ := url.Parse(httpSrv.URL)
	u.Scheme = "wss"
	clientWS, _, err := d.Dial(u.String(), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	serverWS := <-got
	client = NewConnWithKeepalive(clientWS, transport.Identity{Role: "client"}, clientOpts)
	server = NewConnWithKeepalive(serverWS, transport.Identity{Role: "server"}, serverOpts)
	return client, server, func() {
		_ = client.Close()
		_ = server.Close()
		httpSrv.Close()
	}
}

// driveRecv consumes Recv on c in a goroutine so gorilla's read pump runs
// (which is what surfaces incoming pings → auto-pong → SetPongHandler).
// Returns a stop channel so the caller can signal cleanup.
func driveRecv(c *Conn) chan struct{} {
	stop := make(chan struct{})
	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-stop; cancel() }()
		for {
			if _, err := c.Recv(ctx); err != nil {
				return
			}
		}
	}()
	return stop
}

func TestKeepalivePongsKeepConnAlive(t *testing.T) {
	client, server, cleanup := pair(t, KeepaliveOpts{
		PingInterval: 30 * time.Millisecond,
		PongTimeout:  500 * time.Millisecond,
	})
	defer cleanup()
	stopC := driveRecv(client)
	stopS := driveRecv(server)
	defer close(stopC)
	defer close(stopS)

	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		if client.lastPongTime().IsZero() || server.lastPongTime().IsZero() {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		break
	}
	if client.lastPongTime().IsZero() {
		t.Errorf("client never observed a pong")
	}
	if server.lastPongTime().IsZero() {
		t.Errorf("server never observed a pong")
	}
	// Both conns should still be usable for app traffic.
	if err := client.Send(context.Background(), proto.Frame{Type: proto.FrameTypePing, ReqID: "ok"}); err != nil {
		t.Errorf("client.Send after pongs: %v", err)
	}
}

func TestKeepaliveClosesOnPongTimeout(t *testing.T) {
	client, _, cleanup := pair(t, KeepaliveOpts{
		PingInterval: 30 * time.Millisecond,
		PongTimeout:  150 * time.Millisecond,
	})
	defer cleanup()
	// Intentionally don't drive Recv on either side. The peer never
	// auto-pongs because its read pump isn't running, so client's keepalive
	// goroutine should hit PongTimeout and close the conn.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := client.Recv(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("client conn never closed despite peer not ponging, recv error %v", err)
	}
}

func TestKeepaliveLetsBackpressuredDataWriteFinish(t *testing.T) {
	const interval = 15 * time.Millisecond
	client, server, cleanup := pairWithKeepalive(t, KeepaliveOpts{
		PingInterval: interval,
		PongTimeout:  2 * time.Second,
	}, KeepaliveOpts{Disable: true})
	defer cleanup()
	if err := tcpConn(t, client).SetWriteBuffer(4 << 10); err != nil {
		t.Fatal(err)
	}
	if err := tcpConn(t, server).SetReadBuffer(32 << 10); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	payload := bytes.Repeat([]byte("transfer"), 1<<17)
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- client.Send(ctx, proto.Frame{Type: proto.FrameTypeRoute, ReqID: "slow", Payload: payload})
	}()

	// Keep the sender backpressured beyond a ping's write deadline, then
	// resume draining so the data write can finish on the same connection.
	select {
	case err := <-sendDone:
		t.Fatalf("data write returned while the peer was backpressured: %v", err)
	case <-time.After(4 * interval):
	}
	frame, err := server.Recv(ctx)
	if err != nil {
		t.Fatalf("read backpressured frame: %v", err)
	}
	if frame.Type != proto.FrameTypeRoute || frame.ReqID != "slow" || !bytes.Equal(frame.Payload, payload) {
		t.Fatal("backpressured frame was corrupted")
	}
	if err := <-sendDone; err != nil {
		t.Fatalf("backpressured write failed: %v", err)
	}
	if err := server.Send(ctx, proto.Frame{Type: proto.FrameTypePong, ReqID: "slow"}); err != nil {
		t.Fatalf("send follow-up reply: %v", err)
	}
	if reply, err := client.Recv(ctx); err != nil || reply.Type != proto.FrameTypePong || reply.ReqID != "slow" {
		t.Fatalf("follow-up reply: %+v, %v", reply, err)
	}
}

func tcpConn(t *testing.T, c *Conn) *net.TCPConn {
	t.Helper()
	tlsConn, ok := c.ws.UnderlyingConn().(*tls.Conn)
	if !ok {
		t.Fatal("test connection is not TLS")
	}
	tcpConn, ok := tlsConn.NetConn().(*net.TCPConn)
	if !ok {
		t.Fatal("test connection is not TCP")
	}
	return tcpConn
}

func TestKeepaliveDisable(t *testing.T) {
	client, _, cleanup := pair(t, KeepaliveOpts{Disable: true})
	defer cleanup()
	time.Sleep(50 * time.Millisecond)
	if client.lastPongTime() != (time.Time{}) {
		t.Errorf("Disable=true but lastPong was set: %v", client.lastPongTime())
	}
}

func TestConnPingActiveProbe(t *testing.T) {
	client, server, cleanup := pair(t, KeepaliveOpts{Disable: true})
	defer cleanup()
	stopC := driveRecv(client)
	defer close(stopC)

	// Silent peer (not driving Recv) must time out Ping quickly.
	silentCtx, silentCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	if err := client.Ping(silentCtx); err == nil {
		t.Fatal("expected Ping timeout when peer reader is not running")
	}
	silentCancel()

	// Start peer reader; Ping must succeed promptly and record LastPongAgeMs >= 0.
	stopS := driveRecv(server)
	defer close(stopS)
	liveCtx, liveCancel := context.WithTimeout(context.Background(), time.Second)
	defer liveCancel()
	if err := client.Ping(liveCtx); err != nil {
		t.Fatalf("expected Ping success on live peer, got %v", err)
	}
	if age := client.LastPongAgeMs(); age < 0 {
		t.Fatalf("LastPongAgeMs = %d, want >= 0", age)
	}
}

func TestConnPingNotFooledByConcurrentOutboundSend(t *testing.T) {
	client, _, cleanup := pair(t, KeepaliveOpts{Disable: true})
	defer cleanup()
	stopC := driveRecv(client)
	defer close(stopC)

	// Peer reader is NOT running (simulating a blackholed/zombie peer whose TCP
	// send buffer still accepts small local writes). A concurrent outbound Send
	// during Ping must NOT trick Ping into returning nil!
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer probeCancel()

	go func() {
		time.Sleep(25 * time.Millisecond)
		_ = client.Send(context.Background(), proto.Frame{Type: proto.FrameTypeRoute, ReqID: "local-buf"})
	}()

	if err := client.Ping(probeCtx); err == nil {
		t.Fatal("Ping must time out when peer sends zero inbound frames, even if local outbound Send succeeds")
	}
}
