package wss

import (
	"context"
	"errors"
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

func TestConnSendRecv(t *testing.T) {
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	upgrader := websocket.Upgrader{}
	got := make(chan proto.Frame, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer ws.Close()
		_, data, err := ws.ReadMessage()
		if err != nil {
			t.Errorf("read: %v", err)
			return
		}
		f, err := proto.Decode(data)
		if err != nil {
			t.Errorf("decode: %v", err)
			return
		}
		got <- f
	}))
	srv.TLS = srvCfg
	srv.StartTLS()
	defer srv.Close()

	dialer := websocket.Dialer{TLSClientConfig: cliCfg}
	u, _ := url.Parse(srv.URL)
	u.Scheme = "wss"
	ws, _, err := dialer.Dial(u.String(), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c := NewConn(ws, transport.Identity{Role: "test"})
	if err := c.Send(context.Background(), proto.Frame{Type: proto.FrameTypePing, ReqID: "r1"}); err != nil {
		t.Fatalf("send: %v", err)
	}
	f := <-got
	if f.Type != proto.FrameTypePing || f.ReqID != "r1" {
		t.Errorf("got %+v", f)
	}
}

func TestRecvStopsWhenContextIsCancelled(t *testing.T) {
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	listener, err := Listen(ctx, "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	endpoint := (&url.URL{Scheme: "wss", Host: listener.Addr().String()}).String()
	client, err := Dial(ctx, endpoint, transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	readCtx, cancelRead := context.WithCancel(context.Background())
	defer cancelRead()
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancelRead()
	}()
	if _, err := client.Recv(readCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("recv returned %v, want context.Canceled", err)
	}
	// A terminal error frame can still be written after interrupting a read.
	if err := client.Send(ctx, proto.Frame{Type: proto.FrameTypeError, Payload: []byte("terminal")}); err != nil {
		t.Fatal(err)
	}
	if frame, err := server.Recv(ctx); err != nil || string(frame.Payload) != "terminal" {
		t.Fatalf("terminal error frame: %+v, %v", frame, err)
	}
}
