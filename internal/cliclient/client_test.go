package cliclient

import (
	"context"
	"crypto/tls"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

// TestInvokeSignature is filled in later (Task 2.0 extracts shared
// fixture). For now it just ensures the Invoke signature exists.
func TestInvokeSignature(t *testing.T) {
	_ = Invoke
	_ = (*Client).Close
	_ = Handler(nil)
}

func TestInvokePreservesGatewayErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		code string
		ack  bool
	}{
		{name: "hello rejection", code: "daemon_not_allowed"},
		{name: "relay stopped", code: "daemon_recv_failed", ack: true},
		{name: "connection closed", code: "network_lost", ack: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			serverTLS, clientTLS := testcerts.MustGenerate(t)
			ln, err := wss.Listen(ctx, "127.0.0.1:0", serverTLS)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			serverDone := make(chan error, 1)
			go func() {
				serverDone <- serveOneCall(ctx, ln, tc.ack, tc.code)
			}()
			endpoint := url.URL{Scheme: "wss", Host: ln.Addr().String(), Path: "/"}
			result, err := Invoke(ctx, Options{
				GatewayURL: endpoint.String(), AgentName: "client", APIKey: "test",
				Target: "daemon", E2EMode: "disabled", TLSConfig: clientTLS,
			}, func(ctx context.Context, c *Client) (any, error) {
				return c.Router().CapabilitiesHandler(ctx, nil)
			})
			if !tc.ack {
				var remote errcode.Error
				if !errors.As(err, &remote) || remote.Code != tc.code {
					t.Fatalf("got %v, want typed %s", err, tc.code)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				reply, _ := result.(map[string]any)
				meta, _ := reply["_meta"].(map[string]any)
				if meta["error_code"] != tc.code || ctx.Err() != nil {
					t.Fatalf("got %v, want %s before deadline", result, tc.code)
				}
			}
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func serveOneCall(ctx context.Context, ln *wss.Listener, ack bool, code string) error {
	c, err := ln.Accept(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Recv(ctx); err != nil {
		return err
	}
	if ack {
		if err := c.Send(ctx, proto.Frame{Type: proto.FrameTypeHelloAck}); err != nil {
			return err
		}
		if _, err := c.Recv(ctx); err != nil {
			return err
		}
	}
	if code == "network_lost" {
		return nil
	}
	return c.Send(ctx, proto.Frame{Type: proto.FrameTypeError, Payload: []byte(code)})
}

func TestInvokeRetriesAdmissionOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	serverTLS, clientTLS := testcerts.MustGenerate(t)
	ln, err := wss.Listen(ctx, "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverDone := make(chan error, 1)
	go func() {
		if err := serveOneCall(ctx, ln, false, "daemon_busy"); err != nil {
			serverDone <- err
			return
		}
		serverDone <- serveOneCall(ctx, ln, true, "daemon_recv_failed")
	}()
	endpoint := url.URL{Scheme: "wss", Host: ln.Addr().String(), Path: "/"}
	calls := 0
	result, err := Invoke(ctx, Options{
		GatewayURL: endpoint.String(), AgentName: "client", APIKey: "test",
		Target: "daemon", E2EMode: "disabled", TLSConfig: clientTLS,
	}, func(ctx context.Context, c *Client) (any, error) {
		calls++
		return c.Router().CapabilitiesHandler(ctx, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	reply, _ := result.(map[string]any)
	meta, _ := reply["_meta"].(map[string]any)
	if calls != 1 || meta["error_code"] != "daemon_recv_failed" {
		t.Fatalf("request sent %d times, reply %v", calls, result)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestNewOptionsFromBridgeConfig(t *testing.T) {
	cfg := &config.BridgeConfig{
		GatewayURL:   "wss://gw.example/",
		AgentName:    "alice",
		APIKey:       "k",
		TargetDaemon: "lab01",
		E2EMode:      "disabled",
	}
	opts := OptionsFromBridgeConfig(cfg)
	if opts.GatewayURL != "wss://gw.example/" || opts.AgentName != "alice" {
		t.Fatalf("OptionsFromBridgeConfig: %+v", opts)
	}
	if opts.Target != "lab01" {
		t.Fatalf("target: %q", opts.Target)
	}
}

func TestOptionsTLSConfigOverride(t *testing.T) {
	cfg := &tls.Config{ServerName: "test"}
	opts := Options{TLSConfig: cfg}
	if opts.TLSConfig != cfg {
		t.Fatalf("TLSConfig field not present on Options")
	}
}
