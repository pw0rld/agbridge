package cliclient

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/capabilities"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/handshake"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

func TestInvokeSignature(t *testing.T) {
	_ = Invoke[capabilities.Capabilities]
	_ = StatusProbe
	_ = (*Client).Close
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
			_, err = Invoke(ctx, Options{
				GatewayURL: endpoint.String(), AgentName: "client", APIKey: "test",
				Target: "daemon", E2EMode: "disabled", TLSConfig: clientTLS,
			}, func(ctx context.Context, c *Client) (capabilities.Capabilities, error) {
				return c.Capabilities(ctx)
			})
			var remote errcode.Error
			if !errors.As(err, &remote) || remote.Code != tc.code || ctx.Err() != nil {
				t.Fatalf("got %v, want typed %s before deadline", err, tc.code)
			}
			if !tc.ack {
				var adm AdmissionError
				if !errors.As(err, &adm) {
					t.Fatalf("expected AdmissionError wrapper on pre-ack failure, got %T (%v)", err, err)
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
	_, err = Invoke(ctx, Options{
		GatewayURL: endpoint.String(), AgentName: "client", APIKey: "test",
		Target: "daemon", E2EMode: "disabled", TLSConfig: clientTLS,
	}, func(ctx context.Context, c *Client) (capabilities.Capabilities, error) {
		calls++
		return c.Capabilities(ctx)
	})
	var remote errcode.Error
	if calls != 1 || !errors.As(err, &remote) || remote.Code != "daemon_recv_failed" {
		t.Fatalf("request sent %d times, err %v", calls, err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

// TestRouterFailsFastOnE2EDecryptOrSIDMismatch verifies S-9: when an active
// Noise E2E session receives a tampered ciphertext or mismatched SID on a
// Route frame, Router terminates immediately with bad_mac (<1s) instead of
// silently dropping the frame and hanging for the 60s call timeout.
func TestRouterFailsFastOnE2EDecryptOrSIDMismatch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		corruptFn func(sid []byte, ct []byte) []byte
	}{
		{
			name: "tampered_ciphertext",
			corruptFn: func(sid []byte, ct []byte) []byte {
				bad := append([]byte(nil), ct...)
				bad[len(bad)-1] ^= 0xff
				return append(append([]byte(nil), sid...), bad...)
			},
		},
		{
			name: "sid_mismatch",
			corruptFn: func(sid []byte, ct []byte) []byte {
				wrongSID := append([]byte(nil), sid...)
				wrongSID[0] ^= 0xff
				return append(wrongSID, ct...)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Use a 60s timeout so a regression back to `continue` would hang visibly.
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			serverTLS, clientTLS := testcerts.MustGenerate(t)
			ln, err := wss.Listen(ctx, "127.0.0.1:0", serverTLS)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			bridgeKey, err := e2e.GenerateStatic()
			if err != nil {
				t.Fatal(err)
			}
			daemonKey, err := e2e.GenerateStatic()
			if err != nil {
				t.Fatal(err)
			}
			bridgeKeyPath := filepath.Join(t.TempDir(), "bridge.key")
			if err := bridgeKey.Save(bridgeKeyPath); err != nil {
				t.Fatal(err)
			}

			endpoint := (&url.URL{Scheme: "wss", Host: ln.Addr().String(), Path: "/"}).String()

			serverDone := make(chan error, 1)
			go func() {
				c, err := ln.Accept(ctx)
				if err != nil {
					serverDone <- err
					return
				}
				defer c.Close()

				// 1. Hello / HelloAck
				if _, err := c.Recv(ctx); err != nil {
					serverDone <- err
					return
				}
				if err := c.Send(ctx, proto.Frame{Type: proto.FrameTypeHelloAck}); err != nil {
					serverDone <- err
					return
				}

				// 2. Noise IK responder
				nInit, err := c.Recv(ctx)
				if err != nil {
					serverDone <- err
					return
				}
				sid, err := hex.DecodeString(nInit.ReqID)
				if err != nil {
					serverDone <- err
					return
				}
				resp, err := e2e.NewResponder(daemonKey, []byte("agbridge/v1|"+endpoint+"|lab01"))
				if err != nil {
					serverDone <- err
					return
				}
				if _, err := resp.ReadMessage1(nInit.Payload); err != nil {
					serverDone <- err
					return
				}
				msg2, sess, err := resp.WriteMessage2()
				if err != nil {
					serverDone <- err
					return
				}
				if err := c.Send(ctx, proto.Frame{Type: proto.FrameTypeNoiseResp, ReqID: nInit.ReqID, Payload: msg2}); err != nil {
					serverDone <- err
					return
				}

				// 3. Receive CapabilitiesRequest, reply with corrupted Route payload, and hold socket open.
				reqFrame, err := c.Recv(ctx)
				if err != nil {
					serverDone <- err
					return
				}
				_ = reqFrame
				validInner, _ := (proto.Frame{Type: proto.FrameTypeCapabilitiesResponse, ReqID: "r1", Payload: []byte(`{}`)}).Encode()
				ct, err := sess.Encrypt(sid, validInner)
				if err != nil {
					serverDone <- err
					return
				}
				corrupted := tc.corruptFn(sid, ct)
				if err := c.Send(ctx, proto.Frame{Type: proto.FrameTypeRoute, Payload: corrupted}); err != nil {
					serverDone <- err
					return
				}
				// Wait until client closes connection (proving client failed fast instead of server EOF).
				_, _ = c.Recv(ctx)
				serverDone <- nil
			}()

			start := time.Now()
			_, callErr := Invoke(ctx, Options{
				GatewayURL:          endpoint,
				AgentName:           "alice",
				APIKey:              "secret",
				Target:              "lab01",
				E2EMode:             "required",
				BridgeStaticKeyPath: bridgeKeyPath,
				DaemonPubkey:        daemonKey.PubBase64(),
				TLSConfig:           clientTLS,
			}, func(ctx context.Context, c *Client) (capabilities.Capabilities, error) {
				return c.Capabilities(ctx)
			})
			elapsed := time.Since(start)

			var remote errcode.Error
			if !errors.As(callErr, &remote) || remote.Code != "bad_mac" {
				t.Fatalf("got err=%v, want errcode bad_mac", callErr)
			}
			if elapsed >= time.Second {
				t.Fatalf("expected fast failure (<1s), took %v", elapsed)
			}
			if serr := <-serverDone; serr != nil {
				t.Fatalf("server: %v", serr)
			}
		})
	}
}

func TestStatusProbeNoRetryAndBusyOK(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	serverTLS, clientTLS := testcerts.MustGenerate(t)
	ln, err := wss.Listen(ctx, "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	dials := 0
	serverDone := make(chan error, 1)
	go func() {
		// Dial 1: Online=true, Busy=true
		c1, err := ln.Accept(ctx)
		if err != nil {
			serverDone <- err
			return
		}
		dials++
		f1, err := c1.Recv(ctx)
		if err != nil {
			c1.Close()
			serverDone <- err
			return
		}
		h1, err := handshake.DecodeHello(f1.Payload)
		if err != nil || !h1.StatusOnly {
			c1.Close()
			serverDone <- errors.New("expected StatusOnly=true on dial 1")
			return
		}
		b1, _ := json.Marshal(handshake.StatusInfo{Online: true, Busy: true, LastPongAgeMs: 42})
		_ = c1.Send(ctx, proto.Frame{Type: proto.FrameTypeHelloAck, Payload: b1})
		c1.Close()

		// Dial 2: Online=false -> client must NOT retry 6 times!
		c2, err := ln.Accept(ctx)
		if err != nil {
			serverDone <- err
			return
		}
		dials++
		if _, err := c2.Recv(ctx); err != nil {
			c2.Close()
			serverDone <- err
			return
		}
		b2, _ := json.Marshal(handshake.StatusInfo{Online: false, Busy: false, LastPongAgeMs: -1})
		_ = c2.Send(ctx, proto.Frame{Type: proto.FrameTypeHelloAck, Payload: b2})
		c2.Close()
		serverDone <- nil
	}()

	endpoint := (&url.URL{Scheme: "wss", Host: ln.Addr().String(), Path: "/"}).String()
	opts := Options{
		GatewayURL: endpoint, AgentName: "client", APIKey: "k", Target: "lab01", TLSConfig: clientTLS,
	}

	res1, err := StatusProbe(ctx, opts)
	if err != nil {
		t.Fatalf("StatusProbe(busy): unexpected err %v", err)
	}
	if !res1.Online || !res1.Busy || res1.LastPongAgeMs != 42 {
		t.Fatalf("StatusProbe(busy) = %+v, want Online=true Busy=true LastPongAgeMs=42", res1)
	}

	_, err = StatusProbe(ctx, opts)
	var remote errcode.Error
	if !errors.As(err, &remote) || remote.Code != "daemon_offline" {
		t.Fatalf("StatusProbe(offline): got %v, want daemon_offline", err)
	}
	if serr := <-serverDone; serr != nil {
		t.Fatal(serr)
	}
	if dials != 2 {
		t.Fatalf("expected exactly 2 dials (no retry storm), got %d", dials)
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
