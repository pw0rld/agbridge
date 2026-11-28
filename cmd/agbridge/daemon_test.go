//go:build !windows

package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/daemon"
	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/state"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

func TestDaemonCmdUsesPersistentStateDirFlag(t *testing.T) {
	old := g
	defer func() { g = old }()

	cmd := newDaemonCmd()
	if f := cmd.LocalFlags().Lookup("state-dir"); f != nil {
		t.Fatalf("daemon command must not shadow root persistent --state-dir flag")
	}

	// Verify `agbridge --state-dir <dir> daemon` binds g.stateDir without shadowing.
	root := newRootCmd()
	if err := root.ParseFlags([]string{"--state-dir", "/tmp/custom-daemon-state", "daemon"}); err != nil {
		t.Fatalf("ParseFlags: %v", err)
	}
	if g.stateDir != "/tmp/custom-daemon-state" {
		t.Fatalf("prefix --state-dir: got %q, want /tmp/custom-daemon-state", g.stateDir)
	}
}

func TestLoadDaemonConfigDefaultsToUserStateDirAndSupportsYAML(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	defaultDir := filepath.Join(fakeHome, ".config", "agbridge")
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Before writing default state.json, --config YAML works cleanly on its own.
	yamlPath := filepath.Join(t.TempDir(), "daemon.yaml")
	yamlBody := strings.Join([]string{
		`gateway_url: "wss://gw.example.com/"`,
		`daemon_name: "yaml-daemon"`,
		`registration_token: "tok-yaml"`,
		`gateway_tls_mode: "webpki"`,
		`e2e_mode: "disabled"`,
	}, "\n") + "\n"
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgYAML, err := loadDaemonConfig(yamlPath, "")
	if err != nil || cfgYAML.DaemonName != "yaml-daemon" {
		t.Fatalf("loadDaemonConfig(--config): cfg=%+v err=%v", cfgYAML, err)
	}

	// When both --config and --state-dir are omitted, loadDaemonConfig defaults
	// to ~/.config/agbridge/state.json instead of failing with flag required.
	st := &state.DaemonState{
		Version:    1,
		DeviceID:   "dev-default",
		DaemonName: "default-daemon",
		APIKey:     "tok-default",
		Gateway: state.GatewayRef{
			URL:     "wss://gw.example.com/",
			TLSMode: "webpki",
		},
		E2EMode:    "disabled",
		EnrolledAt: time.Now(),
	}
	if err := state.SaveDaemon(filepath.Join(defaultDir, "state.json"), st); err != nil {
		t.Fatal(err)
	}
	cfgDefault, err := loadDaemonConfig("", "")
	if err != nil || cfgDefault.DaemonName != "default-daemon" {
		t.Fatalf("loadDaemonConfig(\"\", \"\"): cfg=%+v err=%v", cfgDefault, err)
	}
}

func TestDaemonSessionIntegrationFromCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srvTLS, cliTLS := testcerts.MustGenerate(t)
	listen, err := wss.Listen(ctx, "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	u := (&url.URL{Scheme: "wss", Host: listen.Addr().String(), Path: "/"}).String()
	dconn, err := wss.Dial(ctx, u, transport.Credentials{}, cliTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer dconn.Close()
	relay, err := listen.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	go daemon.RunSession(ctx, dconn, &config.DaemonConfig{}, nil, true)

	if err := relay.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "first"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	upPayload, _ := (fileproto.UploadRequest{Source: "chunks", DestPath: filepath.Join(dir, "dest")}).Encode()
	upReq, _ := (proto.Frame{Type: proto.FrameTypeUploadRequest, ReqID: "upload", Payload: upPayload}).Encode()
	if err := relay.Send(ctx, proto.Frame{Type: proto.FrameTypeRoute, Payload: upReq}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		files, _ := os.ReadDir(dir)
		if len(files) == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := relay.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionEnd, ReqID: "first"}); err != nil {
		t.Fatal(err)
	}
	ack, err := relay.Recv(ctx)
	if err != nil || ack.Type != proto.FrameTypeSessionEndAck || ack.ReqID != "first" {
		t.Fatalf("unexpected SessionEndAck: %+v, %v", ack, err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("partial upload retained: %v, %v", files, err)
	}
}
