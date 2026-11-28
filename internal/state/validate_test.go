package state

import (
	"encoding/base64"
	"strings"
	"testing"
)

func testPubkeyB64(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestBridgeStateValidate(t *testing.T) {
	tests := []struct {
		name    string
		mut     func(*BridgeState)
		wantErr string
	}{
		{"valid", func(*BridgeState) {}, ""},
		{"missing_agent_name", func(s *BridgeState) { s.AgentName = "" }, "agent_name"},
		{"missing_api_key", func(s *BridgeState) { s.APIKey = "" }, "api_key"},
		{"missing_gateway_url", func(s *BridgeState) { s.Gateway.URL = "" }, "gateway.url"},
		{"bad_gateway_tls_mode", func(s *BridgeState) { s.Gateway.TLSMode = "off" }, "tls_mode"},
		{"bad_cert_pin_short", func(s *BridgeState) { s.Gateway.CertPin = "sha256:abc" }, "cert_pin"},
		{"bad_cert_pin_prefix", func(s *BridgeState) { s.Gateway.CertPin = "md5:" + strings.Repeat("a", 64) }, "cert_pin"},
		{"bad_cert_pin_hex", func(s *BridgeState) { s.Gateway.CertPin = "sha256:" + strings.Repeat("z", 64) }, "cert_pin"},
		{"empty_cert_pin_webpki_ok", func(s *BridgeState) {
			s.Gateway.TLSMode = "webpki"
			s.Gateway.CertPin = ""
		}, ""},
		{"bad_e2e_mode", func(s *BridgeState) { s.E2EMode = "yolo" }, "e2e_mode"},
		{"e2e_required_no_key", func(s *BridgeState) {
			s.E2EMode = "required"
			s.BridgeStaticKeyPath = ""
		}, "bridge_static_key_path"},
		{"bad_known_daemon_pubkey_b64", func(s *BridgeState) {
			s.KnownDaemons = map[string]DaemonRef{"lab": {Pubkey: "not-base64!!!"}}
		}, "known_daemons"},
		{"bad_known_daemon_pubkey_len", func(s *BridgeState) {
			s.KnownDaemons = map[string]DaemonRef{"lab": {Pubkey: "AAA="}}
		}, "known_daemons"},
		{"valid_known_daemon_pubkey", func(s *BridgeState) {
			s.KnownDaemons = map[string]DaemonRef{"lab": {Pubkey: testPubkeyB64(1)}}
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := validBridge()
			tt.mut(s)
			err := s.Validate()
			if tt.wantErr == "" && err != nil {
				t.Fatalf("expected ok, got %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestDaemonStateValidateRequiredACL(t *testing.T) {
	s := validDaemon()
	s.E2EMode = "required"
	s.AllowedBridgePubkeys = nil
	if err := s.Validate(); err == nil {
		t.Fatal("expected error: required mode + empty allowlist")
	}
}

func TestDaemonStateValidate(t *testing.T) {
	tests := []struct {
		name    string
		mut     func(*DaemonState)
		wantErr string
	}{
		{"valid", func(*DaemonState) {}, ""},
		{"missing_name", func(s *DaemonState) { s.DaemonName = "" }, "daemon_name"},
		{"bad_gateway_tls_mode", func(s *DaemonState) { s.Gateway.TLSMode = "off" }, "tls_mode"},
		{"bad_cert_pin", func(s *DaemonState) { s.Gateway.CertPin = "sha256:1234" }, "cert_pin"},
		{"bad_e2e", func(s *DaemonState) { s.E2EMode = "xyz" }, "e2e_mode"},
		{"bad_allowed_pubkey", func(s *DaemonState) {
			s.AllowedBridgePubkeys = []string{"AAA="}
		}, "allowed_bridge_pubkeys"},
		{"valid_required_with_pubkey", func(s *DaemonState) {
			s.E2EMode = "required"
			s.AllowedBridgePubkeys = []string{testPubkeyB64(7)}
		}, ""},
		{"forbidden_port_zero", func(s *DaemonState) {
			s.ForbiddenPorts = []int{0}
		}, "forbidden_ports"},
		{"forbidden_port_negative", func(s *DaemonState) {
			s.ForbiddenPorts = []int{-22}
		}, "forbidden_ports"},
		{"forbidden_port_too_high", func(s *DaemonState) {
			s.ForbiddenPorts = []int{65536}
		}, "forbidden_ports"},
		{"valid_forbidden_ports", func(s *DaemonState) {
			s.ForbiddenPorts = []int{1, 22, 65535}
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := validDaemon()
			tt.mut(s)
			err := s.Validate()
			if tt.wantErr == "" && err != nil {
				t.Fatalf("expected ok, got %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestGatewayStateValidate(t *testing.T) {
	s := &GatewayState{Version: 1, Listen: "", AuditPath: "/dev/null"}
	if err := s.Validate(); err == nil {
		t.Fatal("expected error on missing listen")
	}
	s.Listen = ":443"
	s.AuditPath = ""
	if err := s.Validate(); err == nil {
		t.Fatal("expected error on missing audit_path")
	}
	s.AuditPath = "/dev/null"
	if err := s.Validate(); err != nil {
		t.Fatalf("unexpected: %v", err)
	}
}

func validBridge() *BridgeState {
	return &BridgeState{
		Version:             1,
		DeviceID:            "d_b",
		AgentName:           "x",
		APIKey:              "k",
		Gateway:             GatewayRef{URL: "wss://gw/", CertPin: "sha256:" + strings.Repeat("a", 64)},
		BridgeStaticKeyPath: "bridge.key",
		E2EMode:             "disabled",
	}
}

func validDaemon() *DaemonState {
	return &DaemonState{
		Version:            1,
		DeviceID:           "d_d",
		DaemonName:         "lab",
		APIKey:             "k",
		Gateway:            GatewayRef{URL: "wss://gw/", CertPin: "sha256:" + strings.Repeat("b", 64)},
		NoiseStaticKeyPath: "daemon.key",
		E2EMode:            "disabled",
	}
}
