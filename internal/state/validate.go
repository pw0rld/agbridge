package state

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/pw0rld/agbridge/internal/e2e"
)

// Validate checks BridgeState fields for self-consistency.
func (s *BridgeState) Validate() error {
	if s.AgentName == "" {
		return fmt.Errorf("state: agent_name is required")
	}
	if s.APIKey == "" {
		return fmt.Errorf("state: api_key is required")
	}
	if s.Gateway.URL == "" {
		return fmt.Errorf("state: gateway.url is required")
	}
	if err := validateGatewayTLSMode(s.Gateway.TLSMode); err != nil {
		return err
	}
	if err := validateCertPin(s.Gateway.CertPin); err != nil {
		return err
	}
	if err := validateE2EMode(s.E2EMode); err != nil {
		return err
	}
	if s.E2EMode != "disabled" && s.BridgeStaticKeyPath == "" {
		return fmt.Errorf("state: bridge_static_key_path required when e2e_mode=%s", s.E2EMode)
	}
	for name, d := range s.KnownDaemons {
		if d.Pubkey != "" {
			if _, err := e2e.PubFromBase64(d.Pubkey); err != nil {
				return fmt.Errorf("state: known_daemons[%q].pubkey invalid: %w", name, err)
			}
		}
	}
	return nil
}

// Validate checks DaemonState fields for self-consistency.
func (s *DaemonState) Validate() error {
	if s.DaemonName == "" {
		return fmt.Errorf("state: daemon_name is required")
	}
	if s.APIKey == "" {
		return fmt.Errorf("state: api_key is required")
	}
	if s.Gateway.URL == "" {
		return fmt.Errorf("state: gateway.url is required")
	}
	if err := validateGatewayTLSMode(s.Gateway.TLSMode); err != nil {
		return err
	}
	if err := validateCertPin(s.Gateway.CertPin); err != nil {
		return err
	}
	if err := validateE2EMode(s.E2EMode); err != nil {
		return err
	}
	if s.E2EMode != "disabled" && s.NoiseStaticKeyPath == "" {
		return fmt.Errorf("state: noise_static_key_path required when e2e_mode=%s", s.E2EMode)
	}
	if s.E2EMode == "required" && len(s.AllowedBridgePubkeys) == 0 {
		return fmt.Errorf("state: allowed_bridge_pubkeys must be non-empty when e2e_mode=required")
	}
	for i, pub := range s.AllowedBridgePubkeys {
		if _, err := e2e.PubFromBase64(pub); err != nil {
			return fmt.Errorf("state: allowed_bridge_pubkeys[%d] invalid: %w", i, err)
		}
	}
	for i, p := range s.ForbiddenPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("state: forbidden_ports[%d]=%d out of valid port range 1..65535", i, p)
		}
	}
	return nil
}

func validateGatewayTLSMode(mode string) error {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "pin", "webpki":
		return nil
	default:
		return fmt.Errorf("state: invalid gateway.tls_mode %q (want pin|webpki)", mode)
	}
}

func validateCertPin(pin string) error {
	if pin == "" {
		return nil
	}
	const prefix = "sha256:"
	if !strings.HasPrefix(pin, prefix) || len(pin) != len(prefix)+64 {
		return fmt.Errorf("state: invalid gateway.cert_pin %q (want sha256:<64-hex-chars>)", pin)
	}
	if _, err := hex.DecodeString(pin[len(prefix):]); err != nil {
		return fmt.Errorf("state: invalid gateway.cert_pin %q (want sha256:<64-hex-chars>)", pin)
	}
	return nil
}

// Validate checks GatewayState fields.
func (s *GatewayState) Validate() error {
	if s.Listen == "" {
		return fmt.Errorf("state: gateway listen address is required")
	}
	if s.AuditPath == "" {
		return fmt.Errorf("state: gateway audit_path is required")
	}
	return nil
}

func validateE2EMode(mode string) error {
	switch mode {
	case "disabled", "optional", "required":
		return nil
	default:
		return fmt.Errorf("state: invalid e2e_mode %q (want disabled|optional|required)", mode)
	}
}
