package handshake

import (
	"errors"
	"testing"
)

func TestHelloRoundTrip(t *testing.T) {
	h := Hello{Role: "bridge", Name: "claude-laptop", Secret: "my-api-key", TargetDaemon: "lab01"}
	b, err := h.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := DecodeHello(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Role != h.Role || got.Name != h.Name || got.Secret != h.Secret || got.TargetDaemon != h.TargetDaemon {
		t.Errorf("got %+v, want %+v", got, h)
	}
}

func TestHelloDecodeShort(t *testing.T) {
	if _, err := DecodeHello([]byte{}); !errors.Is(err, ErrHelloMalformed) {
		t.Errorf("got %v, want ErrHelloMalformed", err)
	}
}

func TestHelloDaemonOmitsTarget(t *testing.T) {
	h := Hello{Role: "daemon", Name: "lab01", Secret: "tok"}
	b, err := h.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := DecodeHello(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.TargetDaemon != "" {
		t.Errorf("daemon TargetDaemon should be empty, got %q", got.TargetDaemon)
	}
}

func TestHelloDaemonNegotiatesSessionLifecycle(t *testing.T) {
	hello := Hello{Role: "daemon", Name: "lab01", Secret: "tok", SessionLifecycle: true}
	payload, err := hello.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeHello(payload)
	if err != nil || decoded != hello {
		t.Fatalf("decode extension: %+v, %v", decoded, err)
	}
	legacyPayload := payload[:len(payload)-len(SessionLifecycleV1)]
	legacy, err := DecodeHello(legacyPayload)
	if err != nil || legacy.SessionLifecycle || legacy.Name != hello.Name || legacy.Secret != hello.Secret {
		t.Fatalf("decode legacy: %+v, %v", legacy, err)
	}
}

func TestHelloBridgeNegotiatesStatusOnly(t *testing.T) {
	hello := Hello{
		Role:         "bridge",
		Name:         "claude-laptop",
		Secret:       "api-key",
		TargetDaemon: "lab01",
		StatusOnly:   true,
	}
	payload, err := hello.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeHello(payload)
	if err != nil || decoded != hello {
		t.Fatalf("decode status-only hello: %+v, %v", decoded, err)
	}
	legacyPayload := payload[:len(payload)-len(StatusProbeV1)]
	legacy, err := DecodeHello(legacyPayload)
	if err != nil || legacy.StatusOnly || legacy.TargetDaemon != "lab01" {
		t.Fatalf("decode legacy bridge hello: %+v, %v", legacy, err)
	}
}
