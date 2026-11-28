package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// SaveBridge writes BridgeState to path atomically with 0600 perms.
func SaveBridge(path string, s *BridgeState) error {
	return withBridgeLock(path, func() error { return saveJSON(path, s) })
}

// UpdateBridge reads and updates the latest persisted state under a
// process-independent lock. The callback must keep network calls outside
// the transaction.
func UpdateBridge(path string, update func(*BridgeState) error) error {
	return withBridgeLock(path, func() error {
		s, err := LoadBridge(path)
		if err != nil {
			return err
		}
		s.migrateWorkingDirectory()
		if err := update(s); err != nil {
			return err
		}
		return saveJSON(path, s)
	})
}

func withBridgeLock(path string, fn func() error) error {
	if path == "" {
		return errors.New("state: empty path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("state: create bridge state directory: %w", err)
	}
	f, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("state: open bridge lock: %w", err)
	}
	defer f.Close()
	// Lock the separate, stable file so replacement of state.json and process
	// termination cannot leave behind an active lock or change its identity.
	if err := lockBridgeFile(f); err != nil {
		return fmt.Errorf("state: lock bridge state: %w", err)
	}
	return fn()
}

// SaveDaemon writes DaemonState atomically with 0600.
func SaveDaemon(path string, s *DaemonState) error { return saveJSON(path, s) }

// SaveGateway writes GatewayState atomically with 0600.
func SaveGateway(path string, s *GatewayState) error { return saveJSON(path, s) }

// LoadBridge reads + version-checks a bridge state file.
func LoadBridge(path string) (*BridgeState, error) {
	var s BridgeState
	if err := loadJSON(path, &s); err != nil {
		return nil, err
	}
	if s.Version != CurrentVersion {
		return nil, fmt.Errorf("state: bridge schema version %d, expected %d (re-enroll required)", s.Version, CurrentVersion)
	}
	return &s, nil
}

// LoadDaemon reads + version-checks a daemon state file.
func LoadDaemon(path string) (*DaemonState, error) {
	var s DaemonState
	if err := loadJSON(path, &s); err != nil {
		return nil, err
	}
	if s.Version != CurrentVersion {
		return nil, fmt.Errorf("state: daemon schema version %d, expected %d (re-enroll required)", s.Version, CurrentVersion)
	}
	return &s, nil
}

// LoadGateway reads + version-checks a gateway state file.
func LoadGateway(path string) (*GatewayState, error) {
	var s GatewayState
	if err := loadJSON(path, &s); err != nil {
		return nil, err
	}
	if s.Version != CurrentVersion {
		return nil, fmt.Errorf("state: gateway schema version %d, expected %d", s.Version, CurrentVersion)
	}
	return &s, nil
}

func saveJSON(path string, v any) error {
	if path == "" {
		return errors.New("state: empty path")
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("state: mkdir %s: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("state: tempfile: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: marshal: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: chmod: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state: close: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("state: rename %s: %w", path, err)
	}
	return nil
}

func loadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("state: read %s: %w", path, err)
	}
	if len(b) == 0 {
		return errors.New("state: empty file")
	}
	return json.Unmarshal(b, v)
}
