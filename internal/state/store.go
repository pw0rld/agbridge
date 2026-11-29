package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// WithFileLock acquires an exclusive cross-process lock on path+".lock",
// executes fn, and releases the lock when fn returns.
func WithFileLock(path string, fn func() error) error {
	if path == "" {
		return errors.New("state: empty path")
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("state: create state directory: %w", err)
		}
	}
	f, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("state: open lock %s.lock: %w", path, err)
	}
	defer f.Close()
	_ = PreserveFileOwner(f, path)
	// Lock the separate, stable file so atomic replacement of path via rename
	// and process termination cannot leave behind an active lock or split identity.
	if err := lockFile(f); err != nil {
		return fmt.Errorf("state: lock %s: %w", path, err)
	}
	return fn()
}

// SaveBridge writes BridgeState to path atomically with 0600 perms under a file lock.
func SaveBridge(path string, s *BridgeState) error {
	return WithFileLock(path, func() error { return saveJSON(path, s) })
}

// UpdateBridge reads and updates the latest persisted state under a
// process-independent lock. The callback must keep network calls outside
// the transaction.
func UpdateBridge(path string, update func(*BridgeState) error) error {
	return WithFileLock(path, func() error {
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

// SaveDaemon writes DaemonState atomically with 0600 perms under a file lock.
func SaveDaemon(path string, s *DaemonState) error {
	return WithFileLock(path, func() error { return saveJSON(path, s) })
}

// UpdateDaemon reads and updates the latest persisted DaemonState under a
// cross-process file lock, writing the result atomically with 0600 perms.
func UpdateDaemon(path string, update func(*DaemonState) error) error {
	return WithFileLock(path, func() error {
		s, err := LoadDaemon(path)
		if err != nil {
			return err
		}
		if err := update(s); err != nil {
			return err
		}
		return saveJSON(path, s)
	})
}

// SaveGateway writes GatewayState atomically with 0600 perms under a file lock.
func SaveGateway(path string, s *GatewayState) error {
	return WithFileLock(path, func() error { return saveJSON(path, s) })
}

// UpdateGateway runs an atomic cross-process locked read-modify-write transaction
// on a GatewayState file. If path does not yet exist on disk, prior is nil. Any
// other LoadGateway error aborts without invoking fn. If fn returns a non-nil
// state and nil error, that state is written atomically before releasing the lock.
func UpdateGateway(path string, fn func(prior *GatewayState) (*GatewayState, error)) error {
	return WithFileLock(path, func() error {
		prior, err := LoadGateway(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		next, err := fn(prior)
		if err != nil {
			return err
		}
		if next == nil {
			return nil
		}
		return saveJSON(path, next)
	})
}

// LoadBridge reads, version-checks, and role-checks a bridge state file.
func LoadBridge(path string) (*BridgeState, error) {
	raw, err := readRawJSON(path)
	if err != nil {
		return nil, err
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, err
	}
	if isDaemonOrGatewayJSON(keys) {
		return nil, fmt.Errorf("state: %s is not a bridge state file", path)
	}
	var s BridgeState
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	if s.Version != CurrentVersion {
		return nil, fmt.Errorf("state: bridge schema version %d, expected %d (re-enroll required)", s.Version, CurrentVersion)
	}
	if s.AgentName == "" {
		return nil, fmt.Errorf("state: %s missing agent_name (not a valid bridge state)", path)
	}
	return &s, nil
}

// LoadDaemon reads, version-checks, and role-checks a daemon state file.
func LoadDaemon(path string) (*DaemonState, error) {
	raw, err := readRawJSON(path)
	if err != nil {
		return nil, err
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, err
	}
	if isBridgeOrGatewayJSON(keys) {
		return nil, fmt.Errorf("state: %s is not a daemon state file", path)
	}
	var s DaemonState
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	if s.Version != CurrentVersion {
		return nil, fmt.Errorf("state: daemon schema version %d, expected %d (re-enroll required)", s.Version, CurrentVersion)
	}
	if s.DaemonName == "" {
		return nil, fmt.Errorf("state: %s missing daemon_name (not a valid daemon state)", path)
	}
	return &s, nil
}

func isDaemonOrGatewayJSON(keys map[string]json.RawMessage) bool {
	for _, k := range []string{"daemon_name", "noise_static_key_path", "exec_enabled", "allowed_bridge_pubkeys", "listen"} {
		if _, exists := keys[k]; exists {
			return true
		}
	}
	return false
}

func isBridgeOrGatewayJSON(keys map[string]json.RawMessage) bool {
	for _, k := range []string{"agent_name", "bridge_static_key_path", "known_daemons", "default_target", "listen"} {
		if _, exists := keys[k]; exists {
			return true
		}
	}
	return false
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
	_ = PreserveFileOwner(tmp, path)
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state: close: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("state: rename %s: %w", path, err)
	}
	return nil
}

func readRawJSON(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("state: read %s: %w", path, err)
	}
	if len(b) == 0 {
		return nil, errors.New("state: empty file")
	}
	return b, nil
}

func loadJSON(path string, v any) error {
	b, err := readRawJSON(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
