package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestSaveLoadBridgeRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	in := &BridgeState{Version: 1, DeviceID: "d_x", AgentName: "x", APIKey: "k"}
	if err := SaveBridge(path, in); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 perms, got %o", perm)
	}
	out, err := LoadBridge(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.AgentName != "x" {
		t.Fatalf("name mismatch: %q", out.AgentName)
	}
}

func TestSaveAtomicNoPartial(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	in := &BridgeState{Version: 1, DeviceID: "d_x", AgentName: "y", APIKey: "k"}
	if err := SaveBridge(path, in); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Fatalf("leftover .tmp file: %s", e.Name())
		}
	}
}

func TestLoadRejectsWrongVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	raw := map[string]any{"version": 99, "device_id": "d", "agent_name": "x", "api_key": "k"}
	b, _ := json.Marshal(raw)
	_ = os.WriteFile(path, b, 0o600)
	if _, err := LoadBridge(path); err == nil {
		t.Fatal("expected version mismatch error")
	}
}

func TestLoadMissingFileReturnsError(t *testing.T) {
	if _, err := LoadBridge("/nonexistent/state.json"); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestSaveLoadDaemonRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	in := &DaemonState{Version: 1, DeviceID: "d", DaemonName: "lab", APIKey: "k"}
	if err := SaveDaemon(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := LoadDaemon(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.DaemonName != "lab" {
		t.Fatalf("daemon name mismatch: %q", out.DaemonName)
	}
}

func TestRoleDisambiguationRejectsCrossRoleLoad(t *testing.T) {
	dir := t.TempDir()
	daemonPath := filepath.Join(dir, "daemon-state.json")
	if err := SaveDaemon(daemonPath, &DaemonState{Version: CurrentVersion, DaemonName: "lab01", APIKey: "k"}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBridge(daemonPath); err == nil {
		t.Fatal("LoadBridge must reject a DaemonState file")
	}

	bridgePath := filepath.Join(dir, "bridge-state.json")
	if err := SaveBridge(bridgePath, &BridgeState{Version: CurrentVersion, AgentName: "laptop", APIKey: "k"}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDaemon(bridgePath); err == nil {
		t.Fatal("LoadDaemon must reject a BridgeState file")
	}

	gwPath := filepath.Join(dir, "gw-state.json")
	if err := SaveGateway(gwPath, &GatewayState{Version: CurrentVersion, Listen: ":443", AuditPath: "/dev/null"}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBridge(gwPath); err == nil {
		t.Fatal("LoadBridge must reject a GatewayState file")
	}
	if _, err := LoadDaemon(gwPath); err == nil {
		t.Fatal("LoadDaemon must reject a GatewayState file")
	}

	emptyNamePath := filepath.Join(dir, "empty-role.json")
	_ = os.WriteFile(emptyNamePath, []byte(`{"version":1,"api_key":"k"}`), 0o600)
	if _, err := LoadBridge(emptyNamePath); err == nil {
		t.Fatal("LoadBridge must reject missing agent_name")
	}
	if _, err := LoadDaemon(emptyNamePath); err == nil {
		t.Fatal("LoadDaemon must reject missing daemon_name")
	}
}

func TestSaveLoadGatewayRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	in := &GatewayState{Version: 1, Listen: ":443", AuditPath: "/dev/null"}
	if err := SaveGateway(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := LoadGateway(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.Listen != ":443" {
		t.Fatal("listen lost")
	}
}

func TestUpdateGatewayConcurrentAndCorruptFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway-state.json")

	const workers = 12
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := UpdateGateway(path, func(prior *GatewayState) (*GatewayState, error) {
				gs := prior
				if gs == nil {
					gs = &GatewayState{Version: CurrentVersion, Listen: ":443", AuditPath: "/dev/null"}
				}
				gs.Agents = append(gs.Agents, AgentEntry{Name: "agent-" + strconv.Itoa(idx)})
				return gs, nil
			})
			if err != nil {
				t.Errorf("UpdateGateway[%d]: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	got, err := LoadGateway(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Agents) != workers {
		t.Fatalf("got %d agents, want %d", len(got.Agents), workers)
	}

	// Corrupting the file must fail closed instead of passing prior==nil.
	if err := os.WriteFile(path, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = UpdateGateway(path, func(prior *GatewayState) (*GatewayState, error) {
		t.Error("callback should not run when state file is corrupt")
		return prior, nil
	})
	if err == nil {
		t.Fatal("expected error on corrupt gateway state file")
	}
}

func TestUpdateBridgePreservesConcurrentChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := SaveBridge(path, &BridgeState{Version: CurrentVersion, AgentName: "alice"}); err != nil {
		t.Fatal(err)
	}

	const callers = 16
	start := make(chan struct{})
	results := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func(idx int) {
			<-start
			results <- UpdateBridge(path, func(s *BridgeState) error {
				s.SetWorkingDirectory(strconv.Itoa(idx), "/work")
				return nil
			})
		}(i)
	}
	close(start)
	for i := 0; i < callers; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	st, err := LoadBridge(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.WorkingDirs) != callers {
		t.Fatalf("saved directories = %v, want %d independent updates", st.WorkingDirs, callers)
	}
}

func TestUpdateDaemonPreservesConcurrentChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := SaveDaemon(path, &DaemonState{Version: CurrentVersion, DaemonName: "lab01", APIKey: "k"}); err != nil {
		t.Fatal(err)
	}

	const callers = 8
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := UpdateDaemon(path, func(s *DaemonState) error {
				s.EnvAllowlist = append(s.EnvAllowlist, "ENV_"+strconv.Itoa(idx))
				return nil
			})
			if err != nil {
				t.Errorf("UpdateDaemon[%d]: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	st, err := LoadDaemon(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.EnvAllowlist) != callers {
		t.Fatalf("EnvAllowlist = %v, want %d entries", st.EnvAllowlist, callers)
	}
}
