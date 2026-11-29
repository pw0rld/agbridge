//go:build !windows

package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pw0rld/agbridge/internal/daemon"
)

// These tests pin the daemon's zero-trust invariants from the CLI package
// entrypoint and verify that the extracted internal/daemon engine upholds I1,
// I2, and I3 without vacuous checks.
//
//   I1. Daemon's ACL state (exec_enabled, allowed_bridge_pubkeys,
//       forbidden_ports) loads at boot from local state.json. Neither
//       (*daemon.State).dispatch nor any of its transitive callees across
//       internal/daemon may mutate e2e or cfg.
//   I2. The daemon refuses Noise handshakes from any bridge whose pubkey is
//       not in allowed_bridge_pubkeys.
//   I3. Defense in depth: e2e_mode=required + empty allowlist refuses every
//       peer at runtime.

func TestPeerAllowedNilE2E(t *testing.T) {
	s := daemon.NewState(nil, nil, nil, nil)
	if s.PeerAllowed([]byte("anything")) {
		t.Errorf("nil e2e must reject all peers (invariant I2)")
	}
}

func TestPeerAllowedEmptyAllowlistOptional(t *testing.T) {
	s := daemon.NewState(nil, nil, nil, &daemon.E2EDeps{Mode: "optional", AllowedPubs: nil})
	if !s.PeerAllowed([]byte("any-pub-32-bytes")) {
		t.Errorf("optional mode with empty allowlist must accept")
	}
}

func TestPeerAllowedRejectsAllWhenRequiredAndEmpty(t *testing.T) {
	s := daemon.NewState(nil, nil, nil, &daemon.E2EDeps{Mode: "required", AllowedPubs: nil})
	if s.PeerAllowed([]byte("any-pub-32-bytes")) {
		t.Errorf("required mode + empty allowlist must reject at runtime")
	}
}

func TestPeerAllowedRejectsUnknownPubkey(t *testing.T) {
	known := []byte("known-pub-32-bytes-known-pub-32xxx")
	unknown := []byte("unknown-32-bytes-unknown-32xxxxxxx")
	s := daemon.NewState(nil, nil, nil, &daemon.E2EDeps{
		Mode:        "required",
		AllowedPubs: [][]byte{known},
	})
	if !s.PeerAllowed(known) {
		t.Errorf("known pubkey must be accepted")
	}
	if s.PeerAllowed(unknown) {
		t.Errorf("unknown pubkey must be rejected (invariant I2)")
	}
}

func TestPeerAllowedRejectsNearMatchPubkey(t *testing.T) {
	known := []byte("known-pub-32-bytes-known-pub-32xxx")
	tampered := append([]byte(nil), known...)
	tampered[len(tampered)-1] ^= 0x01
	s := daemon.NewState(nil, nil, nil, &daemon.E2EDeps{
		Mode:        "required",
		AllowedPubs: [][]byte{known},
	})
	if s.PeerAllowed(tampered) {
		t.Errorf("one-bit-different pubkey must be rejected")
	}
}

// TestDaemonDispatchHasNoConfigMutationCase statically inspects the real
// extracted internal/daemon package AST (all production .go files) and walks
// (*State).dispatch plus every transitively reachable callee and State method
// to verify that neither e2e nor cfg policy fields can be mutated at runtime.
func TestDaemonDispatchHasNoConfigMutationCase(t *testing.T) {
	// 1. Ensure cmd/agbridge/daemon.go remains a thin CLI entrypoint and does
	//    not define a local dispatch engine bypassing internal/daemon.
	cliFset := token.NewFileSet()
	cliFile, err := parser.ParseFile(cliFset, "daemon.go", nil, 0)
	if err != nil {
		t.Fatalf("parse cmd/agbridge/daemon.go: %v", err)
	}
	for _, decl := range cliFile.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "dispatch" {
			t.Fatalf("cmd/agbridge/daemon.go must delegate dispatch to internal/daemon, found local dispatch()")
		}
	}

	// 2. Parse all production .go files in ../../internal/daemon and verify
	//    (*State).dispatch and all transitive callees never mutate e2e or cfg.
	daemonDir := filepath.Join("..", "..", "internal", "daemon")
	entries, err := os.ReadDir(daemonDir)
	if err != nil {
		t.Fatalf("read %s: %v", daemonDir, err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, filepath.Join(daemonDir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, parsed)
	}
	if len(files) == 0 {
		t.Fatalf("no production .go files found in %s", daemonDir)
	}

	type funcInfo struct {
		key      string
		recvName string
		decl     *ast.FuncDecl
	}
	funcs := make(map[string]*funcInfo)
	var allStateMethods []*funcInfo

	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if fn.Recv == nil || len(fn.Recv.List) == 0 {
				funcs[fn.Name.Name] = &funcInfo{key: fn.Name.Name, decl: fn}
				continue
			}
			rf := fn.Recv.List[0]
			rt := recvTypeName(rf.Type)
			var rn string
			if len(rf.Names) > 0 {
				rn = rf.Names[0].Name
			}
			key := rt + "." + fn.Name.Name
			fi := &funcInfo{key: key, recvName: rn, decl: fn}
			funcs[key] = fi
			if rt == "State" {
				allStateMethods = append(allStateMethods, fi)
			}
		}
	}

	dispatchFn, ok := funcs["State.dispatch"]
	if !ok {
		t.Fatalf("could not find (*State).dispatch in %s", daemonDir)
	}

	visited := map[string]bool{dispatchFn.key: true}
	queue := []*funcInfo{dispatchFn}
	var violations []string

	inspectFn := func(fi *funcInfo) {
		ast.Inspect(fi.decl.Body, func(n ast.Node) bool {
			switch stmt := n.(type) {
			case *ast.AssignStmt:
				for _, lhs := range stmt.Lhs {
					if v := policyTarget(fi.recvName, lhs); v != "" {
						violations = append(violations, fmt.Sprintf("%s: %s", fi.key, v))
					}
				}
			case *ast.IncDecStmt:
				if v := policyTarget(fi.recvName, stmt.X); v != "" {
					violations = append(violations, fmt.Sprintf("%s: %s", fi.key, v))
				}
			case *ast.UnaryExpr:
				if stmt.Op == token.AND {
					if v := policyTarget(fi.recvName, stmt.X); v != "" {
						violations = append(violations, fmt.Sprintf("%s: &%s", fi.key, v))
					}
				}
			case *ast.CallExpr:
				for _, ck := range calleeKeys(fi.recvName, stmt.Fun) {
					if target, exists := funcs[ck]; exists && !visited[target.key] {
						visited[target.key] = true
						queue = append(queue, target)
					}
				}
			}
			return true
		})
	}

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		inspectFn(curr)
	}
	if len(visited) < 12 {
		t.Fatalf("expected non-vacuous call graph from State.dispatch (>=12 methods), got %d: %v", len(visited), visited)
	}
	for _, m := range allStateMethods {
		if !visited[m.key] {
			inspectFn(m)
		}
	}

	if len(violations) > 0 {
		t.Errorf("dispatch() or its callees contain forbidden ACL-state mutations: %v\n"+
			"This breaks invariant I1 (daemon owns its ACL). See THREAT-MODEL.md.",
			violations)
	}
}

func recvTypeName(expr ast.Expr) string {
	switch v := expr.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.StarExpr:
		return recvTypeName(v.X)
	default:
		return ""
	}
}

func calleeKeys(recvName string, fun ast.Expr) []string {
	switch f := fun.(type) {
	case *ast.Ident:
		return []string{f.Name}
	case *ast.SelectorExpr:
		if id, ok := f.X.(*ast.Ident); ok {
			if recvName != "" && id.Name == recvName {
				return []string{"State." + f.Sel.Name}
			}
			return []string{id.Name + "." + f.Sel.Name}
		}
	}
	return nil
}

func policyTarget(recvName string, expr ast.Expr) string {
	for {
		switch e := expr.(type) {
		case *ast.IndexExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			goto done
		}
	}
done:
	path := selectorChain(expr)
	if path == "" || recvName == "" {
		return ""
	}
	for _, field := range []string{"e2e", "cfg"} {
		prefix := recvName + "." + field
		if path == prefix || strings.HasPrefix(path, prefix+".") {
			return path
		}
	}
	return ""
}

func selectorChain(n ast.Node) string {
	switch v := n.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		left := selectorChain(v.X)
		if left == "" {
			return ""
		}
		return left + "." + v.Sel.Name
	default:
		return ""
	}
}
