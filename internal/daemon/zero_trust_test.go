package daemon

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Zero-trust invariants enforced by internal/daemon:
//
//   I1. Daemon ACL/security policy (cfg, e2e) loads once at startup from local
//       state.json/config. Neither (*State).dispatch nor any function/method
//       transitively reachable from dispatch may mutate s.e2e or s.cfg.
//   I2. PeerAllowed rejects any Noise bridge pubkey not in AllowedPubs when
//       AllowedPubs is non-empty (and rejects everything when e2e is nil).
//   I3. Defense in depth: even if runtime reached Mode=="required" with an
//       empty AllowedPubs slice, PeerAllowed still rejects every peer.

func TestPeerAllowedNilE2E(t *testing.T) {
	s := NewState(nil, nil, nil, nil)
	if s.PeerAllowed([]byte("anything")) {
		t.Errorf("nil e2e must reject all peers (invariant I2)")
	}
}

func TestPeerAllowedEmptyAllowlistOptional(t *testing.T) {
	s := NewState(nil, nil, nil, &E2EDeps{Mode: "optional", AllowedPubs: nil})
	if !s.PeerAllowed([]byte("any-pub-32-bytes")) {
		t.Errorf("optional mode with empty allowlist must accept")
	}
}

func TestPeerAllowedRejectsAllWhenRequiredAndEmpty(t *testing.T) {
	s := NewState(nil, nil, nil, &E2EDeps{Mode: "required", AllowedPubs: nil})
	if s.PeerAllowed([]byte("any-pub-32-bytes")) {
		t.Errorf("required mode + empty allowlist must reject at runtime (invariant I3)")
	}
}

func TestPeerAllowedRejectsUnknownPubkey(t *testing.T) {
	known := []byte("known-pub-32-bytes-known-pub-32xxx")
	unknown := []byte("unknown-32-bytes-unknown-32xxxxxxx")
	s := NewState(nil, nil, nil, &E2EDeps{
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
	s := NewState(nil, nil, nil, &E2EDeps{
		Mode:        "required",
		AllowedPubs: [][]byte{known},
	})
	if s.PeerAllowed(tampered) {
		t.Errorf("one-bit-different pubkey must be rejected")
	}
}

func TestDaemonDispatchAndCalleesHaveNoPolicyMutation(t *testing.T) {
	files := parseDaemonProductionAST(t, ".")
	violations, visitedCallees := analyzeDispatchPolicyImmutability(t, files)

	// Guard against vacuous pass: verify expected handler methods were actually
	// discovered in the transitive call graph of (*State).dispatch.
	requiredCallees := []string{
		"State.dispatch",
		"State.replyPingAsync",
		"State.handleExec",
		"State.handleCapabilities",
		"State.handleListDir",
		"State.handleStat",
		"State.handleUpload",
		"State.handleDownload",
		"State.handleSearch",
		"State.handleBgExec",
		"State.handleEdit",
		"State.handleRead",
		"State.handleWrite",
		"State.deliverFileChunk",
		"State.handleStreamOpen",
		"State.deliverStreamData",
		"State.closeStream",
		"State.sendInner",
	}
	for _, want := range requiredCallees {
		if !visitedCallees[want] {
			t.Errorf("AST call-graph traversal missed expected callee %q (got %v)", want, visitedCallees)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("daemon dispatch/callee AST contains forbidden ACL/policy mutations: %v", violations)
	}
}

func TestASTPolicyAnalyzerDetectsDirectAndCalleeMutations(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "direct_cfg_assignment_in_dispatch",
			src: `package daemon
func (s *State) dispatch() { s.cfg.ExecEnabled = true }`,
		},
		{
			name: "callee_e2e_mutation_inside_goroutine_closure",
			src: `package daemon
func (s *State) dispatch() { s.requests.Go(func() { s.helper() }) }
func (s *State) helper() { s.e2e.AllowedPubs = nil }`,
		},
		{
			name: "address_taken_on_policy_field",
			src: `package daemon
func (s *State) dispatch() { p := &s.cfg.ExecEnabled; _ = p }`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "synthetic.go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse synthetic: %v", err)
			}
			violations, _ := analyzeDispatchPolicyImmutability(t, []*ast.File{f})
			if len(violations) == 0 {
				t.Fatalf("expected analyzer to catch mutation in %s, got 0 violations", tc.name)
			}
		})
	}
}

func parseDaemonProductionAST(t *testing.T, dir string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read daemon dir %q: %v", dir, err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		full := filepath.Join(dir, name)
		parsed, err := parser.ParseFile(fset, full, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", full, err)
		}
		files = append(files, parsed)
	}
	if len(files) == 0 {
		t.Fatalf("no production .go files found in %q", dir)
	}
	return files
}

func analyzeDispatchPolicyImmutability(t *testing.T, files []*ast.File) ([]string, map[string]bool) {
	t.Helper()

	type funcNode struct {
		key      string
		recvName string
		decl     *ast.FuncDecl
	}

	funcsByKey := make(map[string]*funcNode)
	var stateMethods []*funcNode

	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if fn.Recv == nil || len(fn.Recv.List) == 0 {
				key := fn.Name.Name
				funcsByKey[key] = &funcNode{key: key, decl: fn}
				continue
			}
			recvField := fn.Recv.List[0]
			recvType := baseTypeName(recvField.Type)
			var recvName string
			if len(recvField.Names) > 0 {
				recvName = recvField.Names[0].Name
			}
			key := recvType + "." + fn.Name.Name
			node := &funcNode{key: key, recvName: recvName, decl: fn}
			funcsByKey[key] = node
			if recvType == "State" {
				stateMethods = append(stateMethods, node)
			}
		}
	}

	root, ok := funcsByKey["State.dispatch"]
	if !ok {
		t.Fatal("could not find (*State).dispatch in internal/daemon AST")
	}

	visited := make(map[string]bool)
	queue := []*funcNode{root}
	visited[root.key] = true

	var violations []string

	checkBody := func(fn *funcNode) {
		recv := fn.recvName
		ast.Inspect(fn.decl.Body, func(n ast.Node) bool {
			switch stmt := n.(type) {
			case *ast.AssignStmt:
				for _, lhs := range stmt.Lhs {
					if v := checkForbiddenPolicyTarget(recv, lhs); v != "" {
						violations = append(violations, fmt.Sprintf("%s: assign %s", fn.key, v))
					}
				}
			case *ast.IncDecStmt:
				if v := checkForbiddenPolicyTarget(recv, stmt.X); v != "" {
					violations = append(violations, fmt.Sprintf("%s: inc/dec %s", fn.key, v))
				}
			case *ast.UnaryExpr:
				if stmt.Op == token.AND {
					if v := checkForbiddenPolicyTarget(recv, stmt.X); v != "" {
						violations = append(violations, fmt.Sprintf("%s: addr-of %s", fn.key, v))
					}
				}
			case *ast.CallExpr:
				for _, calleeKey := range candidateCalleeKeys(recv, stmt.Fun) {
					if target, exists := funcsByKey[calleeKey]; exists && !visited[target.key] {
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
		checkBody(curr)
	}

	// Defense in depth: also inspect every other (*State) method in the package
	// (e.g. prepareNoise, unwrapRoute, drain) so no method on State can mutate
	// s.cfg or s.e2e either.
	for _, m := range stateMethods {
		if !visited[m.key] {
			checkBody(m)
		}
	}

	return violations, visited
}

func baseTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return baseTypeName(t.X)
	default:
		return ""
	}
}

func candidateCalleeKeys(recvName string, fun ast.Expr) []string {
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

func checkForbiddenPolicyTarget(recvName string, expr ast.Expr) string {
	// Unwrap IndexExpr / StarExpr / ParenExpr so s.e2e.AllowedPubs[0] = ... or
	// (*s.cfg) = ... is caught as well.
	for {
		switch e := expr.(type) {
		case *ast.IndexExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			goto unwrapped
		}
	}
unwrapped:
	chain := selectorChain(expr)
	if chain == "" {
		return ""
	}
	if recvName != "" {
		for _, field := range []string{"e2e", "cfg"} {
			prefix := recvName + "." + field
			if chain == prefix || strings.HasPrefix(chain, prefix+".") {
				return chain
			}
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
