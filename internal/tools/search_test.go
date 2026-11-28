package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/searchproto"
)

func setupSearchFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"a.go":              "package a\n\nfunc Foo() {}\nfunc Bar() {}\n",
		"b.go":              "package b\n\nfunc Foo() {}\n",
		"sub/c.go":          "package c\n\nfunc Qux() {}\n",
		"sub/d.txt":         "hello world\nhello agbridge\n",
		"node_modules/x.go": "package x\n\nfunc Foo() {}\n", // must be skipped
		".git/HEAD":         "ref: ...",                     // must be skipped
		"vendor/y.go":       "package y\n\nfunc Foo() {}\n", // must be skipped
		"binary.bin":        string([]byte{0, 1, 2, 3, 0, 4, 5, 'F', 'o', 'o', 0}),
	}
	for name, body := range files {
		full := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	return dir
}

func TestSearchHappyPath(t *testing.T) {
	dir := setupSearchFixture(t)
	resp := Search(searchproto.SearchRequest{Pattern: "Foo", Path: dir, Regex: true})
	if resp.Err != "" {
		t.Fatalf("err: %q (%s)", resp.Err, resp.ErrDetail)
	}
	if resp.TotalMatched < 2 || resp.TotalMatched > 4 {
		t.Fatalf("expected 2-3 matches, got %d", resp.TotalMatched)
	}
	for _, m := range resp.Results {
		if strings.Contains(m.File, "node_modules") || strings.Contains(m.File, "vendor") ||
			strings.Contains(m.File, ".git") {
			t.Errorf("should not match in ignored dir: %s", m.File)
		}
		if strings.Contains(m.File, "binary.bin") {
			t.Errorf("should not match in binary file: %s", m.File)
		}
	}
}

func TestSearchLineColumnSnippet(t *testing.T) {
	dir := setupSearchFixture(t)
	resp := Search(searchproto.SearchRequest{Pattern: "Bar", Path: dir, Regex: true})
	if len(resp.Results) != 1 {
		t.Fatalf("expected 1 result for Bar, got %d", len(resp.Results))
	}
	m := resp.Results[0]
	if !strings.HasSuffix(m.File, "a.go") {
		t.Errorf("file: %s", m.File)
	}
	if m.Line != 4 {
		t.Errorf("line: %d (expected 4)", m.Line)
	}
	if m.Column != 6 {
		t.Errorf("column: %d (expected 6 for 'func Bar' = B at byte 6)", m.Column)
	}
	if m.Snippet != "func Bar() {}" {
		t.Errorf("snippet: %q", m.Snippet)
	}
}

func TestSearchCaseInsensitive(t *testing.T) {
	dir := setupSearchFixture(t)
	resp := Search(searchproto.SearchRequest{
		Pattern: "foo", Path: dir, Regex: true, CaseInsensitive: true})
	if resp.TotalMatched < 2 {
		t.Errorf("case insensitive should match Foo (capital): got %d", resp.TotalMatched)
	}
}

func TestSearchLiteralVsRegex(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "f.txt"),
		[]byte("a.b.c\naxbyc\nliteral [unclosed (meta*\n"), 0o644)

	// Literal mode: "." is literal dot, so "axbyc" must NOT match!
	resp := Search(searchproto.SearchRequest{Pattern: "a.b.c", Path: dir, Regex: false})
	if resp.Err != "" {
		t.Fatalf("literal err: %q (%s)", resp.Err, resp.ErrDetail)
	}
	if resp.TotalMatched != 1 {
		t.Errorf("literal a.b.c should match exactly 1 line, got %d", resp.TotalMatched)
	}

	// Literal mode with broken regex syntax ("[unclosed") must succeed and match!
	metaResp := Search(searchproto.SearchRequest{Pattern: "[unclosed (meta*", Path: dir, Regex: false})
	if metaResp.Err != "" {
		t.Fatalf("literal metachar pattern must not fail regex compile: %q (%s)", metaResp.Err, metaResp.ErrDetail)
	}
	if metaResp.TotalMatched != 1 {
		t.Errorf("literal metachar match count = %d, want 1", metaResp.TotalMatched)
	}

	// Regex mode: "." matches any char, so both "a.b.c" and "axbyc" match (2 lines).
	resp = Search(searchproto.SearchRequest{Pattern: "a.b.c", Path: dir, Regex: true})
	if resp.TotalMatched != 2 {
		t.Errorf("regex a.b.c should match 2 lines, got %d", resp.TotalMatched)
	}
}

func TestSearchNotFoundPath(t *testing.T) {
	dir := t.TempDir()
	resp := Search(searchproto.SearchRequest{
		Pattern: "foo",
		Path:    filepath.Join(dir, "does-not-exist"),
		Regex:   true,
	})
	if resp.Err != "not_found" {
		t.Errorf("expected not_found on missing search path, got %q (%s)", resp.Err, resp.ErrDetail)
	}
}

func TestSearchIgnoresEditBackupsAndBakFiles(t *testing.T) {
	dir := t.TempDir()
	note := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(note, []byte("SECRET_OLD_TOKEN=abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Also place a legacy sibling .bak.* file to verify both .agbridge-backups and *.bak.* are skipped.
	if err := os.WriteFile(note+".bak.20260101T000000.deadbeef", []byte("SECRET_OLD_TOKEN=legacy\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	complete, err := EditFile(context.Background(), fileproto.FileEditRequest{
		Path:      note,
		OldString: "SECRET_OLD_TOKEN=abc",
		NewString: "REDACTED",
	}, 1<<20)
	if err != nil || complete.Err != "" {
		t.Fatalf("EditFile failed: %+v, %v", complete, err)
	}

	resp := Search(searchproto.SearchRequest{Pattern: "SECRET_OLD_TOKEN", Path: dir, Regex: false})
	if resp.Err != "" {
		t.Fatalf("Search err: %q (%s)", resp.Err, resp.ErrDetail)
	}
	if resp.TotalMatched != 0 || len(resp.Results) != 0 {
		t.Errorf("Search leaked secret from backup files: %+v", resp.Results)
	}
	if resp.TotalFilesSearched != 1 {
		t.Errorf("TotalFilesSearched = %d, want 1 (only note.txt)", resp.TotalFilesSearched)
	}
}

func TestSearchDoubleStarGlobs(t *testing.T) {
	dir := t.TempDir()
	fixture := map[string]string{
		"root.go":                  "package root // target\n",
		"sub/nested.go":            "package sub // target\n",
		"sub/deep/leaf.go":         "package leaf // target\n",
		"src/test_root.py":         "# target\n",
		"src/a/b/test_deep.py":     "# target\n",
		"src/a/b/helper.py":        "# target\n",
		"other/a/test_outside.py":  "# target\n",
	}
	for rel, body := range fixture {
		p := filepath.Join(dir, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(body), 0o644)
	}

	// **/*.go must match root.go, sub/nested.go, and sub/deep/leaf.go.
	goResp := Search(searchproto.SearchRequest{
		Pattern: "target", Path: dir, Regex: false, Glob: "**/*.go",
	})
	if goResp.Err != "" {
		t.Fatalf("**/*.go err: %q (%s)", goResp.Err, goResp.ErrDetail)
	}
	if goResp.TotalMatched != 3 {
		t.Errorf("**/*.go matched %d files, want 3: %+v", goResp.TotalMatched, goResp.Results)
	}

	// src/**/test_*.py must match src/test_root.py and src/a/b/test_deep.py only.
	pyResp := Search(searchproto.SearchRequest{
		Pattern: "target", Path: dir, Regex: false, Glob: "src/**/test_*.py",
	})
	if pyResp.Err != "" {
		t.Fatalf("src/**/test_*.py err: %q (%s)", pyResp.Err, pyResp.ErrDetail)
	}
	if pyResp.TotalMatched != 2 {
		t.Errorf("src/**/test_*.py matched %d files, want 2: %+v", pyResp.TotalMatched, pyResp.Results)
	}
}

func TestSearchUTF8SafeSnippetTruncation(t *testing.T) {
	dir := t.TempDir()
	// 199 ASCII bytes + "世界" (3 bytes each): byte index 200 falls mid-rune inside '世'!
	line := "needle " + strings.Repeat("a", SearchSnippetCap-len("needle ")-1) + "世界后缀\n"
	_ = os.WriteFile(filepath.Join(dir, "utf8.txt"), []byte(line), 0o644)

	resp := Search(searchproto.SearchRequest{Pattern: "needle", Path: dir, Regex: false})
	if resp.Err != "" || len(resp.Results) != 1 {
		t.Fatalf("Search failed: %+v", resp)
	}
	snippet := resp.Results[0].Snippet
	if !utf8.ValidString(snippet) {
		t.Fatalf("snippet contains invalid UTF-8 after truncation: %q", snippet)
	}
	if !strings.HasSuffix(snippet, "…") {
		t.Errorf("expected ellipsis suffix on truncated snippet: %q", snippet)
	}
}

func TestSearchSurfacesLineTooLongError(t *testing.T) {
	dir := t.TempDir()
	// > 4 MiB single line without newline triggers bufio.ErrTooLong.
	longLine := "prefix " + strings.Repeat("x", searchMaxLineBytes+1024) + "\nmatch_after\n"
	_ = os.WriteFile(filepath.Join(dir, "huge_line.txt"), []byte(longLine), 0o644)

	resp := Search(searchproto.SearchRequest{Pattern: "match_after", Path: dir, Regex: false})
	if resp.Err != "line_too_long" {
		t.Errorf("expected Err=line_too_long on >4MiB line, got %q (%s)", resp.Err, resp.ErrDetail)
	}
}

func TestSearchNoPathGate(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o644)
	resp := Search(searchproto.SearchRequest{Pattern: "x", Path: dir, Regex: true})
	if resp.Err != "" {
		t.Errorf("unexpected err: %q (%s)", resp.Err, resp.ErrDetail)
	}
}

func TestSearchBadPattern(t *testing.T) {
	dir := t.TempDir()
	resp := Search(searchproto.SearchRequest{Pattern: "[unclosed", Path: dir, Regex: true})
	if resp.Err != "bad_pattern" {
		t.Errorf("err: %q", resp.Err)
	}
}

func TestSearchMaxResultsCap(t *testing.T) {
	dir := t.TempDir()
	body := strings.Repeat("hit\n", 50) // 50 hits
	_ = os.WriteFile(filepath.Join(dir, "many.txt"), []byte(body), 0o644)

	resp := Search(searchproto.SearchRequest{Pattern: "hit", Path: dir, Regex: true, MaxResults: 10})
	if len(resp.Results) != 10 {
		t.Errorf("expected 10 results, got %d", len(resp.Results))
	}
	if !resp.Truncated {
		t.Errorf("Truncated should be true when MaxResults hit")
	}
	if resp.TotalMatched != 50 {
		t.Errorf("TotalMatched should still count all: got %d", resp.TotalMatched)
	}
}

func TestSearchSkipsBinaryFile(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "bin"),
		[]byte{0, 1, 'm', 'a', 't', 'c', 'h', 0, 0}, 0o644)
	_ = os.WriteFile(filepath.Join(dir, "txt"), []byte("match here\n"), 0o644)
	resp := Search(searchproto.SearchRequest{Pattern: "match", Path: dir, Regex: true})
	for _, m := range resp.Results {
		if strings.HasSuffix(m.File, "bin") {
			t.Errorf("binary file should be skipped, got match: %+v", m)
		}
	}
	if resp.TotalMatched != 1 {
		t.Errorf("only txt should match: got %d", resp.TotalMatched)
	}
}

func TestSearchGlobFilter(t *testing.T) {
	dir := setupSearchFixture(t)
	resp := Search(searchproto.SearchRequest{
		Pattern: "package", Path: dir, Regex: true, Glob: "*.go"})
	for _, m := range resp.Results {
		if !strings.HasSuffix(m.File, ".go") {
			t.Errorf("glob *.go should only match .go files, got %s", m.File)
		}
	}
}
