package tools

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/pw0rld/agbridge/internal/fsproto"
)

func TestListDirectoryHappyPath(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hi"), 0o644)
	_ = os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "exec.sh"), []byte("#!/bin/sh"), 0o755)

	resp := ListDirectory(fsproto.ListDirRequest{Path: dir})
	if resp.Err != "" {
		t.Fatalf("err: %q (%s)", resp.Err, resp.ErrDetail)
	}
	byName := map[string]fsproto.DirEntry{}
	for _, e := range resp.Entries {
		byName[e.Name] = e
	}
	if len(byName) != 3 {
		t.Fatalf("expected 3 entries, got %d: %+v", len(byName), resp.Entries)
	}
	if byName["a.txt"].Type != "file" || byName["a.txt"].Size != 2 {
		t.Errorf("a.txt entry wrong: %+v", byName["a.txt"])
	}
	if byName["sub"].Type != "dir" {
		t.Errorf("sub entry wrong: %+v", byName["sub"])
	}
	if runtime.GOOS != "windows" && byName["exec.sh"].Mode&0o100 == 0 {
		t.Errorf("exec.sh should have exec bit: %o", byName["exec.sh"].Mode)
	}
}

func TestListDirectoryNotFound(t *testing.T) {
	dir := t.TempDir()
	resp := ListDirectory(fsproto.ListDirRequest{Path: filepath.Join(dir, "nope")})
	if resp.Err != "not_found" {
		t.Errorf("err: %q", resp.Err)
	}
}

func TestListDirectoryOnFileNotDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	_ = os.WriteFile(path, []byte("x"), 0o644)
	resp := ListDirectory(fsproto.ListDirRequest{Path: path})
	if resp.Err != "not_a_directory" {
		t.Errorf("err: %q (%s)", resp.Err, resp.ErrDetail)
	}
}

func TestStatHappyPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "z.bin")
	_ = os.WriteFile(path, []byte("hello world"), 0o600)
	resp := Stat(fsproto.StatRequest{Path: path})
	if resp.Err != "" {
		t.Fatalf("err: %q (%s)", resp.Err, resp.ErrDetail)
	}
	if resp.Entry == nil {
		t.Fatal("entry nil")
	}
	if resp.Entry.Type != "file" || resp.Entry.Size != 11 {
		t.Errorf("entry: %+v", resp.Entry)
	}
	if runtime.GOOS != "windows" && resp.Entry.Mode != 0o600 {
		t.Errorf("mode: %o", resp.Entry.Mode)
	}
}

func TestStatNotFound(t *testing.T) {
	dir := t.TempDir()
	resp := Stat(fsproto.StatRequest{Path: filepath.Join(dir, "no")})
	if resp.Err != "not_found" || resp.Entry != nil {
		t.Errorf("got err=%q entry=%v", resp.Err, resp.Entry)
	}
}

func TestStatFollowSymlinks(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "real-dir")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(dir, "link-dir")
	if err := os.Symlink(subDir, dirLink); err != nil {
		t.Skipf("symlinks unavailable in test environment: %v", err)
	}

	// Default (FollowSymlinks=false): Lstat reports "symlink".
	lstatResp := Stat(fsproto.StatRequest{Path: dirLink})
	if lstatResp.Err != "" || lstatResp.Entry == nil {
		t.Fatalf("Lstat symlink failed: %+v", lstatResp)
	}
	if lstatResp.Entry.Type != "symlink" {
		t.Errorf("FollowSymlinks=false Type = %q, want symlink", lstatResp.Entry.Type)
	}

	// FollowSymlinks=true: Stat resolves target as "dir".
	followResp := Stat(fsproto.StatRequest{Path: dirLink, FollowSymlinks: true})
	if followResp.Err != "" || followResp.Entry == nil {
		t.Fatalf("Stat(FollowSymlinks=true) failed: %+v", followResp)
	}
	if followResp.Entry.Type != "dir" {
		t.Errorf("FollowSymlinks=true Type = %q, want dir", followResp.Entry.Type)
	}

	// Dangling symlink: Lstat succeeds ("symlink"), FollowSymlinks=true returns "not_found".
	brokenLink := filepath.Join(dir, "broken-link")
	if err := os.Symlink(filepath.Join(dir, "missing-target"), brokenLink); err != nil {
		t.Fatal(err)
	}
	if r := Stat(fsproto.StatRequest{Path: brokenLink}); r.Err != "" || r.Entry == nil || r.Entry.Type != "symlink" {
		t.Errorf("dangling symlink Lstat = %+v, want symlink", r)
	}
	if r := Stat(fsproto.StatRequest{Path: brokenLink, FollowSymlinks: true}); r.Err != "not_found" {
		t.Errorf("dangling symlink Stat(FollowSymlinks=true) Err = %q, want not_found", r.Err)
	}
}
