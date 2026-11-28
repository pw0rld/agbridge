package tools

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pw0rld/agbridge/internal/fileproto"
)

// BackupDirName is the hidden per-directory folder where EditFile stores
// pre-edit .bak.* snapshots so working trees and grep results stay clean.
const BackupDirName = ".agbridge-backups"

// matchLines returns the 1-indexed line numbers where needle starts within
// body. Used by edit_file ambiguous_match error to tell the AI exactly
// which lines clashed, so it can extend old_string with surrounding
// context to make the match unique.
func matchLines(body, needle string) []int {
	var lines []int
	if needle == "" {
		return lines
	}
	offset := 0
	for offset < len(body) {
		i := strings.Index(body[offset:], needle)
		if i < 0 {
			break
		}
		absIdx := offset + i
		line := 1 + strings.Count(body[:absIdx], "\n")
		lines = append(lines, line)
		offset = absIdx + len(needle)
	}
	return lines
}

func joinInts(xs []int, sep string) string {
	parts := make([]string, len(xs))
	for i, x := range xs {
		parts[i] = strconv.Itoa(x)
	}
	return strings.Join(parts, sep)
}

// EditFile performs a single old_string → new_string replacement on the
// file at req.Path. If ReplaceAll is false, exactly one occurrence must
// match; multiple or zero matches return ambiguous_match or
// old_string_not_found respectively without touching the file. When
// ReplaceAll is true, all occurrences are replaced (zero still returns
// old_string_not_found).
//
// The write is atomic via temp + rename in the same directory.
// maxBytes caps both the read and the resulting file size; a file
// larger than maxBytes returns exceeds_max_size before any write.
//
// Returned FileComplete uses these codes:
//
//	not_found, is_a_directory, symlink_forbidden, exceeds_max_size, bad_payload,
//	old_string_not_found, ambiguous_match, open_failed, read_failed,
//	tmp_create_failed, chmod_failed, write_failed, rename_failed, close_failed.
//
// Error (the Go return) is only set for ctx cancellation; everything
// else is encoded in FileComplete.Err for the bridge to surface.
func EditFile(ctx context.Context, req fileproto.FileEditRequest, maxBytes int64) (fileproto.FileComplete, error) {
	if req.OldString == "" {
		return fileproto.FileComplete{
			Err:       "bad_payload",
			ErrDetail: "old_string must not be empty (would match every position)",
		}, nil
	}

	info, err := os.Lstat(req.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fileproto.FileComplete{Err: "not_found"}, nil
		}
		return fileproto.FileComplete{Err: "open_failed", ErrDetail: err.Error()}, nil
	}
	if info.IsDir() {
		return fileproto.FileComplete{Err: "is_a_directory", ErrDetail: "target path is a directory"}, nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fileproto.FileComplete{Err: "symlink_forbidden", ErrDetail: "refusing to edit symlink"}, nil
	}
	if !info.Mode().IsRegular() {
		return fileproto.FileComplete{Err: "open_failed", ErrDetail: "target path is not a regular file"}, nil
	}
	if info.Size() > maxBytes {
		return fileproto.FileComplete{Size: info.Size(), Err: "exceeds_max_size"}, nil
	}

	// Read full file. EditFile is for small/medium source files (a
	// 10 MB cap fits any file an AI agent should be hand-editing).
	src, err := os.Open(req.Path)
	if err != nil {
		return fileproto.FileComplete{Err: "open_failed", ErrDetail: err.Error()}, nil
	}
	if fInfo, stErr := src.Stat(); stErr != nil || !fInfo.Mode().IsRegular() {
		_ = src.Close()
		if stErr == nil && fInfo.IsDir() {
			return fileproto.FileComplete{Err: "is_a_directory", ErrDetail: "target path is a directory"}, nil
		}
		return fileproto.FileComplete{Err: "open_failed", ErrDetail: "target is not a regular file"}, nil
	}
	contents, err := io.ReadAll(io.LimitReader(src, maxBytes+1))
	_ = src.Close()
	if err != nil {
		return fileproto.FileComplete{Err: "read_failed", ErrDetail: err.Error()}, nil
	}
	if int64(len(contents)) > maxBytes {
		return fileproto.FileComplete{Size: int64(len(contents)), Err: "exceeds_max_size"}, nil
	}
	if ctx.Err() != nil {
		return fileproto.FileComplete{}, ctx.Err()
	}

	body := string(contents)
	count := strings.Count(body, req.OldString)
	if count == 0 {
		return fileproto.FileComplete{Err: "old_string_not_found"}, nil
	}
	if count > 1 && !req.ReplaceAll {
		lines := matchLines(body, req.OldString)
		return fileproto.FileComplete{
			Err: "ambiguous_match",
			ErrDetail: fmt.Sprintf(
				"old_string occurs %d times (at lines %s); pass replace_all=true or extend old_string with surrounding context to make the match unique",
				count, joinInts(lines, ", "),
			),
		}, nil
	}

	var next string
	if req.ReplaceAll {
		next = strings.ReplaceAll(body, req.OldString, req.NewString)
	} else {
		next = strings.Replace(body, req.OldString, req.NewString, 1)
	}
	if int64(len(next)) > maxBytes {
		return fileproto.FileComplete{
			Size:      int64(len(next)),
			Err:       "exceeds_max_size",
			ErrDetail: fmt.Sprintf("edited content (%d bytes) exceeds max %d bytes", len(next), maxBytes),
		}, nil
	}

	// Backup original into .agbridge-backups/ before atomic rewrite.
	backupPath := ""
	if len(contents) > 0 {
		backupPath = writeEditBackup(req.Path, contents)
	}

	// Atomic: write tmp in same dir, chmod before close, fsync, rename.
	dir := filepath.Dir(req.Path)
	tmp, err := os.CreateTemp(dir, ".agbridge-edit-*")
	if err != nil {
		return fileproto.FileComplete{Err: "tmp_create_failed", ErrDetail: err.Error()}, nil
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.WriteString(next); err != nil {
		_ = tmp.Close()
		cleanup()
		return fileproto.FileComplete{Err: "write_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		cleanup()
		return fileproto.FileComplete{Err: "chmod_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fileproto.FileComplete{Err: "write_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fileproto.FileComplete{Err: "close_failed", ErrDetail: err.Error()}, nil
	}
	if err := os.Rename(tmpPath, req.Path); err != nil {
		cleanup()
		return fileproto.FileComplete{Err: "rename_failed", ErrDetail: err.Error()}, nil
	}

	// GC old backups so successive edits don't leave an unbounded trail
	// behind. Keep the most recent BackupRetainCount (default 5) and
	// delete the rest. Best-effort: failures here don't break the edit.
	pruneOldBackups(req.Path, BackupRetainCount)

	h := sha256.Sum256([]byte(next))
	return fileproto.FileComplete{
		Size:       int64(len(next)),
		Sha256:     hex.EncodeToString(h[:]),
		BackupPath: backupPath,
	}, nil
}

func backupDirFor(path string) string {
	return filepath.Join(filepath.Dir(path), BackupDirName)
}

func writeEditBackup(path string, contents []byte) string {
	backupDir := backupDirFor(path)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return ""
	}
	if dirInfo, err := os.Lstat(backupDir); err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	_ = os.Chmod(backupDir, 0o700)

	stamp := time.Now().UTC().Format("20060102T150405")
	h := sha256.Sum256(contents)
	basePrefix := filepath.Base(path) + ".bak." + stamp + "." + hex.EncodeToString(h[:4])

	for attempt := 0; attempt < 8; attempt++ {
		name := basePrefix
		if attempt > 0 {
			var suffix [2]byte
			_, _ = rand.Read(suffix[:])
			name = basePrefix + "." + hex.EncodeToString(suffix[:])
		}
		candidate := filepath.Join(backupDir, name)
		bf, err := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				continue
			}
			return ""
		}
		_, werr := bf.Write(contents)
		if werr == nil {
			_ = bf.Sync()
		}
		cerr := bf.Close()
		if werr != nil || cerr != nil {
			_ = os.Remove(candidate)
			return ""
		}
		return candidate
	}
	return ""
}

// BackupRetainCount is the per-file cap on .bak.* files; older backups
// are deleted when each successful edit creates a new one. v0.3 default
// 5 — enough for an undo trail without unbounded disk growth.
const BackupRetainCount = 5

// pruneOldBackups deletes the oldest .bak.* backups of path inside
// .agbridge-backups, keeping at most keep sorted by mtime descending.
func pruneOldBackups(path string, keep int) {
	if keep <= 0 {
		return
	}
	bdir := backupDirFor(path)
	dirents, err := os.ReadDir(bdir)
	if err != nil {
		return
	}
	prefix := filepath.Base(path) + ".bak."
	type entry struct {
		fullPath string
		mod      int64
	}
	entries := make([]entry, 0, len(dirents))
	for _, d := range dirents {
		if d.IsDir() || !strings.HasPrefix(d.Name(), prefix) {
			continue
		}
		info, err := d.Info()
		if err != nil {
			continue
		}
		entries = append(entries, entry{
			fullPath: filepath.Join(bdir, d.Name()),
			mod:      info.ModTime().UnixNano(),
		})
	}
	if len(entries) <= keep {
		return
	}
	// Sort descending by mtime (newest first); delete everything past keep.
	sort.Slice(entries, func(i, j int) bool { return entries[i].mod > entries[j].mod })
	for i := keep; i < len(entries); i++ {
		_ = os.Remove(entries[i].fullPath)
	}
}
