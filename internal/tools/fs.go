package tools

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"sort"

	"github.com/pw0rld/agbridge/internal/fsproto"
)

// ListDirectory returns the immediate children of req.Path (non-recursive).
//
// Returns ListDirResponse.Err set for not_found, not_a_directory, or
// read_failed. The Err field is also set when the underlying readdir
// returns a partial error.
func ListDirectory(req fsproto.ListDirRequest) fsproto.ListDirResponse {
	return ListDirectoryContext(context.Background(), req)
}

// ListDirectoryContext checks for cancellation between directory entries.
func ListDirectoryContext(ctx context.Context, req fsproto.ListDirRequest) fsproto.ListDirResponse {
	if ctx.Err() != nil {
		return fsproto.ListDirResponse{Err: "network_lost", ErrDetail: ctx.Err().Error()}
	}
	info, err := os.Stat(req.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fsproto.ListDirResponse{Err: "not_found"}
		}
		return fsproto.ListDirResponse{Err: "read_failed"}
	}
	if !info.IsDir() {
		return fsproto.ListDirResponse{
			Err:       "not_a_directory",
			ErrDetail: "path is " + entryType(info) + ", expected directory",
		}
	}
	dir, err := os.Open(req.Path)
	if err != nil {
		return fsproto.ListDirResponse{Err: "read_failed"}
	}
	defer dir.Close()
	entries := make([]fsproto.DirEntry, 0)
	for ctx.Err() == nil {
		dirents, err := dir.ReadDir(256)
		for _, d := range dirents {
			if ctx.Err() != nil {
				return fsproto.ListDirResponse{Err: "network_lost", ErrDetail: ctx.Err().Error()}
			}
			// Entries may disappear between reading the directory and stat.
			if fi, err := d.Info(); err == nil {
				entries = append(entries, fileInfoToEntry(d.Name(), fi))
			}
		}
		if errors.Is(err, io.EOF) {
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
			return fsproto.ListDirResponse{Entries: entries}
		}
		if err != nil {
			return fsproto.ListDirResponse{Err: "read_failed"}
		}
	}
	return fsproto.ListDirResponse{Err: "network_lost", ErrDetail: ctx.Err().Error()}
}

// Stat returns metadata for a single path.
func Stat(req fsproto.StatRequest) fsproto.StatResponse {
	statFn := os.Lstat
	if req.FollowSymlinks {
		statFn = os.Stat
	}
	info, err := statFn(req.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fsproto.StatResponse{Err: "not_found"}
		}
		return fsproto.StatResponse{Err: "read_failed"}
	}
	entry := fileInfoToEntry(info.Name(), info)
	return fsproto.StatResponse{Entry: &entry}
}

func fileInfoToEntry(name string, fi os.FileInfo) fsproto.DirEntry {
	e := fsproto.DirEntry{
		Name:    name,
		Type:    entryType(fi),
		Mode:    uint32(fi.Mode().Perm()),
		ModTime: fi.ModTime().Unix(),
	}
	if fi.Mode().IsRegular() {
		e.Size = fi.Size()
	}
	return e
}

func entryType(fi os.FileInfo) string {
	switch {
	case fi.Mode().IsRegular():
		return "file"
	case fi.Mode().IsDir():
		return "dir"
	case fi.Mode()&os.ModeSymlink != 0:
		return "symlink"
	default:
		return "other"
	}
}
