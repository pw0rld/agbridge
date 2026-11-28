package cliclient

import (
	"context"
	"fmt"

	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/fsproto"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/searchproto"
)

// SearchRequest describes a file-content search on the daemon.
type SearchRequest struct {
	Pattern         string
	Path            string
	Regex           bool
	Glob            string
	CaseInsensitive bool
	MaxResults      int
	MaxFiles        int
}

// SearchResult carries the matches and statistics from a daemon search.
type SearchResult struct {
	Results            []searchproto.SearchMatch
	Truncated          bool
	TotalMatched       int
	TotalFilesSearched int
	DurationMs         int64
}

// Search runs a pure-Go file-content search on the daemon.
func (r *Router) Search(ctx context.Context, req SearchRequest) (SearchResult, error) {
	if req.Pattern == "" {
		return SearchResult{}, errcode.New("bad_payload", "pattern required")
	}
	if req.Path == "" {
		return SearchResult{}, errcode.New("bad_payload", "path required")
	}
	wireReq := searchproto.SearchRequest{
		Pattern:         req.Pattern,
		Path:            req.Path,
		Regex:           req.Regex,
		Glob:            req.Glob,
		CaseInsensitive: req.CaseInsensitive,
		MaxResults:      req.MaxResults,
		MaxFiles:        req.MaxFiles,
	}
	reqID := newReqID()
	reqJSON, err := wireReq.Encode()
	if err != nil {
		return SearchResult{}, errcode.New("bad_payload", err.Error())
	}
	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)

	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeSearchRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return SearchResult{}, networkError(err)
	}
	select {
	case <-ctx.Done():
		return SearchResult{}, requestContextError(ctx)
	case f, ok := <-ch:
		if !ok {
			return SearchResult{}, r.closedCallError()
		}
		switch f.Type {
		case proto.FrameTypeSearchResponse:
			resp, err := searchproto.DecodeSearchResponse(f.Payload)
			if err != nil {
				return SearchResult{}, errcode.New("bad_payload", "search: "+err.Error())
			}
			if resp.Err != "" {
				msg := "search: " + resp.Err
				if resp.ErrDetail != "" {
					msg = msg + " (" + resp.ErrDetail + ")"
				}
				return SearchResult{}, errcode.New(resp.Err, msg)
			}
			matches := resp.Results
			if matches == nil {
				matches = []searchproto.SearchMatch{}
			}
			return SearchResult{
				Results:            matches,
				Truncated:          resp.Truncated,
				TotalMatched:       resp.TotalMatched,
				TotalFilesSearched: resp.TotalFilesSearched,
				DurationMs:         resp.DurationMs,
			}, nil
		case proto.FrameTypeError:
			return SearchResult{}, toolFrameError("search", f)
		default:
			return SearchResult{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame %d", f.Type))
		}
	}
}

// ListDirRequest asks for the immediate children of Path on the daemon.
type ListDirRequest struct {
	Path string
}

// ListDirResult contains the directory entries returned by ListDir.
type ListDirResult struct {
	Entries []fsproto.DirEntry
}

// ListDir returns non-recursive children of a directory on the daemon.
func (r *Router) ListDir(ctx context.Context, req ListDirRequest) (ListDirResult, error) {
	if req.Path == "" {
		return ListDirResult{}, errcode.New("bad_payload", "path is required")
	}
	reqID := newReqID()
	reqJSON, err := fsproto.ListDirRequest{Path: req.Path}.Encode()
	if err != nil {
		return ListDirResult{}, errcode.New("bad_payload", err.Error())
	}
	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)

	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeListDirRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return ListDirResult{}, networkError(err)
	}
	select {
	case <-ctx.Done():
		return ListDirResult{}, requestContextError(ctx)
	case f, ok := <-ch:
		if !ok {
			return ListDirResult{}, r.closedCallError()
		}
		switch f.Type {
		case proto.FrameTypeListDirResponse:
			resp, err := fsproto.DecodeListDirResponse(f.Payload)
			if err != nil {
				return ListDirResult{}, errcode.New("bad_payload", "list_directory: "+err.Error())
			}
			if resp.Err != "" {
				msg := "list_directory: " + resp.Err
				if resp.ErrDetail != "" {
					msg = msg + " (" + resp.ErrDetail + ")"
				}
				return ListDirResult{}, errcode.New(resp.Err, msg)
			}
			entries := resp.Entries
			if entries == nil {
				entries = []fsproto.DirEntry{}
			}
			return ListDirResult{Entries: entries}, nil
		case proto.FrameTypeError:
			return ListDirResult{}, toolFrameError("list_directory", f)
		default:
			return ListDirResult{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame %d", f.Type))
		}
	}
}
