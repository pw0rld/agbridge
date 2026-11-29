package tools

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pw0rld/agbridge/internal/searchproto"
)

// SearchDefaultMaxResults is the cap when the request doesn't set one.
const SearchDefaultMaxResults = 200

// SearchDefaultMaxFiles is the cap on files traversed.
const SearchDefaultMaxFiles = 10000

// SearchSnippetCap trims long lines (UTF-8 rune-safely) so a huge single-line
// file doesn't blow up the response.
const SearchSnippetCap = 200

// searchMaxLineBytes is the bufio.Scanner max token size per line.
const searchMaxLineBytes = 4 * 1024 * 1024

// defaultIgnoredDirs are skipped during directory walk regardless of
// glob. AI agents almost never want to grep these, and .agbridge-backups
// prevents leaking pre-edit secrets.
var defaultIgnoredDirs = map[string]struct{}{
	".git":          {},
	BackupDirName:   {},
	"node_modules":  {},
	"vendor":        {},
	"__pycache__":   {},
	".next":         {},
	"dist":          {},
	"build":         {},
	"target":        {},
	".venv":         {},
	"venv":          {},
	".tox":          {},
	".pytest_cache": {},
	".mypy_cache":   {},
	".ruff_cache":   {},
	".idea":         {},
	".vscode":       {},
	".DS_Store":     {},
	".cache":        {},
	".cargo":        {},
	".gradle":       {},
	".terraform":    {},
}

// Search walks path and returns matches.
// regex=true treats pattern as RE2; regex=false treats pattern as a literal
// substring. Glob (e.g. "**/*.go", "src/**/test_*.py") further filters files;
// empty = no extra filter.
func Search(req searchproto.SearchRequest) searchproto.SearchResponse {
	return SearchContext(context.Background(), req)
}

// SearchContext checks for cancellation between directory entries and lines.
func SearchContext(ctx context.Context, req searchproto.SearchRequest) searchproto.SearchResponse {
	t0 := time.Now()
	if req.Pattern == "" {
		return searchproto.SearchResponse{
			Results:   make([]searchproto.SearchMatch, 0),
			Err:       "bad_payload",
			ErrDetail: "pattern required",
		}
	}
	if req.Path == "" {
		return searchproto.SearchResponse{
			Results:   make([]searchproto.SearchMatch, 0),
			Err:       "bad_payload",
			ErrDetail: "path required",
		}
	}

	rootInfo, err := os.Stat(req.Path)
	if err != nil {
		code := "stat_failed"
		if errors.Is(err, fs.ErrNotExist) {
			code = "not_found"
		}
		return searchproto.SearchResponse{
			Results:   make([]searchproto.SearchMatch, 0),
			Err:       code,
			ErrDetail: err.Error(),
		}
	}

	maxResults := req.MaxResults
	if maxResults <= 0 {
		maxResults = SearchDefaultMaxResults
	}
	maxFiles := req.MaxFiles
	if maxFiles <= 0 {
		maxFiles = SearchDefaultMaxFiles
	}

	var globMatcher *compiledGlob
	if req.Glob != "" {
		var gerr error
		globMatcher, gerr = compileSearchGlob(req.Glob)
		if gerr != nil {
			return searchproto.SearchResponse{
				Results:   make([]searchproto.SearchMatch, 0),
				Err:       "bad_pattern",
				ErrDetail: "invalid glob: " + gerr.Error(),
			}
		}
	}

	regexMode := req.Regex
	var re *regexp.Regexp
	var literalNeedle string
	if regexMode {
		pattern := req.Pattern
		if req.CaseInsensitive {
			pattern = "(?i)" + pattern
		}
		var err error
		re, err = regexp.Compile(pattern)
		if err != nil {
			return searchproto.SearchResponse{
				Results:   make([]searchproto.SearchMatch, 0),
				Err:       "bad_pattern",
				ErrDetail: err.Error(),
			}
		}
	} else {
		literalNeedle = req.Pattern
		if req.CaseInsensitive {
			literalNeedle = strings.ToLower(literalNeedle)
		}
	}

	results := make([]searchproto.SearchMatch, 0)
	var (
		totalMatches  int
		filesSeen     int
		stoppedEarly  bool
		scanErrCode   string
		scanErrDetail string
	)

	walkErr := filepath.WalkDir(req.Path, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil // skip unreadable child entries
		}
		if d.IsDir() {
			if p != req.Path {
				if _, skip := defaultIgnoredDirs[d.Name()]; skip {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if rootInfo.IsDir() && isIgnoredBackupFile(d.Name()) {
			return nil
		}
		if globMatcher != nil {
			var relSlash string
			if rootInfo.IsDir() {
				rel, relErr := filepath.Rel(req.Path, p)
				if relErr != nil {
					return nil
				}
				relSlash = filepath.ToSlash(rel)
			} else {
				relSlash = filepath.Base(p)
			}
			if !globMatcher.match(relSlash, filepath.Base(p)) {
				return nil
			}
		}

		filesSeen++
		if filesSeen > maxFiles {
			filesSeen--
			stoppedEarly = true
			return filepath.SkipAll
		}

		// Skip binary-ish files heuristically: open + sniff first 512B
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		head := make([]byte, 512)
		n, _ := f.Read(head)
		if isBinary(head[:n]) {
			_ = f.Close()
			return nil
		}
		_, _ = f.Seek(0, 0)
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), searchMaxLineBytes)
		lineNum := 0
		for ctx.Err() == nil && scanner.Scan() {
			lineNum++
			line := scanner.Text()
			var matchedLine bool
			var matchCol int
			if regexMode {
				loc := re.FindStringIndex(line)
				if loc != nil {
					matchedLine = true
					matchCol = loc[0] + 1
				}
			} else {
				target := line
				if req.CaseInsensitive {
					target = strings.ToLower(target)
				}
				idx := strings.Index(target, literalNeedle)
				if idx >= 0 {
					matchedLine = true
					matchCol = idx + 1
				}
			}
			if matchedLine {
				totalMatches++
				if len(results) < maxResults {
					results = append(results, searchproto.SearchMatch{
						File:    p,
						Line:    lineNum,
						Column:  matchCol,
						Snippet: truncateSnippet(line, SearchSnippetCap),
					})
				} else {
					stoppedEarly = true
				}
			}
		}
		sErr := scanner.Err()
		_ = f.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if sErr != nil {
			if errors.Is(sErr, bufio.ErrTooLong) {
				scanErrCode = "line_too_long"
			} else {
				scanErrCode = "read_failed"
			}
			scanErrDetail = fmt.Sprintf("%s: %v", p, sErr)
			return sErr
		}
		return nil
	})

	resp := searchproto.SearchResponse{
		Results:            results,
		Truncated:          stoppedEarly,
		TotalMatched:       totalMatches,
		TotalFilesSearched: filesSeen,
		DurationMs:         time.Since(t0).Milliseconds(),
	}
	if scanErrCode != "" {
		resp.Err = scanErrCode
		resp.ErrDetail = scanErrDetail
	} else if walkErr != nil && !errsIsSkipAll(walkErr) {
		resp.Err = "walk_failed"
		resp.ErrDetail = walkErr.Error()
	}
	return resp
}

func errsIsSkipAll(err error) bool {
	return errors.Is(err, filepath.SkipAll)
}

func isIgnoredBackupFile(name string) bool {
	idx := strings.Index(name, ".bak.")
	return idx >= 0 && idx+len(".bak.") < len(name)
}

// truncateSnippet trims s to at most maxBytes of content without splitting a
// multi-byte UTF-8 rune mid-character, appending "…" when truncated.
func truncateSnippet(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return "…"
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for cut < len(s) {
		_, width := utf8.DecodeRuneInString(s[cut:])
		if cut+width > maxBytes {
			break
		}
		cut += width
	}
	return s[:cut] + "…"
}

type compiledGlob struct {
	re       *regexp.Regexp
	baseOnly bool
}

func (g *compiledGlob) match(relSlash, baseName string) bool {
	if g.baseOnly {
		return g.re.MatchString(baseName)
	}
	return g.re.MatchString(relSlash)
}

// compileSearchGlob compiles a slash-normalized glob (including `**`, `*`,
// `?`, and `[...]` character classes) into a linear-time RE2 expression.
// Patterns without `/` match against the file's basename; patterns containing
// `/` (such as `**/*.go` or `src/**/test_*.py`) match against the slash-
// normalized path relative to the search root.
func compileSearchGlob(raw string) (*compiledGlob, error) {
	glob := filepath.ToSlash(raw)
	glob = strings.TrimPrefix(glob, "./")
	baseOnly := !strings.Contains(glob, "/")

	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(glob); {
		switch glob[i] {
		case '*':
			if i+1 < len(glob) && glob[i+1] == '*' {
				// Consume consecutive '*' beyond two.
				j := i + 2
				for j < len(glob) && glob[j] == '*' {
					j++
				}
				if j < len(glob) && glob[j] == '/' {
					// "**/" matches zero or more directory prefixes.
					b.WriteString("(?:.+/)?")
					i = j + 1
				} else {
					b.WriteString(".*")
					i = j
				}
			} else {
				b.WriteString("[^/]*")
				i++
			}
		case '?':
			b.WriteString("[^/]")
			i++
		case '[':
			cls, nextIdx, err := parseGlobCharClass(glob, i)
			if err != nil {
				return nil, err
			}
			b.WriteString(cls)
			i = nextIdx
		default:
			b.WriteString(regexp.QuoteMeta(glob[i : i+1]))
			i++
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, err
	}
	return &compiledGlob{re: re, baseOnly: baseOnly}, nil
}

func parseGlobCharClass(glob string, start int) (string, int, error) {
	i := start + 1
	if i >= len(glob) {
		return "", 0, errors.New("unclosed '[' in glob")
	}
	var b strings.Builder
	b.WriteByte('[')
	if glob[i] == '!' || glob[i] == '^' {
		b.WriteByte('^')
		i++
	}
	if i < len(glob) && glob[i] == ']' {
		b.WriteString(`\]`)
		i++
	}
	closed := false
	for i < len(glob) {
		ch := glob[i]
		if ch == ']' {
			b.WriteByte(']')
			i++
			closed = true
			break
		}
		if ch == '\\' {
			if i+1 >= len(glob) {
				return "", 0, errors.New("trailing '\\' in glob character class")
			}
			b.WriteByte('\\')
			b.WriteByte(glob[i+1])
			i += 2
			continue
		}
		b.WriteByte(ch)
		i++
	}
	if !closed {
		return "", 0, errors.New("unclosed '[' in glob")
	}
	return b.String(), i, nil
}

// isBinary returns true if buf likely contains binary data (NUL bytes
// or >30% non-printable). Same heuristic ripgrep uses for .gitignore
// auto-detection.
func isBinary(buf []byte) bool {
	if len(buf) == 0 {
		return false
	}
	nul := 0
	nonPrint := 0
	for _, b := range buf {
		if b == 0 {
			nul++
		}
		if b < 7 || (b > 13 && b < 32) {
			nonPrint++
		}
	}
	if nul > 0 {
		return true
	}
	return nonPrint*10/len(buf) > 3 // > 30% non-printable
}

// SearchSummaryLine renders one match in `file:line:col:snippet` style.
// Used by the bridge MCP wrapper for the human-readable content body.
func SearchSummaryLine(m searchproto.SearchMatch) string {
	return fmt.Sprintf("%s:%d:%d: %s", m.File, m.Line, m.Column, m.Snippet)
}
