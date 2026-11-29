package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/errcode"
)

// schemaVersion is bumped when the --json output of any command
// changes shape in a non-backwards-compatible way.
const schemaVersion = 1

// printJSON serialises payload with a top-level _schema field so AI
// callers can detect breaking changes without sniffing the binary
// version.
func printJSON(w io.Writer, payload map[string]any) {
	payload["_schema"] = schemaVersion
	_ = json.NewEncoder(w).Encode(payload)
}

// printErrorJSON writes the single-line error JSON used by every
// CLI subcommand on exit 1. Always goes to stderr, regardless of
// --json on stdout.
func printErrorJSON(w io.Writer, code, message string, retrySafe bool) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":       code,
		"message":    message,
		"retry_safe": retrySafe,
	})
}

type commandError struct {
	problem   errcode.Error
	retrySafe bool
}

func (e commandError) Error() string { return e.problem.Error() }
func (e commandError) Unwrap() error { return e.problem }

func cliError(code, message string, retrySafe bool) error {
	return commandError{problem: errcode.New(code, message), retrySafe: retrySafe}
}

// alreadyReportedError marks an error whose machine-readable failure payload
// was already written by the subcommand itself (e.g. `enroll --json` or
// `doctor --json` writing their structured step outcome to stdout), preventing
// executeRoot from emitting a second conflicting JSON object to stderr.
type alreadyReportedError struct {
	err error
}

func (e alreadyReportedError) Error() string { return e.err.Error() }
func (e alreadyReportedError) Unwrap() error { return e.err }

func markAlreadyReported(err error) error {
	if err == nil {
		return nil
	}
	return alreadyReportedError{err: err}
}

func isAlreadyReported(err error) bool {
	var reported alreadyReportedError
	return errors.As(err, &reported)
}

// callError preserves codes sent by the gateway and daemon. Read-only calls
// can be repeated after a lost reply. A mutation may already have run.
func callError(err error, readOnly bool) error {
	var existing commandError
	if errors.As(err, &existing) {
		return err
	}
	var admission cliclient.AdmissionError
	beforeRequest := errors.As(err, &admission)
	var remote errcode.Error
	if errors.As(err, &remote) {
		switch remote.Code {
		case "daemon_busy", "daemon_offline", "concurrent_not_supported":
			return cliError(remote.Code, remote.Message, true)
		case "network_lost", "session_replaced", "timeout", "daemon_send_failed", "daemon_recv_failed":
			return cliError(remote.Code, remote.Message, readOnly || beforeRequest)
		default:
			return cliError(remote.Code, remote.Message, false)
		}
	}
	if errors.Is(err, context.Canceled) {
		return cliError("canceled", err.Error(), false)
	}
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &network) && network.Timeout()) {
		return cliError("timeout", err.Error(), readOnly || beforeRequest)
	}
	if beforeRequest {
		if transientConnectionError(err) {
			return cliError("network_lost", err.Error(), true)
		}
		return cliError("handshake_failed", err.Error(), false)
	}
	return cliError("network_lost", err.Error(), readOnly)
}

func transientConnectionError(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.IsTemporary {
		return true
	}
	for _, cause := range []error{io.EOF, io.ErrUnexpectedEOF, net.ErrClosed, syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.EPIPE} {
		if errors.Is(err, cause) {
			return true
		}
	}
	return false
}

func reportCLIError(w io.Writer, err error) {
	var failure commandError
	if errors.As(err, &failure) {
		printErrorJSON(w, failure.problem.Code, failure.problem.Message, failure.retrySafe)
		return
	}
	var typed errcode.Error
	if errors.As(err, &typed) {
		printErrorJSON(w, typed.Code, typed.Message, false)
		return
	}
	printErrorJSON(w, "command_failed", err.Error(), false)
}

// newProgressEmitter builds a human-readable progress writer targeting stderr
// so `get --progress` / `put --progress` never pollute stdout `--json`.
func newProgressEmitter(w io.Writer, label string) cliclient.ProgressEmitter {
	return func(cur float64, total *float64, _ string) {
		if total != nil && *total > 0 {
			pct := (cur / *total) * 100
			if pct > 100 {
				pct = 100
			}
			fmt.Fprintf(w, "%s: %d / %d bytes (%.0f%%)\n", label, int64(cur), int64(*total), pct)
			return
		}
		fmt.Fprintf(w, "%s: %d bytes\n", label, int64(cur))
	}
}
