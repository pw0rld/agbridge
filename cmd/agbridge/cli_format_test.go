package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/errcode"
)

func TestPrintJSONIncludesSchemaVersion(t *testing.T) {
	var out bytes.Buffer
	printJSON(&out, map[string]any{"name": "dev1"})
	got := out.String()
	if !strings.Contains(got, `"_schema":1`) {
		t.Errorf("expected _schema in JSON output, got: %s", got)
	}
	if !strings.Contains(got, `"name":"dev1"`) {
		t.Errorf("expected payload in JSON output, got: %s", got)
	}
}

func TestPrintErrorJSONOnStderr(t *testing.T) {
	var stderr bytes.Buffer
	printErrorJSON(&stderr, "not_found", "/foo missing", false)
	got := stderr.String()
	for _, want := range []string{
		`"code":"not_found"`,
		`"message":"/foo missing"`,
		`"retry_safe":false`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing field %q in: %s", want, got)
		}
	}
}

func TestRootErrorsAreSingleJSONObjects(t *testing.T) {
	for _, args := range [][]string{{"cat"}, {"cat", "--unknown"}, {"--state-dir", t.TempDir(), "ls"}} {
		cmd := newRootCmd()
		var stderr bytes.Buffer
		cmd.SetErr(&stderr)
		cmd.SetArgs(args)
		if err := executeRoot(cmd); err == nil {
			t.Fatalf("%v: expected failure", args)
		}
		var got struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			RetrySafe bool   `json:"retry_safe"`
		}
		if err := json.Unmarshal(stderr.Bytes(), &got); err != nil {
			t.Fatalf("%v: stderr %q: %v", args, stderr.String(), err)
		}
		wantCode := "bad_payload"
		if args[0] == "--state-dir" {
			wantCode = "state_unreadable"
		}
		if got.Code != wantCode || got.Message == "" || got.RetrySafe {
			t.Fatalf("%v: got %+v, want code %s, message, unsafe retry", args, got, wantCode)
		}
	}
}

func TestCallErrorMarksAmbiguousMutationsUnsafe(t *testing.T) {
	for _, tc := range []struct {
		code     string
		readOnly bool
		wantSafe bool
	}{
		{"network_lost", true, true},
		{"network_lost", false, false},
		{"daemon_send_failed", false, false},
		{"daemon_busy", false, true},
		{"auth_failed", true, false},
	} {
		err := callError(errcode.New(tc.code, "detail"), tc.readOnly)
		var got commandError
		if !errors.As(err, &got) || got.problem.Code != tc.code || got.retrySafe != tc.wantSafe {
			t.Errorf("callError(%q, %v) = %+v, want retry_safe %v", tc.code, tc.readOnly, got, tc.wantSafe)
		}
	}
}

func TestCallErrorUsesPreRequestAdmissionState(t *testing.T) {
	for _, tc := range []struct {
		err      error
		wantCode string
		wantSafe bool
	}{
		{cliclient.AdmissionError{Cause: io.EOF}, "network_lost", true},
		{cliclient.AdmissionError{Cause: context.DeadlineExceeded}, "timeout", true},
		{cliclient.AdmissionError{Cause: errcode.New("auth_failed", "denied")}, "auth_failed", false},
		{cliclient.AdmissionError{Cause: errors.New("certificate pin mismatch")}, "handshake_failed", false},
		{errcode.New("exec_timeout", "remote deadline"), "exec_timeout", false},
		{context.DeadlineExceeded, "timeout", false},
	} {
		var got commandError
		err := callError(tc.err, false)
		if !errors.As(err, &got) || got.problem.Code != tc.wantCode || got.retrySafe != tc.wantSafe {
			t.Errorf("callError(%v, false) = %+v, want %s with retry_safe %v", tc.err, got, tc.wantCode, tc.wantSafe)
		}
	}
}
