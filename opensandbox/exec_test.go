package opensandbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
	"github.com/luminyra/isle"
)

func TestCommandStream(t *testing.T) {
	for _, tc := range []struct {
		name      string
		lines     []string
		end, want string
		err       error
	}{
		{"lines", []string{"one", "two"}, "0", "one\ntwo", nil},
		{"empty", []string{"一", "", "二"}, "0", "一\n\n二", nil},
		{"whole lines", []string{"one\n", "\n", "two\n"}, "0", "one\n\ntwo", nil},
		{"newline", []string{"a\n", "b\r", "c"}, "0", "a\nb\rc", nil},
		{"nonzero", nil, "1", "", isle.ErrCommand},
		{"cut", []string{"partial"}, "", "", isle.ErrUnknown},
		{"limit", strings.Split(strings.Repeat(strings.Repeat("x", 4096)+"|", 256), "|"), "0", "", isle.ErrCommand},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				for _, line := range tc.lines {
					fmt.Fprintf(w, "data: {\"type\":\"stdout\",\"text\":%q}\n\n", line)
				}
				if tc.end != "" {
					fmt.Fprintf(w, "data: {\"type\":\"execution_complete\",\"exit_code\":%s}\n\n", tc.end)
				}
			}))
			defer srv.Close()
			p, err := New(srv.URL, "test", "app")
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.Exec(t.Context(), "one", "demo")
			if got != tc.want || !errors.Is(err, tc.err) || (err == nil) != (tc.err == nil) {
				t.Fatalf("got %d bytes and %v, want %d bytes and %v", len(got), err, len(tc.want), tc.err)
			}
		})
	}
}

func TestCommandError(t *testing.T) {
	for _, tc := range []struct {
		name, events string
		exit         int
	}{
		{"complete", `{"type":"stdout","text":"out"}|{"type":"stderr","text":"bad"}|{"type":"execution_complete","exit_code":3}`, 3},
		{"nested error", `{"type":"stdout","text":"out"}|{"type":"stderr","text":"bad"}|{"type":"error","error":{"ename":"CommandExecError","evalue":"7","exit_code":4}}|{"type":"execution_complete"}`, 4},
		{"flat error", `{"type":"stdout","text":"out"}|{"type":"stderr","text":"bad"}|{"type":"error","ename":"CommandExecError","evalue":"5"}`, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				for e := range strings.SplitSeq(tc.events, "|") {
					fmt.Fprintf(w, "data: %s\n\n", e)
				}
			}))
			defer srv.Close()
			p, err := New(srv.URL, "test", "app")
			if err != nil {
				t.Fatal(err)
			}
			_, err = p.Exec(t.Context(), "one", "demo")
			ce, ok := errors.AsType[*isle.CommandError](err)
			if !ok || !errors.Is(err, isle.ErrCommand) || ce.Exit != tc.exit || ce.Stdout != "out" || ce.Stderr != "bad" {
				t.Fatalf("err = %#v", err)
			}
		})
	}
}

func TestErrorsKeepCause(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer srv.Close()
	p, err := New(srv.URL, "test", "app")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Get(ctx, "one"); !errors.Is(err, isle.ErrUnknown) || !errors.Is(err, context.Canceled) {
		t.Errorf("Get = %v", err)
	}
	if _, err := p.Exec(ctx, "one", "true"); !errors.Is(err, isle.ErrUnknown) || !errors.Is(err, context.Canceled) {
		t.Errorf("Exec = %v", err)
	}
}

func TestStates(t *testing.T) {
	for in, want := range map[string]string{
		"Pending": isle.StatePending, "Running": isle.StateRunning, "Pausing": isle.StatePaused, "Paused": isle.StatePaused,
		"Stopping": isle.StateStopped, "Terminated": isle.StateTerminated, "Failed": isle.StateFailed, "Odd": "odd",
	} {
		if got := state(osb.SandboxState(in)); got != want {
			t.Errorf("state(%q) = %q, want %q", in, got, want)
		}
	}
}
