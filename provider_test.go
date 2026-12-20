package isle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProviders(t *testing.T) {
	for _, fly := range []bool{true} {
		t.Run(fmt.Sprintf("fly=%v", fly), func(t *testing.T) {
			ctx := t.Context()
			base := "/v1/sandboxes"
			record := `{"id":"one","status":{"state":"Running"},"metadata":{"atoll-request":"req"}}`
			if fly {
				base = "/v1/apps/test/machines"
				record = `{"id":"one","state":"started","config":{"metadata":{"atoll-request":"req"}}}`
			}
			created, removed := false, false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if fly && r.Header.Get("Authorization") != "Bearer key" || !fly && r.Header.Get("OPEN-SANDBOX-API-KEY") != "key" {
					t.Error("missing auth")
				}
				w.Header().Set("Content-Type", "application/json")
				switch {
				case r.URL.Path == base && r.Method == "POST":
					if created {
						t.Error("created twice")
					}
					created = true
					var data map[string]any
					if json.NewDecoder(r.Body).Decode(&data) != nil {
						t.Error("create")
					}
					if fly {
						data = data["config"].(map[string]any)
					}
					if data["metadata"].(map[string]any)[RequestLabel] != "req" {
						t.Error("tag")
					}
					fmt.Fprint(w, record)
				case r.URL.Path == base && r.Method == "GET":
					if fly {
						if r.URL.Query().Get("metadata."+RequestLabel) != "req" {
							t.Error("filter")
						}
						fmt.Fprintf(w, "[%s]", record)
					} else {
						meta, _ := url.ParseQuery(r.URL.Query().Get("metadata"))
						if meta.Get(RequestLabel) != "req" {
							t.Error("filter")
						}
						fmt.Fprintf(w, `{"items":[%s]}`, record)
					}
				case r.URL.Path == base+"/one" && r.Method == "DELETE":
					if fly && !strings.Contains(r.URL.RawQuery, "force=true") {
						t.Error("force")
					}
					removed = true
					w.WriteHeader(204)
				case r.URL.Path == base+"/one" && !removed:
					fmt.Fprint(w, record)
				default:
					w.WriteHeader(404)
					fmt.Fprint(w, `{"code":"NOT_FOUND","message":"gone"}`)
				}
			}))
			defer srv.Close()
			var p Provider
			var err error
			p, err = NewFly(srv.URL, "test", "key")
			if err != nil {
				t.Fatal(err)
			}
			spec := Spec{Request: "req", Template: "v1", Image: "demo", CPU: 1, MemoryMiB: 256, Expires: time.Now().Add(time.Minute)}
			for _, r := range []Capabilities{{Network: "deny"}, {Isolation: "dedicated"}, {Snapshots: true}} {
				spec.Require = r
				if _, err := p.Create(ctx, spec); err != ErrUnsupported {
					t.Fatal(err)
				}
			}
			spec.Require = Capabilities{}
			x, err := p.Create(ctx, spec)
			if err != nil || x.State != "running" {
				t.Fatal(x, err)
			}
			if y, err := p.FindByRequest(ctx, "req"); err != nil || y != x {
				t.Fatal(y, err)
			}
			if y, err := p.Get(ctx, x.ID); err != nil || y != x {
				t.Fatal(y, err)
			}
			if err := p.Delete(ctx, x.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := p.Get(ctx, x.ID); err != ErrMissing {
				t.Fatal(err)
			}
		})
	}
}

func TestFlyErrorsKeepCause(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/apps/test/machines/bad" {
			fmt.Fprint(w, "not json")
			return
		}
		<-r.Context().Done()
	}))
	defer srv.Close()
	p, err := NewFly(srv.URL, "test", "key")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Get(ctx, "one"); !errors.Is(err, ErrUnknown) || !errors.Is(err, context.Canceled) {
		t.Errorf("canceled Get = %v", err)
	}
	if _, err := p.Get(t.Context(), "bad"); !errors.Is(err, ErrUnknown) || !strings.Contains(err.Error(), "decode") {
		t.Errorf("bad response = %v", err)
	}
}

func TestFlyDrainsErrorBodies(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, strings.Repeat("x", 8<<10))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	p, err := NewFly(srv.URL, "test", "key")
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := p.Get(t.Context(), "one"); !errors.Is(err, ErrUnknown) {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections for 3 requests", n)
	}
}

func TestFlyStates(t *testing.T) {
	for in, want := range map[string]string{
		"created": StatePending, "starting": StatePending, "started": StateRunning, "suspended": StatePaused,
		"stopping": StateStopped, "stopped": StateStopped, "destroying": StateTerminated, "destroyed": StateTerminated,
		"failed": StateFailed, "Replacing": StatePending, "new-state": "new-state",
	} {
		if got := flyState(in); got != want {
			t.Errorf("flyState(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCommandError(t *testing.T) {
	var err error = &CommandError{Exit: 2, Stderr: "boom"}
	if !errors.Is(err, ErrCommand) || !strings.Contains(err.Error(), "exit code 2") {
		t.Errorf("err = %v", err)
	}
	if ce, ok := errors.AsType[*CommandError](fmt.Errorf("wrapped: %w", err)); !ok || ce.Stderr != "boom" {
		t.Error("AsType")
	}
}
