package opensandbox

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/isle"
)

func TestProviders(t *testing.T) {
	for _, fly := range []bool{false, true} {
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
					if data["metadata"].(map[string]any)[tag] != "req" {
						t.Error("tag")
					}
					fmt.Fprint(w, record)
				case r.URL.Path == base && r.Method == "GET":
					if fly {
						if r.URL.Query().Get("metadata."+tag) != "req" {
							t.Error("filter")
						}
						fmt.Fprintf(w, "[%s]", record)
					} else {
						meta, _ := url.ParseQuery(r.URL.Query().Get("metadata"))
						if meta.Get(tag) != "req" {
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
			var p isle.Provider
			var err error
			if fly {
				p, err = isle.NewFly(srv.URL, "test", "key")
			} else {
				p, err = New(srv.URL, "key")
			}
			if err != nil {
				t.Fatal(err)
			}
			spec := isle.Spec{Request: "req", Template: "v1", Image: "demo", CPU: 1, MemoryMiB: 256, Expires: time.Now().Add(time.Minute)}
			for _, r := range []isle.Capabilities{{Network: "deny"}, {Isolation: "dedicated"}, {Snapshots: true}} {
				spec.Require = r
				if _, err := p.Create(ctx, spec); err != isle.ErrUnsupported {
					t.Fatal(err)
				}
			}
			spec.Require = isle.Capabilities{}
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
			if _, err := p.Get(ctx, x.ID); err != isle.ErrMissing {
				t.Fatal(err)
			}
		})
	}
}
