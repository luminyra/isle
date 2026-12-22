package opensandbox

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/luminyra/isle"
)

func TestProvider(t *testing.T) {
	ctx := t.Context()
	base := "/v1/sandboxes"
	record := `{"id":"one","status":{"state":"Running"},"metadata":{"isle-owner":"app","isle-request":"req"}}`
	created, removed := false, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("OPEN-SANDBOX-API-KEY") != "key" {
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
			if data["metadata"].(map[string]any)[isle.RequestLabel] != "req" {
				t.Error("tag")
			}
			fmt.Fprint(w, record)
		case r.URL.Path == base && r.Method == "GET":
			meta, _ := url.ParseQuery(r.URL.Query().Get("metadata"))
			if meta.Get(isle.RequestLabel) != "req" {
				t.Error("filter")
			}
			fmt.Fprintf(w, `{"items":[%s]}`, record)
		case r.URL.Path == base+"/one" && r.Method == "DELETE":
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
	p, err := New(srv.URL, "key", "app")
	if err != nil {
		t.Fatal(err)
	}
	spec := isle.Spec{Request: "req", Template: "v1", Image: "demo", CPU: 1, MemoryMiB: 256, Expires: time.Now().Add(time.Minute)}
	for _, r := range []isle.Capabilities{{Network: "deny"}, {Isolation: "dedicated"}} {
		spec.Require = r
		if _, err := p.Create(ctx, spec); err != isle.ErrUnsupported {
			t.Fatal(err)
		}
	}
	spec.Require = isle.Capabilities{}
	x, err := p.Create(ctx, spec)
	if err != nil || x.State != isle.StateRunning {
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
}
