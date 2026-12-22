package opensandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/luminyra/isle"
)

// TestOwners has two applications create a sandbox for the same request on
// one server.
func TestOwners(t *testing.T) {
	var labels []map[string]string
	record := func(i int) map[string]any {
		return map[string]any{"id": fmt.Sprintf("box%d", i), "status": map[string]string{"state": "Running"}, "metadata": labels[i]}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" {
			var in struct{ Metadata map[string]string }
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
			}
			labels = append(labels, in.Metadata)
			_ = json.NewEncoder(w).Encode(record(len(labels) - 1))
			return
		}
		filter, _ := url.ParseQuery(r.URL.Query().Get("metadata"))
		items := []any{}
		for i, l := range labels {
			match := true
			for k := range filter {
				match = match && l[k] == filter.Get(k)
			}
			if match {
				items = append(items, record(i))
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	}))
	defer srv.Close()
	ctx := t.Context()
	open := func(owner string) *Provider {
		p, err := New(srv.URL, "key", owner)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := open("atoll"), open("berth")
	if a.BackendID() == b.BackendID() {
		t.Errorf("two owners share the backend %q", a.BackendID())
	}
	spec := isle.Spec{Request: "req", Template: "v1", Image: "demo", CPU: 1, MemoryMiB: 256, Expires: time.Now().Add(time.Minute)}
	mine, err := a.Create(ctx, spec)
	if err != nil || mine.Request != "req" {
		t.Fatal(mine, err)
	}
	if want := map[string]string{isle.OwnerLabel: "atoll", isle.RequestLabel: "req", isle.TemplateLabel: "v1"}; !maps.Equal(labels[0], want) {
		t.Errorf("labels = %v, want %v", labels[0], want)
	}
	if x, err := b.FindByRequest(ctx, "req"); !errors.Is(err, isle.ErrMissing) {
		t.Errorf("berth found atoll's sandbox: %v, %v", x, err)
	}
	if _, err := b.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if x, err := a.FindByRequest(ctx, "req"); err != nil || x != mine {
		t.Errorf("atoll found %v, %v, want %v", x, err, mine)
	}
	for _, owner := range []string{"", "two words"} {
		if _, err := New(srv.URL, "key", owner); !errors.Is(err, isle.ErrInvalid) {
			t.Errorf("owner %q: %v", owner, err)
		}
	}
}
