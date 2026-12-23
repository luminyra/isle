package opensandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/isle"
)

func serve(t *testing.T, h http.HandlerFunc) *Provider {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	p, err := New(srv.URL, "key", "app", WithIsolation("kata"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Everything but a confirmed dns+nft policy with every rule is unenforced.
func TestCheckEgress(t *testing.T) {
	e := isle.Egress{Allow: []string{"example.com"}, Deny: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.7/32")}}
	answer := func(mode, enforcement, action, rules string) string {
		return fmt.Sprintf(`{"status":"ok","mode":%q,"enforcementMode":%q,"policy":{"defaultAction":%q,"egress":[%s]}}`, mode, enforcement, action, rules)
	}
	const (
		deny  = `{"action":"deny","target":"10.0.0.0/8"},{"action":"deny","target":"192.0.2.7"}`
		allow = `,{"action":"allow","target":"Example.com"}`
	)
	for _, tc := range []struct {
		name   string
		status int
		body   string
		ok     bool
	}{
		{"enforced", 200, answer("enforcing", "dns+nft", "deny", deny+allow), true},
		{"dns only", 200, answer("enforcing", "dns", "deny", deny+allow), false},
		{"mode unnamed", 200, answer("enforcing", "", "deny", deny+allow), false},
		{"observing", 200, answer("observe", "dns+nft", "deny", deny+allow), false},
		{"default allow", 200, answer("enforcing", "dns+nft", "allow", deny+allow), false},
		{"a deny missing", 200, answer("enforcing", "dns+nft", "deny", `{"action":"deny","target":"10.0.0.0/8"}`+allow), false},
		{"a deny for one port", 200, answer("enforcing", "dns+nft", "deny", `{"action":"deny","target":"10.0.0.0/8","ports":[80]},{"action":"deny","target":"192.0.2.7"}`+allow), false},
		{"an allow more", 200, answer("enforcing", "dns+nft", "deny", deny+allow+`,{"action":"allow","target":"other.com"}`), false},
		{"no policy", 200, `{"status":"ok","mode":"enforcing","enforcementMode":"dns+nft"}`, false},
		{"no sidecar", 502, `Bad Gateway`, false},
		{"not JSON", 200, `ok`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := serve(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			})
			if err := p.CheckEgress(t.Context(), "one", e); (err == nil) != tc.ok || err != nil && !errors.Is(err, isle.ErrUnenforced) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestCreateRequest(t *testing.T) {
	var body map[string]any
	p := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"one","status":{"state":"Pending"},"metadata":{"isle-request":"r"}}`)
	})
	spec := isle.Spec{
		Request: "r", Template: "t", Image: "i", CPU: 2, MemoryMiB: 512, DiskMiB: 1024, Expires: time.Now().Add(time.Hour),
		Env: map[string]string{"A": "b"}, Egress: &isle.Egress{}, Require: isle.Capabilities{Isolation: "kata", Background: true, Files: true, Extend: true, Egress: true},
	}
	if _, err := p.Create(t.Context(), spec); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(body["resourceLimits"], body["env"], body["networkPolicy"]); got != "map[cpu:2 disk:1024Mi memory:512Mi] map[A:b EXECD_LOG_FILE:/dev/null] map[defaultAction:deny]" {
		t.Error(got)
	}
	body = nil
	for _, name := range []string{"OPENSANDBOX_EGRESS_MITMPROXY_TRANSPARENT", "opensandbox_x", "EXECD_INIT", "EXECD", "1A", "A-B", ""} {
		spec.Env = map[string]string{name: "x"}
		if _, err := p.Create(t.Context(), spec); !errors.Is(err, isle.ErrInvalid) {
			t.Errorf("created with %q: %v", name, err)
		}
		if _, err := p.Start(t.Context(), "one", isle.Command{Line: "true", Timeout: time.Second, Env: spec.Env}); !errors.Is(err, isle.ErrInvalid) {
			t.Errorf("started with %q: %v", name, err)
		}
	}
	if body != nil {
		t.Error("a refused specification reached the server")
	}
}

// Whatever runs as root in a sandbox can answer for the agent, with as much
// as it likes.
func TestAnswersAreBounded(t *testing.T) {
	p := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/files/download") {
			w.WriteHeader(http.StatusPartialContent)
		} else {
			fmt.Fprint(w, `[{"path":"`)
		}
		chunk := []byte(strings.Repeat("x", 1<<20))
		for range 40 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	if _, err := p.List(t.Context(), "one", "/"); !errors.Is(err, isle.ErrTooLarge) {
		t.Errorf("list: %v", err)
	}
	if b, err := p.Output(t.Context(), "one", "c", 0, 100); err != nil || len(b) != 100 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
}

// The text of a listing is bounded, and what it takes once decoded too.
func TestListing(t *testing.T) {
	entries := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("{},", n), ",") + "]" }
	for _, tc := range []struct {
		name, body string
		n          int
		err        error
	}{
		{"nothing", `[]`, 0, nil},
		{"null", `null`, 0, nil},
		{"a file", `[{"path":"/a","type":"file","size":3,"mode":644}]`, 1, nil},
		{"as many as allowed", entries(maxEntries), maxEntries, nil},
		{"one more", entries(maxEntries + 1), 0, isle.ErrTooLarge},
		{"a long name", `[{"path":"` + strings.Repeat("x", maxListing) + `"}]`, 0, isle.ErrTooLarge},
		{"cut off", `[{"path":"/a"}`, 0, isle.ErrUnknown},
		{"another kind", `{"path":"/a"}`, 0, isle.ErrUnknown},
	} {
		p := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/directories/list") || r.URL.Query().Get("path") != "/a b" {
				t.Errorf("%s: %s", tc.name, r.URL)
			}
			fmt.Fprint(w, tc.body)
		})
		if list, err := p.List(t.Context(), "one", "/a b"); !errors.Is(err, tc.err) || len(list) != tc.n {
			t.Errorf("%s: %d entries, %v", tc.name, len(list), err)
		}
	}
	allocated := testing.Benchmark(func(b *testing.B) {
		p := serve(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, entries(350_000)) })
		for b.Loop() {
			_, _ = p.List(t.Context(), "one", "/")
		}
	}).AllocedBytesPerOp()
	if allocated > 32<<20 {
		t.Errorf("a forged listing takes %d MiB", allocated>>20)
	}
}

// An upload keeps the mode of a file, whatever the agent says about it.
func TestUploadMode(t *testing.T) {
	for info, want := range map[string]string{
		`{"/a":{"path":"/a","mode":755}}`: `"mode":755`,
		`{}`:                              `"mode":644`,
		`{"/a":"` + strings.Repeat("x", maxListing) + `"}`: `"mode":644`,
	} {
		var sent []byte
		p := serve(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/files/info") {
				fmt.Fprint(w, info)
				return
			}
			sent, _ = io.ReadAll(r.Body)
		})
		if err := p.Upload(t.Context(), "one", "/a", strings.NewReader("content")); err != nil || !strings.Contains(string(sent), want) {
			t.Errorf("%.40s: %v, sent %s", info, err, sent)
		}
	}
}

func TestOutput(t *testing.T) {
	const command = "c1"
	for _, tc := range []struct {
		name          string
		file, logs    int // status codes
		want          string
		err           error
		offset, limit int
	}{
		{"a part", 206, 0, "llo", nil, 2, 3},
		{"nothing yet", 416, 0, "", nil, 5, 3},
		{"a file elsewhere", 404, 200, "lo", nil, 3, 9},
		{"no ranges", 200, 200, "lo", nil, 3, 9},
		{"past the end, while it prints", 404, 200, "", nil, 99, 9},
		{"no such command", 404, 404, "", isle.ErrMissing, 0, 9},
		{"no agent", 502, 502, "", isle.ErrUnknown, 0, 9},
	} {
		p := serve(t, func(w http.ResponseWriter, r *http.Request) {
			const all = "hello"
			switch {
			case strings.HasSuffix(r.URL.Path, "/files/download"):
				if r.URL.Query().Get("path") != "/tmp/opensandbox-execd/c1.output" || r.Header.Get("Range") != fmt.Sprintf("bytes=%d-%d", tc.offset, tc.offset+tc.limit-1) {
					t.Errorf("%s: %s %s", tc.name, r.URL, r.Header.Get("Range"))
				}
				w.WriteHeader(tc.file)
				if tc.file == 206 {
					fmt.Fprint(w, all[tc.offset:])
				} else {
					fmt.Fprint(w, "wrong")
				}
			case strings.HasSuffix(r.URL.Path, "/command/c1/logs"):
				w.Header().Set("EXECD-COMMANDS-TAIL-CURSOR", strconv.Itoa(len(all)))
				w.WriteHeader(tc.logs)
				if tc.logs == 200 {
					// The agent takes an offset past the end for the end.
					fmt.Fprint(w, all[min(tc.offset, len(all)-3):])
				}
			default:
				t.Errorf("%s: %s", tc.name, r.URL)
			}
		})
		if b, err := p.Output(t.Context(), "one", command, int64(tc.offset), tc.limit); string(b) != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: %q, %v", tc.name, b, err)
		}
	}
}

func TestStart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		events string
		id     string
		err    error
	}{
		{"started", 200, `{"type":"init","text":"abc"}|{"type":"execution_complete"}`, "abc", nil},
		{"started, then cut", 200, `{"type":"init","text":"abc"}`, "abc", nil},
		{"could not start", 200, `{"type":"init","text":"abc"}|{"type":"error","ename":"x"}`, "", isle.ErrInvalid},
		{"no ID", 200, `{"type":"ping"}`, "", isle.ErrUnknown},
		{"refused", 400, ``, "", isle.ErrInvalid},
		{"server failed", 502, ``, "", isle.ErrUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := serve(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(tc.status)
				for e := range strings.SplitSeq(tc.events, "|") {
					fmt.Fprintf(w, "data: %s\n\n", e)
				}
			})
			id, err := p.Start(t.Context(), "one", isle.Command{Line: "true", Timeout: time.Second})
			if id != tc.id || !errors.Is(err, tc.err) {
				t.Errorf("%q, %v", id, err)
			}
		})
	}
}
