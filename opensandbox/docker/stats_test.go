package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/isle"
)

func TestDockerStats(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("a", 64)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1.48/containers/isle-redirect/json", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/unexpected", http.StatusFound)
	})
	mux.HandleFunc("/unexpected", func(http.ResponseWriter, *http.Request) {
		t.Error("followed a Docker redirect")
	})
	mux.HandleFunc("GET /v1.48/containers/isle-error/json", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "private Docker error", http.StatusInternalServerError)
	})
	mux.HandleFunc("GET /v1.48/containers/isle-box/json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"Id":%q,"Config":{"Labels":{"isle-owner":"atoll","isle-role":"sandbox"},"Env":["SECRET=private"]},"State":{"Status":"running"},"HostConfig":{"NanoCpus":1500000000}}`, id)
	})
	mux.HandleFunc("GET /v1.48/containers/"+id+"/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "stream=false" {
			t.Error("expected a single sample")
		}
		fmt.Fprintf(w, `{"id":%q,"read":"2026-12-27T12:30:59.100Z","cpu_stats":{"cpu_usage":{"total_usage":200},"system_cpu_usage":1400,"online_cpus":8},
 "precpu_stats":{"cpu_usage":{"total_usage":125},"system_cpu_usage":1000},
 "memory_stats":{"usage":8388608,"limit":134217728,"stats":{"inactive_file":1048576}},
 "pids_stats":{"current":7},"blkio_stats":{"io_service_bytes_recursive":[{"op":"Read","value":1024},{"op":"Read","value":512},{"op":"Write","value":2048},{"op":"Total","value":3584}]}}`, id)
	})
	// Exercise the actual client's Unix transport, without touching Docker.
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	p, err := New(Config{Socket: socket, Owner: "atoll"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"error", "redirect"} {
		if _, err := p.Stats(t.Context(), name); err != isle.ErrUnknown {
			t.Errorf("unsafe error for %s: %v", name, err)
		}
	}
	got, err := p.Stats(t.Context(), "box")
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"at":"2026-12-27T12:30:59.1Z","cpu":150,"cpuLimit":1.5,"memory":7340032,"memoryLimit":134217728,"pids":7,"readBytes":1536,"writeBytes":2048}`
	if string(b) != want {
		t.Errorf("sample %s, want %s", b, want)
	}
}

func TestDockerStatsRejectsWrongContainer(t *testing.T) {
	t.Parallel()
	id := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name, owner, role string
		status            string
		want              error
	}{
		{"foreign", "another", "sandbox", "running", isle.ErrMissing},
		{"sidecar", "atoll", "sidecar", "running", isle.ErrMissing},
		{"stopped", "atoll", "sandbox", "exited", isle.ErrMissing},
		{"replaced", "atoll", "sandbox", "running", isle.ErrUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/json") {
					fmt.Fprintf(w, `{"Id":%q,"Config":{"Labels":{"isle-owner":%q,"isle-role":%q}},"State":{"Status":%q}}`, id, tc.owner, tc.role, tc.status)
					return
				}
				if tc.name != "replaced" {
					t.Error("queried stats for wrong container")
				}
				fmt.Fprint(w, `{"id":"other","read":"2026-12-27T12:30:59Z","memory_stats":{"limit":10}}`)
			}))
			defer srv.Close()
			p := Provider{c: Config{Owner: "atoll"}, d: engine{http: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}}}}}
			if _, err := p.Stats(t.Context(), "box"); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDockerMetricsMissingPreviousCPU(t *testing.T) {
	t.Parallel()
	s := dockerStats{}
	s.Memory.Usage = 100
	s.Memory.Stats.TotalInactive = new(int64(30))
	s.Memory.Stats.Inactive = 20
	s.CPU.System = 1000
	s.CPU.Usage.Total = 25
	s.CPU.Usage.PerCPU = []uint64{10, 15}
	if m := s.metrics(1e9); m.CPU != nil || m.Memory != 70 {
		t.Fatal(m)
	}
	s.Previous.System = 900
	s.Previous.Usage.Total = 30
	if m := s.metrics(1e9); m.CPU != nil {
		t.Fatal("counter reset reported as CPU")
	}
	s.Previous.Usage.Total = 25
	if m := s.metrics(1e9); m.CPU == nil || *m.CPU != 0 {
		t.Fatal("idle CPU missing")
	}
}
