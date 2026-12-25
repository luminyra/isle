package docker

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luminyra/isle"
)

// daemon is a Docker Engine in memory, whose containers all publish the port
// of one server: the agent and the sidecar at once.
type daemon struct {
	mu      sync.Mutex
	n       int
	boxes   map[string]*made
	files   map[string][]byte // of every container
	calls   []string
	fail    string // a call that is answered with 500
	pull    string // the progress of a pull; without it every image is there
	host    string // where ports are published
	port    string
	healthy bool
	vault   string
	noVault bool
	noIPv6  bool // a kernel without IPv6
	tokens  []string
}

type made struct {
	id      string
	spec    map[string]any
	status  string
	created time.Time
	files   map[string][]byte
}

func start(t *testing.T) (*daemon, *Provider) {
	t.Helper()
	d := &daemon{boxes: map[string]*made{}, host: "127.0.0.1", healthy: true}
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.tokens = append(d.tokens, r.URL.Path+" "+r.Header.Get("OPENSANDBOX-EGRESS-AUTH")+r.Header.Get("X-EXECD-ACCESS-TOKEN"))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case !d.healthy:
			w.WriteHeader(500)
		case r.URL.Path == "/credential-vault":
			b, _ := io.ReadAll(r.Body)
			d.vault = string(b)
			if d.noVault {
				w.WriteHeader(412)
			}
			fmt.Fprint(w, `{"revision":1}`)
		case r.URL.Path == "/policy":
			fmt.Fprint(w, `{"mode":"enforcing","enforcementMode":"dns+nft","policy":{"defaultAction":"deny"}}`)
		default:
			fmt.Fprint(w, "[]")
		}
	}))
	t.Cleanup(inside.Close)
	_, d.port, _ = net.SplitHostPort(inside.Listener.Addr().String())
	// A socket's path must be short.
	dir, err := os.MkdirTemp("", "isle")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "d"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: d}}
	srv.Start()
	t.Cleanup(srv.Close)
	p, err := New(Config{Socket: filepath.Join(dir, "d"), Owner: "app"})
	if err != nil {
		t.Fatal(err)
	}
	return d, p
}

func (d *daemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, api)
	call := r.Method + " " + path
	d.calls = append(d.calls, call)
	say := func(status int, message string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
	}
	if d.fail != "" && strings.HasPrefix(call, d.fail) {
		say(500, "broken")
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case path == "/version":
		fmt.Fprint(w, `{"Version":"29.0.0"}`)
	case path == "/images/create":
		fmt.Fprint(w, d.pull)
	case parts[0] == "images":
		if d.pull != "" {
			say(404, "no such image")
			return
		}
		fmt.Fprint(w, "{}")
	case path == "/containers/create":
		name := r.URL.Query().Get("name")
		if d.boxes[name] != nil {
			say(409, "in use")
			return
		}
		d.n++
		b := &made{id: fmt.Sprintf("%064d", d.n), status: "created", created: time.Now(), files: map[string][]byte{}}
		maps.Copy(b.files, d.files)
		_ = json.NewDecoder(r.Body).Decode(&b.spec)
		d.boxes[name] = b
		w.WriteHeader(201)
		fmt.Fprint(w, "{}")
	case path == "/containers/json":
		var list []map[string]any
		for name, b := range d.boxes {
			list = append(list, map[string]any{"Names": []string{"/" + name}, "Created": b.created.Unix()})
		}
		_ = json.NewEncoder(w).Encode(list)
	default:
		b := d.boxes[parts[1]]
		for name, x := range d.boxes {
			if x.id == parts[1] {
				b, parts[1] = x, name
			}
		}
		if b == nil {
			say(404, "no such container")
			return
		}
		switch strings.Join(append([]string{r.Method}, parts[2:]...), " ") {
		case "GET json":
			at := []map[string]string{{"HostIP": d.host, "HostPort": d.port}}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Id": b.id, "Created": b.created, "State": map[string]string{"Status": b.status}, "Config": map[string]any{"Labels": b.spec["Labels"]},
				"NetworkSettings": map[string]any{"Ports": map[string]any{"44772/tcp": at, "18080/tcp": at}},
			})
		case "POST start":
			if host, _ := b.spec["HostConfig"].(map[string]any); d.noIPv6 && host["Sysctls"] != nil {
				say(500, "open /proc/sys/net/ipv6/conf/all/disable_ipv6: no such file or directory")
				return
			}
			b.status = "running"
			w.WriteHeader(204)
		case "POST rename":
			to := r.URL.Query().Get("name")
			if d.boxes[to] != nil {
				say(409, "in use")
				return
			}
			delete(d.boxes, parts[1])
			d.boxes[to] = b
			w.WriteHeader(204)
		case "DELETE":
			delete(d.boxes, parts[1])
			w.WriteHeader(204)
		case "PUT archive":
			in := tar.NewReader(r.Body)
			for h, err := in.Next(); err == nil; h, err = in.Next() {
				b.files["/"+h.Name], _ = io.ReadAll(in)
			}
		case "GET archive":
			f, ok := b.files[r.URL.Query().Get("path")]
			if !ok {
				say(404, "no such file")
				return
			}
			var out bytes.Buffer
			tw := tar.NewWriter(&out)
			_ = tw.WriteHeader(&tar.Header{Name: "f", Size: int64(len(f))})
			_, _ = tw.Write(f)
			_ = tw.Close()
			_, _ = w.Write(out.Bytes())
		default:
			say(400, call)
		}
	}
}

func (d *daemon) change(fn func()) { d.mu.Lock(); defer d.mu.Unlock(); fn() }

func order() isle.Spec {
	return isle.Spec{
		Request: "r", Template: "t", Image: "alpine:3.23", CPU: 2, MemoryMiB: 256, Env: map[string]string{"A": "b"},
		Egress: &isle.Egress{}, Expires: time.Now().Add(time.Hour),
	}
}

func TestCreate(t *testing.T) {
	d, p := start(t)
	x, err := p.Create(t.Context(), order())
	if err != nil || x.State != isle.StateRunning || x.Request != "r" {
		t.Fatal(x, err)
	}
	side, main := d.boxes[sidecar(x.ID)], d.boxes[box(x.ID)]
	if side == nil || main == nil || len(d.boxes) != 2 {
		t.Fatal(d.calls)
	}
	// What contains a sandbox.
	host := main.spec["HostConfig"].(map[string]any)
	if host["NetworkMode"] != "container:"+sidecar(x.ID) || !strings.Contains(fmt.Sprint(host["CapDrop"]), "NET_ADMIN NET_RAW") || fmt.Sprint(host["SecurityOpt"]) != "[no-new-privileges]" ||
		host["Memory"] != float64(256<<20) || host["NanoCpus"] != 2e9 || host["PidsLimit"] != 1024.0 || host["StorageOpt"] != nil {
		t.Errorf("%v", host)
	}
	for _, port := range []string{"44772/tcp", "18080/tcp"} {
		if got := fmt.Sprint(side.spec["HostConfig"].(map[string]any)["PortBindings"].(map[string]any)[port]); got != "[map[HostIp:127.0.0.1 HostPort:]]" {
			t.Errorf("%s is published at %s", port, got)
		}
	}
	if got := fmt.Sprint(side.spec["Entrypoint"]); got != "[/opt/opensandbox-egress/egress]" {
		t.Errorf("a sidecar that is started again: %s", got)
	}
	// The sandbox's container tells neither token.
	labels := side.spec["Labels"].(map[string]any)
	all, _ := json.Marshal(main.spec)
	for _, l := range []string{agentLabel, netLabel} {
		if v, _ := labels[l].(string); len(v) < 40 || strings.Contains(string(all), v) {
			t.Errorf("%s: %q in %s", l, v, all)
		}
	}
	// The policy was in force before the sandbox was made.
	if d.tokens[0] != "/healthz "+labels[netLabel].(string) || strings.Join(d.calls[len(d.calls)-2:], ",") != "POST /containers/create,POST /containers/"+box(x.ID)+"/start" {
		t.Error(d.tokens, d.calls)
	}

	if _, err := p.List(t.Context(), x.ID, "/"); err != nil || d.tokens[len(d.tokens)-1] != "/directories/list "+labels[agentLabel].(string) {
		t.Error(err, d.tokens)
	}
	r, err := p.Port(t.Context(), x.ID, 3000)
	if err != nil || r.URL.String() != "http://127.0.0.1:"+d.port+"/proxy/3000" || r.Header.Get("X-Execd-Access-Token") != labels[agentLabel] {
		t.Error(r, err)
	}
	for _, port := range []int{0, 65536, 44772, 18080, 18081} {
		if _, err := p.Port(t.Context(), x.ID, port); !errors.Is(err, isle.ErrInvalid) {
			t.Errorf("port %d: %v", port, err)
		}
	}
	if err := p.CheckEgress(t.Context(), x.ID, isle.Egress{}); err != nil {
		t.Error(err)
	}
	if err := p.CheckEgress(t.Context(), x.ID, isle.Egress{Public: true}); !errors.Is(err, isle.ErrUnenforced) {
		t.Error(err)
	}

	// The same request again, and what is the owner's.
	if _, err := p.Create(t.Context(), order()); !errors.Is(err, isle.ErrUnknown) || len(d.boxes) != 2 {
		t.Error(err, len(d.boxes))
	}
	other, err := New(Config{Socket: p.c.Socket, Owner: "other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Get(t.Context(), x.ID); !errors.Is(err, isle.ErrMissing) {
		t.Error(err)
	}
	if err := other.Delete(t.Context(), x.ID); !errors.Is(err, isle.ErrMissing) || len(d.boxes) != 2 {
		t.Error(err)
	}
	if _, err := other.List(t.Context(), x.ID, "/"); !errors.Is(err, isle.ErrMissing) {
		t.Error(err)
	}

	// A port that others reach is not used, whoever changed it.
	d.change(func() { d.host = "0.0.0.0" })
	if _, err := p.Port(t.Context(), x.ID, 3000); !errors.Is(err, isle.ErrUnknown) {
		t.Error(err)
	}
	if err := p.Delete(t.Context(), x.ID); err != nil || len(d.boxes) != 0 {
		t.Error(err, d.boxes)
	}
}

// A creation that fails anywhere leaves nothing behind.
func TestCreateFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*daemon, *isle.Spec)
		want error
	}{
		{"the sidecar does not start", func(d *daemon, _ *isle.Spec) { d.fail = "POST /containers/isle-net-" }, isle.ErrUnknown},
		{"the expiry is not kept", func(d *daemon, _ *isle.Spec) { d.fail = "PUT " }, isle.ErrUnknown},
		{"a reserved variable", func(_ *daemon, s *isle.Spec) { s.Env = map[string]string{"EXECD_ACCESS_TOKEN": ""} }, isle.ErrInvalid},
		{"an image that cannot be pulled", func(d *daemon, _ *isle.Spec) { d.pull = `{"status":"x"}{"error":"denied"}` }, isle.ErrUnknown},
		{"a pull that breaks off", func(d *daemon, _ *isle.Spec) { d.pull = `{"status":"x"}{"sta` }, isle.ErrUnknown},
	} {
		d, p := start(t)
		s := order()
		tc.set(d, &s)
		if _, err := p.Create(t.Context(), s); !errors.Is(err, tc.want) || len(d.boxes) != 0 {
			t.Errorf("%s: %v, %d containers", tc.name, err, len(d.boxes))
		}
	}
	// If not even that works, the caller must look again.
	d, p := start(t)
	d.fail = "DELETE"
	d.change(func() { d.healthy = false })
	ctx := t.Context()
	go func() {
		time.Sleep(100 * time.Millisecond)
		d.change(func() { d.boxes[sidecar(p.id("r"))].status = "exited" })
	}()
	if _, err := p.Create(ctx, order()); !errors.Is(err, isle.ErrUnknown) || len(d.boxes) != 1 {
		t.Error(err, len(d.boxes))
	}
	if x, err := p.FindByRequest(ctx, "r"); err != nil || x.State != isle.StatePending {
		t.Error(x, err)
	}
	d.change(func() { d.boxes[sidecar(p.id("r"))].created = time.Now().Add(-time.Hour) })
	if x, err := p.FindByRequest(ctx, "r"); err != nil || x.State != isle.StateFailed {
		t.Error(x, err)
	}
}

func TestCreateWithoutIPv6(t *testing.T) {
	d, p := start(t)
	d.noIPv6 = true
	if x, err := p.Create(t.Context(), order()); err != nil || len(d.boxes) != 2 || d.boxes[sidecar(x.ID)].files[expiresFile] == nil {
		t.Error(x, err)
	}
}

// The sidecar has the credentials before there is a sandbox, whose container
// never does.
func TestCreateWithCredentials(t *testing.T) {
	s := order()
	s.Egress.Allow = []string{"git.example.com"}
	s.Credentials = []isle.Credential{{Name: "git", Host: "git.example.com", Methods: []string{"GET"}, Paths: []string{"/a.git/*"}, Header: "Authorization", Value: "Basic hunter2"}}
	d, p := start(t)
	d.files = map[string][]byte{"/opt/opensandbox/mitmproxy-ca-cert.pem": []byte("certificate")}
	x, err := p.Create(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.vault, `"value":"Basic hunter2"`) || !strings.Contains(d.vault, `"match":{"schemes":["https"],"hosts":["git.example.com"],"methods":["GET"],"paths":["/a.git/*"]}`) {
		t.Error(d.vault)
	}
	side, main := d.boxes[sidecar(x.ID)], d.boxes[box(x.ID)]
	for _, b := range []*made{side, main} {
		if spec, _ := json.Marshal(b.spec); strings.Contains(string(spec), "hunter2") {
			t.Errorf("Docker is told the value: %s", spec)
		}
	}
	if !strings.Contains(fmt.Sprint(side.spec["Env"]), "EXPERIMENTAL_REVISION_RUNTIME=true") || string(main.files[authorityFile]) != "certificate" {
		t.Error(side.spec["Env"], main.files)
	}

	d, p = start(t)
	d.noVault = true
	if _, err := p.Create(t.Context(), s); err == nil || strings.Contains(err.Error(), "hunter2") || len(d.boxes) != 0 {
		t.Errorf("%v, %d containers", err, len(d.boxes))
	}
}

func TestReap(t *testing.T) {
	d, p := start(t)
	x, err := p.Create(t.Context(), order())
	if err != nil {
		t.Fatal(err)
	}
	reap := func(want int) {
		t.Helper()
		if err := p.Reap(t.Context()); err != nil || len(d.boxes) != want {
			t.Errorf("%v, %d containers; want %d", err, len(d.boxes), want)
		}
	}
	reap(2)
	set := func(at time.Time) {
		d.change(func() { d.boxes[sidecar(x.ID)].files[expiresFile] = []byte(strconv.FormatInt(at.Unix(), 10)) })
	}
	set(time.Now().Add(-time.Second))
	if err := p.Extend(t.Context(), x.ID, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reap(2)
	set(time.Now().Add(-time.Second))
	reap(0)

	// Without an expiry it is a creation, until it takes too long.
	if err := p.make(t.Context(), sidecar("half"), m{"Labels": m{isle.OwnerLabel: "app"}}); err != nil {
		t.Fatal(err)
	}
	reap(1)
	d.change(func() { d.boxes[sidecar("half")].created = time.Now().Add(-time.Hour) })
	reap(1) // it could be a spare that is handed out this moment
	p.spare.lost["half"] = time.Now().Add(-time.Minute)
	reap(0)
}

func TestVersion(t *testing.T) {
	_, p := start(t)
	seen := map[string]bool{}
	for _, change := range []func(*Config){func(*Config) {}, func(c *Config) { c.SidecarImage = "x" }, func(c *Config) { c.AgentImage = "x" }, func(c *Config) { c.Pids = 7 }} {
		c := Config{Socket: p.c.Socket, Owner: "app"}
		change(&c)
		q, err := New(c)
		if err != nil {
			t.Fatal(err)
		}
		v, err := q.Version(t.Context())
		if err != nil || seen[v] || !strings.HasPrefix(v, "docker 29.0.0, isle ") {
			t.Error(v, err)
		}
		seen[v] = true
	}
	for _, c := range []Config{{}, {Owner: "a b"}, {Owner: "a", Pids: -1}, {Owner: "a", Socket: "tcp://x"}} {
		if _, err := New(c); !errors.Is(err, isle.ErrInvalid) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
