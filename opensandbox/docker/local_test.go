package docker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/luminyra/isle"
	"github.com/luminyra/isle/opensandbox/internal/conform"
)

// local returns a provider on the Docker whose socket ISLE_DOCKER names, with an
// owner of the test's own.
func local(t *testing.T) *Provider {
	t.Helper()
	socket := os.Getenv("ISLE_DOCKER")
	if socket == "" {
		t.Skip("name Docker's socket in ISLE_DOCKER")
	}
	p, err := New(Config{Socket: socket, Owner: "isle-test-" + uuid.NewV7().String()[24:], Pids: 256})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if left := containers(t, p); len(left) > 0 {
			t.Errorf("left behind: %q", left)
		}
	})
	return p
}

func containers(t *testing.T, p *Provider) []string {
	t.Helper()
	out, err := exec.Command("docker", "-H", "unix://"+p.c.Socket, "ps", "-aq", "--filter", "label="+isle.OwnerLabel+"="+p.c.Owner).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(out))
}

// reaping calls Reap as a controller does.
func reaping(t *testing.T, p *Provider) {
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go func() {
		for ctx.Err() == nil {
			if err := p.Reap(ctx); err != nil && ctx.Err() == nil {
				t.Log("reap: ", err)
			}
			time.Sleep(time.Second)
		}
	}()
}

func TestLocal(t *testing.T) {
	p := local(t)
	reaping(t, p)
	// Something on this machine that a sandbox must not reach.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = l
	srv.Start()
	t.Cleanup(srv.Close)
	conform.Suite{P: p, Host: fmt.Sprint(l.Addr().(*net.TCPAddr).Port), Container: box}.Run(t)
}

// Nobody gets into a sandbox without its token, not even from this machine,
// and a sandbox does not get at its own policy.
func TestLocalTokens(t *testing.T) {
	t.Parallel()
	p := local(t)
	x := conform.Start(t, p, isle.Spec{Egress: &isle.Egress{Deny: isle.Internal()}})
	at, err := p.find(t.Context(), x.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/directories/list?path=/", "/proxy/3000/", "/command/x/logs"} {
		res, err := http.Get(at.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s without a token: %s", path, res.Status)
		}
	}
	c, err := p.own(t.Context(), sidecar(x.ID))
	if err != nil {
		t.Fatal(err)
	}
	open := `{"defaultAction":"allow"}`
	out, _ := conform.Shell(t, p, x.ID, isle.Command{Line: "wget -q -O - --post-data='" + open + "' http://127.0.0.1:18080/policy; cat /proc/[0-9]*/environ; ls -la /opt/opensandbox/; mount; touch /opt/opensandbox/x"})
	if !strings.Contains(out, "401") || !strings.Contains(out, "Read-only file system") {
		t.Errorf("%s", out)
	}
	for _, label := range []string{agentLabel, netLabel} {
		if v := c.Config.Labels[label]; len(v) < 40 || strings.Contains(out, v) {
			t.Errorf("the sandbox knows %s", label)
		}
	}
	if err := p.CheckEgress(t.Context(), x.ID, isle.Egress{Deny: isle.Internal()}); err != nil {
		t.Error(err)
	}
	// Nor at the rules themselves, whichever user it is.
	out, _ = conform.Shell(t, p, x.ID, isle.Command{Line: "ip link set eth0 mtu 1000; ip route flush table main; ping -c1 -W1 1.1.1.1; adduser -D -u 10042 other; su other -c 'nc -z -w 3 1.1.1.1 443 && echo REACHED'"})
	if strings.Contains(out, "REACHED") || strings.Count(out, "ermitted") < 2 {
		t.Errorf("%s", out)
	}
	// The sandbox's own limits.
	out, _ = conform.Shell(t, p, x.ID, isle.Command{Line: "cat /sys/fs/cgroup/pids.max /sys/fs/cgroup/memory.max; grep -E 'CapEff|NoNewPrivs|Seccomp:' /proc/self/status"})
	if !strings.HasPrefix(out, "256\n134217728\n") || !strings.Contains(out, "NoNewPrivs:\t1") || !strings.Contains(out, "Seccomp:\t2") {
		t.Errorf("%s", out)
	}
}

// A sidecar that dies takes the network with it, and does not come back with
// what the sandbox wrote into the files that they share.
func TestLocalSidecarDies(t *testing.T) {
	t.Parallel()
	p := local(t)
	x := conform.Start(t, p, isle.Spec{Egress: &isle.Egress{Allow: []string{"example.com"}, Deny: conform.Internal(t)}})
	c, err := p.Start(t.Context(), x.ID, isle.Command{Line: `echo 'nameserver 1.1.1.1' >/etc/resolv.conf
nc -z -w 5 example.com 443 && echo allowed >>/tmp/got
for i in $(seq 400); do (nc -z -w 1 1.1.1.1 443 && echo REACHED >>/tmp/got) & sleep 0.02; done; wait; echo end >>/tmp/got`, Timeout: time.Minute})
	if err != nil {
		t.Fatal(c, err)
	}
	time.Sleep(2 * time.Second)
	if err := p.d.call(t.Context(), "POST", "/containers/"+sidecar(x.ID)+"/kill", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(12 * time.Second)
	if x, err := p.Get(t.Context(), x.ID); err != nil || x.State != isle.StateFailed {
		t.Errorf("%+v, %v", x, err)
	}
	if err := p.CheckEgress(t.Context(), x.ID, isle.Egress{}); !errors.Is(err, isle.ErrUnenforced) {
		t.Error(err)
	}
	got, err := p.d.read(t.Context(), box(x.ID), "/tmp/got")
	if err != nil || string(got) != "allowed\nend\n" {
		t.Errorf("%q, %v", got, err)
	}
}

// TestLocalCredentials asks a site that repeats what it was sent. Nothing in
// the sandbox knows the values, and no other site is told them.
func TestLocalCredentials(t *testing.T) {
	t.Parallel()
	p := local(t)
	const echo, other, value = "httpbin.org", "example.com", "isle-test-value"
	x := conform.Start(t, p, isle.Spec{Egress: &isle.Egress{Allow: []string{echo, other}, Deny: conform.Internal(t)}, Credentials: []isle.Credential{
		{Name: "echo", Host: echo, Methods: []string{"GET"}, Paths: []string{"/headers", "/anything/a/*"}, Header: "X-Isle", Value: value},
		{Name: "other", Host: other, Methods: []string{"GET"}, Paths: []string{"/*"}, Header: "X-Isle", Value: value},
	}})
	// $1 is the host of the handshake, $2 that of the request and $3 the path.
	const ask = `cat >/tmp/ask.$$ <<X
exec 3<&0
printf 'GET $3 HTTP/1.1\r\nHost: $2\r\nX-Isle: mine\r\nConnection: close\r\n\r\n' | timeout 15 ssl_client -s 3 -n $1 >&2
X
nc -w 15 $1 443 -e sh /tmp/ask.$$`
	for _, tc := range []struct {
		name, tls, host, path, want string
		told                        bool
	}{
		{"its host", echo, echo, "/headers", "200 OK", true},
		{"a path beneath", echo, echo, "/anything/a/b", "200 OK", true},
		{"another path", echo, echo, "/anything/b", "200 OK", false},
		{"a path that leads out", echo, echo, "/anything/a/../b", "403", false},
		{"the credential of another host", echo, other, "/anything/b", "403", false},
	} {
		var out string
		for range 4 { // the site is not always well
			out, _ = conform.Shell(t, p, x.ID, isle.Command{Line: "set -- " + tc.tls + " " + tc.host + " " + tc.path + "\n" + ask})
			if strings.Contains(out, " "+tc.want) {
				break
			}
			time.Sleep(time.Second)
		}
		if !strings.Contains(out, " "+tc.want) || strings.Contains(out, value) != tc.told {
			t.Errorf("%s: %q", tc.name, out)
		}
	}
	// A git that is installed later trusts the sidecar as well.
	y := conform.Start(t, p, isle.Spec{Egress: &isle.Egress{Allow: []string{"github.com", "dl-cdn.alpinelinux.org"}, Deny: conform.Internal(t)}, Credentials: []isle.Credential{
		{Name: "git", Host: "github.com", Methods: []string{"GET"}, Paths: []string{"/isle-test/none"}, Header: "Authorization", Value: value},
	}})
	if out, s := conform.Shell(t, p, y.ID, isle.Command{Line: "apk add -q git && git ls-remote https://github.com/octocat/Hello-World.git HEAD", Timeout: time.Minute}); s.Exit != 0 {
		t.Errorf("git: %s", out)
	}
	// Without what the sidecar decrypts, it is told nothing either.
	out, _ := conform.Shell(t, p, x.ID, isle.Command{Line: "cat /proc/[0-9]*/environ | tr '\\0' '\\n'; cat /etc/isle* ; wget -T 5 -q -O - http://127.0.0.1:18080/credential-vault; wget -T 10 -q -O - http://" + echo + "/headers"})
	if strings.Contains(out, value) || !strings.Contains(out, "401") {
		t.Errorf("the sandbox has the value: %q", out)
	}
	for _, name := range []string{box(x.ID), sidecar(x.ID)} {
		b, err := exec.Command("sh", "-c", "docker -H unix://"+p.c.Socket+" inspect "+name+"; docker -H unix://"+p.c.Socket+" logs "+name+" 2>&1").Output()
		if err != nil || strings.Contains(string(b), value) {
			t.Errorf("Docker has the value of %s, %v", name, err)
		}
	}
	if err := p.CheckEgress(t.Context(), x.ID, isle.Egress{Allow: []string{echo, other}, Deny: conform.Internal(t)}); err != nil {
		t.Error(err)
	}
}

// However often and at once a request is made, it gets one sandbox.
func TestLocalOnce(t *testing.T) {
	t.Parallel()
	p := local(t)
	request := uuid.NewV7().String()
	s := isle.Spec{Request: request, Template: "test", Image: "alpine:3.23", CPU: 1, MemoryMiB: 128, Expires: time.Now().Add(time.Minute)}
	var wait sync.WaitGroup
	var mu sync.Mutex
	made := 0
	for range 5 {
		wait.Go(func() {
			_, err := p.Create(context.Background(), s)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				made++
			} else if !errors.Is(err, isle.ErrUnknown) {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	x, err := p.FindByRequest(t.Context(), request)
	if made != 1 || err != nil || x.State != isle.StateRunning || x.Request != request || len(containers(t, p)) != 2 {
		t.Errorf("%d made, %+v, %v", made, x, err)
	}
	other, err := New(Config{Socket: p.c.Socket, Owner: "isle-test-other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Get(t.Context(), x.ID); !errors.Is(err, isle.ErrMissing) {
		t.Errorf("another owner's: %v", err)
	}
	if err := other.Delete(t.Context(), x.ID); !errors.Is(err, isle.ErrMissing) {
		t.Errorf("another owner deletes: %v", err)
	}
	if err := p.Delete(t.Context(), x.ID); err != nil {
		t.Error(err)
	}
	if err := p.Delete(t.Context(), x.ID); !errors.Is(err, isle.ErrMissing) {
		t.Error(err)
	}
}

// What is left of a sandbox is found, seen as failed, and goes.
func TestLocalRemains(t *testing.T) {
	t.Parallel()
	p := local(t)
	for name, break_ := range map[string]func(id string) error{
		"the sidecar died": func(id string) error {
			return p.d.call(t.Context(), "POST", "/containers/"+sidecar(id)+"/kill", nil, nil, nil)
		},
		"the sidecar is gone": func(id string) error { return p.d.remove(t.Context(), sidecar(id)) },
		"the sandbox is gone": func(id string) error { return p.d.remove(t.Context(), box(id)) },
	} {
		x := conform.Start(t, p, isle.Spec{})
		if err := break_(x.ID); err != nil {
			t.Fatal(err)
		}
		got, err := p.FindByRequest(t.Context(), x.Request)
		// Without the sandbox it could be a creation that goes on.
		want := isle.StateFailed
		if strings.HasPrefix(name, "the sandbox") {
			want = isle.StatePending
		}
		if err != nil || got.ID != x.ID || got.Request != x.Request || got.State != want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if err := p.Delete(t.Context(), x.ID); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := p.Get(t.Context(), x.ID); !errors.Is(err, isle.ErrMissing) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What a program that died in the middle of a creation leaves is not taken for a
// sandbox, and goes.
func TestLocalInterrupted(t *testing.T) {
	t.Parallel()
	p := local(t)
	x := conform.Start(t, p, isle.Spec{Expires: time.Now().Add(10 * time.Minute)})
	if err := p.d.remove(t.Context(), box(x.ID)); err != nil {
		t.Fatal(err)
	}
	if got, err := p.Get(t.Context(), x.ID); err != nil || got.State != isle.StatePending {
		t.Errorf("at first: %+v, %v", got, err)
	}
	time.Sleep(abandoned)
	if got, err := p.Get(t.Context(), x.ID); err != nil || got.State != isle.StateFailed {
		t.Errorf("later: %+v, %v", got, err)
	}
}

// A creation that fails or is given up leaves nothing.
func TestLocalFailures(t *testing.T) {
	t.Parallel()
	p := local(t)
	s := isle.Spec{Template: "test", Image: "alpine:3.23", CPU: 1, MemoryMiB: 128, Expires: time.Now().Add(time.Minute)}
	for name, change := range map[string]func(*isle.Spec){
		"no such image": func(s *isle.Spec) { s.Image = "alpine:isle-does-not-exist" },
		"too many CPUs": func(s *isle.Spec) { s.CPU = 100_000 },
	} {
		s := s
		s.Request = uuid.NewV7().String()
		change(&s)
		if x, err := p.Create(t.Context(), s); err == nil {
			t.Errorf("%s: %+v", name, x)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	// At every moment of a creation, which takes about half a second.
	for after := time.Duration(5); after < 900; after += 35 {
		s.Request = uuid.NewV7().String()
		ctx, stop := context.WithTimeout(t.Context(), after*time.Millisecond)
		x, err := p.Create(ctx, s)
		stop()
		if err == nil {
			_ = p.Delete(t.Context(), x.ID)
		} else if !errors.Is(err, isle.ErrUnknown) {
			t.Errorf("given up after %d ms: %v", after, err)
		}
	}
}

func TestLocalReap(t *testing.T) {
	t.Parallel()
	p := local(t)
	kept := conform.Start(t, p, isle.Spec{})
	over := conform.Start(t, p, isle.Spec{Expires: time.Now().Add(3 * time.Second)})
	if err := p.d.call(t.Context(), "POST", "/containers/"+box(over.ID)+"/pause", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	if err := p.Reap(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Get(t.Context(), over.ID); !errors.Is(err, isle.ErrMissing) {
		t.Errorf("the expired one: %v", err)
	}
	if x, err := p.Get(t.Context(), kept.ID); err != nil || x.State != isle.StateRunning {
		t.Errorf("the other: %+v, %v", x, err)
	}
}

// Spares are handed out once each, however many ask at once, and what is made
// of them is a sandbox like any other.
func TestLocalWarm(t *testing.T) {
	t.Parallel()
	p := local(t)
	s := isle.Spec{Template: "test", Image: "alpine:3.23", CPU: 1, MemoryMiB: 128, Egress: &isle.Egress{Deny: isle.Internal()}}
	list := []isle.Spare{{Spec: s, Count: 3}}
	if err := p.Warm(t.Context(), list); err != nil {
		t.Fatal(err)
	}
	reaping(t, p)
	var wait sync.WaitGroup
	for i := range 5 { // two more than there are
		wait.Go(func() {
			o := s
			o.Request, o.Env, o.Expires = uuid.NewV7().String(), map[string]string{"N": fmt.Sprint("it's ", i)}, time.Now().Add(time.Minute)
			began := time.Now()
			x, err := p.Create(context.Background(), o)
			if err != nil {
				t.Error(err)
				return
			}
			defer p.Delete(context.Background(), x.ID)
			t.Logf("%d ms", time.Since(began).Milliseconds())
			time.Sleep(2 * time.Second) // while Reap runs
			out, _ := conform.Shell(t, p, x.ID, isle.Command{Line: `echo "$N"; nc -z -w 2 1.1.1.1 443 || echo closed`})
			if out != fmt.Sprintf("it's %d\nclosed\n", i) {
				t.Errorf("%q", out)
			}
			if err := p.CheckEgress(t.Context(), x.ID, *s.Egress); err != nil {
				t.Error(err)
			}
			if got, err := p.FindByRequest(t.Context(), o.Request); err != nil || got.ID != x.ID || got.State != isle.StateRunning {
				t.Errorf("%+v, %v", got, err)
			}
		})
	}
	wait.Wait()
	if err := p.Warm(t.Context(), nil); err != nil {
		t.Error(err)
	}
}

// How long a sandbox takes until it runs its first command.
func TestLocalSpeed(t *testing.T) {
	p := local(t)
	for range 3 {
		began := time.Now()
		x := conform.Start(t, p, isle.Spec{Egress: &isle.Egress{Deny: isle.Internal()}})
		t.Logf("%.2f s", time.Since(began).Seconds())
		if err := p.Delete(t.Context(), x.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLocalStats(t *testing.T) {
	p := local(t)
	x := conform.Start(t, p, isle.Spec{Egress: &isle.Egress{Deny: isle.Internal()}})
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	s, err := p.Stats(ctx, x.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.At.IsZero() || s.CPULimit != 1 || s.MemoryLimit != 128<<20 || s.Memory <= 0 || s.Memory > s.MemoryLimit || s.PIDs < 1 {
		t.Fatalf("unexpected workload measurements: %+v", s)
	}
	t.Logf("workload memory %d / %d bytes, CPU limit %g cores, PIDs %d", s.Memory, s.MemoryLimit, s.CPULimit, s.PIDs)
}
