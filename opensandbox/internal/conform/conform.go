// Package conform tests a provider against a real Docker, with sandboxes of
// Alpine 3.23.
package conform

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/luminyra/isle"
)

// Provider is what the tests need.
type Provider interface {
	isle.Provider
	isle.Executor
	isle.Commander
	isle.Files
	isle.Extender
	isle.EgressChecker
	isle.Versioner
	isle.Porter
}

// Suite is a provider under test.
type Suite struct {
	P Provider
	// Container names the sandbox's container.
	Container func(id string) string
	// Host is a port of this machine on which something answers.
	Host string
	// Open says that other sandboxes reach the agent of one without a policy.
	Open bool
}

// Run runs all tests, those that wait at the same time.
func (s Suite) Run(t *testing.T) {
	t.Run("Lifecycle", s.lifecycle)
	t.Run("Port", s.port)
	t.Run("Commands", s.commands)
	t.Run("Egress", s.egress)
	t.Run("Extend", s.extend)
}

// Start starts a sandbox, which goes when the test ends.
func Start(t *testing.T, p Provider, s isle.Spec) isle.Instance {
	t.Helper()
	s.Template, s.Image, s.CPU, s.MemoryMiB = "test", "alpine:3.23", 1, 128
	if s.Request == "" {
		s.Request = uuid.NewV7().String()
	}
	if s.Expires.IsZero() {
		s.Expires = time.Now().Add(2 * time.Minute)
	}
	x, err := p.Create(t.Context(), s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Delete(context.Background(), x.ID); err != nil && !errors.Is(err, isle.ErrMissing) {
			t.Error(err)
		}
	})
	// The agent takes a moment after the sandbox runs.
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err = p.List(t.Context(), x.ID, "/"); err == nil {
			return x
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent does not answer: ", err)
		}
	}
}

// Internal is isle.Internal, but for the network that a proxy on this machine
// makes up addresses in for every name, if there is one.
func Internal(t *testing.T) []netip.Prefix {
	list := isle.Internal()
	made := netip.MustParsePrefix("198.18.0.0/15")
	ips, _ := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", "example.com")
	if len(ips) > 0 && made.Contains(ips[0].Unmap()) {
		t.Logf("a proxy on this machine resolves example.com to %s: %s is not denied in this test", ips[0], made)
		list = slices.DeleteFunc(list, func(p netip.Prefix) bool { return p == made })
	}
	return list
}

// Shell runs a command to its end and returns its output and status.
func Shell(t *testing.T, p Provider, id string, c isle.Command) (string, isle.CommandStatus) {
	t.Helper()
	if c.Timeout == 0 {
		c.Timeout = 20 * time.Second
	}
	cmd, err := p.Start(t.Context(), id, c)
	if errors.Is(err, isle.ErrUnknown) {
		// Rarely the agent answers without the command's ID. The commands
		// of these tests may run twice.
		t.Log("start again after: ", err)
		cmd, err = p.Start(t.Context(), id, c)
	}
	if err != nil {
		t.Fatal(err)
	}
	for {
		s, err := p.Status(t.Context(), id, cmd)
		if err != nil {
			t.Fatal(err)
		}
		if !s.Running {
			out, err := p.Output(t.Context(), id, cmd, 0, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			return string(out), s
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (su Suite) commands(t *testing.T) {
	t.Parallel()
	p, create := su.P, func(s isle.Spec) isle.Instance { t.Helper(); return Start(t, su.P, s) }
	ctx := t.Context()
	if v, err := p.Version(ctx); err != nil || v == "" {
		t.Fatal(v, err)
	}
	x := create(isle.Spec{Env: map[string]string{"FROM_SPEC": "a b"}, Egress: &isle.Egress{Deny: isle.Internal()}})
	out, s := Shell(t, p, x.ID, isle.Command{Line: `echo "$FROM_SPEC"; echo "$FROM_COMMAND" >&2; pwd; exit 3`, Dir: "/tmp", Env: map[string]string{"FROM_COMMAND": "c'd"}})
	if out != "a b\nc'd\n/tmp\n" || s.Exit != 3 || s.Started.IsZero() || s.Finished.Before(s.Started) {
		t.Errorf("%q %+v", out, s)
	}
	// Past the end there is nothing, however fast the command prints, and a
	// part of the output is that part.
	fast, err := p.Start(ctx, x.ID, isle.Command{Line: "while :; do echo 0123456; done", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if b, err := p.Output(ctx, x.ID, fast, 1<<40, 1); err != nil || len(b) != 0 {
			t.Fatalf("%q past the end, %v", b, err)
		}
	}
	if b, err := p.Output(ctx, x.ID, fast, 8, 8); err != nil || string(b) != "0123456\n" {
		t.Errorf("%q, %v", b, err)
	}
	if err := p.Cancel(ctx, x.ID, fast); err != nil {
		t.Error(err)
	}
	if out, _ := Shell(t, p, x.ID, isle.Command{Line: "ls /tmp/opensandbox-execd/" + fast + ".output"}); !strings.HasSuffix(out, fast+".output\n") {
		t.Errorf("the agent keeps its output elsewhere: %s", out)
	}
	// Docker keeps neither the command nor what else its agent is sent.
	Shell(t, p, x.ID, isle.Command{Line: "echo marker-in-a-command; wget -qO- --post-data=marker-in-a-request http://127.0.0.1:44772/command; true"})
	if logs, err := exec.CommandContext(ctx, "docker", "logs", su.Container(x.ID)).CombinedOutput(); err != nil || strings.Contains(string(logs), "marker") {
		t.Errorf("Docker's log of the sandbox: %s, %v", logs, err)
	} else {
		t.Logf("Docker's log has %d bytes", len(logs))
	}
	if _, err := p.Start(ctx, x.ID, isle.Command{Line: "true", Dir: "/missing", Timeout: time.Second}); !errors.Is(err, isle.ErrInvalid) {
		t.Errorf("a missing directory: %v", err)
	}
	if _, err := p.Status(ctx, x.ID, "unknown"); !errors.Is(err, isle.ErrMissing) {
		t.Errorf("an unknown command: %v", err)
	}

	// Output by offset, of a command that runs, and then cancel it with the
	// processes it started.
	cmd, err := p.Start(ctx, x.ID, isle.Command{Line: "echo first; sleep 1234 & sleep 1234 & wait", Timeout: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	for _, tc := range []struct {
		offset int64
		limit  int
		want   string
	}{{0, 3, "fir"}, {3, 100, "st\n"}, {6, 100, ""}, {99, 100, ""}} {
		if b, err := p.Output(ctx, x.ID, cmd, tc.offset, tc.limit); err != nil || string(b) != tc.want {
			t.Errorf("output from %d: %q, %v", tc.offset, b, err)
		}
	}
	if s, err := p.Status(ctx, x.ID, cmd); err != nil || !s.Running {
		t.Errorf("%+v %v", s, err)
	}
	for range 2 { // the second finds it ended
		if err := p.Cancel(ctx, x.ID, cmd); err != nil {
			t.Error("cancel", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if s, err := p.Status(ctx, x.ID, cmd); err != nil || s.Running || s.Exit != -1 {
		t.Errorf("canceled: %+v %v", s, err)
	}
	if _, s := Shell(t, p, x.ID, isle.Command{Line: "sleep 1234 & sleep 1234", Timeout: time.Second}); s.Exit != -1 {
		t.Errorf("timed out: %+v", s)
	}
	if out, _ := Shell(t, p, x.ID, isle.Command{Line: "ps | grep -c '[s]leep 1234'"}); out != "0\n" {
		t.Errorf("%q processes survive", out)
	}

	// Requests leave no connection behind, each of which takes memory.
	for range 200 {
		if _, err := p.List(ctx, x.ID, "/"); err != nil {
			t.Fatal(err)
		}
	}
	if out, _ := Shell(t, p, x.ID, isle.Command{Line: `n=$(cat /proc/net/tcp /proc/net/tcp6 | awk '$4=="01"' | wc -l); [ $n -lt 100 ] || echo $n`}); out != "" {
		t.Errorf("%s connections are open", out)
	}

	// More memory than the sandbox has ends the command alone.
	for range 5 {
		if _, s := Shell(t, p, x.ID, isle.Command{Line: "head -c 300m /dev/zero | tail -n 1 >/dev/null"}); s.Exit != 137 && s.Exit != -1 {
			t.Errorf("too much memory: %+v", s)
		}
	}

	// More output than the sandbox has memory.
	if cmd, err = p.Start(ctx, x.ID, isle.Command{Line: "head -c 300000000 /dev/zero", Timeout: time.Minute}); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		if s, err := p.Status(ctx, x.ID, cmd); err != nil || !s.Running {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, offset := range []int64{0, 299_999_990} {
		if b, err := p.Output(ctx, x.ID, cmd, offset, 1000); err != nil || int64(len(b)) != min(1000, 300_000_000-offset) {
			t.Errorf("a long output from %d: %d bytes, %v", offset, len(b), err)
		}
	}
	if err := p.Remove(ctx, x.ID, "/tmp/opensandbox-execd/"+cmd+".output"); err != nil {
		t.Error(err)
	}

	// Files.
	body := strings.Repeat("line \x00\xff\n", 300_000)
	if err := p.Upload(ctx, x.ID, "/work/a dir/文件", strings.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	r, err := p.Download(ctx, x.ID, "/work/a dir/文件")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || string(got) != body {
		t.Errorf("downloaded %d of %d bytes, %v", len(got), len(body), err)
	}
	Shell(t, p, x.ID, isle.Command{Line: "chmod 751 '/work/a dir/文件'"})
	if err := p.Upload(ctx, x.ID, "/work/a dir/文件", strings.NewReader("short")); err != nil {
		t.Fatal(err)
	}
	if out, _ := Shell(t, p, x.ID, isle.Command{Line: "stat -c %a '/work/a dir/文件'"}); out != "751\n" {
		t.Errorf("replacing a file made its mode %q", out)
	}
	list, err := p.List(ctx, x.ID, "/work")
	if err != nil || len(list) != 1 || !list[0].Dir || list[0].Path != "/work/a dir" {
		t.Errorf("%+v %v", list, err)
	}
	list, err = p.List(ctx, x.ID, "/work/a dir")
	if err != nil || len(list) != 1 || list[0].Dir || list[0].Size != 5 || list[0].Modified.IsZero() {
		t.Errorf("%+v %v", list, err)
	}
	if err := p.Remove(ctx, x.ID, "/work/a dir/文件"); err != nil {
		t.Error(err)
	}
	if _, err := p.Download(ctx, x.ID, "/work/a dir/文件"); !errors.Is(err, isle.ErrMissing) {
		t.Errorf("a removed file: %v", err)
	}
	if _, err := p.List(ctx, x.ID, "/missing"); !errors.Is(err, isle.ErrMissing) {
		t.Errorf("a missing directory: %v", err)
	}
}

func (su Suite) extend(t *testing.T) {
	t.Parallel()
	p, create := su.P, func(s isle.Spec) isle.Instance { t.Helper(); return Start(t, su.P, s) }
	kept := create(isle.Spec{Expires: time.Now().Add(61 * time.Second)})
	if err := p.Extend(t.Context(), kept.ID, time.Now().Add(80*time.Second)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(70 * time.Second)
	if x, err := p.Get(t.Context(), kept.ID); err != nil || x.State != isle.StateRunning {
		t.Fatalf("after the first expiry: %+v %v", x, err)
	}
	for range 30 {
		if _, err := p.Get(t.Context(), kept.ID); errors.Is(err, isle.ErrMissing) {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("still there after the second expiry")
}

// egress tries, from sandboxes with a policy, what the policy denies,
// and first the same from one without, so that a failure means the policy.
func (su Suite) egress(t *testing.T) {
	t.Parallel()
	p, create := su.P, func(s isle.Spec) isle.Instance { t.Helper(); return Start(t, su.P, s) }
	ctx, internal := t.Context(), Internal(t)
	open := create(isle.Spec{})
	closed := isle.Egress{Deny: internal}
	victim := create(isle.Spec{Egress: &closed})
	named := isle.Egress{Allow: []string{"example.com", "host.docker.internal"}, Deny: internal}
	some := create(isle.Spec{Egress: &named})
	public := isle.Egress{Public: true, Deny: internal}
	all := create(isle.Spec{Egress: &public})

	for id, e := range map[string]isle.Egress{victim.ID: closed, some.ID: named, all.ID: public} {
		if err := p.CheckEgress(ctx, id, e); err != nil {
			t.Error(err)
		}
	}
	more := isle.Egress{Public: true, Deny: append(slices.Clone(internal), netip.MustParsePrefix("1.1.1.1/32"))}
	for what, err := range map[string]error{
		"no policy":       p.CheckEgress(ctx, open.ID, closed),
		"a wider policy":  p.CheckEgress(ctx, all.ID, closed),
		"a missing deny":  p.CheckEgress(ctx, all.ID, more),
		"a missing allow": p.CheckEgress(ctx, victim.ID, named),
		"an extra allow":  p.CheckEgress(ctx, some.ID, closed),
		"no sandbox":      p.CheckEgress(ctx, "missing", closed),
	} {
		if !errors.Is(err, isle.ErrUnenforced) {
			t.Errorf("%s: %v", what, err)
		}
	}

	address, _ := Shell(t, p, victim.ID, isle.Command{Line: `ip -4 -o addr show eth0 | sed 's/.*inet \([0-9.]*\).*/\1/'`})
	peer := "http://" + strings.TrimSpace(address) + ":44772/ping"
	reach := func(id, url string) bool {
		_, s := Shell(t, p, id, isle.Command{Line: "wget -q -T 4 -O /dev/null '" + url + "'"})
		return s.Exit == 0
	}
	if su.Open && !reach(open.ID, peer) || !reach(victim.ID, "http://127.0.0.1:44772/ping") {
		t.Fatal("the sandbox under attack does not answer at all")
	}
	for _, tc := range []struct {
		from, url string
		want      bool
	}{
		{some.ID, peer, false}, {all.ID, peer, false},
		{victim.ID, "http://example.com", false}, {some.ID, "http://example.com", true}, {all.ID, "http://example.com", true},
		{some.ID, "http://github.com", false}, {some.ID, "http://1.1.1.1", false}, {all.ID, "http://1.1.1.1", true},
		{some.ID, "http://169.254.169.254", false}, {all.ID, "http://169.254.169.254", false},
		// On Docker for the desktop an allowed name that stands for the host.
		{some.ID, "http://host.docker.internal:" + su.Host, false},
	} {
		got := reach(tc.from, tc.url)
		if !got && tc.want { // the network outside may hiccup
			got = reach(tc.from, tc.url)
		}
		if got != tc.want {
			t.Errorf("%s reached from %s: %v", tc.url, tc.from, got)
		}
	}
}

// port reaches programs that listen on the sandbox's loopback alone,
// also in a sandbox that reaches nothing itself.
func (su Suite) port(t *testing.T) {
	p := su.P
	x := Start(t, p, isle.Spec{Egress: &isle.Egress{Deny: isle.Internal()}})
	const answer = `printf 'HTTP/1.0 200 OK\r\nSet-Cookie: a=b\r\n\r\n'; while read -r l && [ "$l" != "$(printf '\r')" ]; do echo "$l"; done`
	if err := p.Upload(t.Context(), x.ID, "/answer", strings.NewReader("#!/bin/sh\n"+answer+"\n")); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"3000", "8080"} {
		if _, err := p.Start(t.Context(), x.ID, isle.Command{Line: "exec nc -lk -s 127.0.0.1 -p " + port + " -e sh /answer", Timeout: time.Minute}); err != nil {
			t.Fatal(err)
		}
	}
	for _, port := range []int{3000, 8080} {
		u, err := p.Port(t.Context(), x.ID, port)
		if err != nil {
			t.Fatal(err)
		}
		var status int
		var got, cookie string
		for deadline := time.Now().Add(10 * time.Second); status != http.StatusOK && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u.URL.JoinPath("page").String()+"?q=1", nil)
			if err != nil {
				t.Fatal(err)
			}
			maps.Copy(r.Header, u.Header)
			r.Header.Set("Cookie", "session=1")
			r.Header.Set("Authorization", "Basic x")
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			status, got, cookie = res.StatusCode, string(b), res.Header.Get("Set-Cookie")
		}
		if status != http.StatusOK || cookie != "a=b" || !strings.Contains(got, "GET /page?q=1 ") || !strings.Contains(got, "Cookie: session=1") || !strings.Contains(got, "Authorization: Basic x") {
			t.Errorf("port %d: %d, cookie %q, %q", port, status, cookie, got)
		}
	}
}

func (su Suite) lifecycle(t *testing.T) {
	p := su.P
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	key := uuid.NewV7().String()
	x, err := p.Create(ctx, isle.Spec{Request: key, Template: "test", Image: "alpine:3.23", CPU: 1, MemoryMiB: 256, Expires: time.Now().Add(90 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := p.Delete(context.Background(), x.ID); err != nil && err != isle.ErrMissing {
			t.Error(err)
		}
	}()
	for ctx.Err() == nil {
		found, err := p.FindByRequest(ctx, key)
		if err == nil && found.ID == x.ID && found.State == "running" {
			// The agent takes a moment longer.
			if _, err := p.List(ctx, x.ID, "/"); err == nil {
				break
			}
		}
		if found.State == "failed" {
			t.Fatal(found)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	lines, err := p.Exec(ctx, x.ID, "echo one && echo two")
	if err != nil || lines != "one\ntwo" {
		t.Fatalf("stdout %q, %v", lines, err)
	}
	out, err := p.Exec(ctx, x.ID, "mkdir -p /tmp/work && echo isle >/tmp/work/test && cat /tmp/work/test")
	if err != nil || strings.TrimSpace(out) != "isle" {
		t.Fatal(out, err)
	}
}
