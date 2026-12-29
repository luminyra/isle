package isle

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCommandError(t *testing.T) {
	var err error = &CommandError{Exit: 2, Stderr: "boom"}
	if !errors.Is(err, ErrCommand) || !strings.Contains(err.Error(), "exit code 2") {
		t.Errorf("err = %v", err)
	}
	if ce, ok := errors.AsType[*CommandError](fmt.Errorf("wrapped: %w", err)); !ok || ce.Stderr != "boom" {
		t.Error("AsType")
	}
}

func TestValidate(t *testing.T) {
	good := Spec{Request: "r", Template: "t", Image: "i", CPU: 1, MemoryMiB: 128, Expires: time.Now().Add(time.Hour)}
	all := Capabilities{Background: true, Files: true, Extend: true, Egress: true, Ports: true, Credentials: true}
	git := Credential{Name: "git", Host: "git.example.com", Methods: []string{"GET"}, Paths: []string{"/*"}, Header: "Authorization", Value: "x"}
	with := func(e *Egress, list ...Credential) func(*Spec) {
		return func(s *Spec) { s.Egress, s.Credentials = e, list }
	}
	named := &Egress{Allow: []string{"*.example.com"}}
	for name, tc := range map[string]struct {
		change func(*Spec)
		caps   Capabilities
		want   error
	}{
		"good":               {func(*Spec) {}, all, nil},
		"negative disk":      {func(s *Spec) { s.DiskMiB = -1 }, all, ErrInvalid},
		"bad variable":       {func(s *Spec) { s.Env = map[string]string{"A=B": ""} }, all, ErrInvalid},
		"NUL in a value":     {func(s *Spec) { s.Env = map[string]string{"A": "\x00"} }, all, ErrInvalid},
		"address allowed":    {func(s *Spec) { s.Egress = &Egress{Allow: []string{"10.0.0.1"}} }, all, ErrInvalid},
		"invalid deny":       {func(s *Spec) { s.Egress = &Egress{Deny: make([]netip.Prefix, 1)} }, all, ErrInvalid},
		"policy not offered": {func(s *Spec) { s.Egress = &Egress{} }, Capabilities{}, ErrUnsupported},
		"credentials":        {with(named, git), all, nil},
		"without a policy":   {with(nil, git), all, ErrInvalid},
		"for all to reach":   {with(&Egress{Public: true}, git), all, ErrInvalid},
		"for another host":   {with(&Egress{Allow: []string{"example.com", "*.git.example.com"}}, git), all, ErrInvalid},
		"the same twice":     {with(named, git, git), all, ErrInvalid},
		"no injection":       {with(named, git), Capabilities{Egress: true}, ErrUnsupported},
		"files not offered":  {func(s *Spec) { s.Require.Files = true }, Capabilities{}, ErrUnsupported},
	} {
		s := good
		tc.change(&s)
		if err := s.Validate(tc.caps); !errors.Is(err, tc.want) || (err == nil) != (tc.want == nil) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for s, want := range map[string]bool{
		"example.com": true, "*.example.com": true, "a.b-c.example.com": true,
		"*": false, "*.com": false, "com": false, "localhost": false, "Example.com": false, "a.*.com": false, "example.com.": false,
		"1.2.3.4": false, "10.0.0.0/8": false, "::1": false, "-a.com": false, "a_b.com": false, "example.com:80": false, "": false,
	} {
		if ValidDomain(s) != want {
			t.Errorf("ValidDomain(%q) = %v", s, !want)
		}
	}
	for s, want := range map[string]bool{"/": true, "/a b/ü": true, "a": false, "/a/": false, "/a/../b": false, "/a\nb": false, "": false} {
		if ValidPath(s) != want {
			t.Errorf("ValidPath(%q) = %v", s, !want)
		}
	}
}

func TestCredential(t *testing.T) {
	good := Credential{Name: "git", Host: "github.com", Methods: []string{"GET"}, Paths: []string{"/a/*", "/b"}, Header: "Authorization", Value: "Bearer x"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Credential){
		"no name":             func(c *Credential) { c.Name = "" },
		"many hosts":          func(c *Credential) { c.Host = "*.github.com" },
		"an address":          func(c *Credential) { c.Host = "10.0.0.1" },
		"no methods":          func(c *Credential) { c.Methods = nil },
		"a method":            func(c *Credential) { c.Methods = []string{"get"} },
		"no paths":            func(c *Credential) { c.Paths = nil },
		"a relative path":     func(c *Credential) { c.Paths = []string{"a"} },
		"an empty path":       func(c *Credential) { c.Paths = []string{""} },
		"a star inside":       func(c *Credential) { c.Paths = []string{"/a/*/b"} },
		"a query":             func(c *Credential) { c.Paths = []string{"/a?b=c"} },
		"a path upwards":      func(c *Credential) { c.Paths = []string{"/a/../b"} },
		"no header":           func(c *Credential) { c.Header = "" },
		"two headers":         func(c *Credential) { c.Header = "A\r\nB" },
		"the host's header":   func(c *Credential) { c.Header = "Host" },
		"no value":            func(c *Credential) { c.Value = "" },
		"a line end":          func(c *Credential) { c.Value = "x\n" },
		"a header in a value": func(c *Credential) { c.Value = "x\r\nHost: y" },
	} {
		c := good
		change(&c)
		if err := c.Validate(); !errors.Is(err, ErrInvalid) || c.Value != "" && strings.Contains(err.Error(), c.Value) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		change func(*Credential)
		want   bool
	}{
		"itself":         {func(*Credential) {}, true},
		"beneath":        {func(c *Credential) { c.Paths = []string{"/a/x/*"} }, true},
		"above":          {func(c *Credential) { c.Paths = []string{"/*"} }, true},
		"beside":         {func(c *Credential) { c.Paths = []string{"/ab", "/b/c"} }, false},
		"another method": {func(c *Credential) { c.Methods = []string{"POST"} }, false},
		"another header": {func(c *Credential) { c.Header = "X-Key" }, false},
		"same header":    {func(c *Credential) { c.Header = "authorization" }, true},
		"another host":   {func(c *Credential) { c.Host = "gitlab.com" }, false},
	} {
		c := good
		tc.change(&c)
		if good.Overlap(c) != tc.want || c.Overlap(good) != tc.want {
			t.Errorf("%s: not %v", name, tc.want)
		}
	}
}

func TestInternal(t *testing.T) {
	list := Internal()
	has := func(s string) bool {
		a := netip.MustParseAddr(s)
		return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	for _, a := range []string{
		"10.1.2.3", "172.31.0.1", "192.168.1.1", "127.0.0.1", "0.250.250.254", "169.254.169.254", "100.100.100.200", "192.0.0.192",
		"224.0.0.251", "255.255.255.255", "::1", "fd00:ec2::254", "fe80::1", "ff02::1", "64:ff9b::a00:1", "2002:a00:1::",
	} {
		if !has(a) {
			t.Error(a, "is not denied")
		}
	}
	// netip never finds a mapped address in an IPv6 prefix.
	if !slices.Contains(list, netip.MustParsePrefix("::ffff:0:0/96")) {
		t.Error("mapped addresses are not denied")
	}
	for _, a := range []string{"1.1.1.1", "100.63.0.1", "172.32.0.1", "2606:4700::1"} {
		if has(a) {
			t.Error(a, "is denied")
		}
	}
}

func TestTemplateIDIsIndependentOfRequestID(t *testing.T) {
	s := Spec{Request: "req-1", Template: "python.3.12", Image: "image", CPU: 1, MemoryMiB: 128, Expires: time.Now().Add(time.Minute)}
	for _, template := range []string{"python.3.12", "legacy_Template-1", strings.Repeat("a", 80)} {
		s.Template = template
		if err := s.Validate(Capabilities{}); err != nil {
			t.Errorf("template %q: %v", template, err)
		}
	}
	for _, template := range []string{".python", "python.", "py/3", "py\x003", strings.Repeat("a", 81)} {
		s.Template = template
		if err := s.Validate(Capabilities{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("template %q accepted", template)
		}
	}
	s.Template = "python.3"
	s.Request = "req.1"
	if err := s.Validate(Capabilities{}); !errors.Is(err, ErrInvalid) || ValidID(s.Request) {
		t.Error("request ID syntax was widened")
	}
}
