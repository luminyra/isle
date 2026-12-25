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
	all := Capabilities{Background: true, Files: true, Extend: true, Egress: true, Ports: true}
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
