// Package isle describes request-correlated sandbox providers.
package isle

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

var (
	ErrMissing     = errors.New("isle: resource absent")
	ErrUnsupported = errors.New("isle: required capability unavailable")
	ErrInvalid     = errors.New("isle: invalid specification")
	ErrDenied      = errors.New("isle: access denied")
	ErrUnknown     = errors.New("isle: provider outcome uncertain")
	ErrCommand     = errors.New("isle: command failed")
	validID        = regexp.MustCompile("^[a-zA-Z0-9_-]{1,80}$")
)

type Capabilities struct {
	Isolation                                     string
	Network                                       string
	Commands, Files, Snapshots, Pause, AutoDelete bool
}

type Spec struct {
	Request, Template, Image string
	CPU, MemoryMiB           int
	Expires                  time.Time
	Require                  Capabilities
}

type Instance struct{ ID, Request, State string }
type Provider interface {
	Capabilities(context.Context) (Capabilities, error)
	Create(context.Context, Spec) (Instance, error)
	Get(context.Context, string) (Instance, error)
	FindByRequest(context.Context, string) (Instance, error)
	Delete(context.Context, string) error
}

type Executor interface {
	Exec(context.Context, string, string) (string, error)
}

type Files interface {
	Read(context.Context, string, string) ([]byte, error)
	Write(context.Context, string, string, []byte) error
}

type Snapshots interface {
	Snapshot(context.Context, string) (string, error)
}

type Pauser interface {
	Pause(context.Context, string) error
	Resume(context.Context, string) error
}

func (s Spec) Validate(c Capabilities) error {
	if !validID.MatchString(s.Request) || !validID.MatchString(s.Template) || s.Image == "" || s.CPU < 1 || s.MemoryMiB < 128 || !s.Expires.After(time.Now()) {
		return ErrInvalid
	}
	r := s.Require
	if r.Isolation != "" && r.Isolation != c.Isolation || r.Network != "" && r.Network != c.Network || r.Commands && !c.Commands || r.Files && !c.Files || r.Snapshots && !c.Snapshots || r.Pause && !c.Pause || r.AutoDelete && !c.AutoDelete {
		return ErrUnsupported
	}
	return nil
}

// RequestLabel is the metadata key under which adapters store Spec.Request,
// so that FindByRequest can locate an instance after a lost response.
const RequestLabel = "atoll-request"

// ValidID reports whether id is acceptable as a request, template or
// instance ID: 1 to 80 ASCII letters, digits, underscores or hyphens.
func ValidID(id string) bool { return validID.MatchString(id) }

// HTTPClient checks a provider API origin and key for an adapter and returns
// a client with a 30-second timeout that never follows redirects. The origin
// has no path, query or credentials, and uses HTTPS unless it is loopback
// HTTP. A bad origin or an empty key returns ErrInvalid.
func HTTPClient(origin, key string) (*http.Client, error) {
	u, err := url.Parse(origin)
	if err != nil || key == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return nil, ErrInvalid
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// StatusError maps an HTTP status from a provider API to ErrDenied (401,
// 403), ErrMissing (404), ErrInvalid (400, 422) or ErrUnknown.
func StatusError(code int) error {
	switch code {
	case 401, 403:
		return ErrDenied
	case 404:
		return ErrMissing
	case 400, 422:
		return ErrInvalid
	default:
		return ErrUnknown
	}
}
