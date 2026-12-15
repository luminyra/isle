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

func client(origin, key string) (*http.Client, error) {
	u, err := url.Parse(origin)
	if err != nil || key == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return nil, ErrInvalid
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func status(code int) error {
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
