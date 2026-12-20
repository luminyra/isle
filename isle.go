// Package isle describes request-correlated sandbox providers.
package isle

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// Errors returned by providers. Adapters wrap the underlying cause, such as
// a network error or context.Canceled, so test them with errors.Is.
var (
	// ErrMissing reports that the resource was absent when observed.
	ErrMissing = errors.New("isle: resource absent")
	// ErrUnsupported reports that the provider lacks a required capability.
	ErrUnsupported = errors.New("isle: required capability unavailable")
	// ErrInvalid reports a specification, ID or argument the provider
	// cannot accept.
	ErrInvalid = errors.New("isle: invalid specification")
	// ErrDenied reports that the provider refused the credentials.
	ErrDenied = errors.New("isle: access denied")
	// ErrUnknown reports that the outcome is uncertain: look the instance
	// up by request ID before deciding anything.
	ErrUnknown = errors.New("isle: provider outcome uncertain")
	// ErrCommand reports a command that ran and failed. Executors return a
	// *CommandError that wraps it when they know the exit code.
	ErrCommand = errors.New("isle: command failed")
	validID    = regexp.MustCompile("^[a-zA-Z0-9_-]{1,80}$")
)

// CommandError is a command that ran and exited with a nonzero code. It
// matches ErrCommand with errors.Is; errors.AsType retrieves it.
type CommandError struct {
	// Exit is the exit code.
	Exit int
	// Stdout and Stderr are the command's output, Stderr cut to its first
	// 64 KiB.
	Stdout, Stderr string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("isle: command failed with exit code %d", e.Exit)
}

// Unwrap returns ErrCommand.
func (e *CommandError) Unwrap() error { return ErrCommand }

// Instance states. Adapters map their provider's states onto these and pass
// others through in lowercase.
const (
	// StatePending is an instance being created or started.
	StatePending = "pending"
	// StateRunning is an instance that runs.
	StateRunning = "running"
	// StatePaused is an instance that is paused or suspended.
	StatePaused = "paused"
	// StateStopped is an instance that stopped and could start again.
	StateStopped = "stopped"
	// StateTerminated is an instance that was deleted or is being deleted.
	StateTerminated = "terminated"
	// StateFailed is an instance the provider reports as failed.
	StateFailed = "failed"
)

// Capabilities are what a provider offers, or what a template requires.
type Capabilities struct {
	// Isolation is the kind of boundary, such as "container" or "microvm".
	Isolation string
	// Network is the enforced network policy; empty when none is enforced.
	Network string
	// Commands, Files, Snapshots, Pause and AutoDelete report support for
	// [Executor], [Files], [Snapshots], [Pauser] and deletion by the
	// provider after the instance expires.
	Commands, Files, Snapshots, Pause, AutoDelete bool
}

// Spec describes an instance to create.
type Spec struct {
	// Request identifies the allocation; FindByRequest finds the instance
	// by it after a lost response. Template names the trusted template.
	Request, Template string
	// Image is the image to run.
	Image string
	// CPU is the number of CPUs; MemoryMiB is at least 128.
	CPU, MemoryMiB int
	// Expires is when the instance may go away; it must be in the future.
	// OpenSandbox deletes the instance then; Fly does not use it, and the
	// controller must delete the machine.
	Expires time.Time
	// Require lists the capabilities the provider must have.
	Require Capabilities
}

// Instance is a provider's instance as last observed.
type Instance struct {
	ID, Request string
	// State is one of the State constants, or a provider state in
	// lowercase that none of them covers.
	State string
}

// Provider creates, finds and deletes instances.
type Provider interface {
	Capabilities(context.Context) (Capabilities, error)
	Create(context.Context, Spec) (Instance, error)
	Get(context.Context, string) (Instance, error)
	FindByRequest(context.Context, string) (Instance, error)
	Delete(context.Context, string) error
}

// Executor runs a shell command in an instance, given its ID, and returns
// its standard output.
type Executor interface {
	Exec(context.Context, string, string) (string, error)
}

// Files reads and writes files in an instance, given its ID and a path.
type Files interface {
	Read(context.Context, string, string) ([]byte, error)
	Write(context.Context, string, string, []byte) error
}

// Snapshots saves an instance, given its ID, and returns the snapshot's ID.
type Snapshots interface {
	Snapshot(context.Context, string) (string, error)
}

// Pauser pauses and resumes an instance, given its ID.
type Pauser interface {
	Pause(context.Context, string) error
	Resume(context.Context, string) error
}

// Validate checks the specification, returning ErrInvalid, and that c has
// every required capability, returning ErrUnsupported.
func (s Spec) Validate(c Capabilities) error {
	switch {
	case !validID.MatchString(s.Request), !validID.MatchString(s.Template), s.Image == "",
		s.CPU < 1, s.MemoryMiB < 128, !s.Expires.After(time.Now()):
		return ErrInvalid
	}
	r := s.Require
	switch {
	case r.Isolation != "" && r.Isolation != c.Isolation,
		r.Network != "" && r.Network != c.Network,
		r.Commands && !c.Commands,
		r.Files && !c.Files,
		r.Snapshots && !c.Snapshots,
		r.Pause && !c.Pause,
		r.AutoDelete && !c.AutoDelete:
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
