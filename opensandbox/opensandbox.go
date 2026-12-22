// Package opensandbox implements isle.Provider, isle.Executor and
// isle.Identifier on an OpenSandbox server with the official OpenSandbox Go SDK.
package opensandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
	"github.com/luminyra/isle"
)

// Provider manages containers on one OpenSandbox server.
type Provider struct {
	api       *osb.LifecycleClient
	base, key string
	http      *http.Client
}

// New returns a provider for the server at origin, given without /v1, and
// its API key. Use HTTPS outside loopback.
func New(origin, key string) (*Provider, error) {
	h, err := isle.HTTPClient(origin, key)
	if err != nil {
		return nil, err
	}
	return &Provider{osb.NewLifecycleClient(origin+"/v1", key, osb.WithHTTPClient(h)), origin + "/v1", key, h}, nil
}

var (
	_ isle.Provider   = (*Provider)(nil)
	_ isle.Executor   = (*Provider)(nil)
	_ isle.Identifier = (*Provider)(nil)
)

// Capabilities reports a container with foreground commands that the server
// deletes after its timeout.
func (*Provider) Capabilities(context.Context) (isle.Capabilities, error) {
	return isle.Capabilities{Isolation: "container", Commands: true, AutoDelete: true}, nil
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if api, ok := errors.AsType[*osb.APIError](err); ok {
		return isle.StatusError(api.StatusCode)
	}
	return fmt.Errorf("%w: %w", isle.ErrUnknown, err)
}

// state maps a sandbox state onto the isle State constants.
func state(s osb.SandboxState) string {
	switch v := strings.ToLower(string(s)); v {
	case "pending", "creating", "starting", "resuming":
		return isle.StatePending
	case "pausing", "paused":
		return isle.StatePaused
	case "stopping", "stopped":
		return isle.StateStopped
	case "deleting", "deleted", "terminating", "terminated":
		return isle.StateTerminated
	default:
		return v
	}
}

const tag = isle.RequestLabel

func info(x *osb.SandboxInfo, err error) (isle.Instance, error) {
	if err != nil {
		return isle.Instance{}, classify(err)
	}
	if x == nil || !isle.ValidID(x.ID) {
		return isle.Instance{}, isle.ErrUnknown
	}
	return isle.Instance{ID: x.ID, Request: x.Metadata[tag], State: state(x.Status.State)}, nil
}

// Create starts a container for s that the server deletes when s expires.
func (p *Provider) Create(ctx context.Context, s isle.Spec) (isle.Instance, error) {
	caps, _ := p.Capabilities(ctx)
	if err := s.Validate(caps); err != nil {
		return isle.Instance{}, err
	}
	timeout := int(time.Until(s.Expires)/time.Second) + 1
	return info(p.api.CreateSandbox(ctx, osb.CreateSandboxRequest{
		Image: &osb.ImageSpec{URI: s.Image}, Entrypoint: []string{"/bin/sh", "-c", "sleep " + strconv.Itoa(timeout)},
		ResourceLimits: osb.ResourceLimits{"cpu": strconv.Itoa(s.CPU), "memory": strconv.Itoa(s.MemoryMiB) + "Mi"},
		Timeout:        &timeout, Metadata: map[string]string{tag: s.Request, "atoll-template": s.Template},
	}))
}

// Get returns the sandbox with the given ID.
func (p *Provider) Get(ctx context.Context, id string) (isle.Instance, error) {
	if !isle.ValidID(id) {
		return isle.Instance{}, isle.ErrInvalid
	}
	return info(p.api.GetSandbox(ctx, id))
}

// FindByRequest returns the one sandbox tagged with the request ID.
func (p *Provider) FindByRequest(ctx context.Context, key string) (isle.Instance, error) {
	if !isle.ValidID(key) {
		return isle.Instance{}, isle.ErrInvalid
	}
	list, err := p.api.ListSandboxes(ctx, osb.ListOptions{Metadata: map[string]string{tag: key}, PageSize: 2})
	if err != nil {
		return isle.Instance{}, classify(err)
	}
	if len(list.Items) == 0 {
		return isle.Instance{}, isle.ErrMissing
	}
	if len(list.Items) != 1 || list.Items[0].Metadata[tag] != key {
		return isle.Instance{}, isle.ErrUnknown
	}
	return info(&list.Items[0], nil)
}

// Delete removes the sandbox.
func (p *Provider) Delete(ctx context.Context, id string) error {
	if !isle.ValidID(id) {
		return isle.ErrInvalid
	}
	return classify(p.api.DeleteSandbox(ctx, id))
}

// Exec runs a shell command in the sandbox and returns its standard output.
// A command that exits with a nonzero code returns an *isle.CommandError.
func (p *Provider) Exec(ctx context.Context, id, command string) (string, error) {
	if !isle.ValidID(id) || command == "" {
		return "", isle.ErrInvalid
	}
	api := osb.NewExecdClient(p.base+"/sandboxes/"+id+"/proxy/44772", "", osb.WithHTTPClient(p.http), osb.WithHeaders(map[string]string{"OPEN-SANDBOX-API-KEY": p.key}))
	var out, stderr strings.Builder
	var done, failed, separator bool
	exit := -1
	err := api.RunCommand(ctx, osb.RunCommandRequest{Command: command, Timeout: 15000}, func(ev osb.StreamEvent) error {
		var msg struct {
			Type, Text string
			Exit       *int `json:"exit_code"`
			EValue     string
			Error      *struct {
				EValue string
				Exit   *int `json:"exit_code"`
			}
		}
		if err := json.Unmarshal([]byte(ev.Data), &msg); err != nil {
			return fmt.Errorf("%w: decode event: %w", isle.ErrUnknown, err)
		}
		switch msg.Type {
		case "stdout":
			// Mirror SDK Execution.Text while enforcing the cap during streaming.
			if separator {
				out.WriteByte('\n')
			}
			if out.Len()+len(msg.Text) > maxOutput {
				return errTooLong
			}
			out.WriteString(msg.Text)
			separator = !strings.HasSuffix(msg.Text, "\n") && !strings.HasSuffix(msg.Text, "\r")
		case "stderr":
			if n := maxStderr - stderr.Len(); n > 0 {
				stderr.WriteString(msg.Text[:min(n, len(msg.Text))])
			}
		case "error":
			failed = true
			value, code := msg.EValue, (*int)(nil)
			if msg.Error != nil {
				value, code = msg.Error.EValue, msg.Error.Exit
			}
			if code != nil {
				exit = *code
			} else if n, err := strconv.Atoi(value); err == nil {
				exit = n
			}
		case "execution_complete":
			done = true
			if msg.Exit != nil && exit < 0 {
				exit = *msg.Exit
			}
			failed = failed || exit != 0 && msg.Exit != nil
		}
		return nil
	})
	switch {
	case errors.Is(err, errTooLong):
		return "", err
	case failed:
		return "", &isle.CommandError{Exit: exit, Stdout: out.String(), Stderr: stderr.String()}
	case err != nil:
		return "", fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	case !done:
		return "", fmt.Errorf("%w: the output stream ended before the command did", isle.ErrUnknown)
	}
	return out.String(), nil
}

// Output limits of Exec.
const (
	maxOutput = 1 << 20
	maxStderr = 64 << 10
)

var errTooLong = fmt.Errorf("%w: the output exceeds 1 MiB", isle.ErrCommand)

// BackendID identifies the control plane without disclosing its API key.
func (p *Provider) BackendID() string { return "opensandbox:" + p.base }
