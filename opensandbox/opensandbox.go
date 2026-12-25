// Package opensandbox implements isle.Provider, isle.Executor and
// isle.Identifier on an OpenSandbox server with the official OpenSandbox Go SDK.
package opensandbox

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	owner     string
	isolation string
	// http bounds each call and what it reads; transfer bounds neither, for
	// the content of files, which callers bound.
	http, transfer *http.Client
}

// Option configures a [Provider].
type Option func(*Provider)

// WithIsolation names the boundary that the server's runtime gives, which the
// server does not tell: "container", the default, for runc, or a name of the
// operator's choice, such as "kata", for a server with a secure runtime.
func WithIsolation(kind string) Option { return func(p *Provider) { p.isolation = kind } }

// New returns a provider for the server at origin, given without /v1, and
// its API key. Keep the server on loopback: its proxy to the sandboxes checks
// no key, so whoever reaches it runs commands in every sandbox whose ID they
// know. For a server elsewhere, put a proxy in front that checks the
// OPEN-SANDBOX-API-KEY header, which every request carries, or client
// certificates, and use HTTPS. The owner names the application,
// such as "atoll": the provider labels the sandboxes it creates with it and
// finds only those, so that applications can share a server. An owner that
// isle.ValidID rejects returns isle.ErrInvalid.
func New(origin, key, owner string, opts ...Option) (*Provider, error) {
	h, err := isle.HTTPClient(origin, key)
	if err != nil {
		return nil, err
	}
	if !isle.ValidID(owner) {
		return nil, isle.ErrInvalid
	}
	transfer := &http.Client{CheckRedirect: h.CheckRedirect, Transport: h.Transport}
	h.Transport = bounded{cmp.Or(h.Transport, http.DefaultTransport)}
	p := &Provider{
		// No cache of endpoints: the port of a sandbox that is gone may be
		// another's by now.
		api: osb.NewLifecycleClientWithCache(origin+"/v1", key, nil, osb.WithHTTPClient(h)), base: origin + "/v1", key: key,
		owner: owner, isolation: "container", http: h, transfer: transfer,
	}
	for _, o := range opts {
		o(p)
	}
	return p, nil
}

var (
	_ isle.Provider      = (*Provider)(nil)
	_ isle.Executor      = (*Provider)(nil)
	_ isle.Identifier    = (*Provider)(nil)
	_ isle.Commander     = (*Provider)(nil)
	_ isle.Files         = (*Provider)(nil)
	_ isle.Extender      = (*Provider)(nil)
	_ isle.EgressChecker = (*Provider)(nil)
	_ isle.Versioner     = (*Provider)(nil)
	_ isle.Porter        = (*Provider)(nil)
)

// Capabilities reports what the adapter supports. Whether the server enforces
// a network policy shows only on an instance: see [Provider.CheckEgress].
func (p *Provider) Capabilities(context.Context) (isle.Capabilities, error) {
	return isle.Capabilities{Isolation: p.isolation, Commands: true, AutoDelete: true, Background: true, Files: true, Extend: true, Egress: true, Ports: true}, nil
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

func info(x *osb.SandboxInfo, err error) (isle.Instance, error) {
	if err != nil {
		return isle.Instance{}, classify(err)
	}
	if x == nil || !isle.ValidID(x.ID) {
		return isle.Instance{}, isle.ErrUnknown
	}
	return isle.Instance{ID: x.ID, Request: x.Metadata[isle.RequestLabel], State: state(x.Status.State)}, nil
}

// agentLog names the file that the agent logs to. Its default is the output
// of the container: Docker would keep every command line, and whatever else a
// sandbox sends its agent, without a limit.
const agentLog = "EXECD_LOG_FILE"

// Create starts a container for s that the server deletes when s expires.
func (p *Provider) Create(ctx context.Context, s isle.Spec) (isle.Instance, error) {
	caps, _ := p.Capabilities(ctx)
	if err := s.Validate(caps); err != nil {
		return isle.Instance{}, err
	}
	if reserved(s.Env) {
		return isle.Instance{}, isle.ErrInvalid
	}
	timeout := int(time.Until(s.Expires)/time.Second) + 1
	limits := osb.ResourceLimits{"cpu": strconv.Itoa(s.CPU), "memory": strconv.Itoa(s.MemoryMiB) + "Mi"}
	if s.DiskMiB > 0 {
		limits["disk"] = strconv.Itoa(s.DiskMiB) + "Mi"
	}
	env := maps.Clone(s.Env)
	if env == nil {
		env = map[string]string{}
	}
	env[agentLog] = "/dev/null"
	return info(p.api.CreateSandbox(ctx, osb.CreateSandboxRequest{
		// The container outlives any timeout, as Extend moves it: the server
		// deletes the sandbox.
		Image: &osb.ImageSpec{URI: s.Image}, Entrypoint: []string{"/bin/sh", "-c", "while :; do sleep 3600; done"},
		ResourceLimits: limits,
		Env:            env,
		NetworkPolicy:  policy(s.Egress),
		Timeout:        &timeout,
		Metadata:       map[string]string{isle.OwnerLabel: p.owner, isle.RequestLabel: s.Request, isle.TemplateLabel: s.Template},
	}))
}

// Get returns the sandbox with the given ID.
func (p *Provider) Get(ctx context.Context, id string) (isle.Instance, error) {
	if !isle.ValidID(id) {
		return isle.Instance{}, isle.ErrInvalid
	}
	return info(p.api.GetSandbox(ctx, id))
}

// FindByRequest returns the owner's one sandbox labelled with the request ID.
func (p *Provider) FindByRequest(ctx context.Context, key string) (isle.Instance, error) {
	if !isle.ValidID(key) {
		return isle.Instance{}, isle.ErrInvalid
	}
	labels := map[string]string{isle.OwnerLabel: p.owner, isle.RequestLabel: key}
	list, err := p.api.ListSandboxes(ctx, osb.ListOptions{Metadata: labels, PageSize: 2})
	if err != nil {
		return isle.Instance{}, classify(err)
	}
	if len(list.Items) == 0 {
		return isle.Instance{}, isle.ErrMissing
	}
	x := &list.Items[0]
	if len(list.Items) != 1 || x.Metadata[isle.OwnerLabel] != p.owner || x.Metadata[isle.RequestLabel] != key {
		return isle.Instance{}, isle.ErrUnknown
	}
	return info(x, nil)
}

// Delete removes the sandbox.
func (p *Provider) Delete(ctx context.Context, id string) error {
	if !isle.ValidID(id) {
		return isle.ErrInvalid
	}
	return classify(p.api.DeleteSandbox(ctx, id))
}

// Exec runs a shell command in the sandbox and returns its standard output,
// without the newline at its end.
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
	// Agents before release-1.3.0 leave out the newline that ends a line.
	stdout := strings.TrimSuffix(out.String(), "\n")
	switch {
	case errors.Is(err, errTooLong):
		return "", err
	case failed:
		return "", &isle.CommandError{Exit: exit, Stdout: stdout, Stderr: stderr.String()}
	case err != nil:
		return "", fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	case !done:
		return "", fmt.Errorf("%w: the output stream ended before the command did", isle.ErrUnknown)
	}
	return stdout, nil
}

// Output limits of Exec.
const (
	maxOutput = 1 << 20
	maxStderr = 64 << 10
)

var errTooLong = fmt.Errorf("%w: the output exceeds 1 MiB", isle.ErrCommand)

// BackendID identifies the control plane and the owner, within which requests
// are found, without disclosing the API key.
func (p *Provider) BackendID() string { return "opensandbox:" + p.base + "#" + p.owner }
