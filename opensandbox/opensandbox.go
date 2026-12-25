// Package opensandbox implements isle.Provider, isle.Executor and
// isle.Identifier on an OpenSandbox server with the official OpenSandbox Go SDK.
package opensandbox

import (
	"context"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
	"github.com/luminyra/isle"
	"github.com/luminyra/isle/opensandbox/internal/agent"
)

// Provider manages containers on one OpenSandbox server.
type Provider struct {
	api       *osb.LifecycleClient
	base, key string
	owner     string
	isolation string
	http      *http.Client
	// Agents runs the commands and moves the files.
	agent.Agents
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
	h.Transport = agent.Bounded{Next: h.Transport}
	p := &Provider{
		// No cache of endpoints: the port of a sandbox that is gone may be
		// another's by now.
		api: osb.NewLifecycleClientWithCache(origin+"/v1", key, nil, osb.WithHTTPClient(h)), base: origin + "/v1", key: key,
		owner: owner, isolation: "container", http: h,
	}
	p.Agents = agent.Agents{Find: p.find, HTTP: h, Transfer: transfer}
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
		return isle.Instance{}, agent.Classify(err)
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
	if agent.Reserved(s.Env) {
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
		NetworkPolicy:  agent.Policy(s.Egress),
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
		return isle.Instance{}, agent.Classify(err)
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
	return agent.Classify(p.api.DeleteSandbox(ctx, id))
}

// BackendID identifies the control plane and the owner, within which requests
// are found, without disclosing the API key.
func (p *Provider) BackendID() string { return "opensandbox:" + p.base + "#" + p.owner }
