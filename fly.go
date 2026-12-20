package isle

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Fly provisions long-running workers. The image starts its own Crew connector.
type Fly struct {
	base, key string
	http      *http.Client
}

// NewFly returns a provider for the machines of app at the Machines API
// origin, given without /v1, with an API token.
func NewFly(origin, app, key string) (*Fly, error) {
	c, err := HTTPClient(origin, key)
	if err != nil || !validID.MatchString(app) {
		return nil, ErrInvalid
	}
	return &Fly{origin + "/v1/apps/" + app + "/machines", key, c}, nil
}

// Capabilities reports a microVM with none of the optional features.
func (*Fly) Capabilities(context.Context) (Capabilities, error) {
	return Capabilities{Isolation: "microvm"}, nil
}

type machine struct {
	ID, State string
	Config    struct{ Metadata map[string]string }
}

func (m machine) instance() (Instance, error) {
	if !validID.MatchString(m.ID) {
		return Instance{}, ErrUnknown
	}
	return Instance{m.ID, m.Config.Metadata[RequestLabel], flyState(m.State)}, nil
}

// flyState maps a machine state onto the State constants.
func flyState(s string) string {
	switch s = strings.ToLower(s); s {
	case "created", "starting", "replacing":
		return StatePending
	case "started":
		return StateRunning
	case "suspending", "suspended":
		return StatePaused
	case "stopping", "stopped":
		return StateStopped
	case "destroying", "destroyed":
		return StateTerminated
	case "failed":
		return StateFailed
	}
	return s
}

func (p *Fly) call(ctx context.Context, method, path string, body, out any) error {
	var b bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&b).Encode(body); err != nil {
			return ErrInvalid
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, &b)
	if err != nil {
		return ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+p.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnknown, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Read a little of the body, so that the connection can be reused.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return StatusError(resp.StatusCode)
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
			return fmt.Errorf("%w: decode response: %w", ErrUnknown, err)
		}
	}
	return nil
}

// Create starts a machine for s with restarts disabled.
func (p *Fly) Create(ctx context.Context, s Spec) (Instance, error) {
	caps, _ := p.Capabilities(ctx)
	if err := s.Validate(caps); err != nil {
		return Instance{}, err
	}
	var m machine
	err := p.call(ctx, "POST", "", map[string]any{"config": map[string]any{
		"image": s.Image, "metadata": map[string]string{RequestLabel: s.Request, "atoll-template": s.Template},
		"guest":   map[string]any{"cpus": s.CPU, "memory_mb": s.MemoryMiB, "cpu_kind": "shared"},
		"restart": map[string]string{"policy": "no"},
	}}, &m)
	if err != nil {
		return Instance{}, err
	}
	return m.instance()
}

// Get returns the machine with the given ID.
func (p *Fly) Get(ctx context.Context, id string) (Instance, error) {
	if !validID.MatchString(id) {
		return Instance{}, ErrInvalid
	}
	var m machine
	if err := p.call(ctx, "GET", "/"+id, nil, &m); err != nil {
		return Instance{}, err
	}
	return m.instance()
}

// FindByRequest returns the one machine tagged with the request ID.
func (p *Fly) FindByRequest(ctx context.Context, key string) (Instance, error) {
	if !validID.MatchString(key) {
		return Instance{}, ErrInvalid
	}
	var list []machine
	if err := p.call(ctx, "GET", "?metadata."+RequestLabel+"="+url.QueryEscape(key), nil, &list); err != nil {
		return Instance{}, err
	}
	if len(list) == 0 {
		return Instance{}, ErrMissing
	}
	if len(list) != 1 || list[0].Config.Metadata[RequestLabel] != key {
		return Instance{}, ErrUnknown
	}
	return list[0].instance()
}

// Delete removes the machine, stopping it first if needed.
func (p *Fly) Delete(ctx context.Context, id string) error {
	if !validID.MatchString(id) {
		return ErrInvalid
	}
	return p.call(ctx, "DELETE", "/"+id+"?force=true", nil, nil)
}

// BackendID includes the Fly application that owns the machines.
func (p *Fly) BackendID() string { return "fly:" + p.base }
