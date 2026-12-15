package isle

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
)

// Fly provisions long-running workers. The image starts its own Crew connector.
type Fly struct {
	base, key string
	http      *http.Client
}

func NewFly(origin, app, key string) (*Fly, error) {
	c, err := HTTPClient(origin, key)
	if err != nil || !validID.MatchString(app) {
		return nil, ErrInvalid
	}
	return &Fly{origin + "/v1/apps/" + app + "/machines", key, c}, nil
}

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
	if m.State == "started" {
		m.State = "running"
	}
	return Instance{m.ID, m.Config.Metadata[RequestLabel], m.State}, nil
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
		return ErrUnknown
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return StatusError(resp.StatusCode)
	}
	if out != nil && json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out) != nil {
		return ErrUnknown
	}
	return nil
}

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

func (p *Fly) Delete(ctx context.Context, id string) error {
	if !validID.MatchString(id) {
		return ErrInvalid
	}
	return p.call(ctx, "DELETE", "/"+id+"?force=true", nil, nil)
}

// BackendID includes the Fly application that owns the machines.
func (p *Fly) BackendID() string { return "fly:" + p.base }
