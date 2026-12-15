package isle

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
)

type OpenSandbox struct {
	api       *osb.LifecycleClient
	base, key string
	http      *http.Client
}

func NewOpenSandbox(origin, key string) (*OpenSandbox, error) {
	h, err := client(origin, key)
	if err != nil {
		return nil, err
	}
	return &OpenSandbox{osb.NewLifecycleClient(origin+"/v1", key, osb.WithHTTPClient(h)), origin + "/v1", key, h}, nil
}

func (*OpenSandbox) Capabilities(context.Context) (Capabilities, error) {
	return Capabilities{Isolation: "container", Commands: true, AutoDelete: true}, nil
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	if api, ok := errors.AsType[*osb.APIError](err); ok {
		return status(api.StatusCode)
	}
	return ErrUnknown
}

const tag = "atoll-request"

func info(x *osb.SandboxInfo, err error) (Instance, error) {
	if err != nil {
		return Instance{}, classify(err)
	}
	if x == nil || !validID.MatchString(x.ID) {
		return Instance{}, ErrUnknown
	}
	return Instance{x.ID, x.Metadata[tag], strings.ToLower(string(x.Status.State))}, nil
}

func (p *OpenSandbox) Create(ctx context.Context, s Spec) (Instance, error) {
	caps, _ := p.Capabilities(ctx)
	if err := s.Validate(caps); err != nil {
		return Instance{}, err
	}
	timeout := int(time.Until(s.Expires)/time.Second) + 1
	return info(p.api.CreateSandbox(ctx, osb.CreateSandboxRequest{
		Image: &osb.ImageSpec{URI: s.Image}, Entrypoint: []string{"/bin/sh", "-c", "sleep " + strconv.Itoa(timeout)},
		ResourceLimits: osb.ResourceLimits{"cpu": strconv.Itoa(s.CPU), "memory": strconv.Itoa(s.MemoryMiB) + "Mi"},
		Timeout:        &timeout, Metadata: map[string]string{tag: s.Request, "atoll-template": s.Template},
	}))
}

func (p *OpenSandbox) Get(ctx context.Context, id string) (Instance, error) {
	if !validID.MatchString(id) {
		return Instance{}, ErrInvalid
	}
	return info(p.api.GetSandbox(ctx, id))
}

func (p *OpenSandbox) FindByRequest(ctx context.Context, key string) (Instance, error) {
	if !validID.MatchString(key) {
		return Instance{}, ErrInvalid
	}
	list, err := p.api.ListSandboxes(ctx, osb.ListOptions{Metadata: map[string]string{tag: key}, PageSize: 2})
	if err != nil {
		return Instance{}, classify(err)
	}
	if len(list.Items) == 0 {
		return Instance{}, ErrMissing
	}
	if len(list.Items) != 1 || list.Items[0].Metadata[tag] != key {
		return Instance{}, ErrUnknown
	}
	return info(&list.Items[0], nil)
}

func (p *OpenSandbox) Delete(ctx context.Context, id string) error {
	if !validID.MatchString(id) {
		return ErrInvalid
	}
	return classify(p.api.DeleteSandbox(ctx, id))
}

func (p *OpenSandbox) Exec(ctx context.Context, id, command string) (string, error) {
	if !validID.MatchString(id) || command == "" {
		return "", ErrInvalid
	}
	api := osb.NewExecdClient(p.base+"/sandboxes/"+id+"/proxy/44772", "", osb.WithHTTPClient(p.http), osb.WithHeaders(map[string]string{"OPEN-SANDBOX-API-KEY": p.key}))
	var out strings.Builder
	var done, failed, separator bool
	err := api.RunCommand(ctx, osb.RunCommandRequest{Command: command, Timeout: 15000}, func(ev osb.StreamEvent) error {
		var msg struct {
			Type, Text string
			Exit       int `json:"exit_code"`
		}
		if json.Unmarshal([]byte(ev.Data), &msg) != nil {
			return ErrUnknown
		}
		switch msg.Type {
		case "stdout":
			// Mirror SDK Execution.Text while enforcing the cap during streaming.
			if separator {
				out.WriteByte('\n')
			}
			if out.Len()+len(msg.Text) > 1<<20 {
				failed = true
				return ErrCommand
			}
			out.WriteString(msg.Text)
			separator = !strings.HasSuffix(msg.Text, "\n") && !strings.HasSuffix(msg.Text, "\r")
		case "error":
			failed = true
		case "execution_complete":
			done = true
			failed = failed || msg.Exit != 0
		}
		return nil
	})
	if failed {
		return "", ErrCommand
	}
	if err != nil || !done {
		return "", ErrUnknown
	}
	return out.String(), nil
}

// BackendID identifies the control plane without disclosing its API key.
func (p *OpenSandbox) BackendID() string { return "opensandbox:" + p.base }
