package opensandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/luminyra/isle"
	"github.com/luminyra/isle/opensandbox/internal/agent"
)

const keyHeader = "OPEN-SANDBOX-API-KEY"

// find leads to the agent inside the sandbox through the server. Neither
// checks the key: the server's proxy lets anyone through who knows a sandbox's
// ID, and the agent's own port has no authentication on Docker. The key is sent
// all the same, so that a proxy in front of the server can check it.
func (p *Provider) find(_ context.Context, id string) (agent.Address, error) {
	return agent.Address{URL: p.base + "/sandboxes/" + id + "/proxy/44772", Header: map[string]string{keyHeader: p.key}}, nil
}

// CheckEgress asks the sandbox's network sidecar for the policy it enforces.
// Only the mode dns+nft counts: the server's default, dns, filters names and
// lets connections to addresses through.
func (p *Provider) CheckEgress(ctx context.Context, id string, e isle.Egress) error {
	if !isle.ValidID(id) {
		return fmt.Errorf("%w: %w", isle.ErrUnenforced, isle.ErrInvalid)
	}
	got, err := p.api.GetNetworkPolicy(ctx, id)
	return agent.CheckPolicy(got, err, e)
}

// Extend moves the time at which the server deletes the sandbox.
func (p *Provider) Extend(ctx context.Context, id string, expires time.Time) error {
	if !isle.ValidID(id) || !expires.After(time.Now()) {
		return isle.ErrInvalid
	}
	_, err := p.api.RenewExpiration(ctx, id, expires)
	return agent.Classify(err)
}

// Version returns the server's version.
func (p *Provider) Version(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(p.base, "/v1")+"/version", nil)
	if err != nil {
		return "", isle.ErrInvalid
	}
	req.Header.Set(keyHeader, p.key)
	res, err := p.http.Do(req)
	if err != nil {
		return "", agent.Classify(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", isle.StatusError(res.StatusCode)
	}
	var v struct{ Version string }
	if err := json.NewDecoder(res.Body).Decode(&v); err != nil || v.Version == "" {
		return "", fmt.Errorf("%w: the server names no version", isle.ErrUnknown)
	}
	return v.Version, nil
}
