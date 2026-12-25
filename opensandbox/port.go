package opensandbox

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/luminyra/isle"
	"github.com/luminyra/isle/opensandbox/internal/agent"
)

const agentPort = agent.Port

// Port returns where Docker publishes the sandbox's agent, which passes
// requests on to the ports of the sandbox. The server's own proxy will not do:
// it drops cookies and the Authorization header.
//
// The server must run on this machine and publish the sandboxes on loopback.
// Anything else is ErrUnsupported: the agent asks for no password, so it must
// not be reached over a network.
func (p *Provider) Port(ctx context.Context, id string, port int) (isle.Route, error) {
	if !isle.ValidID(id) || port < 1 || port > 65535 || agent.Own(port) {
		return isle.Route{}, isle.ErrInvalid
	}
	// Asked for port 8080 the server names another way, which does not reach a
	// program that listens on the sandbox's loopback alone. The agent does.
	e, err := p.api.GetEndpoint(ctx, id, agentPort, nil)
	if err != nil {
		return isle.Route{}, agent.Classify(err)
	}
	host, ok := strings.CutSuffix(e.Endpoint, "/proxy/"+strconv.Itoa(agentPort))
	if !ok {
		return isle.Route{}, fmt.Errorf("%w: the server names no way to the ports of a sandbox", isle.ErrUnsupported)
	}
	if a, err := netip.ParseAddrPort(strings.Replace(host, "localhost:", "127.0.0.1:", 1)); err != nil || !a.Addr().IsLoopback() {
		return isle.Route{}, fmt.Errorf("%w: the server does not publish its sandboxes on this machine's loopback", isle.ErrUnsupported)
	}
	return isle.Route{URL: &url.URL{Scheme: "http", Host: host, Path: "/proxy/" + strconv.Itoa(port)}}, nil
}
