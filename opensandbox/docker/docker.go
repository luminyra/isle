// Package docker implements isle.Provider on a Docker Engine of this machine,
// with the agent and the network sidecar of OpenSandbox but without its server.
//
// A sandbox is two containers. The sidecar owns the network, enforces the
// policy and publishes the agent's port on loopback; the sandbox shares that
// network and has no way to change it. The agent and the sidecar each ask for a
// token of their own, which the sandbox does not know.
//
// Nothing is stored but in Docker: the containers' names follow from the owner
// and the request, so that no request gets two sandboxes, and the expiry is a
// file of the sidecar.
package docker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
	"github.com/luminyra/isle"
	"github.com/luminyra/isle/opensandbox/internal/agent"
)

// The images of OpenSandbox release-1.3.0.
const (
	DefaultAgentImage   = "opensandbox/execd@sha256:98b148fd299dd1b806692a9fcedc489e6ce1eaf69bf6e55d41b79cf4f6a52167"
	DefaultSidecarImage = "opensandbox/egress@sha256:754647d1dd87a177b53e724bfab15ca1d631251489b44283f3296e5423bcb67d"
)

// Config says how sandboxes are made. New fills what is empty, but for Owner.
type Config struct {
	// Socket is that of the Docker Engine: /var/run/docker.sock. Whoever may
	// use it is root on the machine.
	Socket string
	// Owner names the application, such as "atoll". The provider finds, and
	// deletes, only the sandboxes of its owner.
	Owner string
	// AgentImage and SidecarImage are OpenSandbox's execd and egress. Name
	// them by their digests: the sidecar enforces the network policy.
	AgentImage, SidecarImage string
	// Pids is how many processes a sandbox may have: 1024.
	Pids int
}

// Provider manages sandboxes on one Docker Engine.
type Provider struct {
	c     Config
	d     engine
	net   *http.Client
	spare spares
	// Agents runs the commands and moves the files.
	agent.Agents
}

var (
	_ isle.Provider      = (*Provider)(nil)
	_ isle.Executor      = (*Provider)(nil)
	_ isle.StatsProvider = (*Provider)(nil)
	_ isle.Identifier    = (*Provider)(nil)
	_ isle.Commander     = (*Provider)(nil)
	_ isle.Files         = (*Provider)(nil)
	_ isle.Extender      = (*Provider)(nil)
	_ isle.EgressChecker = (*Provider)(nil)
	_ isle.Versioner     = (*Provider)(nil)
	_ isle.Porter        = (*Provider)(nil)
	_ isle.Reaper        = (*Provider)(nil)
	_ isle.Warmer        = (*Provider)(nil)
)

// New returns a provider. It does not ask Docker for anything yet.
func New(c Config) (*Provider, error) {
	for _, f := range []struct {
		v *string
		d string
	}{{&c.Socket, "/var/run/docker.sock"}, {&c.AgentImage, DefaultAgentImage}, {&c.SidecarImage, DefaultSidecarImage}} {
		if *f.v == "" {
			*f.v = f.d
		}
	}
	if c.Pids == 0 {
		c.Pids = 1024
	}
	if !isle.ValidID(c.Owner) || c.Pids < 0 || !strings.HasPrefix(c.Socket, "/") {
		return nil, isle.ErrInvalid
	}
	// Straight to loopback, whatever proxy the environment names.
	direct := &http.Transport{MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second}
	stay := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p := &Provider{c: c, d: newEngine(c.Socket)}
	p.net = &http.Client{Timeout: 30 * time.Second, CheckRedirect: stay, Transport: agent.Bounded{Next: direct}}
	p.Agents = agent.Agents{Find: p.find, HTTP: p.net, Transfer: &http.Client{CheckRedirect: stay, Transport: direct}}
	return p, nil
}

// Capabilities reports what the provider supports. It deletes sandboxes that
// expired only while somebody calls [Provider.Reap].
func (p *Provider) Capabilities(context.Context) (isle.Capabilities, error) {
	return isle.Capabilities{Isolation: "container", Commands: true, AutoDelete: true, Background: true, Files: true, Extend: true, Egress: true, Ports: true, Credentials: true}, nil
}

// BackendID names the socket and the owner.
func (p *Provider) BackendID() string { return "docker:" + p.c.Socket + "#" + p.c.Owner }

// Version names all that decides whether sandboxes are contained: the version
// of Docker, both images and the settings of the containers.
func (p *Provider) Version(ctx context.Context) (string, error) {
	var v struct{ Version string }
	if err := p.d.call(ctx, http.MethodGet, "/version", nil, nil, &v); err != nil {
		return "", err
	}
	if v.Version == "" {
		return "", fmt.Errorf("%w: Docker names no version", isle.ErrUnknown)
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{p.c.AgentImage, p.c.SidecarImage, strconv.Itoa(p.c.Pids), settings}, "\n")))
	return "docker " + v.Version + ", isle " + hex.EncodeToString(sum[:8]), nil
}

// settings changes with what Create asks of Docker, so that whoever tests the
// containment tests it again.
const settings = "3"

// The labels of a sidecar besides isle's own. Only those who may use Docker
// read them.
const (
	roleLabel  = "isle-role"
	agentLabel = "isle-agent-token"
	netLabel   = "isle-net-token"
)

// expiresFile holds the expiry in a sidecar, in Unix seconds. Labels cannot
// change, and the sandbox does not see the sidecar's files.
const expiresFile = "/etc/isle-expires"

// A creation has this long once the images are there. One that is older and not
// done was interrupted, with the program that made it: it counts as failed. If
// it goes on all the same, it finds its containers gone, and cleans up.
const creation, abandoned = 40 * time.Second, 45 * time.Second

func (p *Provider) id(request string) string {
	sum := sha256.Sum256([]byte(p.c.Owner + "\n" + request))
	return hex.EncodeToString(sum[:16])
}

func box(id string) string     { return "isle-" + id }
func sidecar(id string) string { return "isle-net-" + id }

// caps are taken from a sandbox. Without NET_ADMIN and NET_RAW it cannot
// change the rules of the network it shares with its sidecar, nor pass them.
var caps = []string{"AUDIT_WRITE", "MKNOD", "NET_ADMIN", "NET_RAW", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_TIME", "SYS_TTY_CONFIG"}

type m = map[string]any

// logs bounds what Docker keeps of a container's output.
var logs = m{"Type": "json-file", "Config": m{"max-size": "1m", "max-file": "1"}}

// mount is where the agent's image is, read-only.
const mount = "/opt/opensandbox"

func secret() string { return rand.Text() + rand.Text() }

// Create starts a sandbox for s. A second one for the same request is
// isle.ErrUnknown: FindByRequest has the first.
func (p *Provider) Create(ctx context.Context, s isle.Spec) (isle.Instance, error) {
	able, _ := p.Capabilities(ctx)
	if err := s.Validate(able); err != nil {
		return isle.Instance{}, err
	}
	if agent.Reserved(s.Env) {
		return isle.Instance{}, isle.ErrInvalid
	}
	// First, as it may take long and leaves nothing to clean up.
	for _, image := range []string{p.c.SidecarImage, p.c.AgentImage, s.Image} {
		if err := p.d.pull(ctx, image); err != nil {
			return isle.Instance{}, err
		}
	}
	id := p.id(s.Request)
	if taken, err := p.take(ctx, id, s); taken || err != nil {
		return isle.Instance{ID: id, Request: s.Request, State: isle.StateRunning}, err
	}
	making, done := context.WithTimeout(ctx, creation)
	defer done()
	err := p.create(making, id, s)
	if err == nil {
		return isle.Instance{ID: id, Request: s.Request, State: isle.StateRunning}, nil
	}
	if conflict(err) {
		return isle.Instance{}, fmt.Errorf("%w: the request has a sandbox: %w", isle.ErrUnknown, errors.New(err.Error()))
	}
	clean, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer stop()
	if e := p.Delete(clean, id); e != nil && !errors.Is(e, isle.ErrMissing) {
		err = fmt.Errorf("%w: %w", isle.ErrUnknown, errors.Join(err, e))
	}
	return isle.Instance{}, err
}

func (p *Provider) create(ctx context.Context, id string, s isle.Spec) error {
	e := s.Egress
	if e == nil {
		e = &isle.Egress{Public: true}
	}
	rules, err := json.Marshal(agent.Policy(e))
	if err != nil {
		return isle.ErrInvalid
	}
	// A spare has no request yet: it is told by a file.
	labels := map[string]string{isle.OwnerLabel: p.c.Owner, isle.TemplateLabel: s.Template, roleLabel: "sandbox"}
	netLabels := map[string]string{isle.OwnerLabel: p.c.Owner, isle.TemplateLabel: s.Template, roleLabel: "sidecar"}
	envs := "/dev/null"
	if s.Request == "" {
		envs = envFile
	} else {
		labels[isle.RequestLabel], netLabels[isle.RequestLabel] = s.Request, s.Request
	}
	// One process of containerd's for both containers instead of two, which
	// saves about 4 MiB.
	shim := m{"io.containerd.runc.v2.group": "isle-" + id}
	agentToken, netToken := secret(), secret()
	netLabels[agentLabel], netLabels[netLabel] = agentToken, netToken
	loopback := []m{{"HostIp": "127.0.0.1", "HostPort": ""}}
	ports := func(v any) m {
		return m{strconv.Itoa(agent.Port) + "/tcp": v, strconv.Itoa(agent.SidecarPort) + "/tcp": v}
	}
	net := m{
		"NetworkMode": "bridge", "PortBindings": ports(loopback), "CapAdd": []string{"NET_ADMIN"}, "LogConfig": logs, "Annotations": shim,
		"Memory": 512 << 20, "PidsLimit": 512,
		// The sidecar's rules for IPv6 are not complete.
		"Sysctls": m{"net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1", "net.ipv6.conf.lo.disable_ipv6": "1"},
	}
	netEnv := []string{"OPENSANDBOX_EGRESS_MODE=dns+nft", "OPENSANDBOX_EGRESS_TOKEN=" + netToken, "OPENSANDBOX_EGRESS_RULES=" + string(rules)}
	if len(s.Credentials) > 0 {
		// The second setting has the sidecar decrypt requests to the hosts of
		// credentials alone, and refuse those that name another host than their
		// connection. Without it, a sandbox gets a credential sent to any host
		// that it reaches.
		netEnv = append(netEnv, "OPENSANDBOX_EGRESS_MITMPROXY_TRANSPARENT=true", "OPENSANDBOX_EGRESS_EXPERIMENTAL_REVISION_RUNTIME=true")
	}
	begin := func() error {
		if err := p.make(ctx, sidecar(id), m{
			"Image": p.c.SidecarImage,
			// Not the image's supervisor, which starts a sidecar that died again: it
			// would allow the name servers in /etc/resolv.conf, a file that Docker
			// has it share with the sandbox. Without it the network ends with the
			// sidecar, and Get says that the sandbox failed.
			"Entrypoint":   []string{"/opt/opensandbox-egress/egress"},
			"Env":          netEnv,
			"Labels":       netLabels,
			"ExposedPorts": ports(m{}), "HostConfig": net,
		}); err != nil {
			return err
		}
		if err := p.expire(ctx, id, s.Expires); err != nil {
			return err
		}
		return p.start(ctx, sidecar(id))
	}
	err = begin()
	if err != nil && strings.Contains(err.Error(), "disable_ipv6") {
		// A kernel without IPv6 has nothing to turn off.
		delete(net, "Sysctls")
		if err = p.d.remove(ctx, sidecar(id)); err == nil {
			err = begin()
		}
	}
	if err != nil {
		return err
	}
	if err := p.enforced(ctx, id); err != nil {
		return err
	}

	// Before there is a sandbox: later, a program in it could take the place of
	// a sidecar that died, and be told the values.
	var authority []byte
	if len(s.Credentials) > 0 {
		if err := p.inject(ctx, id, s.Credentials); err != nil {
			return err
		}
		if authority, err = p.d.read(ctx, sidecar(id), "/opt/opensandbox/mitmproxy-ca-cert.pem"); err != nil {
			return fmt.Errorf("%w: the sidecar's certificate: %w", isle.ErrUnknown, errors.New(err.Error()))
		}
	}

	sum := sha256.Sum256([]byte(agentToken))
	env := []string{
		"EXECD_ACCESS_TOKEN=sha256:" + hex.EncodeToString(sum[:]),
		// The agent would log every command line, without a limit.
		"EXECD_LOG_FILE=/dev/null", "EXECD_ENVS=" + envs,
	}
	if authority != nil {
		// The agent's start script adds the certificate to those of the system,
		// and names it to Python, Node and OpenSSL. Git and curl may be installed
		// later, with a list of authorities of their own.
		env = append(env, "OPENSANDBOX_EGRESS_MITMPROXY_TRANSPARENT=true", "OPENSANDBOX_MITM_CA="+authorityFile, "OPENSANDBOX_MERGED_CA_PATH="+authoritiesFile,
			"GIT_SSL_CAINFO="+authoritiesFile, "CURL_CA_BUNDLE="+authoritiesFile,
			"MITM_CA_STABILIZE_WINDOW=0", "MITM_CA_WATCH_INTERVAL=0")
	}
	for k, v := range s.Env {
		env = append(env, k+"="+v)
	}
	host := m{
		"NetworkMode": "container:" + sidecar(id), "CapDrop": caps, "SecurityOpt": []string{"no-new-privileges"}, "LogConfig": logs, "Annotations": shim,
		"Memory": int64(s.MemoryMiB) << 20, "NanoCpus": int64(s.CPU) * 1e9, "PidsLimit": p.c.Pids,
		"Mounts": []m{{"Type": "image", "Source": p.c.AgentImage, "Target": mount}},
	}
	if s.DiskMiB > 0 {
		host["StorageOpt"] = m{"size": strconv.FormatInt(int64(s.DiskMiB)<<20, 10)}
	}
	if err := p.make(ctx, box(id), m{
		"Image": s.Image, "Entrypoint": []string{mount + "/bootstrap.sh"}, "Cmd": []string{"/bin/sh", "-c", "while :; do sleep 3600; done"},
		"Env": env, "Labels": labels, "HostConfig": host,
	}); err != nil {
		return err
	}
	if authority != nil {
		if err := p.d.write(ctx, box(id), map[string][]byte{authorityFile: authority, "/usr/local/share/ca-certificates/isle.crt": authority}); err != nil {
			return err
		}
	}
	return p.start(ctx, box(id))
}

// authorityFile holds, in a sandbox with credentials, the certificate that
// its sidecar signs with, and authoritiesFile that and all others.
const authorityFile, authoritiesFile = "/etc/isle-ca.pem", "/etc/isle-ca-all.pem"

// inject tells the sidecar the credentials, which it keeps in memory alone.
func (p *Provider) inject(ctx context.Context, id string, list []isle.Credential) error {
	c, err := p.own(ctx, sidecar(id))
	if err != nil {
		return err
	}
	at, err := c.port(agent.SidecarPort)
	if err != nil {
		return err
	}
	var req osb.CredentialVaultCreateRequest
	for _, c := range list {
		req.Credentials = append(req.Credentials, osb.Credential{Name: c.Name, Source: osb.CredentialSource{Type: osb.CredentialSourceInline, Value: c.Value}})
		req.Bindings = append(req.Bindings, osb.CredentialBinding{
			Name:  c.Name,
			Match: osb.CredentialMatch{Schemes: []osb.CredentialScheme{osb.CredentialSchemeHTTPS}, Hosts: []string{c.Host}, Methods: c.Methods, Paths: c.Paths},
			Auth:  osb.CredentialAuth{Type: osb.CredentialAuthCustomHeaders, Headers: []osb.CustomHeaderEntry{{Name: c.Header, Credential: c.Name}}},
		})
	}
	_, err = osb.NewEgressClient("http://"+at, c.Config.Labels[netLabel], osb.WithHTTPClient(p.net)).CreateCredentialVault(ctx, req)
	return agent.Classify(err)
}

// make creates a container. It hears Docker out even if ctx ends: a creation
// that was given up may still happen, after the cleaning up.
func (p *Provider) make(ctx context.Context, name string, spec m) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	}
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer stop()
	return p.d.call(ctx, http.MethodPost, "/containers/create", url.Values{"name": {name}}, spec, nil)
}

func (p *Provider) start(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	}
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer stop()
	return p.d.call(ctx, http.MethodPost, "/containers/"+name+"/start", nil, nil, nil)
}

func expiry(at time.Time) []byte { return []byte(strconv.FormatInt(at.Unix()+1, 10)) }

// expire writes when the sandbox may be deleted.
func (p *Provider) expire(ctx context.Context, id string, at time.Time) error {
	return p.d.write(ctx, sidecar(id), map[string][]byte{expiresFile: expiry(at)})
}

// enforced waits until the sidecar enforces its policy. Nothing of the sandbox
// runs before.
func (p *Provider) enforced(ctx context.Context, id string) error {
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	for {
		c, err := p.d.inspect(ctx, sidecar(id))
		if err != nil {
			return err
		}
		if c.State.Status != "running" {
			return fmt.Errorf("%w: the network sidecar is %s", isle.ErrUnknown, c.State.Status)
		}
		at, err := c.port(agent.SidecarPort)
		if err == nil {
			r, e := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+at+"/healthz", nil)
			if e != nil {
				return e
			}
			r.Header.Set("OPENSANDBOX-EGRESS-AUTH", c.Config.Labels[netLabel])
			var res *http.Response
			if res, err = p.net.Do(r); err == nil {
				res.Body.Close()
				if res.StatusCode/100 == 2 {
					return nil
				}
				err = errors.New(res.Status)
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: the network sidecar is not ready: %w", isle.ErrUnknown, err)
		case <-time.After(30 * time.Millisecond):
		}
	}
}

// own returns a container of the owner's.
func (p *Provider) own(ctx context.Context, name string) (container, error) {
	c, err := p.d.inspect(ctx, name)
	if err == nil && c.Config.Labels[isle.OwnerLabel] != p.c.Owner {
		return container{}, isle.ErrMissing
	}
	return c, err
}

// Get returns the sandbox with the given ID, also when only a part of it is
// left. Delete removes the rest.
func (p *Provider) Get(ctx context.Context, id string) (isle.Instance, error) {
	if !isle.ValidID(id) {
		return isle.Instance{}, isle.ErrInvalid
	}
	b, err := p.own(ctx, box(id))
	n, netErr := p.own(ctx, sidecar(id))
	for _, e := range []error{err, netErr} {
		if e != nil && !errors.Is(e, isle.ErrMissing) {
			return isle.Instance{}, e
		}
	}
	x := isle.Instance{ID: id, State: isle.StateFailed}
	switch {
	case err != nil && netErr != nil:
		return isle.Instance{}, isle.ErrMissing
	case netErr != nil:
		x.Request = b.Config.Labels[isle.RequestLabel]
		return x, nil
	}
	begun := n.Created
	if x.Request = n.Config.Labels[isle.RequestLabel]; x.Request == "" {
		// It was a spare.
		r, e := p.d.read(ctx, sidecar(id), requestFile)
		if e != nil && !errors.Is(e, isle.ErrMissing) {
			return isle.Instance{}, e
		}
		request, at, _ := strings.Cut(string(r), " ")
		x.Request = request
		// Its container is renamed after the sidecar.
		if t, bad := strconv.ParseInt(at, 10, 64); bad == nil && err != nil {
			begun = time.Unix(t, 0)
		}
	}
	switch {
	case err != nil || b.State.Status == "created":
		// A creation goes on, or it ended in the middle.
		if time.Since(begun) < abandoned {
			x.State = isle.StatePending
		}
	case n.State.Status != "running":
	case b.State.Status == "running":
		x.State = isle.StateRunning
	case b.State.Status == "paused":
		x.State = isle.StatePaused
	case b.State.Status == "exited":
		x.State = isle.StateStopped
	}
	return x, nil
}

// FindByRequest returns the owner's sandbox for a request.
func (p *Provider) FindByRequest(ctx context.Context, request string) (isle.Instance, error) {
	if !isle.ValidID(request) {
		return isle.Instance{}, isle.ErrInvalid
	}
	return p.Get(ctx, p.id(request))
}

// Delete removes the sandbox, then its sidecar.
func (p *Provider) Delete(ctx context.Context, id string) error {
	if !isle.ValidID(id) {
		return isle.ErrInvalid
	}
	var found bool
	for _, name := range []string{box(id), sidecar(id)} {
		_, err := p.own(ctx, name)
		if err == nil {
			found = true
			err = p.d.remove(ctx, name)
		}
		if err != nil && !errors.Is(err, isle.ErrMissing) {
			return err
		}
	}
	if !found {
		return isle.ErrMissing
	}
	return nil
}

// Extend moves the time at which Reap deletes the sandbox.
func (p *Provider) Extend(ctx context.Context, id string, expires time.Time) error {
	if !isle.ValidID(id) || !expires.After(time.Now()) {
		return isle.ErrInvalid
	}
	if _, err := p.own(ctx, sidecar(id)); err != nil {
		return err
	}
	return p.expire(ctx, id, expires)
}

// Reap implements isle.Reaper.
func (p *Provider) Reap(ctx context.Context) error {
	old, err := p.list(ctx)
	if err != nil {
		return err
	}
	p.spare.Lock()
	maps.DeleteFunc(p.spare.lost, func(id string, _ time.Time) bool { _, there := old[id]; return !there })
	p.spare.Unlock()
	var failed []error
	for id, old := range old {
		b, err := p.d.read(ctx, sidecar(id), expiresFile)
		// Without an expiry it is what is left of a creation, or a spare that is
		// handed out this moment, whose names change one after the other. The
		// latter is over by the next time.
		over := errors.Is(err, isle.ErrMissing) && old && p.lost(id)
		if err == nil {
			at, bad := strconv.ParseInt(string(b), 10, 64)
			over = bad == nil && time.Now().Unix() >= at
			err = bad
		}
		if over {
			err = p.Delete(ctx, id)
		}
		if err != nil && !errors.Is(err, isle.ErrMissing) {
			failed = append(failed, fmt.Errorf("sandbox %s: %w", id, err))
		}
	}
	return errors.Join(failed...)
}

// list returns the IDs of the owner's sandboxes, and of what is left of them,
// and whether each is too old for a creation that goes on.
func (p *Provider) list(ctx context.Context) (map[string]bool, error) {
	filter, _ := json.Marshal(map[string][]string{"label": {isle.OwnerLabel + "=" + p.c.Owner, roleLabel}})
	var list []struct {
		Names   []string
		Created int64
	}
	if err := p.d.call(ctx, http.MethodGet, "/containers/json", url.Values{"all": {"1"}, "filters": {string(filter)}}, nil, &list); err != nil {
		return nil, err
	}
	old := map[string]bool{}
	for _, c := range list {
		for _, name := range c.Names {
			id := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(name, "/"), "isle-"), "net-")
			old[id] = old[id] || time.Since(time.Unix(c.Created, 0)) > abandoned
		}
	}
	return old, nil
}

// lost reports whether a sandbox had no expiry some time ago either.
func (p *Provider) lost(id string) bool {
	p.spare.Lock()
	defer p.spare.Unlock()
	since, ok := p.spare.lost[id]
	if !ok {
		if p.spare.lost == nil {
			p.spare.lost = map[string]time.Time{}
		}
		p.spare.lost[id] = time.Now()
		return false
	}
	return time.Since(since) > handing
}

// find returns the way to a sandbox's agent. It asks Docker each time: the
// port of a sandbox that is gone may be another's.
func (p *Provider) find(ctx context.Context, id string) (agent.Address, error) {
	c, err := p.own(ctx, sidecar(id))
	if err != nil {
		return agent.Address{}, err
	}
	at, err := c.port(agent.Port)
	return agent.Address{URL: "http://" + at, Header: map[string]string{tokenHeader: c.Config.Labels[agentLabel]}}, err
}

const tokenHeader = "X-EXECD-ACCESS-TOKEN"

// Port leads through the agent, which passes requests on to the sandbox's
// loopback.
func (p *Provider) Port(ctx context.Context, id string, port int) (isle.Route, error) {
	if !isle.ValidID(id) || port < 1 || port > 65535 || agent.Own(port) {
		return isle.Route{}, isle.ErrInvalid
	}
	at, err := p.find(ctx, id)
	if err != nil {
		return isle.Route{}, err
	}
	u, err := url.Parse(at.URL + "/proxy/" + strconv.Itoa(port))
	if err != nil {
		return isle.Route{}, fmt.Errorf("%w: %w", isle.ErrUnknown, err)
	}
	r := isle.Route{URL: u, Header: http.Header{}}
	r.Header.Set(tokenHeader, at.Header[tokenHeader])
	return r, nil
}

// CheckEgress asks the sandbox's sidecar for the policy it enforces.
func (p *Provider) CheckEgress(ctx context.Context, id string, e isle.Egress) error {
	if !isle.ValidID(id) {
		return fmt.Errorf("%w: %w", isle.ErrUnenforced, isle.ErrInvalid)
	}
	c, err := p.own(ctx, sidecar(id))
	if err != nil {
		return fmt.Errorf("%w: %w", isle.ErrUnenforced, err)
	}
	at, err := c.port(agent.SidecarPort)
	if err != nil {
		return fmt.Errorf("%w: %w", isle.ErrUnenforced, err)
	}
	got, err := osb.NewEgressClient("http://"+at, c.Config.Labels[netLabel], osb.WithHTTPClient(p.net)).GetPolicy(ctx)
	return agent.CheckPolicy(got, err, e)
}
