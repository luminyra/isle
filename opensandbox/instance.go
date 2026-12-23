package opensandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
	"github.com/luminyra/isle"
)

// maxBody bounds the answers read into memory. Most come from the sandbox,
// where whatever runs as root can answer in the server agent's place.
const maxBody = 16 << 20

// A listing of files takes far more memory than its text, and the text is
// the sandbox's word: these bound one.
const (
	maxListing = 1 << 20
	maxEntries = 5000
)

// bounded fails the reading of a longer answer than maxBody.
type bounded struct{ next http.RoundTripper }

func (b bounded) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := b.next.RoundTrip(r)
	if err == nil {
		res.Body = http.MaxBytesReader(nil, res.Body, maxBody)
	}
	return res, err
}

// agent is the client of the agent inside the sandbox, through the server.
// Neither checks the key: the server's proxy lets anyone through who knows a
// sandbox's ID, and the agent's own port has no authentication on Docker. The
// key is sent all the same, so that a proxy in front of the server can check
// it.
func (p *Provider) agent(id string, h *http.Client) *osb.ExecdClient {
	return osb.NewExecdClient(p.proxy(id), "", osb.WithHTTPClient(h), osb.WithHeaders(map[string]string{keyHeader: p.key}))
}

const keyHeader = "OPEN-SANDBOX-API-KEY"

func (p *Provider) proxy(id string) string { return p.base + "/sandboxes/" + id + "/proxy/44772" }

// reserved reports a name that OpenSandbox takes for itself: it hands some to
// the container that enforces the network policy.
func reserved(env map[string]string) bool {
	for k := range env {
		k = strings.ToUpper(k)
		if strings.HasPrefix(k, "OPENSANDBOX_") || strings.HasPrefix(k, "OPEN_SANDBOX_") || strings.HasPrefix(k, "EXECD") {
			return true
		}
	}
	return false
}

func policy(e *isle.Egress) *osb.NetworkPolicy {
	if e == nil {
		return nil
	}
	n := &osb.NetworkPolicy{DefaultAction: "deny", Egress: []osb.NetworkRule{}}
	if e.Public {
		n.DefaultAction = "allow"
	}
	// The server lets a deny rule win over an allow rule wherever it stands,
	// also for the address that an allowed name resolves to.
	for _, d := range e.Deny {
		n.Egress = append(n.Egress, osb.NetworkRule{Action: "deny", Target: d.Masked().String()})
	}
	for _, a := range e.Allow {
		n.Egress = append(n.Egress, osb.NetworkRule{Action: "allow", Target: a})
	}
	return n
}

// CheckEgress asks the sandbox's network sidecar for the policy it enforces.
// Only the mode dns+nft counts: the server's default, dns, filters names and
// lets connections to addresses through.
func (p *Provider) CheckEgress(ctx context.Context, id string, e isle.Egress) error {
	if !isle.ValidID(id) {
		return fmt.Errorf("%w: %w", isle.ErrUnenforced, isle.ErrInvalid)
	}
	got, err := p.api.GetNetworkPolicy(ctx, id)
	if err != nil {
		return fmt.Errorf("%w: %w", isle.ErrUnenforced, err)
	}
	if got.EnforcementMode != "dns+nft" || got.Mode != "enforcing" || got.Policy == nil {
		return fmt.Errorf("%w: status %q, mode %q, enforcement %q", isle.ErrUnenforced, got.Status, got.Mode, got.EnforcementMode)
	}
	want := policy(&e)
	if got.Policy.DefaultAction != want.DefaultAction {
		return fmt.Errorf("%w: default action %q", isle.ErrUnenforced, got.Policy.DefaultAction)
	}
	type rule struct{ action, target string }
	rules := map[rule]bool{}
	for _, r := range got.Policy.Egress {
		// A rule limited to ports denies less than one without.
		if len(r.Ports) == 0 {
			rules[rule{r.Action, canonical(r.Target)}] = true
		}
		if r.Action == "allow" && !allowed(e.Allow, r.Target) {
			return fmt.Errorf("%w: allows %q", isle.ErrUnenforced, r.Target)
		}
	}
	for _, r := range want.Egress {
		if !rules[rule{r.Action, canonical(r.Target)}] {
			return fmt.Errorf("%w: no rule to %s %s", isle.ErrUnenforced, r.Action, r.Target)
		}
	}
	return nil
}

func allowed(names []string, target string) bool {
	for _, n := range names {
		if strings.EqualFold(n, target) {
			return true
		}
	}
	return false
}

// canonical spells an address or prefix one way, and leaves a name alone.
func canonical(target string) string {
	if p, err := netip.ParsePrefix(target); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(target); err == nil {
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	return strings.ToLower(target)
}

// Extend moves the time at which the server deletes the sandbox.
func (p *Provider) Extend(ctx context.Context, id string, expires time.Time) error {
	if !isle.ValidID(id) || !expires.After(time.Now()) {
		return isle.ErrInvalid
	}
	_, err := p.api.RenewExpiration(ctx, id, expires)
	return classify(err)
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
		return "", classify(err)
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

// Start runs c in the background of the sandbox. The agent keeps its output
// in a file of the sandbox, up to a day after the command ended.
func (p *Provider) Start(ctx context.Context, id string, c isle.Command) (string, error) {
	if !isle.ValidID(id) || reserved(c.Env) {
		return "", isle.ErrInvalid
	}
	if err := c.Validate(); err != nil {
		return "", err
	}
	var command string
	err := p.agent(id, p.http).RunCommand(ctx, osb.RunCommandRequest{
		Command: expendable + c.Line, Cwd: c.Dir, Envs: c.Env, Background: true, Timeout: c.Timeout.Milliseconds(),
	}, func(ev osb.StreamEvent) error {
		var msg struct{ Type, Text string }
		if err := json.Unmarshal([]byte(ev.Data), &msg); err != nil {
			return err
		}
		switch msg.Type {
		case "init":
			command = msg.Text
		case "error":
			return errNotStarted
		}
		return nil
	})
	switch {
	case err == errNotStarted:
		return "", err
	case isle.ValidID(command):
		// The command has its ID, so what became of the stream is no matter.
		return command, nil
	case err != nil:
		return "", classify(err)
	}
	return "", fmt.Errorf("%w: the command has no ID", isle.ErrUnknown)
}

// expendable has the kernel end the command, not the sandbox's first process
// and with it the sandbox, when they run out of memory.
const expendable = "{ echo 1000 >/proc/self/oom_score_adj; } 2>/dev/null\n"

// errNotStarted is a command the agent could not start, such as one with a
// working directory that does not exist.
var errNotStarted = fmt.Errorf("%w: the command could not start", isle.ErrInvalid)

// Status returns the state of a background command.
func (p *Provider) Status(ctx context.Context, id, command string) (isle.CommandStatus, error) {
	if !isle.ValidID(id) || !isle.ValidID(command) {
		return isle.CommandStatus{}, isle.ErrInvalid
	}
	x, err := p.agent(id, p.http).GetCommandStatus(ctx, command)
	if err != nil {
		return isle.CommandStatus{}, classify(err)
	}
	s := isle.CommandStatus{Running: x.Running, Started: x.StartedAt}
	if !x.Running {
		if x.ExitCode == nil {
			return isle.CommandStatus{}, fmt.Errorf("%w: the command ended without an exit code", isle.ErrUnknown)
		}
		s.Exit = int(*x.ExitCode)
		if x.FinishedAt != nil {
			s.Finished = *x.FinishedAt
		}
	}
	return s, nil
}

// Output reads the command's output, standard output and error as one.
//
// The agent answers /command/{id}/logs with megabytes of what follows the
// offset, which it reads into the sandbox's memory. So Output asks for a range
// of the file that the agent, since release-1.3.0, writes the output to, and
// for the logs only when that file is elsewhere.
func (p *Provider) Output(ctx context.Context, id, command string, offset int64, limit int) ([]byte, error) {
	if !isle.ValidID(id) || !isle.ValidID(command) || offset < 0 || limit < 1 {
		return nil, isle.ErrInvalid
	}
	name := url.QueryEscape("/tmp/opensandbox-execd/" + command + ".output")
	status, b, err := p.read(ctx, id, "/files/download?path="+name, fmt.Sprintf("bytes=%d-%d", offset, offset+int64(limit)-1), limit)
	if err != nil || status == http.StatusPartialContent {
		return b, err
	}
	if status == http.StatusRequestedRangeNotSatisfiable {
		return nil, nil
	}
	return p.logs(ctx, id, command, offset, limit)
}

// logs reads the output from the agent's logs. The agent takes an offset past
// the end for the end, and then answers with what the command prints while it
// looks. Only the end of the answer is known, so its length says where it
// starts.
func (p *Provider) logs(ctx context.Context, id, command string, offset int64, limit int) ([]byte, error) {
	res, err := p.get(ctx, id, "/command/"+url.PathEscape(command)+"/logs?cursor="+strconv.FormatInt(offset, 10), "")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, isle.StatusError(res.StatusCode)
	}
	end, err := strconv.ParseInt(res.Header.Get(tailHeader), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: the agent does not say where the output ends", isle.ErrUnknown)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)))
	if err != nil {
		return nil, classify(err)
	}
	rest, err := io.Copy(io.Discard, res.Body)
	if err != nil {
		return nil, classify(err)
	}
	early := offset - (end - int64(len(b)) - rest)
	return b[min(max(early, 0), int64(len(b))):], nil
}

// tailHeader says how far into the output the agent's answer goes.
const tailHeader = "EXECD-COMMANDS-TAIL-CURSOR"

// get asks the agent.
func (p *Provider) get(ctx context.Context, id, path, byteRange string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.proxy(id)+path, nil)
	if err != nil {
		return nil, isle.ErrInvalid
	}
	req.Header.Set(keyHeader, p.key)
	if byteRange != "" {
		req.Header.Set("Range", byteRange)
	}
	res, err := p.http.Do(req)
	if err != nil {
		return nil, classify(err)
	}
	return res, nil
}

// read asks the agent and returns no more than limit bytes of the answer,
// where the SDK reads up to 16 MiB.
func (p *Provider) read(ctx context.Context, id, path, byteRange string, limit int) (int, []byte, error) {
	res, err := p.get(ctx, id, path, byteRange)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return res.StatusCode, nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)))
	if err != nil {
		return 0, nil, classify(err)
	}
	return res.StatusCode, b, nil
}

// Cancel ends the command's process group.
func (p *Provider) Cancel(ctx context.Context, id, command string) error {
	if !isle.ValidID(id) || !isle.ValidID(command) {
		return isle.ErrInvalid
	}
	err := p.agent(id, p.http).InterruptCommand(ctx, command)
	if err == nil {
		return nil
	}
	// The agent refuses to interrupt a command that ended.
	if s, e := p.Status(ctx, id, command); e == nil && !s.Running {
		return nil
	}
	return classify(err)
}

// Upload writes a file through the agent, as the agent's user, root.
func (p *Provider) Upload(ctx context.Context, id, path string, r io.Reader) error {
	if !isle.ValidID(id) || !isle.ValidPath(path) || path == "/" || r == nil {
		return isle.ErrInvalid
	}
	// The agent sets the mode it is given, also of a file that exists: a
	// script must stay executable.
	mode := 644
	if have, err := p.mode(ctx, id, path); err == nil && have != 0 {
		mode = have
	}
	return classify(p.agent(id, p.transfer).UploadFile(ctx, r, osb.UploadFileOptions{Metadata: osb.FileMetadata{Path: path, Mode: mode}}))
}

// Download returns a file's content.
func (p *Provider) Download(ctx context.Context, id, path string) (io.ReadCloser, error) {
	if !isle.ValidID(id) || !isle.ValidPath(path) {
		return nil, isle.ErrInvalid
	}
	body, err := p.agent(id, p.transfer).DownloadFile(ctx, path, "")
	return body, classify(err)
}

// mode returns the mode of a file, in decimal digits that read as octal.
func (p *Provider) mode(ctx context.Context, id, path string) (int, error) {
	b, err := p.listing(ctx, id, "/files/info?path="+url.QueryEscape(path))
	if err != nil {
		return 0, err
	}
	var have map[string]struct{ Mode int }
	if err := json.Unmarshal(b, &have); err != nil {
		return 0, classify(err)
	}
	return have[path].Mode, nil
}

// List returns the entries of a directory, or isle.ErrTooLarge for more than
// 5000 or than 1 MiB describes.
func (p *Provider) List(ctx context.Context, id, dir string) ([]isle.FileInfo, error) {
	if !isle.ValidID(id) || !isle.ValidPath(dir) {
		return nil, isle.ErrInvalid
	}
	b, err := p.listing(ctx, id, "/directories/list?path="+url.QueryEscape(dir))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil {
		return nil, classify(err)
	} else if t == nil {
		return []isle.FileInfo{}, nil
	} else if t != json.Delim('[') {
		return nil, fmt.Errorf("%w: the agent lists no files", isle.ErrUnknown)
	}
	list := []isle.FileInfo{}
	for dec.More() {
		if len(list) == maxEntries {
			return nil, isle.ErrTooLarge
		}
		var e osb.FileInfo
		if err := dec.Decode(&e); err != nil {
			return nil, classify(err)
		}
		list = append(list, isle.FileInfo{Path: e.Path, Dir: e.Type == "directory", Size: e.Size, Modified: e.ModifiedAt})
	}
	if _, err := dec.Token(); err != nil {
		return nil, classify(err)
	}
	return list, nil
}

// listing returns what the agent says about files.
func (p *Provider) listing(ctx context.Context, id, path string) ([]byte, error) {
	status, b, err := p.read(ctx, id, path, "", maxListing+1)
	switch {
	case err != nil:
		return nil, err
	case status != http.StatusOK:
		return nil, isle.StatusError(status)
	case len(b) > maxListing:
		return nil, isle.ErrTooLarge
	}
	return b, nil
}

// Remove deletes a file.
func (p *Provider) Remove(ctx context.Context, id, path string) error {
	if !isle.ValidID(id) || !isle.ValidPath(path) || path == "/" {
		return isle.ErrInvalid
	}
	return classify(p.agent(id, p.http).DeleteFiles(ctx, []string{path}))
}
