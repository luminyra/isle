// Package agent talks to what OpenSandbox puts into and beside a sandbox: the
// agent, which runs commands and moves files, and the network sidecar.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
	"github.com/luminyra/isle"
)

// maxBody bounds the answers read into memory. Most come from the sandbox,
// where whatever runs as root can answer in the agent's place.
const maxBody = 16 << 20

// A listing of files takes far more memory than its text, and the text is
// the sandbox's word: these bound one.
const (
	maxListing = 1 << 20
	maxEntries = 5000
)

// Bounded fails the reading of a longer answer than maxBody.
type Bounded struct{ Next http.RoundTripper }

func (b Bounded) RoundTrip(r *http.Request) (*http.Response, error) {
	next := b.Next
	if next == nil {
		next = http.DefaultTransport
	}
	res, err := next.RoundTrip(r)
	if err == nil {
		res.Body = http.MaxBytesReader(nil, res.Body, maxBody)
	}
	return res, err
}

// Address is where an agent answers, and what it or a proxy on the way wants
// to see in each request.
type Address struct {
	URL    string
	Header map[string]string
}

// Agents are those of a provider's sandboxes. Its methods are those of
// isle.Executor, isle.Commander and isle.Files.
type Agents struct {
	// Find returns the address of a sandbox's agent. Its ID is valid.
	Find func(ctx context.Context, id string) (Address, error)
	// HTTP bounds each call and what it reads; Transfer bounds neither, for
	// the content of files, which callers bound.
	HTTP, Transfer *http.Client
}

func (a Agents) client(ctx context.Context, id string, h *http.Client) (*osb.ExecdClient, error) {
	at, err := a.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	return osb.NewExecdClient(at.URL, "", osb.WithHTTPClient(h), osb.WithHeaders(at.Header)), nil
}

// Classify turns an error of the SDK into one of isle.
func Classify(err error) error {
	if err == nil {
		return nil
	}
	if api, ok := errors.AsType[*osb.APIError](err); ok {
		return isle.StatusError(api.StatusCode)
	}
	return fmt.Errorf("%w: %w", isle.ErrUnknown, err)
}

// Reserved reports a name that OpenSandbox takes for itself: some are settings
// of the agent or of the sidecar that enforces the network policy.
func Reserved(env map[string]string) bool {
	for k := range env {
		k = strings.ToUpper(k)
		if strings.HasPrefix(k, "OPENSANDBOX_") || strings.HasPrefix(k, "OPEN_SANDBOX_") || strings.HasPrefix(k, "EXECD") {
			return true
		}
	}
	return false
}

// Start runs c in the background of the sandbox. The agent keeps its output
// in a file of the sandbox, up to a day after the command ended.
func (a Agents) Start(ctx context.Context, id string, c isle.Command) (string, error) {
	if !isle.ValidID(id) || Reserved(c.Env) {
		return "", isle.ErrInvalid
	}
	if err := c.Validate(); err != nil {
		return "", err
	}
	var command string
	agent, err := a.client(ctx, id, a.HTTP)
	if err != nil {
		return "", err
	}
	err = agent.RunCommand(ctx, osb.RunCommandRequest{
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
		return "", Classify(err)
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
func (a Agents) Status(ctx context.Context, id, command string) (isle.CommandStatus, error) {
	if !isle.ValidID(id) || !isle.ValidID(command) {
		return isle.CommandStatus{}, isle.ErrInvalid
	}
	c, err := a.client(ctx, id, a.HTTP)
	if err != nil {
		return isle.CommandStatus{}, err
	}
	x, err := c.GetCommandStatus(ctx, command)
	if err != nil {
		return isle.CommandStatus{}, Classify(err)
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
func (a Agents) Output(ctx context.Context, id, command string, offset int64, limit int) ([]byte, error) {
	if !isle.ValidID(id) || !isle.ValidID(command) || offset < 0 || limit < 1 {
		return nil, isle.ErrInvalid
	}
	name := url.QueryEscape("/tmp/opensandbox-execd/" + command + ".output")
	status, b, err := a.read(ctx, id, "/files/download?path="+name, fmt.Sprintf("bytes=%d-%d", offset, offset+int64(limit)-1), limit)
	if err != nil || status == http.StatusPartialContent {
		return b, err
	}
	if status == http.StatusRequestedRangeNotSatisfiable {
		return nil, nil
	}
	return a.logs(ctx, id, command, offset, limit)
}

// logs reads the output from the agent's logs. The agent takes an offset past
// the end for the end, and then answers with what the command prints while it
// looks. Only the end of the answer is known, so its length says where it
// starts.
func (a Agents) logs(ctx context.Context, id, command string, offset int64, limit int) ([]byte, error) {
	res, err := a.get(ctx, id, "/command/"+url.PathEscape(command)+"/logs?cursor="+strconv.FormatInt(offset, 10), "")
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
		return nil, Classify(err)
	}
	rest, err := io.Copy(io.Discard, res.Body)
	if err != nil {
		return nil, Classify(err)
	}
	early := offset - (end - int64(len(b)) - rest)
	return b[min(max(early, 0), int64(len(b))):], nil
}

// tailHeader says how far into the output the agent's answer goes.
const tailHeader = "EXECD-COMMANDS-TAIL-CURSOR"

// get asks the agent.
func (a Agents) get(ctx context.Context, id, path, byteRange string) (*http.Response, error) {
	at, err := a.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.URL+path, nil)
	if err != nil {
		return nil, isle.ErrInvalid
	}
	for k, v := range at.Header {
		req.Header.Set(k, v)
	}
	if byteRange != "" {
		req.Header.Set("Range", byteRange)
	}
	res, err := a.HTTP.Do(req)
	if err != nil {
		return nil, Classify(err)
	}
	return res, nil
}

// read asks the agent and returns no more than limit bytes of the answer,
// where the SDK reads up to 16 MiB.
func (a Agents) read(ctx context.Context, id, path, byteRange string, limit int) (int, []byte, error) {
	res, err := a.get(ctx, id, path, byteRange)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return res.StatusCode, nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)))
	if err != nil {
		return 0, nil, Classify(err)
	}
	return res.StatusCode, b, nil
}

// Cancel ends the command's process group.
func (a Agents) Cancel(ctx context.Context, id, command string) error {
	if !isle.ValidID(id) || !isle.ValidID(command) {
		return isle.ErrInvalid
	}
	c, err := a.client(ctx, id, a.HTTP)
	if err != nil {
		return err
	}
	err = c.InterruptCommand(ctx, command)
	if err == nil {
		return nil
	}
	// The agent refuses to interrupt a command that ended.
	if s, e := a.Status(ctx, id, command); e == nil && !s.Running {
		return nil
	}
	return Classify(err)
}

// Upload writes a file through the agent, as the agent's user, root.
func (a Agents) Upload(ctx context.Context, id, path string, r io.Reader) error {
	if !isle.ValidID(id) || !isle.ValidPath(path) || path == "/" || r == nil {
		return isle.ErrInvalid
	}
	// The agent sets the mode it is given, also of a file that exists: a
	// script must stay executable.
	mode := 644
	if have, err := a.mode(ctx, id, path); err == nil && have != 0 {
		mode = have
	}
	c, err := a.client(ctx, id, a.Transfer)
	if err != nil {
		return err
	}
	return Classify(c.UploadFile(ctx, r, osb.UploadFileOptions{Metadata: osb.FileMetadata{Path: path, Mode: mode}}))
}

// Download returns a file's content.
func (a Agents) Download(ctx context.Context, id, path string) (io.ReadCloser, error) {
	if !isle.ValidID(id) || !isle.ValidPath(path) {
		return nil, isle.ErrInvalid
	}
	c, err := a.client(ctx, id, a.Transfer)
	if err != nil {
		return nil, err
	}
	body, err := c.DownloadFile(ctx, path, "")
	return body, Classify(err)
}

// mode returns the mode of a file, in decimal digits that read as octal.
func (a Agents) mode(ctx context.Context, id, path string) (int, error) {
	b, err := a.listing(ctx, id, "/files/info?path="+url.QueryEscape(path))
	if err != nil {
		return 0, err
	}
	var have map[string]struct{ Mode int }
	if err := json.Unmarshal(b, &have); err != nil {
		return 0, Classify(err)
	}
	return have[path].Mode, nil
}

// List returns the entries of a directory, or isle.ErrTooLarge for more than
// 5000 or than 1 MiB describes.
func (a Agents) List(ctx context.Context, id, dir string) ([]isle.FileInfo, error) {
	if !isle.ValidID(id) || !isle.ValidPath(dir) {
		return nil, isle.ErrInvalid
	}
	b, err := a.listing(ctx, id, "/directories/list?path="+url.QueryEscape(dir))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil {
		return nil, Classify(err)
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
			return nil, Classify(err)
		}
		list = append(list, isle.FileInfo{Path: e.Path, Dir: e.Type == "directory", Size: e.Size, Modified: e.ModifiedAt})
	}
	if _, err := dec.Token(); err != nil {
		return nil, Classify(err)
	}
	return list, nil
}

// listing returns what the agent says about files.
func (a Agents) listing(ctx context.Context, id, path string) ([]byte, error) {
	status, b, err := a.read(ctx, id, path, "", maxListing+1)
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
func (a Agents) Remove(ctx context.Context, id, path string) error {
	if !isle.ValidID(id) || !isle.ValidPath(path) || path == "/" {
		return isle.ErrInvalid
	}
	c, err := a.client(ctx, id, a.HTTP)
	if err != nil {
		return err
	}
	return Classify(c.DeleteFiles(ctx, []string{path}))
}

// Exec runs a shell command in the sandbox and returns its standard output,
// without the newline at its end.
// A command that exits with a nonzero code returns an *isle.CommandError.
func (a Agents) Exec(ctx context.Context, id, command string) (string, error) {
	if !isle.ValidID(id) || command == "" {
		return "", isle.ErrInvalid
	}
	api, err := a.client(ctx, id, a.HTTP)
	if err != nil {
		return "", err
	}
	var out, stderr strings.Builder
	var done, failed, separator bool
	exit := -1
	err = api.RunCommand(ctx, osb.RunCommandRequest{Command: command, Timeout: 15000}, func(ev osb.StreamEvent) error {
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
