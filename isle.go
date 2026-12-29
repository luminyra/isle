// Package isle describes request-correlated sandbox providers.
package isle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Errors returned by providers. Adapters wrap the underlying cause, such as
// a network error or context.Canceled, so test them with errors.Is.
var (
	// ErrMissing reports that the resource was absent when observed.
	ErrMissing = errors.New("isle: resource absent")
	// ErrUnsupported reports that the provider lacks a required capability.
	ErrUnsupported = errors.New("isle: required capability unavailable")
	// ErrInvalid reports a specification, ID or argument the provider
	// cannot accept.
	ErrInvalid = errors.New("isle: invalid specification")
	// ErrDenied reports that the provider refused the credentials.
	ErrDenied = errors.New("isle: access denied")
	// ErrUnknown reports that the outcome is uncertain: look the instance
	// up by request ID before deciding anything.
	ErrUnknown = errors.New("isle: provider outcome uncertain")
	// ErrCommand reports a command that ran and failed. Executors return a
	// *CommandError that wraps it when they know the exit code.
	ErrCommand = errors.New("isle: command failed")
	// ErrUnenforced reports that an instance does not enforce the network
	// policy it was created with, or that the provider cannot tell. Do not
	// let anything run in it: delete it.
	ErrUnenforced = errors.New("isle: network policy not enforced")
	// ErrTooLarge reports an answer longer than the adapter reads, such as
	// the listing of a huge directory.
	ErrTooLarge = errors.New("isle: answer too large")
	validID     = regexp.MustCompile("^[a-zA-Z0-9_-]{1,80}$")
)

// CommandError is a command that ran and exited with a nonzero code. It
// matches ErrCommand with errors.Is; errors.AsType retrieves it.
type CommandError struct {
	// Exit is the exit code.
	Exit int
	// Stdout and Stderr are the command's output, Stderr cut to its first
	// 64 KiB.
	Stdout, Stderr string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("isle: command failed with exit code %d", e.Exit)
}

// Unwrap returns ErrCommand.
func (e *CommandError) Unwrap() error { return ErrCommand }

// Instance states. Adapters map their provider's states onto these and pass
// others through in lowercase.
const (
	// StatePending is an instance being created or started.
	StatePending = "pending"
	// StateRunning is an instance that runs. Its commands and files may still
	// fail for a moment.
	StateRunning = "running"
	// StatePaused is an instance that is paused or suspended.
	StatePaused = "paused"
	// StateStopped is an instance that stopped and could start again.
	StateStopped = "stopped"
	// StateTerminated is an instance that was deleted or is being deleted.
	StateTerminated = "terminated"
	// StateFailed is an instance the provider reports as failed.
	StateFailed = "failed"
)

// Capabilities are what a provider offers, or what a template requires.
type Capabilities struct {
	// Isolation is the kind of boundary, such as "container" or "microvm".
	Isolation string
	// Network is the enforced network policy; empty when none is enforced.
	Network string
	// Commands and AutoDelete report support for [Executor] and deletion by
	// the provider after the instance expires.
	Commands, AutoDelete bool
	// Background, Files, Extend and Egress report support for [Commander],
	// [Files], [Extender] and [EgressChecker] with Spec.Egress.
	Background, Files, Extend, Egress bool
	// Ports reports support for [Porter], and Credentials for
	// Spec.Credentials.
	Ports, Credentials bool
}

// Spec describes an instance to create.
type Spec struct {
	// Request identifies the allocation; FindByRequest finds the instance
	// by it after a lost response. Template names the trusted template.
	Request, Template string
	// Image is the image to run.
	Image string
	// CPU is the number of CPUs; MemoryMiB is at least 128.
	CPU, MemoryMiB int
	// DiskMiB asks for a limit on what the instance writes to its own file
	// system; zero asks for none. Whether it holds depends on the storage of
	// the machine: Docker with the containerd image store accepts a limit
	// and ignores it. Test it on the machine before relying on it.
	DiskMiB int
	// Env is added to the environment of the instance. Its names satisfy
	// [ValidEnv]. It is not for secrets: whatever runs in the instance, and
	// whoever may inspect it at the provider, reads them.
	Env map[string]string
	// Egress limits the connections the instance may open. Nil leaves them
	// unlimited, the provider's other instances and its machine included.
	Egress *Egress
	// Credentials are added to requests of the instance. The provider reads
	// its HTTPS requests to their hosts, with a certificate authority that it
	// adds to those the instance trusts. Egress must allow the hosts, and deny
	// what it does not allow. No two may [Credential.Overlap] or share a name.
	Credentials []Credential
	// Expires is when the instance may go away; it must be in the future.
	// OpenSandbox deletes the instance then.
	Expires time.Time
	// Require lists the capabilities the provider must have.
	Require Capabilities
}

// Instance is a provider's instance as last observed.
type Instance struct {
	ID, Request string
	// State is one of the State constants, or a provider state in
	// lowercase that none of them covers.
	State string
}

// Provider creates, finds and deletes instances.
type Provider interface {
	Capabilities(context.Context) (Capabilities, error)
	Create(context.Context, Spec) (Instance, error)
	Get(context.Context, string) (Instance, error)
	FindByRequest(context.Context, string) (Instance, error)
	Delete(context.Context, string) error
}

// Stats is a snapshot of the instance workload, excluding networking sidecars.
type Stats struct {
	At time.Time `json:"at"`
	// CPU is a percentage of one core or nil without a usable previous reading.
	CPU      *float64 `json:"cpu"`
	CPULimit float64  `json:"cpuLimit"`
	// Memory is the working set in bytes.
	Memory      int64 `json:"memory"`
	MemoryLimit int64 `json:"memoryLimit"`
	PIDs        int64 `json:"pids"`
	// Block I/O in bytes since this container started.
	ReadBytes  int64 `json:"readBytes"`
	WriteBytes int64 `json:"writeBytes"`
}

// StatsProvider is an optional provider capability. It measures a running
// instance by its provider ID without extending its lifetime.
type StatsProvider interface {
	Stats(context.Context, string) (Stats, error)
}

// Executor runs a shell command in an instance, given its ID, and returns
// its standard output.
type Executor interface {
	Exec(context.Context, string, string) (string, error)
}

// Identifier names the backend that a provider finds its instances in, without
// secrets. A controller stores the name with its allocations, so that after a
// configuration change it does not take instances it can no longer find for
// absent ones.
type Identifier interface {
	BackendID() string
}

// Egress says which connections an instance may open. The zero value allows
// none. Deny always wins, also over a name in Allow that resolves to a denied
// address.
type Egress struct {
	// Public allows every address that Deny does not list.
	Public bool
	// Allow lists domain names, such as "example.com", and wildcards for the
	// names beneath one, such as "*.example.com".
	Allow []string
	// Deny lists addresses that stay out of reach.
	Deny []netip.Prefix
}

var domain = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidDomain reports whether s is a name that [Egress] can allow: lower-case
// labels, at least two, with "*." in front for the names beneath it.
func ValidDomain(s string) bool { return len(s) <= 253 && domain.MatchString(s) }

func (e *Egress) valid() bool {
	return e == nil || !slices.ContainsFunc(e.Allow, func(s string) bool { return !ValidDomain(s) }) &&
		!slices.ContainsFunc(e.Deny, func(p netip.Prefix) bool { return !p.IsValid() })
}

var envName = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,127}$")

// ValidEnv reports whether name and value can be an environment variable:
// a name of letters, digits and underscores that starts with no digit, and a
// value without NUL. An adapter may refuse names its provider reserves.
func ValidEnv(name, value string) bool {
	return envName.MatchString(name) && !strings.ContainsRune(value, 0)
}

func validEnv(env map[string]string) bool {
	for k, v := range env {
		if !ValidEnv(k, v) {
			return false
		}
	}
	return true
}

// EgressChecker tells whether an instance enforces its network policy.
type EgressChecker interface {
	// CheckEgress returns nil only when the provider confirms that the
	// instance enforces e for direct connections to addresses as well as for
	// names, with every address of e.Deny denied. Any doubt, an unreachable
	// provider included, is an error that matches [ErrUnenforced].
	CheckEgress(ctx context.Context, id string, e Egress) error
}

// Extender moves the expiry of an instance.
type Extender interface {
	Extend(ctx context.Context, id string, expires time.Time) error
}

// Versioner names the version of the provider's software, for a controller
// that tests a provider once per version.
type Versioner interface {
	Version(context.Context) (string, error)
}

// Command is a shell command to run in the background of an instance.
type Command struct {
	// Line is run by the instance's shell.
	Line string
	// Dir is the working directory; empty means the image's.
	Dir string
	Env map[string]string
	// Timeout ends the command, with everything it started; it is at least
	// a millisecond.
	Timeout time.Duration
}

// Validate returns ErrInvalid for a command no provider can run.
func (c Command) Validate() error {
	if c.Line == "" || strings.ContainsRune(c.Line, 0) || c.Dir != "" && !ValidPath(c.Dir) || c.Timeout < time.Millisecond || !validEnv(c.Env) {
		return ErrInvalid
	}
	return nil
}

// CommandStatus is a background command as last observed. What an instance
// reports is only as trustworthy as what runs in it.
type CommandStatus struct {
	Running bool
	// Exit is the exit code of a command that ended, and -1 when a signal
	// ended it, as the timeout and [Commander.Cancel] do.
	Exit              int
	Started, Finished time.Time
}

// Commander runs commands in the background of an instance.
type Commander interface {
	// Start returns the ID of the command. ErrUnknown means that it may or
	// may not run: do not start it again blindly.
	Start(ctx context.Context, id string, c Command) (string, error)
	Status(ctx context.Context, id, command string) (CommandStatus, error)
	// Output returns at most limit bytes of the command's combined output
	// from the byte offset on, and none when there are no more yet.
	Output(ctx context.Context, id, command string, offset int64, limit int) ([]byte, error)
	// Cancel ends the command and everything it started. A command that
	// ended already is no error.
	Cancel(ctx context.Context, id, command string) error
}

// FileInfo describes a file or directory of an instance.
type FileInfo struct {
	Path     string
	Dir      bool
	Size     int64
	Modified time.Time
}

// Files reads and writes files of an instance by their absolute paths.
type Files interface {
	// Upload writes a file and makes its parent directories. Of a file that
	// exists it replaces the content alone. A reader that fails, or a
	// canceled context, can leave a part of it.
	Upload(ctx context.Context, id, path string, r io.Reader) error
	// Download returns the content of a file, which the caller bounds and
	// closes.
	Download(ctx context.Context, id, path string) (io.ReadCloser, error)
	// List returns what a directory holds, without its subdirectories'
	// content, or ErrTooLarge.
	List(ctx context.Context, id, dir string) ([]FileInfo, error)
	// Remove deletes a file.
	Remove(ctx context.Context, id, path string) error
}

// Porter leads to what listens in an instance.
type Porter interface {
	// Port returns the way by which the provider passes HTTP requests and
	// WebSockets on to a TCP port of the instance, to a program that listens on
	// 127.0.0.1 or on every address. It does not say whether one does. Ask
	// again for each request: the way to an instance that is gone may become
	// another's.
	//
	// The way is for the controller alone: whoever has it is let in, and a path
	// with ".." may lead to another port. Ports that the provider uses itself
	// are ErrInvalid, and ErrUnsupported means that they cannot be reached from
	// here.
	Port(ctx context.Context, id string, port int) (Route, error)
}

// Route is where requests for a port of an instance go.
type Route struct {
	// URL is what the path of a request is appended to.
	URL *url.URL
	// Header is set on each request, in place of what the request has. The
	// program sees it: it opens its own instance and no other.
	Header http.Header
}

// Warmer is a provider that keeps spare instances, which run already, so that
// Create hands one out instead of making one.
type Warmer interface {
	// Warm makes the owner's spares those of list, and no others: it creates
	// what lacks and deletes what is too many. Create takes one whose Spec is
	// the same but for Request, Env and Expires, which are ignored here. Call
	// it every half a minute, or spares expire, and after a Create, which may
	// have taken one. An empty list deletes them all. A call while another
	// runs does nothing.
	Warm(ctx context.Context, list []Spare) error
}

// Spare says how many instances of a Spec to keep.
type Spare struct {
	Spec  Spec
	Count int
}

// Reaper is a provider that deletes expired instances only when it is told to.
type Reaper interface {
	// Reap deletes the owner's instances whose expiry has passed, and what a
	// creation left behind that did not end. Call it every minute or so.
	Reap(ctx context.Context) error
}

// ValidPath reports whether p is an absolute, clean path of at most 4096
// bytes without control characters.
func ValidPath(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= 4096 && path.Clean(p) == p &&
		!strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// Validate checks the specification, returning ErrInvalid, and that c has
// every required capability, returning ErrUnsupported.
func (s Spec) Validate(c Capabilities) error {
	switch {
	case !ValidID(s.Request), !s.ValidTemplate(), s.Image == "",
		s.CPU < 1, s.MemoryMiB < 128, s.DiskMiB < 0, !s.Expires.After(time.Now()), !validEnv(s.Env), !s.Egress.valid():
		return ErrInvalid
	}
	if err := s.validCredentials(); err != nil {
		return err
	}
	r := s.Require
	switch {
	case r.Isolation != "" && r.Isolation != c.Isolation,
		r.Network != "" && r.Network != c.Network,
		r.Commands && !c.Commands,
		r.AutoDelete && !c.AutoDelete,
		r.Background && !c.Background,
		r.Files && !c.Files,
		r.Extend && !c.Extend,
		r.Ports && !c.Ports,
		(r.Credentials || len(s.Credentials) > 0) && !c.Credentials,
		(r.Egress || s.Egress != nil) && !c.Egress:
		return ErrUnsupported
	}
	return nil
}

// Credential is a header that the provider adds to some of an instance's
// HTTPS requests once they left it, so that nothing in the instance reads its
// value. It replaces a header of that name. A host that repeats in its answers
// what it was sent gives the value away.
type Credential struct {
	// Name tells the credentials of an instance apart, as [ValidID] has it.
	Name string
	// Host is the one host that gets the header, on port 443. The instance's
	// Egress must allow it.
	Host string
	// Methods and Paths limit the requests that get it. A path is matched
	// without its query, and one that ends in * covers all that start with
	// what precedes. Both are required: Paths of "/*" is the whole host.
	Methods, Paths []string
	// Header is the name of the header, and Value all of its value, such as
	// "Bearer …".
	Header, Value string
}

// The headers that say where a request goes or how it is framed.
var fixedHeaders = []string{
	"host", "content-length", "content-type", "transfer-encoding", "connection", "upgrade", "te", "trailer",
	"proxy-authorization", "proxy-authenticate", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
}

var (
	token = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
	upper = regexp.MustCompile("^[A-Z]{1,32}$")
)

// Validate returns ErrInvalid for a credential that no provider takes. The
// error never has the value in it.
func (c Credential) Validate() error {
	switch {
	case !ValidID(c.Name):
		return fmt.Errorf("%w: a credential's name", ErrInvalid)
	case !ValidDomain(c.Host) || strings.HasPrefix(c.Host, "*"):
		return fmt.Errorf("%w: a credential is for one host, by its name", ErrInvalid)
	case len(c.Methods) == 0 || slices.ContainsFunc(c.Methods, func(m string) bool { return !upper.MatchString(m) }):
		return fmt.Errorf("%w: a credential's methods, such as GET", ErrInvalid)
	case len(c.Paths) == 0 || slices.ContainsFunc(c.Paths, func(p string) bool { return !validPattern(p) }):
		return fmt.Errorf("%w: a credential's paths start with / and have * at the end only", ErrInvalid)
	case !token.MatchString(c.Header) || slices.Contains(fixedHeaders, strings.ToLower(c.Header)):
		return fmt.Errorf("%w: a credential's header", ErrInvalid)
	case c.Value == "" || len(c.Value) > 16<<10 || strings.TrimSpace(c.Value) != c.Value ||
		strings.ContainsFunc(c.Value, func(r rune) bool { return r < ' ' || r > '~' }):
		return fmt.Errorf("%w: a credential's value must be printable ASCII without spaces around it", ErrInvalid)
	}
	return nil
}

func validPattern(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= 1024 && !strings.Contains(p[:len(p)-1], "*") &&
		!strings.Contains(p, "/../") && !strings.HasSuffix(p, "/..") &&
		!strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r > '~' || r == '?' || r == '#' || r == '%' || r == '\\' })
}

// Overlap reports whether one request could get the header from both c and d.
func (c Credential) Overlap(d Credential) bool {
	return strings.EqualFold(c.Host, d.Host) && strings.EqualFold(c.Header, d.Header) &&
		slices.ContainsFunc(c.Methods, func(m string) bool { return slices.Contains(d.Methods, m) }) &&
		slices.ContainsFunc(c.Paths, func(p string) bool {
			return slices.ContainsFunc(d.Paths, func(q string) bool { return covers(p, q) || covers(q, p) })
		})
}

func covers(p, q string) bool {
	start, any := strings.CutSuffix(p, "*")
	return p == q || any && strings.HasPrefix(q, start)
}

// allows reports whether the instance reaches a host by its name.
func (e *Egress) allows(host string) bool {
	return e != nil && !e.Public && slices.ContainsFunc(e.Allow, func(a string) bool {
		above, any := strings.CutPrefix(a, "*")
		return a == host || any && strings.HasSuffix(host, above)
	})
}

func (s Spec) validCredentials() error {
	for i, c := range s.Credentials {
		if err := c.Validate(); err != nil {
			return err
		}
		if !s.Egress.allows(c.Host) {
			return fmt.Errorf("%w: credential %s is for a host that is not allowed by its name", ErrInvalid, c.Name)
		}
		for _, d := range s.Credentials[:i] {
			if c.Name == d.Name || c.Overlap(d) {
				return fmt.Errorf("%w: credentials %s and %s are for the same requests", ErrInvalid, d.Name, c.Name)
			}
		}
	}
	return nil
}

// The metadata keys under which adapters label the instances they create.
const (
	// RequestLabel holds Spec.Request, so that FindByRequest can locate an
	// instance after a lost response.
	RequestLabel = "isle-request"
	// TemplateLabel holds Spec.Template.
	TemplateLabel = "isle-template"
	// OwnerLabel holds the name of the application that created the
	// instance. FindByRequest finds only the instances of its own owner, and
	// whoever cleans up a shared provider must check it before deleting.
	OwnerLabel = "isle-owner"
)

// ValidID reports whether id is acceptable as a request or instance ID:
// 1 to 80 ASCII letters, digits, underscores or hyphens.
func ValidID(id string) bool { return validID.MatchString(id) }

// ValidTemplate checks the template identifier independently of the request ID.
// It accepts existing IDs and names containing internal dots.
func (s Spec) ValidTemplate() bool {
	return !strings.HasPrefix(s.Template, ".") && !strings.HasSuffix(s.Template, ".") && ValidID(strings.ReplaceAll(s.Template, ".", "-"))
}

// HTTPClient checks a provider API origin and key for an adapter and returns
// a client with a 30-second timeout that never follows redirects. The origin
// has no path, query or credentials, and uses HTTPS unless it is loopback
// HTTP. A bad origin or an empty key returns ErrInvalid.
func HTTPClient(origin, key string) (*http.Client, error) {
	u, err := url.Parse(origin)
	if err != nil || key == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return nil, ErrInvalid
	}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// StatusError maps an HTTP status from a provider API to ErrDenied (401,
// 403), ErrMissing (404), ErrInvalid (400, 422) or ErrUnknown.
func StatusError(code int) error {
	switch code {
	case 401, 403:
		return ErrDenied
	case 404:
		return ErrMissing
	case 400, 422:
		return ErrInvalid
	default:
		return ErrUnknown
	}
}
