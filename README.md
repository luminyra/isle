<img align="right" src="https://images.luminyra.dev/luminyra/github/isle/logo-v5.webp" alt="A windswept pine on a rocky islet." width="96" height="96">

# Isle

Go provider contracts for trusted, versioned templates. The root module uses
only the standard library and includes the Fly Machines adapter. The
OpenSandbox adapter, built on the official OpenSandbox Go SDK, is the separate
module `github.com/luminyra/isle/opensandbox`. Run `make check` for the shared
mock contracts in both modules. With uv, Go 1.27, Python 3, Docker, curl and
OpenSSL, pull alpine:3.23 and opensandbox/execd:v1.1.0, then run
`cd opensandbox && sh local.sh go test -count=1 -v -run TestLocal`. Expect PASS after a
write/read in /tmp/work. The script creates an authenticated loopback
OpenSandbox 1.3.0 server with temporary SQLite state and removes it on exit.
Run only against an isolated local Docker engine. If interrupted, check
the atoll-request label and remove only your test instance. Cached images stay.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/isle/cover.webp" alt="A pine and a red pennant stand on a small island above the waves." width="640"></p>

| Adapter | Implemented | Lifecycle owner |
|---|---|---|
| [OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) Docker bridge, module `isle/opensandbox` | Official Go SDK v1.3.1, container, foreground commands via server proxy, file I/O through commands | Server timeout plus Atoll verification |
| [Fly Machines](https://fly.io/docs/machines/api/machines-resource/) | Machine creation, tagged lookup and forced removal, worker image starts its own connector | Atoll lease, no idle controller, restart disabled. Mock HTTP only |

Run <code>cd opensandbox && go test -v -run TestProviders</code> to follow this example with both adapters.

<p align="center"><a href="https://images.luminyra.dev/luminyra/github/isle/demo.webp"><img src="https://images.luminyra.dev/luminyra/github/isle/demo.webp" alt="Both mock providers create running instance one for request req. Looking up the request finds the same instance. After deletion, Get returns ErrMissing." width="760"></a></p>

Neither adapter advertises native file transfers, snapshots, pause or enforced
network restrictions. Reject templates requiring those features. A container
with a bridge network is for trusted local tests. Provider keys stay in the
controller. Keep credentials out of images, tags, shell input and files.
OpenSandbox Credential Vault is not enabled. Use Coffer for approved operations.

`opensandbox.New(origin, key)` and `isle.NewFly(origin, app, key)` take an
origin without /v1. Use TLS outside loopback. See
[opensandbox/local_test.go](opensandbox/local_test.go) for a minimal example.
Other adapters can reuse `HTTPClient`, `StatusError`, `ValidID` and
`RequestLabel` from the root module.
Use a distinct provider request ID per allocation. ErrUnknown requires lookup
by request ID before any decision. ErrMissing means absence at observation
time. Deletion must be verified by Get. Never retry Create blindly.
Errors wrap their cause, such as a network error or `context.Canceled`, so
compare them with `errors.Is`. `Instance.State` uses the `State` constants
(`pending`, `running`, `paused`, `stopped`, `terminated`, `failed`) for both
adapters and passes other provider states through in lowercase. Fly does not
use `Spec.Expires`; the controller deletes the machine.

## Output and provider identity

Exec returns stdout text. Adjacent output events are separated by a newline
unless the previous event ended in CR or LF. The 1 MiB bound includes
inserted separators. A nonzero exit returns an `*isle.CommandError` with
the exit code, the stdout and the first 64 KiB of stderr; it matches
ErrCommand, and `errors.AsType` retrieves it. Overflow returns ErrCommand.
Truncated streams return ErrUnknown. Do not use text execution for binary
files. BackendID identifies the API origin and, for Fly, the target app.
It never contains the provider API key. Controllers must additionally
distinguish separate accounts that share an endpoint.
