<img align="right" src="https://images.luminyra.dev/luminyra/github/isle/logo-v5.webp" alt="A windswept pine on a rocky islet." width="96" height="96">

# Isle

Go provider contracts for trusted, versioned templates. The root module uses
only the standard library and holds the contracts and shared helpers. The
OpenSandbox adapter, built on the official OpenSandbox Go SDK, is the separate
module `github.com/luminyra/isle/opensandbox`. Run `make check` for the tests and
mock contracts in both modules. With uv, Go 1.27, Python 3, Docker, curl and
OpenSSL, pull alpine:3.23 and opensandbox/execd:v1.1.0, then run
`cd opensandbox && sh local.sh go test -count=1 -v -run TestLocal`. Expect PASS after a
write/read in /tmp/work. The script creates an authenticated loopback
OpenSandbox 1.3.0 server with temporary SQLite state and removes it on exit.
Run only against an isolated local Docker engine. If interrupted, check
the `isle-owner` label and remove only your test instance, whose owner is `isle-test`. Cached images stay.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/isle/cover.webp" alt="A pine and a red pennant stand on a small island above the waves." width="640"></p>

| Adapter | Implemented | Lifecycle owner |
|---|---|---|
| [OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) Docker bridge, module `isle/opensandbox` | Official Go SDK v1.3.1, container, foreground commands via server proxy, file I/O through commands | Server timeout plus Atoll verification |

Run <code>cd opensandbox && go test -v -run TestProvider</code> to follow this example with the mock OpenSandbox server.

<p align="center"><a href="https://images.luminyra.dev/luminyra/github/isle/demo.webp"><img src="https://images.luminyra.dev/luminyra/github/isle/demo.webp" alt="Both mock providers create running instance one for request req. Looking up the request finds the same instance. After deletion, Get returns ErrMissing." width="760"></a></p>

The adapter offers no native file transfers, snapshots or pause, and does not
advertise enforced network restrictions: it rejects templates that require them. A container
with a bridge network is for trusted local tests. Provider keys stay in the
controller. Keep credentials out of images, tags, shell input and files.
OpenSandbox Credential Vault is not enabled. Use Coffer for approved operations.

`opensandbox.New(origin, key, owner)` takes an origin without /v1. Use TLS outside loopback.
The owner names your application, such as `atoll`. See
[opensandbox/local_test.go](opensandbox/local_test.go) for a minimal example.
Other adapters can reuse `HTTPClient`, `StatusError`, `ValidID` and the label
constants from the root module.

Each sandbox carries three labels: `isle-owner` (the application),
`isle-request` (the request ID) and `isle-template`. `FindByRequest` finds only
the sandboxes of its own owner, so applications can share a server. When you
clean up a shared server, select by `isle-owner` first and never delete by
`isle-request` alone.

Use a distinct provider request ID per allocation. ErrUnknown requires lookup
by request ID before any decision. ErrMissing means absence at observation
time. Deletion must be verified by Get. Never retry Create blindly.
Errors wrap their cause, such as a network error or `context.Canceled`, so
compare them with `errors.Is`. `Instance.State` uses the `State` constants
(`pending`, `running`, `paused`, `stopped`, `terminated`, `failed`) and
passes other provider states through in lowercase.

## Output and provider identity

Exec returns stdout text. Adjacent output events are separated by a newline
unless the previous event ended in CR or LF. The 1 MiB bound includes
inserted separators. A nonzero exit returns an `*isle.CommandError` with
the exit code, the stdout and the first 64 KiB of stderr; it matches
ErrCommand, and `errors.AsType` retrieves it. Overflow returns ErrCommand.
Truncated streams return ErrUnknown. Do not use text execution for binary
files. A provider that implements `isle.Identifier` names its backend with
`BackendID`, here the API origin and the owner.
It never contains the provider API key. Controllers must additionally
distinguish separate accounts that share an endpoint.
