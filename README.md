<img align="right" src="https://images.luminyra.dev/luminyra/github/isle/logo-v5.webp" alt="A windswept pine on a rocky islet." width="96" height="96">

# Isle

Go provider contracts for trusted, versioned templates. The root module uses
only the standard library and holds the contracts and shared helpers. The
OpenSandbox adapter, built on the official OpenSandbox Go SDK, is the separate
module `github.com/luminyra/isle/opensandbox`. Run `make check` for the tests and
mock contracts in both modules. With uv, Go 1.27, Python 3, Docker, curl and
OpenSSL, pull alpine:3.23, opensandbox/execd:v1.1.0 and opensandbox/egress:v1.1.7, then run
`cd opensandbox && sh local.sh go test -count=1 -v -run TestLocal`. Expect PASS after about a minute and a half:
the tests run and cancel commands, copy files, outlive an expiry and try networks a
sandbox must not reach. The script creates an authenticated loopback
OpenSandbox 1.3.0 server with temporary SQLite state and removes it on exit.
Run only against an isolated local Docker engine. If interrupted, check
the `isle-owner` label and remove only your test instance, whose owner is `isle-test`. Cached images stay.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/isle/cover.webp" alt="A pine and a red pennant stand on a small island above the waves." width="640"></p>

| Adapter | Implemented | Lifecycle owner |
|---|---|---|
| [OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) Docker bridge, module `isle/opensandbox` | Official Go SDK v1.3.1, container, foreground and background commands, files, extension and egress policies via the server's proxy | Server timeout plus Atoll verification |

Run <code>cd opensandbox && go test -v -run TestProvider</code> to follow this example with the mock OpenSandbox server.

<p align="center"><a href="https://images.luminyra.dev/luminyra/github/isle/demo.webp"><img src="https://images.luminyra.dev/luminyra/github/isle/demo.webp" alt="Both mock providers create running instance one for request req. Looking up the request finds the same instance. After deletion, Get returns ErrMissing." width="760"></a></p>

The adapter offers no snapshots or pause. A container shares the host's kernel:
run only code of people you trust on it. Provider keys stay in the
controller. Keep credentials out of images, tags, shell input, environment
variables and files. OpenSandbox Credential Vault is not enabled. Use Coffer
for approved operations.

## Commands, files and networks

A provider may implement more than the lifecycle; `Capabilities` says what, and
a `Spec` can require it.

| Interface | What it does |
|---|---|
| `Commander` | Starts a command in the background, returns its ID, reads its combined output from a byte offset, reports its exit code, cancels it and its children |
| `Files` | Uploads, downloads, lists and removes files, without a limit on size |
| `Extender` | Sets a later expiry |
| `Porter` | Says where HTTP requests and WebSockets for a port of a sandbox go |
| `EgressChecker` | Confirms that a sandbox's network policy is in effect |

`Start` that returns ErrUnknown may have started the command. Never run it
again blindly. A command that timed out and one that was canceled both report
exit code -1; compare its times to tell them apart.

`Spec.Egress` denies everything but the domains it allows, or, with `Public`,
allows everything but what it denies. Deny `isle.Internal()` and the public
addresses of your own hosts in either case: a denied network wins over an
allowed name that resolves into it. After Create, call `CheckEgress` and delete
the sandbox unless it returns nil. With OpenSandbox this requires
`[egress] mode = "dns+nft"`. In its default mode, `dns`, a sandbox reaches any
address directly, among them the unauthenticated agent of every other sandbox
on the bridge, where it can run commands as root. A sandbox without a policy
can do the same, so do not share a server with an application that creates them.

`Port` returns a URL that asks nobody who they are, for a controller that does.
With OpenSandbox it is the port on loopback where Docker publishes the
sandbox's agent, so the server must run on the same machine; the server's own
proxy drops cookies and the `Authorization` header. The ports 44772, 18080 and
18081 are OpenSandbox's own and refused. Refuse paths with `..` before you pass
a request on: they could lead to another port, and so to the agent, which runs
commands as root.

`Spec.DiskMiB` is passed on, but Docker enforces it only on some storage
drivers. Without support the server either refuses the sandbox or ignores the
limit. Measure it before you rely on it.

`opensandbox.New(origin, key, owner)` takes an origin without /v1. **Keep the
server on loopback.** Its proxy to the sandboxes checks no API key: whoever
reaches the server and knows a sandbox's ID runs commands in it as root. If it
must be elsewhere, put a reverse proxy in front that checks the
`OPEN-SANDBOX-API-KEY` header, which the adapter sends with every request, or
client certificates, and use HTTPS. On the server's own machine every local
user can do the same, so let nobody else log in there.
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
