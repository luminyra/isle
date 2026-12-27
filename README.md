<img align="right" src="https://images.luminyra.dev/luminyra/github/isle/logo-v5.webp" alt="A windswept pine on a rocky islet." width="96" height="96">

# Isle

Go provider contracts for trusted, versioned templates. The root module uses
only the standard library and holds the contracts and shared helpers. The
module `github.com/luminyra/isle/opensandbox` has two adapters, which share the
code that talks to a sandbox:

- `opensandbox/docker` starts sandboxes on a Docker Engine of its own machine.
  It uses OpenSandbox's agent and network sidecar, and no server.
- `opensandbox` uses an OpenSandbox server, through the official Go SDK.

Run `make check` for the tests of both modules. The tests with real sandboxes
need Docker 28 or later, and take under two minutes:

```sh
cd opensandbox
ISLE_DOCKER=/var/run/docker.sock go test -count=1 -v -run TestLocal ./docker
sh local.sh go test -count=1 -v -run TestLocal .   # the server's; needs uv, Python 3, curl and OpenSSL
```

They run and cancel commands, copy files, outlive an expiry and try networks that
a sandbox must not reach. `local.sh` starts an OpenSandbox 1.3.0 server on
loopback and removes it on exit. If a run is interrupted, remove the containers
whose label `isle-owner` starts with `isle-test`. Cached images stay.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/isle/cover.webp" alt="A pine and a red pennant stand on a small island above the waves." width="640"></p>

| Adapter | Needs | Who deletes an expired sandbox |
|---|---|---|
| `isle/opensandbox/docker` | Docker 28 or later on the same machine | The controller, by calling `Reap` |
| `isle/opensandbox` | An [OpenSandbox](https://github.com/opensandbox-group/OpenSandbox) server 1.3.0 with Docker | The server |

Both offer foreground and background commands, files, extension, ports and egress policies.

The local Docker adapter also implements `isle.StatsProvider`. Call
`provider.Stats(ctx, instance.ID)` to sample the running work container without
its network sidecar. CPU is a percentage of one core and may be nil on the
first reading. Memory is the working set in bytes. PIDs, CPU and memory limits
and cumulative block I/O are included. Allow a few seconds for Docker to take
two CPU readings. Sampling does not extend the sandbox lifetime.

Run <code>cd opensandbox && go test -v -run TestProvider</code> to follow this example with the mock OpenSandbox server.

<p align="center"><a href="https://images.luminyra.dev/luminyra/github/isle/demo.webp"><img src="https://images.luminyra.dev/luminyra/github/isle/demo.webp" alt="Both mock providers create running instance one for request req. Looking up the request finds the same instance. After deletion, Get returns ErrMissing." width="760"></a></p>

Neither adapter offers snapshots or pause. A container shares the host's kernel:
run only code of people you trust on it. Provider keys stay in the
controller. Keep credentials out of images, tags, shell input, environment
variables and files: `opensandbox/docker` adds them to requests outside the
sandbox, as [below](#credentials), and Coffer carries out single approved
operations.

## Without a server

`docker.New(docker.Config{Owner: "atoll"})` needs the socket of the Docker Engine,
which makes its user root on the machine. A sandbox is two containers. The
sidecar owns the network, enforces the policy and publishes the agent on
loopback; the sandbox shares that network, has no right to change it, and starts
once the policy is in force. A sandbox takes a few tenths of a second to start,
longer when many start at once, and about 13 MiB of memory with all that Docker
needs for it. The two containers share one process of containerd's.

- **Every way in asks for a token.** The agent, and with it the ports of the
  sandbox, and the sidecar each have one, which the sandbox does not know. The
  tokens are labels of the sidecar: whoever may use Docker reads them.
- **The agent is read-only**, mounted from its image, so that a sandbox cannot
  fill the disk there.
- **A request gets one sandbox**, however often it is made: the containers' names
  follow from the owner and the request.
- **Spares start at once.** `Warm` keeps sandboxes that run already, by their
  `Spec`, and `Create` hands one out by renaming its containers, in 50 to 250 ms
  also when many are asked for. Nobody used a spare before. They hold the memory
  of any other sandbox, and expire two minutes after the last `Warm`.
- **Nothing expires by itself.** Call `Reap` every minute or so. While the
  controller is down, sandboxes outlive their expiry.
- **A sidecar that dies ends the network**, and `Get` reports the sandbox as
  failed. It is not started again: it would then allow whatever name servers the
  sandbox wrote into `/etc/resolv.conf`, which the two share.

## Credentials

`Spec.Credentials` has the provider add a header to some of a sandbox's HTTPS
requests, by host, method and path, once they left the sandbox. Only
`opensandbox/docker` offers it.

- **Nothing in the sandbox reads the value**, and neither does `docker inspect`.
  The sidecar keeps it in memory. If it dies, the sandbox fails.
- **A value goes to its host alone.** A request that names another host than its
  connection does is refused. OpenSandbox's sidecar leaves that check off, as an
  experimental setting; the adapter turns it on. Test it again with another image.
- **Whatever runs in the sandbox can use the credential**, for all that its paths
  allow. A host that repeats in its answers what it was sent gives the value away.
- The sidecar reads the requests to these hosts, with a certificate that is made
  for the sandbox and added to those it trusts. Python, Node, Git, curl and what
  uses the system's list take it; a program with a list of its own does not.
- The sidecar then takes about 60 MiB of memory, and a second or two more to start.

To let a sandbox fetch one private repository and not push to it, allow the
paths `/OWNER/REPO.git/info/refs` for GET and `/OWNER/REPO.git/git-upload-pack`
for POST.

## Commands, files and networks

A provider may implement more than the lifecycle; `Capabilities` says what, and
a `Spec` can require it.

| Interface | What it does |
|---|---|
| `Commander` | Starts a command in the background, returns its ID, reads its combined output from a byte offset, reports its exit code, cancels it and its children |
| `Files` | Uploads, downloads, lists and removes files, without a limit on size |
| `Extender` | Sets a later expiry |
| `Porter` | Says where HTTP requests and WebSockets for a port of a sandbox go |
| `Warmer` | Keeps sandboxes that run already, for `Create` to hand out |
| `Reaper` | Deletes the sandboxes that expired, for a provider that does not by itself |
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

`Port` returns a way for the controller alone, which must ask visitors who they
are. It leads to the port on loopback where Docker publishes the sandbox's agent,
so Docker must be on the same machine; an OpenSandbox server's own proxy drops
cookies and the `Authorization` header. The ports 44772, 18080 and 18081 are
OpenSandbox's own and refused. Refuse paths with `..` before you pass a request
on: they could lead to another port.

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
