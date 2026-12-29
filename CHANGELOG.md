# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [opensandbox 0.5.1] - 2026-12-29

Released as `opensandbox/v0.5.1`.

### Dependencies

- [`opensandbox`](https://github.com/luminyra/isle/compare/opensandbox/v0.5.0...opensandbox/v0.5.1) updates its Go module dependencies, including `isle v0.8.0`.

## [0.8.0] - 2026-12-29

Released as `v0.8.0`.

### Fixed

- Template names may include internal dots, independently of the existing request and instance ID rules.

## [opensandbox 0.5.0] - 2026-12-27

Released as `opensandbox/v0.5.0`.

### Added

- The Docker provider reports work container statistics through isle.StatsProvider, excluding the network sidecar.

## [0.7.0] - 2026-12-27

Released as `v0.7.0`.

### Added

- Providers can implement StatsProvider to report the CPU, memory, PID and block I/O counters of a running workload.

## [opensandbox 0.4.0] - 2026-12-27

Released as `opensandbox/v0.4.0`.

### Added

- opensandbox: background commands, files, extension, egress policies, disk limits, ports and the version of the server, as isle v0.6.0 describes them. `WithIsolation("kata")` states how the server isolates its sandboxes, which its API does not report.
- `opensandbox/docker`: a provider that starts sandboxes on a Docker Engine by itself, with OpenSandbox's agent and network sidecar and without its server. The agent and the sidecar ask for tokens that the sandbox does not know, the agent is mounted read-only, and a sidecar that dies is not started again. It needs Docker 28.

### Changed

- opensandbox/docker: both containers of a sandbox share one process of containerd's, which saves about 4 MiB for each sandbox.
- opensandbox: `List` reads at most 1 MiB and 5000 entries, and returns `ErrTooLarge` beyond. A forged answer of 15 MiB used to take gigabytes of memory.
- opensandbox: the agent's log is turned off. It put every command line, and whatever a sandbox sent its own agent, into Docker's log of the container.
- opensandbox: the documentation says that the server's proxy to the sandboxes checks no API key. Keep the server on loopback, or behind a proxy that checks it.
- opensandbox: `local.sh` pins the images of the agent and the egress sidecar by digest.
- opensandbox: a sandbox runs until the server deletes it at its expiry. It used to run `sleep` for its original lifetime, so an extended one would have ended early.
- opensandbox: names of environment variables that start with `OPENSANDBOX_` or `EXECD_` are refused, because the server passes some of them to the egress sidecar.
- opensandbox: `local.sh` runs the server with `dns+nft` egress and publishes sandbox ports on loopback only.
- opensandbox: replacing a file by an upload keeps its mode.
- opensandbox: reading a command's output does not load all that follows into the sandbox's memory, which ended small sandboxes with long outputs. Reading past the end returns nothing, also while the command prints.
- opensandbox: use the agent `opensandbox/execd:release-1.3.0` or later. `v1.1.0`, which the example configuration of server 1.3.0 names, keeps a connection and about 50 KB of the sandbox's memory for every request. `local.sh` runs the former.
- opensandbox: a background command that uses up the sandbox's memory is ended itself. Before, the kernel now and then chose the sandbox.
- opensandbox: `Exec` returns the output without the newline at its end, whichever release of the agent runs.
- opensandbox: `Exec`, `Commander` and `Files` are now methods of an embedded value, which `opensandbox/docker` shares. Calls stay the same.
- opensandbox requires isle v0.6.0.

## [0.6.0] - 2026-12-27

Released as `v0.6.0`.

### Added

- `Commander`: commands that run in the background. Start one, read its output from a byte offset, ask for its exit code, cancel it with its children.
- `Files`: upload, download, list and remove files of any content.
- `Extender`: give a sandbox a later expiry.
- `Egress` in `Spec` and `EgressChecker`: which networks a sandbox may reach, and whether that is in effect. `ErrUnenforced` says it is not, or that nobody can tell; delete the sandbox then. `Internal()` lists the private, loopback, link-local, metadata, shared, multicast and reserved networks of IPv4 and IPv6 to deny.
- `Spec.Env` and `Spec.DiskMiB`. A backend may accept a disk limit and not enforce it.
- `Versioner`: the version of the backend, to tell when it changed.
- `Capabilities` say whether a provider has background commands, files, extension and egress policies.
- `ErrTooLarge`: an answer longer than the adapter reads.
- `Credential` and `Spec.Credentials`: headers that the provider adds to some of a sandbox's HTTPS requests, whose values nothing in the sandbox reads. `opensandbox/docker` offers it.
- `Warmer` and `Spare`: a provider that keeps sandboxes which run already, so that `Create` hands one out. `opensandbox/docker` does, in 50 to 250 ms, also many at once.
- `Reaper`: a provider that deletes expired sandboxes only when it is told to, such as `opensandbox/docker`.
- `Porter` and `Capabilities.Ports`: where HTTP requests and WebSockets for a port of a sandbox go. opensandbox: `Port` leads through the agent that Docker publishes on loopback, and refuses the ports of OpenSandbox itself.

## [opensandbox 0.3.0] - 2026-12-23

Released as `opensandbox/v0.3.0`.

### Changed

- **Breaking:** opensandbox: `New(origin, key, owner)` takes the name of the application, such as `"atoll"`. The provider labels its sandboxes `isle-owner=<owner>` and `FindByRequest` finds only those. Before, the sandboxes of two applications on one server looked the same, so a cleanup by label could delete the other's.
- **Breaking:** opensandbox: `BackendID` is `opensandbox:<origin>/v1#<owner>`, as requests are now found per owner. A controller that stored the old value sees another backend, which is right: it cannot find the old sandboxes.
- opensandbox requires isle v0.5.0, for the labels and `Identifier`.

## [0.5.0] - 2026-12-23

Released as `v0.5.0`.

### Added

- `Identifier`, the interface of a provider that names its backend with `BackendID() string`. Controllers used to assert an anonymous interface, so an adapter with a misspelt method compiled and silently lost its identity; assert `var _ isle.Identifier = (*Provider)(nil)` instead, as opensandbox now does.
- `TemplateLabel` and `OwnerLabel`, for adapters.

### Changed

- **Breaking:** the labels no longer carry atoll's name: `RequestLabel` is `isle-request` instead of `atoll-request`, and the template is under `isle-template` instead of `atoll-template`.

**Upgrading with running sandboxes.** This release neither finds nor recognizes sandboxes labelled by an earlier one: `FindByRequest` returns `ErrMissing` for them, and `Get` returns them with an empty `Request`. A missing result therefore proves nothing until they are gone:

1. Stop admitting new work and let the *old* version release its sandboxes. atoll enforces this: it refuses to start with `ErrBackend` while leases of the old backend are active.
2. List what is left on the server. `atoll-request` is a UUID on atoll's sandboxes and starts with `berth-` on berth's, so check the prefix before deleting on a shared server.

   ```sh
   page=1
   while :; do
     body=$(curl -fsS -H "OPEN-SANDBOX-API-KEY: $KEY" "$ORIGIN/v1/sandboxes?page=$page&pageSize=100") || break
     printf '%s' "$body" | jq -r '.items[] | select(.metadata["atoll-request"]) | [.id, .status.state, .metadata["atoll-request"]] | @tsv'
     printf '%s' "$body" | jq -e .pagination.hasNextPage >/dev/null || break
     page=$((page + 1))
   done
   ```

3. Upgrade once the list holds none of yours. OpenSandbox also deletes each sandbox when its timeout ends, so waiting out the longest lifetime (atoll's `leases.ttl`, one hour for berth) empties it too.

### Removed

- **Breaking:** remove the interfaces `Files`, `Snapshots` and `Pauser` and the fields `Files`, `Snapshots` and `Pause` of `Capabilities`. No adapter ever implemented them and no controller used them. Drop the fields from `Spec.Require`; a program that needs such a feature declares the interface itself. A controller that hashes `Spec.Require`, as atoll does for its template revision, gets a new hash.

## [opensandbox 0.2.1] - 2026-12-21

Released as `opensandbox/v0.2.1`.

### Changed

- opensandbox requires isle v0.4.0, which removes the Fly Machines adapter; its provider test covers OpenSandbox alone.

## [0.4.0] - 2026-12-21

Released as `v0.4.0`.

### Removed

- **Breaking:** remove the Fly Machines adapter (`Fly`, `NewFly`). OpenSandbox, in the module `isle/opensandbox`, is the only adapter; the root module keeps the contracts and the shared `HTTPClient`, `StatusError`, `ValidID` and `RequestLabel` helpers.

## [opensandbox 0.2.0] - 2026-12-20

Released as `opensandbox/v0.2.0`.

### Changed

- opensandbox: a command that exits with a nonzero code returns an `*isle.CommandError` with the exit code, the stdout and the first 64 KiB of stderr, instead of a bare `isle.ErrCommand`; it still matches `isle.ErrCommand` with `errors.Is`.
- opensandbox: `ErrUnknown` wraps its cause, such as a network error, `context.Canceled` or a bad event, so compare errors with `errors.Is`.
- opensandbox: sandbox states map onto the isle `State` constants: `Pausing` is `paused` and `Stopping` is `stopped`.
- opensandbox requires isle v0.3.0.

## [0.3.0] - 2026-12-20

Released as `v0.3.0`.

### Added

- `CommandError`, a failed command's exit code and output, which matches `ErrCommand`.
- `State` constants for `Instance.State`: `pending`, `running`, `paused`, `stopped`, `terminated` and `failed`.
- Doc comments for every exported identifier.

### Changed

- Fly: `ErrUnknown` wraps its cause, such as a network error, `context.Canceled` or a decoding error, so compare errors with `errors.Is`.
- Fly: machine states map onto the `State` constants, so `destroyed` is now `terminated`, `created` and `starting` are `pending`, and `suspended` is `paused`.

### Fixed

- Fly: the body of an error response is read before closing, so the connection is reused.

## [opensandbox 0.1.1] - 2026-12-19

Released as `opensandbox/v0.1.1`.

### Changed

- opensandbox requires the latest releases of its dependencies and builds an `isle.Instance` with field names.

## [0.2.0] - 2026-12-15

Released as `v0.2.0` and `opensandbox/v0.1.0`.

- The OpenSandbox adapter moved to the module `github.com/luminyra/isle/opensandbox`: replace `isle.NewOpenSandbox(origin, key)` with `opensandbox.New(origin, key)`. The root module now uses only the standard library.
- Added `HTTPClient`, `StatusError`, `ValidID` and `RequestLabel` for adapters outside the root module.

## [0.1.0] - 2026-12-15

Released as `v0.1.0`.

- First release.
