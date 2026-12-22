# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Identifier`, the interface of a provider that names its backend with `BackendID() string`. Controllers used to assert an anonymous interface, so an adapter with a misspelt method compiled and silently lost its identity; assert `var _ isle.Identifier = (*Provider)(nil)` instead, as opensandbox now does.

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
