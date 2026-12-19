# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
