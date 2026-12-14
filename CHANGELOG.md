# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added

- `ArgsGuard`: per-tool argument rules from code or the `[args]` section of tooljigi.toml: `path` (globs),
  `url` (schemes, domain allow and deny lists), `number` (min, max, integer), `string` (length, pattern,
  choices), `required`, `extra = "deny"`, dotted names for nested arguments.
- Default blocks for every string argument: private, loopback, link-local, reserved and metadata addresses
  (including obfuscated IPv4 forms and backslash tricks), and `..` path traversal (also percent-encoded).
- `@guard.validate` decorator (sync and async) and the gate contract for tooljigi.
- Helpers: `check_url`, `check_path`, `is_internal_host`, `has_traversal`, `find_urls`, `url_hosts`.

[Unreleased]: https://github.com/DavidLeeeee/tool-args/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/DavidLeeeee/tool-args/releases/tag/v0.1.0
