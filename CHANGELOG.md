# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes.

## [Unreleased]

## [1.0.0] - 2026-12-15

### Security

- Reasons quoted the rejected value (`path '/home/x/.env' denied`, `domain 'internal.corp' not
  allowed`), and reasons reach every audit sink and debug log; a URL can carry a token. Reasons now
  name only the rule (`path denied`, `domain not allowed`, `scheme not allowed`).
- Arguments nested deeper than 20 levels were skipped by the default checks; they are now refused,
  as are arguments with more than 10,000 values.
- Mapping keys and `bytes` values were not checked; they are now checked like other strings.
- Internal addresses written as `//host`, `\\host`, `host:port`, a bare IP, `[::1]` or `http:\\host` slipped
  past the default block; they are now caught. So are NAT64, 6to4 and Teredo IPv6 addresses that carry a
  private IPv4 address, names under `.internal`, `.local`, `.localdomain`, `.home.arpa` and `.lan`, and the
  wildcard-DNS services `nip.io`, `sslip.io`, `xip.io`, `traefik.me`, `localtest.me`, `lvh.me`, `vcap.me`.
- Traversal percent-encoded more than once (`%252e%252e`) or written as overlong UTF-8 (`%c0%ae`) is detected.
- A crafted path could make glob matching run for minutes (regular-expression backtracking). Globs are
  now matched in linear time, checked against the regex meaning by a property test.
- More internal-URL spellings in text were missed: a quote or bracket in the user part
  (`http://x'@169.254.169.254/`), web schemes with one slash or none (`http:/127.0.0.1`,
  `http:127.0.0.1`), punctuation around the host (`(http://127.0.0.1)`), URLs inside URLs, the
  IPv4-compatible form `[::127.0.0.1]` and local-use NAT64 (`64:ff9b:1::/48`). URL search is linear
  in the text length.
- Deny globs could be bypassed on Windows with `secret./key`, `secret /key`, `secret/key::$DATA` or a
  `\\?\` / `\\.\` prefix; these now match like the file Windows opens.
- A rule on a dotted name (`opts.url`) was skipped when the model sent a list (`opts: [{url: ...}]`);
  every item is now checked.
- `10**400` in a `number` argument raised `OverflowError` instead of being checked; `max = nan` (or
  `inf`) in the configuration switched the limit off and is now refused.

### Changed

- Deny globs match case-insensitively (Windows and macOS file names ignore case); allow globs stay
  case-sensitive.
- URLs longer than 8,192 and paths longer than 4,096 characters are refused; values in messages are
  cut to 80 characters.
- New public function `glob_match`.
- `find_urls` returns each URL as scheme and authority (user info, host, port), without the path.

### Stability

From 1.0.0 this package follows Semantic Versioning; see "Stability" in the README. SECURITY.md: the previous minor release also gets security fixes for six months; deprecation and Python support rules are written down. Reason codes are part of the API.

## [0.1.0] - 2026-12-14

### Added

- `ArgsGuard`: per-tool argument rules from code or the `[args]` section of tooljigi.toml: `path` (globs),
  `url` (schemes, domain allow and deny lists), `number` (min, max, integer), `string` (length, pattern,
  choices), `required`, `extra = "deny"`, dotted names for nested arguments.
- Default blocks for every string argument: private, loopback, link-local, reserved and metadata addresses
  (including obfuscated IPv4 forms and backslash tricks), and `..` path traversal (also percent-encoded).
- `@guard.validate` decorator (sync and async) and the gate contract for tooljigi.
- Helpers: `check_url`, `check_path`, `is_internal_host`, `has_traversal`, `find_urls`, `url_hosts`.

[Unreleased]: https://github.com/DavidLeeeee/tool-args/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/DavidLeeeee/tool-args/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/DavidLeeeee/tool-args/releases/tag/v0.1.0
