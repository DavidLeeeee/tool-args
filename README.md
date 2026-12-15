# tool-args

**Argument checks for AI agent tool calls.** Declare what each argument may be (folders, domains, number ranges, string formats) and block the classic agent attacks by default: URLs pointing at private networks or cloud metadata (SSRF), and `../` paths (path traversal). Deterministic: no DNS, no filesystem access. Zero runtime dependencies.

[![PyPI](https://img.shields.io/pypi/v/tool-args)](https://pypi.org/project/tool-args/)
[![Python](https://img.shields.io/pypi/pyversions/tool-args)](https://pypi.org/project/tool-args/)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

```bash
pip install tool-args
```

Part of the [tooljigi](https://github.com/DavidLeeeee/tooljigi) family; works on its own.

## Quick start

```python
from tool_args import ArgsGuard, ArgumentRejected

guard = ArgsGuard({
    "read_file": {"args": {"path": {"type": "path", "globs": ["docs/**"], "required": True}}},
    "fetch": {"args": {"url": {"type": "url", "domains": ["*.example.com"], "schemes": ["https"]}}},
    "transfer": {"extra": "deny", "args": {"amount": {"type": "number", "min": 0, "max": 1000}}},
})

@guard.validate
def read_file(path: str) -> str: ...

read_file("docs/guide.md")       # ok
read_file("../../etc/passwd")    # ArgumentRejected: read_file.path: path traversal (..)
```

## Default blocks (every tool, every string argument, nested too)

| Blocked | Examples |
| --- | --- |
| Private, loopback, link-local, reserved and shared addresses | `http://127.0.0.1`, `http://10.0.0.5`, `http://[::1]`, `http://100.64.0.1` |
| Cloud metadata | `http://169.254.169.254/latest/meta-data/`, `http://metadata.google.internal/` |
| Obfuscated IPv4 | `http://2130706433/`, `http://0x7f.1/`, `http://017700000001/`, `http://127.1/` |
| Parser confusion | `http://evil.com\@127.0.0.1/` (both readings are checked) |
| Path traversal | `../x`, `a\..\b`, `%2e%2e/x`, `..%2f` |

URLs are found anywhere in a string (`"summarize http://169.254.169.254/…"`). Turn the defaults off for one tool with `defaults = false` (for example a code-writing tool), or everywhere with `block_internal_urls = false` / `block_traversal = false`.

## Rule types

| `type` | Keys |
| --- | --- |
| `path` | `globs` (allowed; `*` inside a folder, `**` across folders), `deny_globs` |
| `url` | `schemes` (default `https`, `http`), `domains` (`api.github.com`, `*.example.com`), `deny_domains` |
| `number` | `min`, `max`, `integer` |
| `string` | `max_length`, `pattern` (full match), `choices` |
| `any` | only `required` |

Every rule takes `required = true`. Dotted names reach nested arguments (`options.callback`), also through lists (`targets.url` checks the `url` of every item of a list `targets`); list values are checked item by item. `min` and `max` must be finite numbers. Per tool: `extra = "deny"` rejects arguments with no rule. Tool names may use `*` and `?`.

## With tooljigi

```toml
# tooljigi.toml
[args.tools.read_file.args.path]
type = "path"
globs = ["docs/**"]

[args.tools.fetch.args.url]
type = "url"
domains = ["*.example.com"]
```

```python
from tooljigi import Jigi
from tool_args import ArgsGuard

jigi = Jigi.from_file("tooljigi.toml", gates=[..., ArgsGuard])
```

Denials read like `invalid_argument:url: private or internal address`.

## Limits

- **No DNS.** A public name that resolves to a private address (DNS rebinding) is not caught; use a `domains` allow list for tools that fetch URLs. Names that are internal by definition (`.internal`, `.local`, `.localdomain`, `.home.arpa`, `.lan`, `localhost`) and public wildcard-DNS services (`nip.io`, `sslip.io`, `xip.io`, `traefik.me`, `localtest.me`, `lvh.me`, `vcap.me`) are refused without a lookup.
- **No filesystem.** Paths are checked as text: symlinks are not followed. Combine with a sandbox or a chroot-like tool root.
- **What the default block catches:** `scheme://` URLs anywhere in a string (also `scheme:\\`), and strings that are only a host with a port or a path (`//10.0.0.5/x`, `localhost:8080`, `127.0.0.1:6379`) or only an IP. Addresses in every spelling: decimal, hex, octal, IPv4-mapped, NAT64, 6to4 and Teredo IPv6. Traversal also when percent-encoded (repeatedly) or overlong UTF-8. Mapping keys and bytes are checked like values.
- **What cannot be checked is refused:** arguments nested deeper than 20 levels or holding more than 10,000 values, URLs over 8,192 and paths over 4,096 characters.
- **Globs:** allow globs match case-sensitively, deny globs the way Windows and macOS open files: case-insensitively, and ignoring `\\?\` / `\\.\` prefixes, trailing dots and spaces in names, and `:stream` suffixes (`secret./key`, `secret/key::$DATA` and `\\?\C:\app\secret\key` all match `**/secret/**`). Windows 8.3 short names (`SECRET~1`) cannot be recognized without the file system: deny whole folders with an allow list (`globs`) instead. Matching runs in linear time, whatever the path.
- **URLs in text:** the default check finds `http:/host` and `http:host` (browsers read them as `http://host`), URLs inside URLs (`?next=http://127.0.0.1`), and reads an authority both cut at a quote and whole (`http://x'@169.254.169.254` reaches 169.254.169.254).

OWASP Top 10 for Agentic Applications: **ASI02** (tool misuse and exploitation: SSRF, path traversal through tool arguments) and **ASI05** (unexpected code execution through unsafe arguments).

## Stability

From 1.0.0 this package follows [Semantic Versioning](https://semver.org/). The public API is everything exported in `__all__`, plus the `[args]` section. Breaking changes come only in a new major version; something to be removed first warns (`DeprecationWarning`) for at least one minor release. Security fixes go to the latest minor release, and for six months to the one before it (see [SECURITY.md](SECURITY.md)). Reason codes (the part of a reason before `:` or ` (`) are part of the API; the details after them are not.

## License

[Apache-2.0](LICENSE)
