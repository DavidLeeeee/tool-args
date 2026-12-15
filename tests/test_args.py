from __future__ import annotations

import asyncio
import functools
from dataclasses import dataclass, field
from typing import Any

import pytest

from tool_args import (
    ArgsGuard,
    ArgumentRejected,
    Rule,
    ToolRules,
    Violation,
    check_path,
    check_url,
    find_urls,
    has_traversal,
    is_internal_host,
    normalize_path,
    url_hosts,
)

# ------------------------------------------------------------------- URLs


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://localhost:8080/admin",
        "http://LOCALHOST./",
        "http://api.localhost/",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0x7f.1/",
        "http://017700000001/",
        "http://127.1/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[fd00:ec2::254]/",
        "http://224.0.0.1/",
    ],
)
def test_internal_addresses_are_blocked(url: str) -> None:
    assert check_url(url) == "private or internal address"


@pytest.mark.parametrize("url", ["https://api.github.com/repos", "http://8.8.8.8/", "https://xn--bcher-kva.example/"])
def test_public_addresses_pass(url: str) -> None:
    assert check_url(url) is None


def test_url_rules() -> None:
    assert check_url(3) == "not a URL string"
    assert check_url("http://a.com/x y") is not None
    assert check_url("http://a.com\\@127.0.0.1/").startswith("malformed")
    assert check_url("http://a.com:99999/") == "malformed URL"
    assert check_url("http://[bad/") == "malformed URL"
    assert check_url("ftp://a.com/") == "scheme 'ftp' not allowed"
    assert check_url("a.com/path") == "scheme '(none)' not allowed"
    assert check_url("http:///path") == "URL has no host"
    assert check_url("http://127.0.0.1/", block_internal=False) is None
    allow = {"domains": ["api.github.com", "*.example.com"]}
    assert check_url("https://api.github.com/x", **allow) is None
    assert check_url("https://docs.example.com/", **allow) is None
    assert check_url("https://example.com/", **allow) == "domain 'example.com' not allowed"
    assert check_url("https://evil.com/", **allow) == "domain 'evil.com' not allowed"
    assert check_url("https://API.GitHub.com./", **allow) is None
    assert check_url("https://ads.example.com/", deny_domains=["*.example.com"]) == "domain 'ads.example.com' denied"
    assert check_url("https://bücher.example/", domains=["xn--bcher-kva.example"]) is None


def test_hosts_helpers() -> None:
    assert url_hosts("http://evil.com\\@127.0.0.1/") == {"evil.com", "127.0.0.1"}
    assert url_hosts("http://[bad") == set() and url_hosts("http:///x") == set()
    assert find_urls("see http://a.com/x, and 'https://b.com'") == ["http://a.com", "https://b.com'", "https://b.com"]
    assert is_internal_host("metadata") and not is_internal_host("example.com")
    assert not is_internal_host("1.2.3.4.5")


# ------------------------------------------------------------------ paths


def test_paths() -> None:
    for bad in ("../etc/passwd", "docs/../../x", "a\\..\\b", "..", "docs/%2e%2e/x", "a/..%2fb", "%2E%2E"):
        assert has_traversal(bad), bad
    for ok in ("wait...", "a..b", "docs/file..md", "..."):
        assert not has_traversal(ok), ok
    assert normalize_path(".\\docs//./a.md") == "docs/a.md" and normalize_path("/x/./y") == "/x/y"
    assert check_path(3) == "not a path string"
    assert check_path("a\x00b") == "malformed path (NUL)"
    assert check_path("../x") == "path traversal (..)"
    globs = ["docs/**", "/data/*.csv", "notes/?.txt"]
    assert check_path("docs/a/b/c.md", globs=globs) is None
    assert check_path("docs", globs=["docs/**"]) == "path 'docs' outside the allowed folders"
    assert check_path("/data/x.csv", globs=globs) is None
    assert check_path("/data/sub/x.csv", globs=globs) == "path '/data/sub/x.csv' outside the allowed folders"
    assert check_path("notes/a.txt", globs=globs) is None
    assert check_path("**/secret", globs=["**/secret"]) is None
    assert check_path("a/b/secret", globs=["**/secret"]) is None
    assert check_path("docs/.env", globs=globs, deny_globs=["**/.env"]) == "path 'docs/.env' denied"
    assert check_path("../x", block_traversal=False) is None


# ------------------------------------------------------------------ guard

CONFIG: dict[str, Any] = {
    "tools": {
        "read_file": {"args": {"path": {"type": "path", "globs": ["docs/**"], "required": True}}},
        "fetch": {"args": {"url": {"type": "url", "domains": ["*.example.com"], "schemes": ["https"]}}},
        "transfer": {
            "extra": "deny",
            "args": {
                "amount": {"type": "number", "min": 0, "max": 1000, "integer": True},
                "currency": {"type": "string", "choices": ["KRW", "USD"]},
                "memo": {"type": "string", "max_length": 10, "pattern": "[a-z ]*"},
                "options.callback": {"type": "url"},
            },
        },
        "write_*": {"defaults": False},
        "any_*": {"args": {"x": {"type": "any", "required": True}}},
    }
}


@dataclass
class Ctx:
    tool: str
    args: Any = field(default_factory=dict)
    phase: str = "call"


def reasons(guard: ArgsGuard, tool: str, args: Any) -> list[str]:
    return [f"{v.argument}: {v.reason}" for v in guard.violations(tool, args)]


def test_rules_per_tool() -> None:
    g = ArgsGuard.from_config(CONFIG)
    assert reasons(g, "read_file", {"path": "docs/a.md"}) == []
    assert reasons(g, "read_file", {}) == ["path: required"]
    assert reasons(g, "read_file", {"path": ["docs/a", "/etc/x"]}) == [
        "path: path '/etc/x' outside the allowed folders"
    ]
    assert reasons(g, "fetch", {"url": "http://a.example.com"}) == ["url: scheme 'http' not allowed"]
    assert (
        reasons(
            g, "transfer", {"amount": 5, "currency": "KRW", "memo": "rent", "options": {"callback": "https://x.com"}}
        )
        == []
    )
    assert reasons(g, "transfer", {"amount": True}) == ["amount: not a number"]
    assert reasons(g, "transfer", {"amount": 1.5}) == ["amount: not a whole number"]
    assert reasons(g, "transfer", {"amount": -1}) == ["amount: -1 is below 0"]
    assert reasons(g, "transfer", {"amount": 5000}) == ["amount: 5000 is above 1000"]
    assert reasons(g, "transfer", {"amount": float("nan")}) == ["amount: not a number"]
    assert reasons(g, "transfer", {"currency": 3}) == ["currency: not a string"]
    assert reasons(g, "transfer", {"currency": "EUR"}) == ["currency: not one of the allowed values"]
    assert reasons(g, "transfer", {"memo": "x" * 11}) == ["memo: longer than 10 characters"]
    assert reasons(g, "transfer", {"memo": "RENT"}) == ["memo: does not match the pattern"]
    assert reasons(g, "transfer", {"to": "x"}) == ["to: unexpected argument"]
    assert reasons(g, "transfer", {"options": "flat"}) == []
    assert reasons(g, "any_tool", {"x": object()}) == []
    assert reasons(g, "unknown", None) == []


def test_default_blocks_everywhere() -> None:
    g = ArgsGuard()
    found = reasons(
        g,
        "summarize",
        {"text": "see http://169.254.169.254/latest and http://evil.com\\@127.0.0.1/", "files": ["a/../../b"], "n": 3},
    )
    assert found == ["text: private or internal address", "files[0]: path traversal (..)"]
    assert reasons(g, "summarize", {"text": "public https://example.com and dots..."}) == []
    deep: Any = "x"
    for _ in range(30):
        deep = {"a": deep}
    deep_bad: Any = "../x"
    for _ in range(30):
        deep_bad = [deep_bad]
    too_deep = reasons(g, "t", {"deep": deep, "deep_bad": deep_bad})
    assert too_deep and all(r.endswith("nested deeper than 20 levels") for r in too_deep)  # refused, never skipped
    off = ArgsGuard.from_config({"block_internal_urls": False, "block_traversal": False})
    assert reasons(off, "t", {"u": "http://127.0.0.1", "p": "../x"}) == []
    assert reasons(ArgsGuard.from_config(CONFIG), "write_file", {"content": "../x http://127.0.0.1"}) == []


def test_gate_contract() -> None:
    g = ArgsGuard.from_config(CONFIG)
    assert g.check(Ctx("read_file", {"path": "docs/a.md"})) is None
    assert g.check(Ctx("read_file", {"path": "/etc/passwd"})) == {
        "verdict": "deny",
        "reason": "invalid_argument:path: path '/etc/passwd' outside the allowed folders",
    }
    assert g.check(Ctx("read_file", None, phase="list")) is None
    assert g.check(Ctx("t", ["not", "a", "mapping"]))["verdict"] == "deny"  # type: ignore[index]
    assert g.check(Ctx("t", None)) is None
    assert g.name == "args" and g.config_section == "args"
    assert str(Violation("t", "a", "bad")) == "t.a: bad"


def test_config_errors() -> None:
    bad: list[tuple[dict[str, Any], type[Exception], str]] = [
        ({"tool": {}}, ValueError, "unknown key"),
        ({"tools": {"t": 3}}, TypeError, "must be a table"),
        ({"tools": {"t": {"path": {}}}}, ValueError, "args.<name>"),
        ({"tools": {"t": {"extra": "maybe"}}}, ValueError, "extra"),
        ({"tools": {"t": {"args": 3}}}, TypeError, "args must be a table"),
        ({"tools": {"t": {"args": {"a": 3}}}}, TypeError, "must be a table"),
        ({"tools": {"t": {"args": {"a": {"type": "email"}}}}}, ValueError, "type must be"),
        ({"tools": {"t": {"args": {"a": {"type": "url", "globs": []}}}}}, ValueError, "unknown key"),
        ({"tools": {"t": {"args": {"a": {"type": "url", "domains": "x.com"}}}}}, TypeError, "must be a list"),
        ({"tools": {"t": {"args": {"a": {"type": "number", "min": "1"}}}}}, TypeError, "must be a number"),
        ({"tools": {"t": {"args": {"a": {"type": "string", "max_length": 1.5}}}}}, TypeError, "whole number"),
        ({"tools": {"t": {"args": {"a": {"type": "string", "pattern": "("}}}}}, ValueError, "regular expression"),
    ]
    for section, error, message in bad:
        with pytest.raises(error, match=message):
            ArgsGuard.from_config(section)
    prebuilt = ArgsGuard({"t": ToolRules({"a": Rule.of("a", {"type": "number", "max": 1})})})
    assert reasons(prebuilt, "t", {"a": 2}) == ["a: 2 is above 1"]


def test_validate_decorator() -> None:
    g = ArgsGuard.from_config(CONFIG)

    class Files:
        @g.validate(name="read_file")
        def read(self, path: str) -> str:
            return path

    assert Files().read("docs/a.md") == "docs/a.md"
    with pytest.raises(ArgumentRejected, match=r"read_file\.path"):
        Files().read("/etc/passwd")

    @g.validate
    async def fetch(url: str) -> str:
        return url

    async def run() -> None:
        assert await fetch("https://a.example.com/") == "https://a.example.com/"
        with pytest.raises(ArgumentRejected) as info:
            await fetch("https://evil.com/")
        assert info.value.violations[0].reason == "domain 'evil.com' not allowed"

    asyncio.run(run())
    with pytest.raises(ValueError, match="name="):
        g.validate(functools.partial(print))
