"""Regression tests for the 1.0 review of tool-args: every case was a bypass or a hang before."""

from __future__ import annotations

import time
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tool_args import ArgsGuard
from tool_args.checks import (
    MAX_PATH_LENGTH,
    MAX_URL_LENGTH,
    check_path,
    check_url,
    find_urls,
    glob_match,
    has_traversal,
    is_internal_host,
    url_hosts,
)
from tool_args.guard import MAX_VALUES

GUARD = ArgsGuard()


def reasons(args: dict[str, Any]) -> list[str]:
    return [f"{v.argument}: {v.reason}" for v in GUARD.violations("t", args)]


def nested(value: Any, depth: int) -> Any:
    for _ in range(depth):
        value = {"a": value}
    return value


def test_too_deep_or_too_large_is_refused() -> None:
    assert any("nested deeper" in r for r in reasons({"x": nested("http://169.254.169.254/", 25)}))
    assert reasons({"x": nested("fine", 5)}) == []
    assert any(f"more than {MAX_VALUES} values" in r for r in reasons({f"k{i}": "x" for i in range(MAX_VALUES + 1)}))


def test_mapping_keys_and_bytes_are_checked() -> None:
    found = reasons({"m": {"../../etc/passwd": 1, "http://127.0.0.1/": 2}})
    assert found == [
        "m.../../etc/passwd(key): path traversal (..)",
        "m.http://127.0.0.1/(key): private or internal address",
    ]
    assert reasons({"u": b"http://127.0.0.1/"}) == ["u: private or internal address"]
    assert reasons({"u": bytearray(b"../x")}) == ["u: path traversal (..)"]


@pytest.mark.parametrize(
    "value",
    [
        "//169.254.169.254/latest/meta-data",
        "\\\\169.254.169.254\\share",
        "localhost:8080/admin",
        "127.0.0.1:6379",
        "10.0.0.5",
        "[::1]",
        "[::1]:8080/x",
        "http:\\\\169.254.169.254\\latest",
        "http://169.254.169.254.nip.io/",
        "https://anything.localtest.me/",
        "http://ip-10-0-0-1.ec2.internal/",
        "http://printer.local/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[2002:a9fe:a9fe::1]/",
        "http://169。254。169。254/",
    ],
)
def test_internal_addresses_in_every_spelling(value: str) -> None:
    assert reasons({"u": value}) == ["u: private or internal address"]


@pytest.mark.parametrize(
    "value",
    ["metadata", "0.1", "1.2.3.4", "src/main.py", "how to use localhost in docs", "https://example.com/a", "v2.0.1"],
)
def test_ordinary_values_pass(value: str) -> None:
    assert reasons({"v": value}) == []


def test_public_nat64_and_find_urls() -> None:
    assert not is_internal_host("64:ff9b::808:808")
    assert find_urls("") == [] and find_urls("plain words") == []
    assert find_urls("see http://a.example/x and more") == ["http://a.example"]
    assert find_urls("https://a.com/r?u=http://127.0.0.1/x") == ["https://a.com", "http://127.0.0.1"]
    assert find_urls("http: nothing") == []


def test_endless_user_info_keeps_the_host() -> None:
    assert reasons({"q": "http://" + "a@" * 5000 + "127.0.0.1/"}) == ["q: private or internal address"]
    started = time.perf_counter()
    assert reasons({"q": "http:" * 50_000}) == []
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    "value",
    ["%252e%252e%252fetc", "%25252e%25252e%25252f", "%c0%ae%c0%ae/etc", "..%c0%afetc", "a/%2e%2e/b"],
)
def test_encoded_traversal(value: str) -> None:
    assert has_traversal(value)


def test_traversal_still_encoded_after_four_rounds_is_refused() -> None:
    value = "%2e"
    for _ in range(5):
        value = value.replace("%", "%25")
    assert has_traversal(value + "x")
    assert not has_traversal("100%25 done")


def test_deny_globs_ignore_case_allow_globs_do_not() -> None:
    assert check_path("SECRETS/key", deny_globs=["secrets/**"]) == "path denied"
    assert check_path("Data/x.csv", globs=["data/*.csv"]) == "path outside the allowed folders"


def test_length_limits() -> None:
    assert check_path("a" * (MAX_PATH_LENGTH + 1)) == f"path longer than {MAX_PATH_LENGTH} characters"
    assert check_url("https://e.com/" + "a" * MAX_URL_LENGTH) == f"URL longer than {MAX_URL_LENGTH} characters"
    long_name = check_path("b" * 200, globs=["a/*"])
    assert long_name is not None and len(long_name) < 120


def test_glob_matching_is_linear() -> None:
    start = time.perf_counter()
    assert check_path("a" * MAX_PATH_LENGTH, globs=["*a*a*a*a*a*a*a*a*b"]) is not None
    assert glob_match("**a**a**a**a**b", "a" * 3000) is False
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("data/**/*.csv", "data/a/b/c.csv", True),
        ("data/**/*.csv", "data/c.csv", True),
        ("data/*.csv", "data/a/c.csv", False),
        ("**", "x/y", True),
        ("a?c", "abc", True),
        ("a?c", "a/c", False),
        ("a***b", "axxb", True),
        ("a**b", "a/x/b", True),
        ("logs/", "logs/", True),
        ("x", "", False),
    ],
)
def test_glob_semantics(pattern: str, path: str, expected: bool) -> None:
    assert glob_match(pattern, path) is expected


def _reference_glob(pattern: str, path: str) -> bool:
    import re

    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        else:
            out.append("[^/]*" if pattern[i] == "*" else "[^/]" if pattern[i] == "?" else re.escape(pattern[i]))
            i += 1
    return re.fullmatch("".join(out), path, re.DOTALL) is not None


@settings(max_examples=500)
@given(st.text("ab/*?", max_size=8), st.text("ab/", max_size=10))
def test_glob_matches_the_regex_meaning(pattern: str, path: str) -> None:
    assert glob_match(pattern, path) is _reference_glob(pattern, path)


def test_teredo_int_keys_and_traversal_only_guard() -> None:
    teredo_to_metadata = "2001:0:4136:e378:8000:63bf:5601:5601"  # client 169.254.169.254 (obfuscated form)
    assert is_internal_host(teredo_to_metadata)
    assert reasons({"m": {1: "fine", 2: "../x"}}) == ["m.2: path traversal (..)"]
    traversal_only = ArgsGuard(block_internal_urls=False)
    assert [v.reason for v in traversal_only.violations("t", {"u": "http://127.0.0.1/", "p": "../x"})] == [
        "path traversal (..)"
    ]


# ------------------------------------------------- 1.0 re-review: bypasses found after rc1 work


@pytest.mark.parametrize(
    "text",
    [
        "http://x'@169.254.169.254/latest/meta-data/",  # quote in the user part: the reader stops, the parser does not
        'http://x"@127.0.0.1/',
        "http://x<@127.0.0.1/",
        "http:/127.0.0.1/",  # web schemes with one slash or none still reach the host
        "http:127.0.0.1:8080/admin",
        "HTTPS:\\\\127.0.0.1",
        "see 'http://127.0.0.1'",
        "(see http://127.0.0.1)",
        "http://[::127.0.0.1]/",  # IPv4-compatible IPv6
        "http://[64:ff9b:1::a00:1]/",  # local-use NAT64
    ],
)
def test_more_internal_url_spellings_are_found(text: str) -> None:
    assert reasons({"q": text}) == ["q: private or internal address"]


@pytest.mark.parametrize(
    "text",
    ["https://example.com/a?b='c'", "mailto:x@example.com", "ratio 3:2", "ftp:", "https://example.com/(x)"],
)
def test_ordinary_text_is_not_flagged(text: str) -> None:
    assert reasons({"q": text}) == []


@pytest.mark.parametrize(
    "path",
    [
        "secret./key",
        "secret /key",
        "secret/key::$DATA",
        "secret:stream/key",
        "\\\\?\\C:\\proj\\secret\\key",
        "\\\\.\\C:\\proj\\secret\\key",
        "\\\\?\\UNC\\server\\share\\secret\\key",
    ],
)
def test_windows_spellings_of_a_denied_file(path: str) -> None:
    assert check_path(path, deny_globs=["**/secret/**", "secret/**"]) is not None


def test_drive_in_a_deny_glob() -> None:
    assert check_path("\\\\.\\C:\\secret\\k", deny_globs=["C:/secret/**"]) is not None
    assert check_path("C:/public/k", deny_globs=["C:/secret/**"]) is None


def test_huge_numbers_are_checked_not_crashed() -> None:
    guard = ArgsGuard(tools={"pay": {"args": {"amount": {"type": "number", "max": 100}}}})
    [violation] = guard.violations("pay", {"amount": 10**400})
    assert "is above 100" in violation.reason and "digits" in violation.reason
    whole = ArgsGuard(tools={"pay": {"args": {"n": {"type": "number", "integer": True, "min": 0}}}})
    assert whole.violations("pay", {"n": 10**400}) == []
    assert [v.reason for v in whole.violations("pay", {"n": float("inf")})] == ["not a number"]
    assert [v.reason for v in whole.violations("pay", {"n": 1.5})] == ["not a whole number"]


@pytest.mark.parametrize("bound", [float("nan"), float("inf")])
def test_limits_must_be_finite(bound: float) -> None:
    with pytest.raises(ValueError, match="finite"):
        ArgsGuard(tools={"pay": {"args": {"amount": {"type": "number", "max": bound}}}})


def test_dotted_rules_reach_into_lists() -> None:
    guard = ArgsGuard(
        tools={"fetch": {"args": {"opts.url": {"type": "url", "domains": ["example.com"], "required": True}}}}
    )
    assert guard.violations("fetch", {"opts": {"url": "https://example.com/"}}) == []
    bad = guard.violations("fetch", {"opts": [{"url": "https://example.com/"}, {"url": "https://evil.com/"}]})
    assert [v.reason for v in bad] == ["domain not allowed"]
    nested = guard.violations("fetch", {"opts": [[{"url": "https://evil.com/"}]]})
    assert [v.reason for v in nested] == ["domain not allowed"]
    assert [v.reason for v in guard.violations("fetch", {"opts": [{"url": "https://example.com/"}, {}]})] == [
        "required"
    ]
    assert guard.violations("fetch", {"opts": []}) == []


def test_url_hosts_skips_unusable_names() -> None:
    assert url_hosts("http://" + "a" * 70 + "/") == set()  # label too long for IDNA
    assert url_hosts("http://'/") == {"'"}  # nothing left once the quote is stripped


def test_reasons_never_quote_the_argument() -> None:
    secret = "https://user:sk-live-SECRET@evil.com/?token=sk-live-SECRET"
    assert "SECRET" not in (check_url(secret, domains=["example.com"]) or "")
    assert "SECRET" not in (check_url("ftp-SECRET://x", schemes=["https"]) or "")
    assert "SECRET" not in (check_path("/home/SECRET/key", globs=["/data/**"]) or "")
    assert "SECRET" not in (check_path("/data/SECRET.env", globs=["/data/**"], deny_globs=["**/*.env"]) or "")
