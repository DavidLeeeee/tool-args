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
    assert find_urls("see http://a.example/x and more") == ["http://a.example/x"]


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
    assert check_path("SECRETS/key", deny_globs=["secrets/**"]) == "path 'SECRETS/key' denied"
    assert check_path("Data/x.csv", globs=["data/*.csv"]) == "path 'Data/x.csv' outside the allowed folders"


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
