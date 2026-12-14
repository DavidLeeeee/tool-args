"""Deterministic checks for URLs and paths. No DNS lookups and no filesystem access."""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from collections.abc import Iterable

# Hostnames that reach cloud metadata services or the machine itself.
INTERNAL_HOSTS = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_URL_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+")
_TRAVERSAL = re.compile(r"(^|[/\\])\.\.([/\\]|$)")
_ENCODED_TRAVERSAL = re.compile(r"%2e%2e|\.\.%2f|\.\.%5c|%2e\.|\.%2e", re.IGNORECASE)
_LEGACY_IPV4 = re.compile(r"[0-9a-fx.]+", re.IGNORECASE)


def find_urls(text: str) -> list[str]:
    """Every ``scheme://...`` run in a string (stops at spaces and quotes)."""
    return _URL_IN_TEXT.findall(text)


def url_hosts(url: str) -> set[str]:
    """Hosts a URL may reach. Parsers disagree on backslashes, so both readings are returned."""
    hosts = set()
    for candidate in (url, url.replace("\\", "/")):
        try:
            host = urllib.parse.urlsplit(candidate).hostname
            if host:
                hosts.add(normalize_host(host))
        except (ValueError, UnicodeError):
            continue
    return hosts


def has_traversal(value: str) -> bool:
    """``..`` as a path segment (``/`` or ``\\``), also percent-encoded."""
    return _TRAVERSAL.search(value) is not None or _ENCODED_TRAVERSAL.search(value) is not None


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Old IPv4 spellings that resolvers still accept: 2130706433, 0x7f.1, 017700000001, 127.1
    if _LEGACY_IPV4.fullmatch(host) and any(c.isdigit() for c in host):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(host))
        except OSError:
            return None
    return None


def is_internal_host(host: str) -> bool:
    """True for private, loopback, link-local (cloud metadata), reserved addresses and internal names."""
    host = host.lower().rstrip(".")
    if host in INTERNAL_HOSTS or host.endswith(".localhost"):
        return True
    ip = _ip(host)
    if ip is None:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    return not ip.is_global or ip.is_multicast


def _domain_matches(host: str, pattern: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


def normalize_host(host: str) -> str:
    """Lowercase, no trailing dot, IDNA (punycode) form."""
    return host.lower().rstrip(".").encode("idna").decode("ascii")


def check_url(
    value: object,
    *,
    schemes: Iterable[str] = ("https", "http"),
    domains: Iterable[str] = (),
    deny_domains: Iterable[str] = (),
    block_internal: bool = True,
) -> str | None:
    """Why the URL is not allowed, or None."""
    if not isinstance(value, str):
        return "not a URL string"
    if any(c == "\\" or ord(c) < 0x21 or ord(c) == 0x7F for c in value):
        return "malformed URL (backslash, space or control character)"
    try:
        parts = urllib.parse.urlsplit(value)
        parts.port  # noqa: B018 - raises ValueError on a bad port
        host = normalize_host(parts.hostname or "")
    except (ValueError, UnicodeError):
        return "malformed URL"
    if parts.scheme.lower() not in {s.lower() for s in schemes}:
        return f"scheme {parts.scheme or '(none)'!r} not allowed"
    if not host:
        return "URL has no host"
    if block_internal and is_internal_host(host):
        return "private or internal address"
    allowed = list(domains)
    if allowed and not any(_domain_matches(host, d) for d in allowed):
        return f"domain {host!r} not allowed"
    if any(_domain_matches(host, d) for d in deny_domains):
        return f"domain {host!r} denied"
    return None


def _glob_regex(pattern: str) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if pattern.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        out.append("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c))
        i += 1
    return re.compile("".join(out))


def normalize_path(value: str) -> str:
    """``\\`` to ``/``, no ``./`` segments, no repeated slashes. Lexical only."""
    path = value.replace("\\", "/")
    lead = "/" if path.startswith("/") else ""
    segments = [s for s in path.split("/") if s not in ("", ".")]
    return lead + "/".join(segments)


def check_path(
    value: object,
    *,
    globs: Iterable[str] = (),
    deny_globs: Iterable[str] = (),
    block_traversal: bool = True,
) -> str | None:
    """Why the path is not allowed, or None. ``*`` stays inside a folder, ``**`` crosses folders."""
    if not isinstance(value, str):
        return "not a path string"
    if "\x00" in value:
        return "malformed path (NUL)"
    if block_traversal and has_traversal(value):
        return "path traversal (..)"
    path = normalize_path(value)
    allowed = list(globs)
    if allowed and not any(_glob_regex(normalize_path(g)).fullmatch(path) for g in allowed):
        return f"path {path!r} outside the allowed folders"
    if any(_glob_regex(normalize_path(g)).fullmatch(path) for g in deny_globs):
        return f"path {path!r} denied"
    return None
