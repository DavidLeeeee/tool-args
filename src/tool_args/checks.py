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
# Names under these suffixes stay inside a network (or the machine) by definition.
INTERNAL_SUFFIXES = (".localhost", ".internal", ".local", ".localdomain", ".home.arpa", ".lan")
# Public DNS services that answer with any IP written into the name (169.254.169.254.nip.io)
# or always with 127.0.0.1. A name check cannot tell where they lead, so they are refused.
WILDCARD_DNS = ("nip.io", "sslip.io", "xip.io", "traefik.me", "localtest.me", "lvh.me", "vcap.me")
MAX_URL_LENGTH = 8192
MAX_PATH_LENGTH = 4096
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_URL_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:[/\\]{2}[^\s\"'<>]+")
# A whole string that is a host (IP literal or name) followed by a port or a path: "10.0.0.5:6379",
# "localhost:8080/admin", "[::1]/x". Bare words are not matched, so "metadata" as a query is fine.
_BARE_HOST = re.compile(r"(?:[/\\]{2})?(\[[0-9A-Fa-f:.%]+\]|[A-Za-z0-9._-]+)(?::\d{1,5})?(?:[/\\?#].*)?", re.DOTALL)
_DOTTED_QUAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_TRAVERSAL = re.compile(r"(^|[/\\])\.\.([/\\]|$)")
_ENCODED_TRAVERSAL = re.compile(
    r"%2e%2e|\.\.%2f|\.\.%5c|%2e\.|\.%2e|%c0%ae|%e0%80%ae|%c0%af|%c1%9c|%c1%1c", re.IGNORECASE
)
_LEGACY_IPV4 = re.compile(r"[0-9a-fx.]+", re.IGNORECASE)


def find_urls(text: str) -> list[str]:
    """Every ``scheme://...`` run in a string (also ``scheme:\\\\``; stops at spaces and quotes).

    A string that is only a host with a port or a path (``//10.0.0.5/x``, ``localhost:8080``,
    ``127.0.0.1:6379``), or only an IP address, counts as a URL too.
    """
    urls: list[str] = _URL_IN_TEXT.findall(text)
    if urls:
        return urls
    stripped = text.strip()
    match = _BARE_HOST.fullmatch(stripped)
    if match is not None:
        host = match.group(1)
        has_more = match.end(1) < len(stripped) or match.start(1) > 0
        if has_more or host.startswith("[") or _DOTTED_QUAD.fullmatch(host):
            urls.append("http://" + stripped.lstrip("/\\"))
    return urls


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
    """``..`` as a path segment (``/`` or ``\\``), also percent-encoded (repeatedly) and overlong UTF-8."""
    seen = value
    for _ in range(4):
        if _TRAVERSAL.search(seen) is not None or _ENCODED_TRAVERSAL.search(seen) is not None:
            return True
        decoded = urllib.parse.unquote(seen)
        if decoded == seen:
            return False
        seen = decoded
    return True  # still encoded after four rounds: refuse rather than guess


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


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """IPv4 addresses an IPv6 address carries (mapped, 6to4, Teredo, NAT64)."""
    found = [a for a in (ip.ipv4_mapped, ip.sixtofour) if a is not None]
    if ip.teredo is not None:
        found.extend(ip.teredo)
    if ip in _NAT64:
        found.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return found


def is_internal_host(host: str) -> bool:
    """True for private, loopback, link-local (cloud metadata), reserved addresses, internal names
    (``.internal``, ``.local``, ...) and wildcard DNS services (``nip.io``, ``localtest.me``, ...)."""
    host = host.lower().strip("[]").rstrip(".")
    if host in INTERNAL_HOSTS or host.endswith(INTERNAL_SUFFIXES):
        return True
    if any(host == name or host.endswith("." + name) for name in WILDCARD_DNS):
        return True
    ip = _ip(host)
    if ip is None:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and any(
        not inner.is_global or inner.is_multicast for inner in _embedded_ipv4(ip)
    ):
        return True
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
    if len(value) > MAX_URL_LENGTH:
        return f"URL longer than {MAX_URL_LENGTH} characters"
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
        return f"domain {_show(host)} not allowed"
    if any(_domain_matches(host, d) for d in deny_domains):
        return f"domain {_show(host)} denied"
    return None


_LIT, _ONE, _STAR, _ANY, _DIRS = range(5)


def _glob_tokens(pattern: str) -> tuple[tuple[int, str], ...]:
    """``*`` (inside a folder), ``**`` (across folders), ``**/`` (zero or more folders), ``?``, literals."""
    out: list[tuple[int, str]] = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append((_DIRS, ""))
            i += 3
        elif pattern.startswith("**", i):
            out.append((_ANY, ""))
            i += 2
        elif pattern[i] == "*":
            out.append((_STAR, ""))
            i += 1
        else:
            out.append((_ONE, "") if pattern[i] == "?" else (_LIT, pattern[i]))
            i += 1
    return tuple(out)


def glob_match(pattern: str, path: str) -> bool:
    """Match *path* against a glob in time linear in ``len(path) * len(pattern)`` (no backtracking).

    States are ``(token, inside)``; ``inside`` is only used by ``**/``, which may match nothing
    on entry but, once it has consumed a character, must end with a ``/``.
    """
    tokens = _glob_tokens(pattern)
    end = len(tokens)

    def closure(states: set[tuple[int, bool]]) -> set[tuple[int, bool]]:
        stack = list(states)
        while stack:
            i, inside = stack.pop()
            if not inside and i < end and tokens[i][0] in (_STAR, _ANY, _DIRS) and (i + 1, False) not in states:
                states.add((i + 1, False))
                stack.append((i + 1, False))
        return states

    current = closure({(0, False)})
    for char in path:
        following: set[tuple[int, bool]] = set()
        for i, _inside in current:
            if i == end:
                continue
            kind, literal = tokens[i]
            if kind == _LIT:
                if char == literal:
                    following.add((i + 1, False))
            elif kind == _ONE:
                if char != "/":
                    following.add((i + 1, False))
            elif kind == _STAR:
                if char != "/":
                    following.add((i, False))
            elif kind == _ANY:
                following.add((i, False))
            else:  # _DIRS: any run of characters that ends with "/"
                following.add((i, True))
                if char == "/":
                    following.add((i + 1, False))
        if not following:
            return False
        current = closure(following)
    return (end, False) in current


def _show(value: str, limit: int = 80) -> str:
    """A value for an error message: quoted, and cut so a huge argument cannot flood logs."""
    return repr(value if len(value) <= limit else value[:limit] + "...")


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
    """Why the path is not allowed, or None. ``*`` stays inside a folder, ``**`` crosses folders.

    Allow globs match case-sensitively, deny globs case-insensitively (the safe side of each).
    """
    if not isinstance(value, str):
        return "not a path string"
    if "\x00" in value:
        return "malformed path (NUL)"
    if len(value) > MAX_PATH_LENGTH:
        return f"path longer than {MAX_PATH_LENGTH} characters"
    if block_traversal and has_traversal(value):
        return "path traversal (..)"
    path = normalize_path(value)
    allowed = list(globs)
    if allowed and not any(glob_match(normalize_path(g), path) for g in allowed):
        return f"path {_show(path)} outside the allowed folders"
    # Deny lists ignore case: on Windows and macOS "SECRETS/key" is the same file as "secrets/key".
    if any(glob_match(normalize_path(g).casefold(), path.casefold()) for g in deny_globs):
        return f"path {_show(path)} denied"
    return None
