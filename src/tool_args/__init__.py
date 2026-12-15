"""tool-args: argument checks for AI agent tools, with SSRF and path traversal blocked by default. Zero dependencies."""

from tool_args._version import __version__
from tool_args.checks import (
    INTERNAL_HOSTS,
    check_path,
    check_url,
    find_urls,
    glob_match,
    has_traversal,
    is_internal_host,
    normalize_path,
    url_hosts,
)
from tool_args.guard import ArgsGuard, ArgumentRejected, Rule, ToolRules, Violation

__all__ = [
    "INTERNAL_HOSTS",
    "ArgsGuard",
    "ArgumentRejected",
    "Rule",
    "ToolRules",
    "Violation",
    "__version__",
    "check_path",
    "check_url",
    "find_urls",
    "glob_match",
    "has_traversal",
    "is_internal_host",
    "normalize_path",
    "url_hosts",
]
