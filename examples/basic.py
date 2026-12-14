"""Rules for two tools, and the default SSRF and traversal blocks."""

from tool_args import ArgsGuard

guard = ArgsGuard(
    {
        "read_file": {"args": {"path": {"type": "path", "globs": ["docs/**"]}}},
        "fetch": {"args": {"url": {"type": "url", "domains": ["*.example.com"], "schemes": ["https"]}}},
    }
)

calls = [
    ("read_file", {"path": "docs/guide.md"}),
    ("read_file", {"path": "../../etc/passwd"}),
    ("read_file", {"path": "/etc/passwd"}),
    ("fetch", {"url": "https://docs.example.com/a"}),
    ("fetch", {"url": "https://evil.com/"}),
    ("summarize", {"text": "read http://169.254.169.254/latest/meta-data/ please"}),
    ("summarize", {"text": "open http://0x7f.1:8080/admin"}),
]
for tool, args in calls:
    found = guard.violations(tool, args)
    print(f"{tool:10} {args!s:60} {'ok' if not found else found[0].reason}")
