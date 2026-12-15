"""ArgsGuard: argument rules per tool, plus default blocks for internal URLs and path traversal."""

from __future__ import annotations

import functools
import inspect
import math
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, TypeVar, cast

from tool_args.checks import check_path, check_url, find_urls, has_traversal, is_internal_host, url_hosts

F = TypeVar("F", bound=Callable[..., Any])
_TYPES = {
    "path": frozenset({"type", "required", "globs", "deny_globs"}),
    "url": frozenset({"type", "required", "schemes", "domains", "deny_domains"}),
    "number": frozenset({"type", "required", "min", "max", "integer"}),
    "string": frozenset({"type", "required", "max_length", "pattern", "choices"}),
    "any": frozenset({"type", "required"}),
}
_TOOL_KEYS = frozenset({"args", "extra", "defaults"})
_TOP_KEYS = frozenset({"block_internal_urls", "block_traversal", "tools"})
MAX_DEPTH = 20
MAX_VALUES = 10_000


class ArgumentRejected(Exception):
    """Raised by :meth:`ArgsGuard.validate` when arguments break a rule."""

    def __init__(self, violations: list[Violation]) -> None:
        super().__init__("; ".join(str(v) for v in violations))
        self.violations = violations


@dataclass(frozen=True, slots=True)
class Violation:
    tool: str
    argument: str
    reason: str

    def __str__(self) -> str:
        return f"{self.tool}.{self.argument}: {self.reason}"


@dataclass(frozen=True, slots=True)
class Rule:
    """One argument's constraint. Built from a TOML table like ``{type = "url", domains = [...]}``."""

    type: str
    required: bool = False
    options: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def of(cls, where: str, spec: Mapping[str, Any]) -> Rule:
        if not isinstance(spec, Mapping):
            raise TypeError(f"{where} must be a table")
        kind = spec.get("type", "any")
        if kind not in _TYPES:
            raise ValueError(f"{where}.type must be one of {sorted(_TYPES)}, got {kind!r}")
        unknown = sorted(set(spec) - _TYPES[kind])
        if unknown:
            raise ValueError(f"{where}: unknown key(s) {unknown} for type {kind!r}; known: {sorted(_TYPES[kind])}")
        options = {k: v for k, v in spec.items() if k not in ("type", "required")}
        for key in ("globs", "deny_globs", "schemes", "domains", "deny_domains", "choices"):
            value = options.get(key)
            if value is not None and (isinstance(value, str) or not isinstance(value, list)):
                raise TypeError(f"{where}.{key} must be a list")
        for key in ("min", "max"):
            value = options.get(key)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int | float)):
                raise TypeError(f"{where}.{key} must be a number")
            if isinstance(value, float) and not math.isfinite(value):
                raise ValueError(f"{where}.{key} must be a finite number (nan or inf would switch the limit off)")
        if "max_length" in options and (
            isinstance(options["max_length"], bool) or not isinstance(options["max_length"], int)
        ):
            raise TypeError(f"{where}.max_length must be a whole number")
        if "pattern" in options:
            try:
                options["pattern"] = re.compile(options["pattern"])
            except (re.error, TypeError) as exc:
                raise ValueError(f"{where}.pattern is not a valid regular expression") from exc
        return cls(kind, bool(spec.get("required", False)), options)

    def check(self, value: object) -> str | None:
        o = self.options
        if self.type == "path":
            return check_path(value, globs=o.get("globs", ()), deny_globs=o.get("deny_globs", ()))
        if self.type == "url":
            return check_url(
                value,
                schemes=o.get("schemes", ("https", "http")),
                domains=o.get("domains", ()),
                deny_domains=o.get("deny_domains", ()),
            )
        if self.type == "number":
            if isinstance(value, bool) or not isinstance(value, int | float):
                return "not a number"
            if isinstance(value, float) and not math.isfinite(value):
                return "not a number"
            if o.get("integer") and isinstance(value, float) and not value.is_integer():
                return "not a whole number"
            # int and float compare exactly in Python, also for integers too large for a float
            if "min" in o and value < o["min"]:
                return f"{_number(value)} is below {o['min']}"
            if "max" in o and value > o["max"]:
                return f"{_number(value)} is above {o['max']}"
            return None
        if self.type == "string":
            if not isinstance(value, str):
                return "not a string"
            if "max_length" in o and len(value) > o["max_length"]:
                return f"longer than {o['max_length']} characters"
            if "pattern" in o and not o["pattern"].fullmatch(value):
                return "does not match the pattern"
            if "choices" in o and value not in o["choices"]:
                return "not one of the allowed values"
        return None


@dataclass(frozen=True, slots=True)
class ToolRules:
    args: Mapping[str, Rule]
    extra: bool = True
    defaults: bool = True


def _pattern(text: str) -> re.Pattern[str]:
    return re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in text))


def _number(value: int | float) -> str:
    if isinstance(value, int) and value.bit_length() > 64:
        return f"a number with about {int(value.bit_length() * 0.30103)} digits"
    return str(value)


def _lookup(args: Mapping[str, Any], dotted: str) -> tuple[list[object], bool]:
    """Every value at a dotted name, and whether some place lacked it.

    A list on the way is entered: ``opts.url`` reaches the ``url`` of every mapping in a list
    ``opts`` (a rule on a nested name must not be skipped because the model sent a list).
    """
    values: list[object] = [args]
    missing = False
    for part in dotted.split("."):
        found: list[object] = []
        stack = list(reversed(values))
        while stack:
            value = stack.pop()
            if isinstance(value, list | tuple):
                stack.extend(reversed(value))
            elif isinstance(value, Mapping) and part in value:
                found.append(value[part])
            else:
                missing = True
        values = found
    return values, missing


class _TooComplex(Exception):
    def __init__(self, where: str, reason: str) -> None:
        super().__init__(reason)
        self.where = where
        self.reason = reason


def _strings(value: object, path: str, depth: int = 0, seen: list[int] | None = None) -> Iterator[tuple[str, str]]:
    """Every string in the arguments, mapping keys and bytes included.

    Arguments nested deeper than ``MAX_DEPTH`` or holding more than ``MAX_VALUES`` values raise
    :class:`_TooComplex`: what cannot be checked is refused, never skipped.
    """
    count = seen if seen is not None else [0]
    count[0] += 1
    if count[0] > MAX_VALUES:
        raise _TooComplex(path or "(arguments)", f"more than {MAX_VALUES} values")
    if depth > MAX_DEPTH:
        raise _TooComplex(path or "(arguments)", f"nested deeper than {MAX_DEPTH} levels")
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, bytes | bytearray | memoryview):
        yield path, bytes(value).decode("latin-1")
    elif isinstance(value, Mapping):
        for k, v in value.items():
            where = f"{path}.{k}" if path else str(k)
            if isinstance(k, str | bytes):
                yield from _strings(k, f"{where}(key)", depth + 1, count)
            yield from _strings(v, where, depth + 1, count)
    elif isinstance(value, list | tuple | set | frozenset):
        for i, v in enumerate(value):
            yield from _strings(v, f"{path}[{i}]", depth + 1, count)


class ArgsGuard:
    """Checks tool arguments before the tool runs.

    * **Rules per tool:** ``path`` (globs), ``url`` (schemes, domain allow/deny lists),
      ``number`` (min/max/integer), ``string`` (length, pattern, choices). Dotted names reach
      nested arguments (``options.url``); a list value is checked item by item.
    * **Defaults for every tool:** any URL-looking string that points at a private, loopback or
      cloud metadata address, and any ``..`` path segment, is refused. Turn them off per tool
      with ``defaults = false``.

    Checks are lexical: no DNS lookups (a public name that resolves to a private address is not
    caught, use a domain allow list) and no filesystem access (symlinks are not followed).
    Arguments too deeply nested or too large to check completely are refused.
    """

    name = "args"
    config_section = "args"

    def __init__(
        self,
        tools: Mapping[str, Mapping[str, Any] | ToolRules] | None = None,
        *,
        block_internal_urls: bool = True,
        block_traversal: bool = True,
    ) -> None:
        self.block_internal_urls = bool(block_internal_urls)
        self.block_traversal = bool(block_traversal)
        self._tools: list[tuple[re.Pattern[str], ToolRules]] = []
        for name, spec in (tools or {}).items():
            self._tools.append((_pattern(name), spec if isinstance(spec, ToolRules) else self._tool(name, spec)))

    @staticmethod
    def _tool(name: str, spec: Mapping[str, Any]) -> ToolRules:
        where = f"[args.tools.{name}]"
        if not isinstance(spec, Mapping):
            raise TypeError(f"{where} must be a table")
        unknown = sorted(set(spec) - _TOOL_KEYS)
        if unknown:
            raise ValueError(f"{where}: unknown key(s) {unknown}; put argument rules under args.<name>")
        extra = spec.get("extra", "allow")
        if extra not in ("allow", "deny"):
            raise ValueError(f"{where}.extra must be 'allow' or 'deny'")
        args = spec.get("args", {})
        if not isinstance(args, Mapping):
            raise TypeError(f"{where}.args must be a table")
        rules = {arg: Rule.of(f"args.tools.{name}.args.{arg}", rule) for arg, rule in args.items()}
        return ToolRules(rules, extra == "allow", bool(spec.get("defaults", True)))

    @classmethod
    def from_config(cls, section: Mapping[str, Any]) -> ArgsGuard:
        """``[args]`` in tooljigi.toml."""
        unknown = sorted(set(section) - _TOP_KEYS)
        if unknown:
            raise ValueError(f"[args]: unknown key(s) {unknown}; known: {sorted(_TOP_KEYS)}")
        return cls(
            section.get("tools", {}),
            block_internal_urls=section.get("block_internal_urls", True),
            block_traversal=section.get("block_traversal", True),
        )

    # ------------------------------------------------------------------ core

    def violations(self, tool: str, args: Mapping[str, Any] | None) -> list[Violation]:
        """Every broken rule for this call (empty when the arguments are fine)."""
        args = args or {}
        found: list[Violation] = []
        rule_sets = [rules for pattern, rules in self._tools if pattern.fullmatch(tool)]
        defaults = all(r.defaults for r in rule_sets)
        for rules in rule_sets:
            for name, rule in rules.args.items():
                values, missing = _lookup(args, name)
                if missing and rule.required:
                    found.append(Violation(tool, name, "required"))
                for value in values:
                    items = value if isinstance(value, list) and rule.type in ("path", "url") else [value]
                    for item in items:
                        reason = rule.check(item)
                        if reason:
                            found.append(Violation(tool, name, reason))
            if not rules.extra:
                known = {n.split(".")[0] for n in rules.args}
                found.extend(Violation(tool, k, "unexpected argument") for k in args if k not in known)
        if defaults and (self.block_internal_urls or self.block_traversal):
            try:
                for where, text in _strings(args, ""):
                    if self.block_internal_urls:
                        for url in find_urls(text):
                            if any(is_internal_host(host) for host in url_hosts(url)):
                                found.append(Violation(tool, where, "private or internal address"))
                    if self.block_traversal and has_traversal(text):
                        found.append(Violation(tool, where, "path traversal (..)"))
            except _TooComplex as exc:
                found.append(Violation(tool, exc.where, exc.reason))
        return list(dict.fromkeys(found))

    def check(self, ctx: Any) -> dict[str, str] | None:
        """Gate contract: deny a call whose arguments break a rule; otherwise abstain."""
        if getattr(ctx, "phase", "call") != "call":
            return None
        args = getattr(ctx, "args", None)
        if args is not None and not isinstance(args, Mapping):
            return {"verdict": "deny", "reason": "invalid_argument: arguments are not a mapping"}
        found = self.violations(str(getattr(ctx, "tool", "")), args)
        if not found:
            return None
        first = found[0]
        return {"verdict": "deny", "reason": f"invalid_argument:{first.argument}: {first.reason}"}

    def validate(self, func: F | None = None, /, *, name: str | None = None) -> Any:
        """Decorator: check the arguments before the function runs; raise :class:`ArgumentRejected`."""
        if func is None:
            return lambda f: self._wrap(f, name)
        return self._wrap(func, name)

    def _wrap(self, func: F, name: str | None) -> F:
        tool = name if name is not None else getattr(func, "__name__", None)
        if not isinstance(tool, str) or not tool:
            raise ValueError("cannot tell the tool name; pass name=")
        signature = inspect.signature(func)

        def checked(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            values = {k: v for k, v in bound.arguments.items() if k not in ("self", "cls")}
            found = self.violations(tool, values)
            if found:
                raise ArgumentRejected(found)

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                checked(args, kwargs)
                return await func(*args, **kwargs)

            return cast(F, async_wrapper)

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            checked(args, kwargs)
            return func(*args, **kwargs)

        return cast(F, sync_wrapper)


__all__ = ["ArgsGuard", "ArgumentRejected", "Rule", "ToolRules", "Violation", "is_internal_host"]
