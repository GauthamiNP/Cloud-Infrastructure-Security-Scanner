"""Turns Terraform source into a flat list of blocks that rules can query.

Values are resolved where that can be done without running Terraform: variable
defaults, .tfvars files and locals. Anything else (function calls, data sources,
module outputs) stays as its "${...}" expression, and rules treat it as unknown.
"""

from __future__ import annotations

import ast
import json
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import hcl2

from ..models import SourceFile

_REF = re.compile(r"^\$\{\s*(var|local)\.([\w-]+)\s*\}$")
_REF_INLINE = re.compile(r"\$\{\s*(var|local)\.([\w-]+)\s*\}")
_POLICY_DOC = re.compile(r"data\.aws_iam_policy_document\.([\w-]+)(?:\[[^\]]*\])?\.json")


@dataclass
class Block:
    kind: str
    type: str
    name: str
    attrs: dict[str, Any]
    file: str
    start: int
    end: int
    source: list[str] = field(repr=False)
    scope: Scope = field(repr=False)

    @property
    def address(self) -> str:
        if self.kind == "resource":
            return f"{self.type}.{self.name}"
        return f"{self.kind}.{self.type}.{self.name}" if self.type else f"{self.kind}.{self.name}"

    @property
    def module(self) -> str:
        return posixpath.dirname(self.file)

    def get(self, name: str, default: Any = None) -> Any:
        return get(self.attrs, name, self.scope, default)

    def blocks(self, name: str) -> list[dict[str, Any]]:
        return nested(self.attrs, name)

    def line_of(self, pattern: str, after: int | None = None) -> int:
        """First line in this block matching pattern, or the block's first line."""
        first = after if after is not None else self.start
        for number in range(first, self.end + 1):
            if re.search(pattern, self.source[number - 1]):
                return number
        return first

    def nth_block_line(self, name: str, index: int) -> int:
        """Line where the nth nested block called `name` opens."""
        opening = re.compile(rf'^\s*(?:dynamic\s+"{re.escape(name)}"|{re.escape(name)})\s*\{{')
        seen = 0
        for number in range(self.start, self.end + 1):
            if opening.search(self.source[number - 1]):
                if seen == index:
                    return number
                seen += 1
        return self.start


@dataclass
class Scope:
    """Known variable and local values for one module directory."""

    variables: dict[str, Any] = field(default_factory=dict)
    locals: dict[str, Any] = field(default_factory=dict)

    def resolve(self, value: Any, depth: int = 0) -> Any:
        if depth > 10:
            return value
        if isinstance(value, list):
            return [self.resolve(v, depth + 1) for v in value]
        if isinstance(value, dict):
            return {k: self.resolve(v, depth + 1) for k, v in value.items()}
        if not isinstance(value, str) or "${" not in value:
            return value
        whole = _REF.match(value)
        if whole:
            found, result = self._lookup(*whole.groups())
            return self.resolve(result, depth + 1) if found else value

        def inline(match: re.Match[str]) -> str:
            found, result = self._lookup(*match.groups())
            result = self.resolve(result, depth + 1) if found else None
            return str(result) if isinstance(result, (str, int, float)) else match.group(0)

        return _REF_INLINE.sub(inline, value)

    def _lookup(self, kind: str, name: str) -> tuple[bool, Any]:
        table = self.variables if kind == "var" else self.locals
        return name in table and table[name] is not None, table.get(name)


@dataclass
class Config:
    blocks: list[Block]
    errors: list[str]

    def resources(self, *types: str) -> Iterator[Block]:
        return (b for b in self.blocks if b.kind == "resource" and b.type in types)

    def policy_document(self, expression: Any, module: str) -> Block | None:
        match = _POLICY_DOC.search(expression) if isinstance(expression, str) else None
        if not match:
            return None
        for block in self.blocks:
            if (
                block.kind == "data"
                and block.type == "aws_iam_policy_document"
                and block.name == match.group(1)
                and block.module == module
            ):
                return block
        return None


def get(attrs: dict[str, Any], name: str, scope: Scope, default: Any = None) -> Any:
    """Read one attribute. The parser wraps every value in a one-item list."""
    value = attrs.get(name)
    if value is None:
        return default
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    value = scope.resolve(value)
    return default if value is None else value


def nested(attrs: dict[str, Any], name: str) -> list[dict[str, Any]]:
    """Nested blocks called `name`, including the content of dynamic ones."""
    found = [v for v in attrs.get(name, []) if isinstance(v, dict)]
    # `ingress = [{...}]` is an attribute that holds a list of objects.
    for value in attrs.get(name, []):
        if isinstance(value, list):
            found += [{k: [v] for k, v in item.items()} for item in value if isinstance(item, dict)]
    for dynamic in attrs.get("dynamic", []):
        if isinstance(dynamic, dict) and isinstance(dynamic.get(name), dict):
            found += [c for c in dynamic[name].get("content", []) if isinstance(c, dict)]
    return found


def is_true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.lower() == "true")


def is_unknown(value: Any) -> bool:
    return isinstance(value, str) and "${" in value


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def decode_policy(value: Any) -> dict[str, Any] | None:
    """Read a policy written as jsonencode({...}) or as a JSON heredoc or string."""
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    call = re.match(r"^\$\{\s*jsonencode\((.*)\)\s*\}$", text, re.DOTALL)
    try:
        decoded = ast.literal_eval(call.group(1)) if call else json.loads(text)
    except (ValueError, SyntaxError, RecursionError, MemoryError):
        return None
    return decoded if isinstance(decoded, dict) else None


def parse(files: list[SourceFile]) -> Config:
    config = Config(blocks=[], errors=[])
    scopes: dict[str, Scope] = {}
    parsed: list[tuple[SourceFile, dict[str, Any]]] = []

    for file in files:
        try:
            parsed.append((file, hcl2.loads(file.content + "\n")))
        except Exception as error:  # the parser raises many unrelated types
            line = getattr(error, "line", None)
            where = f" near line {line}" if isinstance(line, int) and line > 0 else ""
            config.errors.append(f"{file.path} could not be read as Terraform{where}, so it was not fully checked.")

    tfvars: list[tuple[SourceFile, dict[str, Any]]] = []
    for file, tree in parsed:
        scope = scopes.setdefault(posixpath.dirname(file.path), Scope())
        if file.path.endswith(".tfvars"):
            tfvars.append((file, tree))
            continue
        for entry in tree.get("variable", []):
            for name, body in entry.items():
                if isinstance(body, dict) and "default" in body:
                    scope.variables[name] = _unwrap(body["default"])
        for entry in tree.get("locals", []):
            for name, value in entry.items():
                if not name.startswith("__"):
                    scope.locals[name] = _unwrap(value)
    # Terraform loads terraform.tfvars first, then *.auto.tfvars in name order.
    # Other .tfvars files need a -var-file flag, so they are not applied.
    for file, tree in sorted(tfvars, key=lambda t: (t[0].path.endswith(".auto.tfvars"), t[0].path)):
        name = posixpath.basename(file.path)
        if name == "terraform.tfvars" or name.endswith(".auto.tfvars"):
            scope = scopes[posixpath.dirname(file.path)]
            scope.variables.update({k: _unwrap(v) for k, v in tree.items() if not k.startswith("__")})

    for file, tree in parsed:
        if file.path.endswith(".tfvars"):
            continue
        scope = scopes[posixpath.dirname(file.path)]
        source = file.content.splitlines() or [""]
        for kind in ("resource", "data"):
            for entry in tree.get(kind, []):
                for type_, named in entry.items():
                    if not isinstance(named, dict):
                        continue
                    for name, body in named.items():
                        if isinstance(body, dict):
                            config.blocks.append(_block(kind, type_, name, body, file, source, scope))
        for entry in tree.get("provider", []):
            for name, body in entry.items():
                if isinstance(body, dict):
                    config.blocks.append(_block("provider", "", name, body, file, source, scope))
    return config


def _block(
    kind: str, type_: str, name: str, body: dict[str, Any], file: SourceFile, source: list[str], scope: Scope
) -> Block:
    last = len(source)
    start = min(max(int(body.get("__start_line__", 1)), 1), last)
    end = min(max(int(body.get("__end_line__", start)), start), last)
    return Block(kind, type_, name, body, file.path, start, end, source, scope)


def _unwrap(value: Any) -> Any:
    return value[0] if isinstance(value, list) and len(value) == 1 else value
