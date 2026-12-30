"""One shape for IAM statements, whether written as JSON or as a data source."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .parser import Block, Config, as_list, decode_policy, get, nested


@dataclass
class Statement:
    allow: bool
    actions: list[str]
    not_actions: list[str]
    resources: list[str]
    public_principal: bool
    has_condition: bool

    @property
    def all_resources(self) -> bool:
        return "*" in self.resources


def from_json(document: dict[str, Any] | None) -> list[Statement]:
    result = []
    for raw in as_list((document or {}).get("Statement")):
        if not isinstance(raw, dict):
            continue
        result.append(
            Statement(
                allow=raw.get("Effect") == "Allow",
                actions=_strings(raw.get("Action")),
                not_actions=_strings(raw.get("NotAction")),
                resources=_strings(raw.get("Resource")),
                public_principal=_is_public(raw.get("Principal")),
                has_condition=bool(raw.get("Condition")),
            )
        )
    return result


def from_data_source(block: Block) -> list[Statement]:
    result = []
    for raw in block.blocks("statement"):

        def read(name: str, raw: dict[str, Any] = raw) -> Any:
            return get(raw, name, block.scope)

        public = any(
            get(p, "type", block.scope) in ("*", "AWS") and "*" in as_list(get(p, "identifiers", block.scope))
            for p in nested(raw, "principals")
        )
        result.append(
            Statement(
                allow=(read("effect") or "Allow") == "Allow",
                actions=_strings(read("actions")),
                not_actions=_strings(read("not_actions")),
                resources=_strings(read("resources")),
                public_principal=public,
                has_condition=bool(nested(raw, "condition")),
            )
        )
    return result


def attached(config: Config, block: Block, attribute: str) -> list[Statement]:
    """Statements of the policy in `attribute`, following a data source reference."""
    value = block.get(attribute)
    source = config.policy_document(value, block.module)
    if source:
        return from_data_source(source)
    return from_json(block.scope.resolve(decode_policy(value)))


def _strings(value: Any) -> list[str]:
    return [v for v in as_list(value) if isinstance(v, str)]


def _is_public(principal: Any) -> bool:
    if principal == "*":
        return True
    return isinstance(principal, dict) and "*" in as_list(principal.get("AWS"))
