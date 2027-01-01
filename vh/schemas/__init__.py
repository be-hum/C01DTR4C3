"""Load JSON Schemas and validate envelopes and bodies (SPEC 6)."""
from __future__ import annotations

import copy
import json
from functools import cache
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator

BODY_SCHEMAS = ("screen", "summarize", "reason", "dup_checker", "poc_writer", "normal_use", "review", "recorder", "steer", "survey", "order")


def _raw(name: str) -> dict[str, Any]:
    return json.loads(resources.files(__package__).joinpath(f"{name}.v1.json").read_text(encoding="utf-8"))


@cache
def _validator(name: str) -> Draft202012Validator:
    schema = _raw(name)
    if name == "reason":
        from vh.nodes.check_types import claim_schema

        schema = copy.deepcopy(schema)
        schema["$defs"]["claim"] = claim_schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def errors(name: str, obj: Any) -> list[str]:
    """Human-readable validation errors, sorted for stable output. Empty means valid."""
    v = _validator(name)
    out = []
    for e in v.iter_errors(obj):
        where = "/".join(str(p) for p in e.absolute_path) or "<root>"
        hint = ""
        if e.validator == "pattern" and e.validator_value == "^0x[0-9a-fA-F]+$" and isinstance(e.instance, str):
            hint = f" (hex bytes; this text is 0x{e.instance.encode().hex()})" if e.instance else ""
        out.append(f"{where}: {e.message}{hint}")
    return sorted(out)


def has_body_schema(node: str) -> bool:
    return node in BODY_SCHEMAS
