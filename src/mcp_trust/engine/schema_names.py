"""The names in an input schema that mcp-audits does not read.

mcp-audits reads every text in a schema, but keys only under ``properties``, and only where
it gets to. A field can be named elsewhere: by a pattern, below ``dependencies``, in an
example. The engine gives these names to the scanner as well, instead of refusing schemas.
"""

from __future__ import annotations

_MAX_VALUES = 10_000
_MAX_DEPTH = 64
# Where the analyzer goes on from a schema, besides "properties" and "$ref".
_ONE = ("additionalProperties", "contains", "unevaluatedItems", "unevaluatedProperties") + (
    ("not", "if", "then", "else", "items")
)
_LISTS = ("allOf", "anyOf", "oneOf", "prefixItems", "items")
_MAPS = ("dependentSchemas", "patternProperties")
# Keywords that would score as file access or change how other words score.
_NOT_NAMES = {"readOnly": bool, "writeOnly": bool, "$comment": str}


def _target(schema: dict[str, object], reference: str) -> dict[str, object] | None:
    """The object inside *schema* that a JSON Pointer such as "#/$defs/Name" leads to."""
    if reference != "#" and not reference.startswith("#/"):
        return None
    found: object = schema
    for part in reference.split("/")[1:]:
        key = part.replace("~1", "/").replace("~0", "~")
        if isinstance(found, dict) and key in found:
            found = found[key]
        elif isinstance(found, list) and key.isascii() and key.isdecimal() and len(key) < 6:
            if int(key) >= len(found):
                return None
            found = found[int(key)]
        else:
            return None
    return found if isinstance(found, dict) else None


def _names_read(schema: dict[str, object]) -> set[str]:
    """The names that the analyzer reads on its own way through *schema*."""
    names: set[str] = set()
    left, entered = [schema], {id(schema)}
    while left:
        node = left.pop()
        following: list[object] = [node.get(key) for key in _ONE]
        for key in _LISTS:
            children = node.get(key)
            following += children if isinstance(children, list) else []
        for key in _MAPS:
            children = node.get(key)
            following += children.values() if isinstance(children, dict) else []
        properties = node.get("properties")
        if isinstance(properties, dict):
            # Below the top level the analyzer takes a text here for the name's own text.
            names |= {k for k, v in properties.items() if node is schema or not isinstance(v, str)}
            following += properties.values()
        reference = node.get("$ref")
        if isinstance(reference, str):
            following.append(_target(schema, reference))
        for child in following:
            if isinstance(child, dict) and id(child) not in entered:
                entered.add(id(child))
                left.append(child)
    return names


def unread_names(schema: dict[str, object] | None) -> tuple[list[str], list[str]]:
    """Keys of *schema* that the analyzer does not read, and reasons to refuse the schema.

    Refused are only a schema over the limits, a reference that leads nowhere in it (such as
    one to another document) and dynamic references: their names can't be known.
    """
    root = schema or {}
    keys: set[str] = set()
    refused: set[str] = set()
    left: list[tuple[object, int]] = [(root, 0)]
    seen = 0
    # A reference is a text, so the analyzer reads the name at its end. Names before that
    # would share this one text, so they are given on their own.
    names_read: set[str] = set()
    while left:
        value, depth = left.pop()
        if not isinstance(value, dict | list):
            continue
        seen += len(value)
        if depth > _MAX_DEPTH or seen > _MAX_VALUES:
            return [], ["schema_walk_limit"]
        if isinstance(value, dict):
            keys |= {k for k, v in value.items() if not isinstance(v, _NOT_NAMES.get(k, ()))}
            reference = value.get("$ref")
            if isinstance(reference, str):
                if _target(root, reference) is None:
                    refused.add("unresolved_reference")
                names_read.add(reference.rsplit("/", 1)[-1])
            if any(isinstance(value.get(k), str) for k in ("$dynamicRef", "$recursiveRef")):
                refused.add("unsupported_dynamic_reference")
        children = value.values() if isinstance(value, dict) else value
        left.extend((child, depth + 1) for child in children)
    return sorted(keys - names_read - _names_read(root)), sorted(refused)
