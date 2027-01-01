"""Compare evaluated options and the structural part of each published schema."""

import json
import re
import sys
from pathlib import Path


def shape(node):
    if isinstance(node, list):
        return [shape(item) for item in node]
    if not isinstance(node, dict):
        return node
    result = {}
    for key, value in node.items():
        if key in ("properties", "$defs", "patternProperties"):
            result[key] = {name: shape(child) for name, child in value.items()}
        elif key not in ("description", "title", "$comment", "examples"):
            result[key] = shape(value)
    return result


# Inputs may gain choices. A report reader needs explicit notice that a
# vocabulary is open. Keep these exceptions in step with json-output.md.
def open_choices(path):
    schema = path.partition("/")[0]
    return (
        not schema.endswith(".schema.json")
        or schema in ("declaration-file.schema.json", "migration-plan.schema.json")
        or path in {
            "check.schema.json/properties/findings/items/anyOf",
            "check.schema.json/$defs/unknownFinding/properties/code/not/enum",
            "audit.schema.json/properties/targets/propertyNames/enum",
            "sync.schema.json/properties/targets/propertyNames/enum",
        }
    )


def changed(old, new, path, keyword=None):
    if type(old) is not type(new):
        return path
    if isinstance(old, dict):
        # Property names are not schema keywords. Only these maps are open to
        # additions; a new constraint on an old property is not additive.
        names = keyword in ("properties", "$defs", "patternProperties")
        if not names and old.keys() != new.keys():
            return f"{path}: changed constraints {sorted(old.keys() ^ new.keys())}"
        for key, value in old.items():
            child = f"{path}/{key}"
            if key not in new:
                return child
            if problem := changed(value, new[key], child, None if names else key):
                return problem
    elif keyword in ("oneOf", "anyOf"):
        if len(old) != len(new) and not open_choices(path):
            return path
        for i, branch in enumerate(old):
            if not any(changed(branch, candidate, path) is None for candidate in new):
                return f"{path}/{i}"
    elif keyword in ("enum", "required"):
        if len(old) != len(new) and (keyword == "required" or not open_choices(path)):
            return path
        if any(item not in new for item in old):
            return path
    elif old != new:
        return path
    return None


def option(record):
    # The Nix type description also includes enumeration members, including
    # inside listOf and nullOr. Keep the wrappers, but allow another choice.
    kind = record["type"]
    if "one of " not in kind:
        return record
    words = re.findall(r'"([^"\n]+)"', kind)
    return {**record, "type": re.sub(r'"[^"\n]+"(, "[^"\n]+")*', "…", kind), "enum": words}


def controls():
    old = {"properties": {"description": {"type": "string"}}}
    assert changed(old, {"properties": {**old["properties"], "more": {}}}, "schema") is None
    assert changed(old, {"properties": {}}, "schema")
    assert changed(old, {"properties": {"description": {"type": "number"}}}, "schema")
    assert changed(old, {**old, "required": ["description"]}, "schema")
    more = {"enum": ["remaining", "due"]}
    assert changed({"enum": ["due"]}, more, "list.schema.json/properties/state")
    assert changed({"enum": ["due"]}, more, "declaration-file.schema.json/properties/state") is None
    targets = "sync.schema.json/properties/targets/propertyNames"
    assert changed({"enum": ["pass"]}, {"enum": ["pass", "clan"]}, targets) is None
    assert changed({"default": False}, {"default": 0}, "option")
    assert changed(option({"type": 'one of "a", "b"'}), option({"type": 'one of "b"'}), "option")
    assert changed(option({"type": 'one of "a"'}), option({"type": 'one of "a", "b"'}), "option") is None


def main():
    options, schemas, floor = map(Path, sys.argv[1:4])
    controls()
    actual = {key: option(value) for key, value in json.loads(options.read_text()).items()}
    for source in sorted(schemas.glob("*.schema.json")):
        schema = shape(json.loads(source.read_text()))
        for name, definition in schema.pop("$defs", {}).items():
            actual[f"{source.name}/$defs/{name}"] = definition
        actual[source.name] = schema
    if sys.argv[4:] == ["--record"]:
        rows = [json.dumps(key) + ": " + json.dumps(actual[key], sort_keys=True) for key in sorted(actual)]
        floor.write_text("{\n  " + ",\n  ".join(rows) + "\n}\n")
        return
    failures = []
    for key, expected in json.loads(floor.read_text()).items():
        if problem := changed(expected, actual.get(key), key):
            failures.append(problem)
    if failures:
        sys.exit("Removed or changed interfaces:\n" + "\n".join(failures))


if __name__ == "__main__":
    main()
