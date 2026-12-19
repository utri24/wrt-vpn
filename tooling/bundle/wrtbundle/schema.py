"""A small JSON-schema-like validator (standard library only).

Supported keywords: type (object, array, string, integer, boolean), properties,
required, additionalProperties (only `false` is meaningful: unknown keys are
rejected), items, minItems, maxItems, enum, pattern, minimum, maximum, anyOf (a value
valid for at least one alternative; the error is the shape error of the first alternative
whose type matches, else a "wrong type" message), $ref to "#/definitions/<name>". Errors
carry a field path and a reason and never the value.
"""
import re


def _ref(schema, root):
    while "$ref" in schema:
        name = schema["$ref"]
        if not name.startswith("#/definitions/"):
            raise ValueError("unsupported $ref")
        schema = root["definitions"][name.rsplit("/", 1)[1]]
    return schema


def validate(value, schema, root=None, path="$"):
    """Returns a list of (field path, problem)."""
    root = root if root is not None else schema
    schema = _ref(schema, root)
    if "anyOf" in schema:
        return _any_of(value, schema["anyOf"], root, path)
    t = schema.get("type")
    errs = []
    if t == "object":
        if not isinstance(value, dict):
            return [(path, "must be an object")]
        props = schema.get("properties", {})
        for k in sorted(value):
            if k not in props:
                errs.append((path + "." + _safe(k), "unknown key"))
        for k in schema.get("required", []):
            if k not in value:
                errs.append((path + "." + k, "missing required key"))
        for k in props:
            if k in value:
                errs += validate(value[k], props[k], root, path + "." + k)
    elif t == "array":
        if not isinstance(value, list):
            return [(path, "must be an array")]
        if len(value) < schema.get("minItems", 0):
            errs.append((path, "too few items"))
        if len(value) > schema.get("maxItems", 1 << 30):
            errs.append((path, "too many items"))
        for i, item in enumerate(value):
            errs += validate(item, schema["items"], root, "%s[%d]" % (path, i))
    elif t == "string":
        if not isinstance(value, str):
            return [(path, "must be a string")]
        if "enum" in schema and value not in schema["enum"]:
            errs.append((path, "must be one of: " + ", ".join(schema["enum"])))
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            errs.append((path, "does not match the required format" + _fmt(schema)))
    elif t == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return [(path, "must be an integer")]
        if "minimum" in schema and value < schema["minimum"]:
            errs.append((path, "below the minimum %d" % schema["minimum"]))
        if "maximum" in schema and value > schema["maximum"]:
            errs.append((path, "above the maximum %d" % schema["maximum"]))
    elif t == "boolean":
        if not isinstance(value, bool):
            return [(path, "must be true or false")]
    else:
        raise ValueError("unsupported schema type at " + path)
    return errs


_PY_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int}


def _any_of(value, alternatives, root, path):
    first = None
    for alt in alternatives:
        errs = validate(value, alt, root, path)
        if not errs:
            return []
        want = _ref(alt, root).get("type")
        ok_type = isinstance(value, _PY_TYPES[want]) and not (want == "integer" and isinstance(value, bool))
        if ok_type and first is None:
            first = errs
    if first is not None:
        return first
    kinds = [_ref(a, root).get("type") for a in alternatives]
    return [(path, "must be one of the types: " + ", ".join(kinds))]


def _fmt(schema):
    return " (%s)" % schema["description"] if "description" in schema else ""


def _safe(key):
    """A key name is part of the field path; keep it printable and short."""
    return re.sub(r"[^A-Za-z0-9_.-]", "?", str(key))[:40]
