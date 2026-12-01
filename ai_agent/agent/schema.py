"""JSON schema for the final structured result (Structured Outputs, strict)."""


def _nullable(t: str) -> dict:
    return {"anyOf": [{"type": t}, {"type": "null"}]}


def _obj(props: dict) -> dict:
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


AFFECTED = _obj({"vendor": _nullable("string"), "product": {"type": "string"},
                 "affected_versions": _nullable("string"), "fixed_version": _nullable("string")})

RESULT_SCHEMA = _obj({
    "summary": _nullable("string"),
    "affected": {"type": "array", "items": AFFECTED},
    "exploitation_conditions": _nullable("string"),
    "exploits": {"type": "array", "items": _obj({"url": {"type": "string"}, "description": _nullable("string"),
                                                  "maturity": _nullable("string")})},
    "patch": _obj({
        "available": {"type": "boolean"},
        "fixed_versions": {"type": "array", "items": AFFECTED},
        "advisory_urls": {"type": "array", "items": {"type": "string"}},
        "update_instructions": _nullable("string"),
    }),
    "mitigations": {"type": "array", "items": _obj({"text": {"type": "string"}, "url": _nullable("string"),
                                                     "type": _nullable("string")})},
    "sources": {"type": "array", "items": _obj({"url": {"type": "string"}, "title": _nullable("string"),
                                                 "publisher": _nullable("string"), "is_official": {"type": "boolean"}})},
    "validation": _obj({
        "status": {"type": "string", "enum": ["validated", "partially_validated", "unverified", "conflicting"]},
        "confidence": {"type": "number"},
        "conflicts": {"type": "array", "items": {"type": "string"}},
        "notes": _nullable("string"),
    }),
})
