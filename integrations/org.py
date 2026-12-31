"""The organisation name the simulated estate is built around, from config.json.

`orgName` is used in domains, email addresses, host names and tenant URLs, so it must be a
valid lower-case domain label. `orgDisplayName` is the same name as written in prose.
config.json itself refers to them as PLACEHOLDER_ORG_NAME, PLACEHOLDER_ORG_UPPER and
PLACEHOLDER_ORG_DISPLAY (integrations/env_placeholders.py fills them in).
"""
import json
import os
import re

_CONFIG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.json")


def _load() -> tuple:
    try:
        with open(_CONFIG, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        raw = {}                    # the loaders report a missing or broken config.json
    name = str(raw.get("orgName") or "examplecorp")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", name):
        raise ValueError(f"config.json orgName {name!r}: use lower-case letters, digits and hyphens")
    display = raw.get("orgDisplayName") or ("ExampleCorp" if name == "examplecorp" else name.title())
    return name, name.upper(), str(display)


ORG, ORG_UPPER, ORG_DISPLAY = _load()

PLACEHOLDERS = {"PLACEHOLDER_ORG_NAME": ORG, "PLACEHOLDER_ORG_UPPER": ORG_UPPER,
                "PLACEHOLDER_ORG_DISPLAY": ORG_DISPLAY}
