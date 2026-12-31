"""Cloud account / project ids: the .env values that replace PLACEHOLDER_* in config.json.

config.json carries PLACEHOLDER_AWS_ACCOUNT_ID, PLACEHOLDER_GCP_PROJECT_ID and
PLACEHOLDER_GCP_PROJECT_NUMBER inside account ids, ARNs, service-account emails and
resource paths. log_simulator.py and dashboard/app.py replace them in the raw config
text before parsing, from the matching .env variable.

Two things used to go wrong:

* The lookup was case-sensitive. Windows environment names are not, so a .env line
  `aws_account_id=...` worked there, but under Docker/Linux `os.getenv("AWS_ACCOUNT_ID")`
  missed it and the placeholder stayed literal.
* With the variable unset (the normal case for someone without native AWS/GCP, whose
  events go out through the Cribl fallback), every CloudTrail record carried the text
  PLACEHOLDER_AWS_ACCOUNT_ID as its accountId and inside every ARN.

`env_get` finds a variable under any letter case, and an unset id now falls back to a
fixed, well-formed fake value (12-digit account / project number, valid project id), so
the logs look real and stay stable from run to run. The fallbacks are never treated as
a configured cloud: `is_fallback` lets transport keep S3 / Pub/Sub "not configured".
"""
from __future__ import annotations

from integrations.org import ORG, PLACEHOLDERS as ORG_PLACEHOLDERS
import os
from typing import Callable, Dict, Optional

# placeholder in config.json -> (.env variable, fallback when unset)
PLACEHOLDERS: Dict[str, tuple] = {
    "PLACEHOLDER_AWS_ACCOUNT_ID":     ("AWS_ACCOUNT_ID",     "418263950174"),
    "PLACEHOLDER_GCP_PROJECT_ID":     ("GCP_PROJECT_ID",     f"{ORG}-sim-prod"),
    "PLACEHOLDER_GCP_PROJECT_NUMBER": ("GCP_PROJECT_NUMBER", "583920174625"),
}

FALLBACK_VALUES = frozenset(fb for _, fb in PLACEHOLDERS.values())


def env_get(name: str, default: str = "") -> str:
    """os.getenv(name), but also matching the name in any letter case.

    Exact match first; otherwise the first non-empty variable whose name equals `name`
    ignoring case (a .env written as `aws_account_id=` under Docker/Linux)."""
    v = os.environ.get(name)
    if v and v.strip():
        return v.strip()
    want = name.lower()
    for k, v in os.environ.items():
        if k.lower() == want and v and v.strip():
            return v.strip()
    return default


# Lower-case names other tools read in BOTH cases on purpose; never copied.
_NORMALIZE_SKIP = frozenset({"http_proxy", "https_proxy", "no_proxy", "all_proxy",
                             "ftp_proxy"})


def normalize_env_case() -> list:
    """Copy every non-upper-case environment variable to its UPPER-CASE name when that
    name is unset. Returns the names it set.

    All LogSim code (and boto3) reads upper-case names: CRIBL_TOKEN, S3_BUCKET_NAME,
    AWS_ACCESS_KEY_ID, ... On Windows the environment ignores case, so a .env written
    as `Cribl_Token=` or `aws_region=` works; under Docker/Linux it silently does not.
    Call once right after load_dotenv() (and before anything reads a variable) so both
    platforms behave alike. An upper-case value that is already set always wins, and
    on Windows this is a no-op."""
    copied = []
    for k, v in list(os.environ.items()):
        up = k.upper()
        if up == k or k.lower() in _NORMALIZE_SKIP or not v or not v.strip():
            continue
        if not (os.environ.get(up) or "").strip():
            os.environ[up] = v
            copied.append(up)
    return copied


def resolve() -> Dict[str, tuple]:
    """{placeholder: (value, from_env)} for every placeholder."""
    out = {}
    for ph, (var, fallback) in PLACEHOLDERS.items():
        val = env_get(var)
        out[ph] = (val, True) if val else (fallback, False)
    return out


def aws_account_id(default: Optional[str] = None) -> str:
    """AWS_ACCOUNT_ID from the environment (any case), else the fallback (or `default`)."""
    var, fallback = PLACEHOLDERS["PLACEHOLDER_AWS_ACCOUNT_ID"]
    return env_get(var) or (default if default is not None else fallback)


def substitute(config_str: str, warn: Optional[Callable[[str], None]] = None) -> str:
    """Replace every PLACEHOLDER_* in raw config text; `warn` is told about fallbacks."""
    for ph, val in ORG_PLACEHOLDERS.items():       # the organisation name (integrations/org.py)
        config_str = config_str.replace(ph, val)
    for ph, (val, from_env) in resolve().items():
        if ph not in config_str:
            continue
        config_str = config_str.replace(ph, val)
        if not from_env and warn:
            warn(f"--- NOTE: {PLACEHOLDERS[ph][0]} not set in .env; {ph} values use "
                 f"the stand-in '{val}'. ---")
    return config_str


def _needs_resolve(config) -> bool:
    """O(1) sentinel: a config loaded without `substitute` still has the literal
    placeholder in its account / project id fields (every placeholder comes from the
    same text pass, so these stand for the rest)."""
    if not isinstance(config, dict):
        return False
    for section, key in (("aws_config", "aws_account_id"),
                         ("gcp_config", "gcp_project_id"),
                         ("gcp_config", "gcp_project_number")):
        v = (config.get(section) or {}).get(key)
        if isinstance(v, str) and "PLACEHOLDER_" in v:
            return True
    return False


def resolve_config(config):
    """Substitute PLACEHOLDER_* inside an already-parsed config dict, in place.

    log_simulator.main() and the dashboard substitute the raw text before parsing, but
    a script that does `json.load(open("config.json"))` and hands the dict to a
    generator skipped that, and its CloudTrail records went out with
    PLACEHOLDER_AWS_ACCOUNT_ID as the account and inside every ARN (2026-12-15 and
    2026-12-18 tenant sends). Generators call this at their entry points so any caller
    is safe. Cheap when already resolved (one sentinel lookup); returns `config`."""
    if not _needs_resolve(config):
        return config
    values = {**ORG_PLACEHOLDERS, **{ph: val for ph, (val, _) in resolve().items()}}

    def fix(s: str) -> str:
        for ph, val in values.items():
            if ph in s:
                s = s.replace(ph, val)
        return s

    stack = [config]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str):
                    if "PLACEHOLDER_" in v:
                        node[k] = fix(v)
                elif isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                if isinstance(v, str):
                    if "PLACEHOLDER_" in v:
                        node[i] = fix(v)
                elif isinstance(v, (dict, list)):
                    stack.append(v)
    return config


def is_fallback(value) -> bool:
    """True for a stand-in id, which must not count as a configured AWS/GCP target."""
    return isinstance(value, str) and value.strip() in FALLBACK_VALUES
