# modules/xdr_orchestration/handoff.py
#
# Stateful hand-off between actions in ONE same-root builtin chain.
#
# A chain action's params may contain a reference to an output field of an earlier
# action, either as a dict (the YAML/JSON-friendly form):
#
#     {"from": 1, "output": "path"}
#
# or through the HandoffRef/handoff() helper. The composed PowerShell chain keeps
# each completed action's parsed JSON output in `$__logsim_state[<1-based action>]`;
# payload generators that see a HandoffRef emit a PowerShell expression that reads
# the field at run time. Validation rejects forward/self references, malformed
# references and references to a background action (which is joined only at the end
# of the chain). Cleanup and dry-run resolve references in Python from the execute
# results so the cleanup script gets the same concrete artifact path.

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

_SAFE_OUTPUT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


@dataclass(frozen=True, init=False)
class HandoffRef:
    """Reference to output `output` of the earlier chain action `from_index` (1-based)."""
    from_index: int
    output: str

    def __init__(self, from_index=None, output=None, **kw):
        if from_index is None:
            for k in ("from", "from_", "action"):
                if k in kw:
                    from_index = kw.pop(k)
                    break
        if output is None:
            for k in ("output", "field"):
                if k in kw:
                    output = kw.pop(k)
                    break
        if kw:
            raise TypeError(f"HandoffRef got unexpected keyword(s): {', '.join(sorted(kw))}")
        try:
            idx = int(from_index)
        except (TypeError, ValueError):
            idx = 0
        object.__setattr__(self, "from_index", idx)
        object.__setattr__(self, "output", "" if output is None else str(output))

    @property
    def action(self) -> int:
        return self.from_index

    @property
    def from_(self) -> int:
        return self.from_index

    @property
    def field(self) -> str:
        return self.output

    def ps_expr(self) -> str:
        """PowerShell expression the payload generator can embed (unquoted)."""
        field = (self.output or "").replace("'", "''")
        return f"(& $__logsim_ref {int(self.from_index)} '{field}')"

    def __str__(self) -> str:
        return f"action {self.from_index} output '{self.output}'"

    def __repr__(self) -> str:
        return f"HandoffRef(from_index={self.from_index!r}, output={self.output!r})"


def handoff(from_index: Optional[int] = None, output: Optional[str] = None, **kw) -> HandoffRef:
    """Build a HandoffRef. Accepts `from`, `from_`, `action` and `field` aliases."""
    if from_index is None:
        for k in ("from", "from_", "action"):
            if k in kw:
                from_index = kw.pop(k)
                break
    if output is None:
        for k in ("output", "field"):
            if k in kw:
                output = kw.pop(k)
                break
    if kw:
        raise TypeError(f"handoff() got unexpected keyword(s): {', '.join(sorted(kw))}")
    try:
        idx = int(from_index)
    except (TypeError, ValueError):
        raise ValueError("handoff() requires an integer 1-based from/action index")
    if not output:
        raise ValueError("handoff() requires an output field name")
    return HandoffRef(idx, str(output))


def looks_like_ref(value) -> bool:
    return isinstance(value, dict) and (
        any(k in value for k in ("from", "from_", "action", "from_index"))
        or any(k in value for k in ("output", "field")))


def normalize_value(value):
    """Recursively convert dict hand-off declarations into HandoffRef objects."""
    if isinstance(value, HandoffRef):
        return value
    if looks_like_ref(value):
        from_index = None
        for k in ("from", "from_", "action", "from_index"):
            if k in value:
                from_index = value[k]
                break
        output = None
        for k in ("output", "field"):
            if k in value:
                output = value[k]
                break
        try:
            idx = int(from_index)
        except (TypeError, ValueError):
            idx = 0
        return HandoffRef(idx, "" if output is None else str(output))
    if isinstance(value, dict):
        return {k: normalize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(normalize_value(v) for v in value)
    return value


def normalize_params(params: Optional[dict]) -> dict:
    return normalize_value(dict(params or {}))


def iter_refs(value, path: Tuple[str, ...] = ()) -> Iterable[Tuple[Tuple[str, ...], HandoffRef]]:
    """Yield (param_path, HandoffRef) for every reference in a params tree."""
    if isinstance(value, HandoffRef):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from iter_refs(v, path + (str(k),))
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from iter_refs(v, path + (str(i),))


def validate_handoff_params(params: Optional[dict], action_no: int, actions) -> List[str]:
    """Validation errors for hand-off references in action `action_no`'s params."""
    errors = []
    total = len(actions or [])
    refs = list(iter_refs(normalize_params(params)))
    if refs and 1 <= action_no <= total:
        own = actions[action_no - 1]
        if getattr(own, "background", False):
            errors.append(f"action {action_no} is a background/concurrent action and "
                          "cannot consume hand-off references (run it in the foreground)")
    for path, ref in iter_refs(normalize_params(params)):
        label = ".".join(path) or "params"
        if not isinstance(ref.from_index, int) or ref.from_index < 1:
            errors.append(f"hand-off param '{label}' has an invalid source action "
                          f"(got {ref.from_index!r}; use the 1-based action number)")
            continue
        if ref.from_index >= action_no:
            errors.append(f"hand-off param '{label}' references action {ref.from_index}; "
                          "it must reference an EARLIER chain action")
            continue
        if ref.from_index > total:
            errors.append(f"hand-off param '{label}' references action {ref.from_index} "
                          f"but the chain only has {total} action(s)")
            continue
        if not _SAFE_OUTPUT.match(ref.output or ""):
            errors.append(f"hand-off param '{label}' has an unsafe/empty output field "
                          f"{ref.output!r} (use letters/digits/underscore)")
        src = actions[ref.from_index - 1]
        if getattr(src, "background", False):
            errors.append(f"hand-off param '{label}' reads action {ref.from_index}, "
                          "which is a background/concurrent action; its output is only "
                          "joined at the end of the chain (make it foreground or move "
                          "the consumer after a foreground action)")
        if path and path[-1] in ("tag", "url"):
            errors.append(f"hand-off param '{label}' cannot supply payload '{path[-1]}'; "
                          "hand-off values are for data params (e.g. path/sha256)")
    return errors


def resolve_handoff_value(value, outputs_by_index: Dict[int, dict]):
    """Replace HandoffRefs with concrete values from execute outputs, if present."""
    if isinstance(value, HandoffRef):
        outs = outputs_by_index.get(ref_int(value.from_index)) or {}
        if isinstance(outs, dict) and value.output in outs and outs.get(value.output) not in (None, ""):
            return outs.get(value.output)
        return value
    if isinstance(value, dict):
        return {k: resolve_handoff_value(v, outputs_by_index) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_handoff_value(v, outputs_by_index) for v in value]
    if isinstance(value, tuple):
        return tuple(resolve_handoff_value(v, outputs_by_index) for v in value)
    return value


def ref_int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return -1


def resolve_handoff_params(params: Optional[dict], outputs_by_index: Dict[int, dict]) -> dict:
    normalized = normalize_params(params)
    return resolve_handoff_value(normalized, outputs_by_index)
