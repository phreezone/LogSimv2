# modules/xdr_orchestration/  —  XDR Attack-Orchestration package
#
# This is a *package*, not a LogSim generator module. The module loader
# (log_simulator.py:load_modules) only walks top-level `modules/*.py` files and
# keys the registry off a module-level `NAME` constant; a subdirectory package is
# never scanned, so nothing here is ever treated as a startable data source.
#
# What this package does instead: it ORCHESTRATES a purple-team run — it triggers
# *real* Atomic Red Team techniques on a live Windows box running the Cortex XDR
# agent (so XSIAM's agent-bound endpoint analytics genuinely fire) while LogSim
# emits *synthetic* network logs pinned to that same box's real host/user/IP and
# timed around the real activity, so XSIAM stitches endpoint + network into one
# incident.
#
# The orchestrator is registered as a scenario in get_scenarios() (see
# log_simulator.py) so it flows through the existing driver, run-tracking, and
# transports unchanged.
#
# Foundation-first (per plan): connection.py (preflight + identity discovery) is
# the single, obvious place the target link is defined and the ONLY way the
# orchestrator reaches the box. The orchestrator is fail-closed on preflight.

from .connection import (
    WorkstationConnection,
    PreflightReport,
    PreflightCheck,
    ConnectionError,
)
from .executor import (
    ExecResult,
    ExecutorError,
    WinRMAtomicExecutor,
    DryRunExecutor,
    build_executor,
)
from .stories import (
    Story, Step, NetworkEvent, ChainAction,
    chain_action, is_chain_step, chain_actions,
    get_reference_story, get_quick_story, get_intrusion_story,
    get_lateral_story, get_persistence_story, get_fullchain_story,
    get_story, list_stories, all_technique_ids, all_atomic_tests, all_builtin_payloads, override_domain,
    mitre_coverage, story_from_dict, load_yaml_stories, TECHNIQUE_CATALOG,
)
from .orchestrator import (
    run_story, run_reference_story, run_quick_story, run_intrusion_story,
    run_lateral_story, run_persistence_story, run_fullchain_story, run_story_id,
)
from .kickstarter import render_kickstarter, DEFAULT_TECHNIQUES
from .timing import resolve_timing, Timing, PACE_PROFILES
from .policy import probe_prevention, PolicyController, PreventionResult
from .scorecard import build_scorecard, collect_expectations
from .handoff import HandoffRef, handoff
from .validate import validate_story
from .ledger import record_run, read_runs, summarize_run, ledger_path

__all__ = [
    "WorkstationConnection",
    "PreflightReport",
    "PreflightCheck",
    "ConnectionError",
    "ExecResult",
    "ExecutorError",
    "WinRMAtomicExecutor",
    "DryRunExecutor",
    "build_executor",
    "Story",
    "Step",
    "NetworkEvent",
    "ChainAction",
    "chain_action",
    "is_chain_step",
    "chain_actions",
    "HandoffRef",
    "handoff",
    "get_reference_story",
    "get_quick_story",
    "get_intrusion_story",
    "get_lateral_story",
    "get_persistence_story",
    "get_fullchain_story",
    "get_story",
    "list_stories",
    "all_technique_ids",
    "all_atomic_tests",
    "all_builtin_payloads",
    "override_domain",
    "mitre_coverage",
    "story_from_dict",
    "load_yaml_stories",
    "TECHNIQUE_CATALOG",
    "run_story",
    "run_reference_story",
    "run_quick_story",
    "run_intrusion_story",
    "run_lateral_story",
    "run_persistence_story",
    "run_fullchain_story",
    "run_story_id",
    "resolve_timing",
    "Timing",
    "PACE_PROFILES",
    "probe_prevention",
    "PolicyController",
    "PreventionResult",
    "build_scorecard",
    "validate_story",
    "collect_expectations",
    "record_run",
    "read_runs",
    "summarize_run",
    "ledger_path",
    "render_kickstarter",
    "DEFAULT_TECHNIQUES",
]
