# modules/xdr_orchestration/executor.py
#
# Executors turn a story step's technique declaration into a REAL (or dry-run)
# action on the target, and return a uniform ExecResult the orchestrator records
# in the run manifest.
#
# Two P1 backends behind one small protocol:
#
#   WinRMAtomicExecutor — runs Invoke-AtomicTest on the live Windows box over the
#                         WorkstationConnection's WinRM channel. This is PowerShell
#                         (that's what Atomic is), so it is deliberately the ONE
#                         place we use run_ps: tripping the Cortex agent here is the
#                         whole point — it's what generates the endpoint telemetry.
#                         (Benign health/identity probes stay on run_cmd; see
#                         connection.run_ps note.) Requires the target's prevention
#                         profiles in ALERT/Report mode, else the agent terminates
#                         the technique before it produces useful telemetry.
#
#   DryRunExecutor      — logs the intended technique and returns a synthetic OK
#                         result WITHOUT touching the box, so the whole synthetic-
#                         network + run-tracking path can be built and tested with
#                         no live target.
#
# Every run_ps invocation is a fresh wsmprovhost process, so the Atomic module is
# Import-Module'd on EVERY call — module state never carries across calls.

import time
from dataclasses import dataclass, field
from typing import Optional

from .handoff import normalize_params, resolve_handoff_params


# ── Result type ───────────────────────────────────────────────────────────────

@dataclass
class ExecResult:
    """Uniform outcome of one executor action, recorded in the run manifest."""
    executor: str                      # "winrm_atomic" | "dry_run"
    action: str                        # execute | check_prereqs | get_prereqs | cleanup | show_details
    technique_id: str
    ok: bool
    rc: Optional[int] = None
    test_numbers: Optional[str] = None
    stdout: str = ""
    stderr: str = ""
    command: str = ""                  # the Invoke-AtomicTest arg string (audit trail)
    started_at: float = field(default_factory=time.time)
    duration_s: float = 0.0
    detail: str = ""                   # human-readable one-liner for banners/UI
    outputs: dict = field(default_factory=dict)   # builtin payloads' parsed JSON result

    def to_dict(self) -> dict:
        return {
            "executor": self.executor,
            "action": self.action,
            "technique_id": self.technique_id,
            "test_numbers": self.test_numbers,
            "outputs": self.outputs,
            "ok": self.ok,
            "rc": self.rc,
            "command": self.command,
            "detail": self.detail,
            "duration_s": round(self.duration_s, 3),
            "started_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(self.started_at)),
            # stdout/stderr can be large; keep them but let callers trim.
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


class ExecutorError(Exception):
    """Raised only when an action cannot be attempted at all (e.g. the channel is
    down). A technique that runs but fails is a normal ExecResult with ok=False,
    not an exception."""


# ── PowerShell argument helpers ───────────────────────────────────────────────

def _ps_single_quote(value) -> str:
    """Quote a value as a PowerShell single-quoted string (doubling embedded
    single quotes). PowerShell does not expand anything inside single quotes, so
    this is injection-safe for the string values we pass as Atomic input args."""
    return "'" + str(value).replace("'", "''") + "'"


def _input_args_to_ps_hashtable(input_args: Optional[dict]) -> str:
    """Render {k: v} as a PowerShell hashtable literal for -InputArgs, e.g.
    @{ 'output_file' = 'C:\\t.txt'; 'port' = '443' }. Values are single-quoted
    strings — Atomic coerces types from its own arg spec."""
    if not input_args:
        return ""
    pairs = "; ".join(
        f"{_ps_single_quote(k)} = {_ps_single_quote(v)}" for k, v in input_args.items()
    )
    return "@{ " + pairs + " }"


_BACKGROUND_TIMEOUT_MS = 180000  # join guard for a concurrent chain action


def compose_builtin_chain_script(actions, action: str = "execute") -> str:
    """Compose several builtin payload scripts into ONE PowerShell script.

    Every action runs inside its own child scope (`& { ... }`) of the same root
    powershell.exe process, so every child process an action spawns is anchored under
    ONE causal root for the endpoint agent. Each action's JSON output is captured
    per-action and the whole chain is emitted as one compact JSON document on the
    final line (parseable by payloads.parse_json_line).

    `actions` is a list of action specs:
        {"payload": "squiblydoo", "technique_id": "T1218.010",
         "params": {"tag": ...}, "background": False}

    Stateful hand-off: the parsed output of action N is kept in `$__logsim_state`
    so a later action can consume an output field (`{"from": N, "output": "path"}`,
    normalized to HandoffRef and emitted as a runtime lookup by `_q`). A background
    action is started in a same-process PowerShell runspace and joined (with a
    timeout guard) before the final JSON result is emitted; background runspaces
    deliberately do not consume hand-off state (validation rejects that).
    """
    from .payloads import PAYLOADS

    chunks = [
        "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Continue'\n",
        "$__logsim_results = @()\n",
        "$__logsim_state = @{}\n",
        "$__logsim_entries = @{}\n",
        "$__logsim_jobs = @()\n",
        "$__logsim_ref = {\n"
        "  param([int]$Index, [string]$Field)\n"
        "  if (-not $__logsim_state.ContainsKey($Index)) { return '' }\n"
        "  $o = $__logsim_state[$Index]\n"
        "  if ($null -eq $o) { return '' }\n"
        "  $p = $o.PSObject.Properties[$Field]\n"
        "  if ($null -eq $p) { return '' }\n"
        "  if ($null -eq $p.Value) { return '' }\n"
        "  return $p.Value\n"
        "}\n",
    ]
    for idx, a in enumerate(actions):
        payload = a.get("payload")
        tid = a.get("technique_id") or ""
        params = normalize_params(a.get("params") or {})
        spec = PAYLOADS.get(payload)
        if spec is None:
            raise ValueError(f"compose_builtin_chain_script: unknown payload {payload!r}")
        script = spec["cleanup" if action == "cleanup" else "execute"](params)
        if not script.endswith("\n"):
            script += "\n"
        if a.get("background") and action != "cleanup":
            # Same process, separate runspace: still anchored to the one root
            # powershell.exe. `& { ... } 2>&1 | Out-String` gives the same capture
            # shape as the foreground block.
            wrapped = (
                "$ProgressPreference='SilentlyContinue'; "
                "$ErrorActionPreference='Continue'; "
                "$__logsim_ref = { param($i, $f) '' }\n"
                "& {\n" + script + "} 2>&1 | Out-String\n"
            )
            chunks.append(
                f"$__logsim_t0_{idx} = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()\n"
                f"$__logsim_ps_{idx} = [powershell]::Create()\n"
                f"[void]$__logsim_ps_{idx}.AddScript({_ps_single_quote(wrapped)})\n"
                f"$__logsim_ar_{idx} = $__logsim_ps_{idx}.BeginInvoke()\n"
                "$__logsim_jobs += [ordered]@{\n"
                f"  index = {idx}\n"
                f"  technique_id = {_ps_single_quote(tid)}\n"
                f"  payload = {_ps_single_quote(payload)}\n"
                f"  ps = $__logsim_ps_{idx}\n"
                f"  ar = $__logsim_ar_{idx}\n"
                f"  t0 = $__logsim_t0_{idx}\n"
                f"  timeout_ms = {_BACKGROUND_TIMEOUT_MS}\n"
                "}\n"
            )
            continue
        chunks.append(
            "$__logsim_t0 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()\n"
            "$__logsim_out = ''\n"
            "$__logsim_err = ''\n"
            "try {\n"
            "  $__logsim_block = {\n"
            + script +
            "  }\n"
            "  $__logsim_out = (& $__logsim_block 2>&1 | Out-String)\n"
            "} catch { $__logsim_err = [string]$_.Exception.Message }\n"
            "$__logsim_json = $null\n"
            "foreach ($__logsim_line in @($__logsim_out -split '\\r?\\n')) {\n"
            "  $__logsim_t = $__logsim_line.Trim()\n"
            "  if ($__logsim_t.StartsWith('{') -and $__logsim_t.EndsWith('}')) {\n"
            "    try { $__logsim_json = $__logsim_t | ConvertFrom-Json } catch {}\n"
            "  }\n"
            "}\n"
            f"$__logsim_state[{idx + 1}] = $__logsim_json\n"
            f"$__logsim_entries[{idx}] = [ordered]@{{\n"
            f"  index = {idx}\n"
            f"  technique_id = {_ps_single_quote(tid)}\n"
            f"  payload = {_ps_single_quote(payload)}\n"
            "  output = $__logsim_json\n"
            "  stdout = $__logsim_out\n"
            "  error = $__logsim_err\n"
            "  elapsed_ms = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - $__logsim_t0)\n"
            "}\n"
        )

    if any(a.get("background") and action != "cleanup" for a in actions):
        chunks.append(
            "foreach ($__logsim_job in @($__logsim_jobs)) {\n"
            "  $__logsim_done = $false\n"
            "  $__logsim_timedout = $false\n"
            "  try {\n"
            "    $__logsim_done = $__logsim_job.ar.AsyncWaitHandle.WaitOne("
            "[int]$__logsim_job.timeout_ms)\n"
            "  } catch {}\n"
            "  if (-not $__logsim_done) {\n"
            "    $__logsim_timedout = $true\n"
            "    try { $__logsim_job.ps.Stop() } catch {}\n"
            "  }\n"
            "  $__logsim_out = ''\n"
            "  $__logsim_err = ''\n"
            "  try {\n"
            "    $__logsim_objs = @($__logsim_job.ps.EndInvoke($__logsim_job.ar))\n"
            "    $__logsim_out = ($__logsim_objs | Out-String)\n"
            "    $__logsim_errs = @($__logsim_job.ps.Streams.Error | "
            "ForEach-Object { [string]$_ })\n"
            "    if ($__logsim_errs.Count -gt 0) { "
            "$__logsim_err = ($__logsim_errs -join [Environment]::NewLine) }\n"
            "  } catch { $__logsim_err = [string]$_.Exception.Message }\n"
            "  if ($__logsim_timedout) {\n"
            "    $__logsim_timeout_msg = 'background chain action timed out after ' + "
            "[string]$__logsim_job.timeout_ms + ' ms'\n"
            "    if ($__logsim_err) { $__logsim_err = $__logsim_err + '; ' + "
            "$__logsim_timeout_msg } else { $__logsim_err = $__logsim_timeout_msg }\n"
            "  }\n"
            "  $__logsim_json = $null\n"
            "  foreach ($__logsim_line in @($__logsim_out -split '\\r?\\n')) {\n"
            "    $__logsim_t = $__logsim_line.Trim()\n"
            "    if ($__logsim_t.StartsWith('{') -and $__logsim_t.EndsWith('}')) {\n"
            "      try { $__logsim_json = $__logsim_t | ConvertFrom-Json } catch {}\n"
            "    }\n"
            "  }\n"
            "  $__logsim_job_index = [int]$__logsim_job.index\n"
            "  $__logsim_state[$__logsim_job_index + 1] = $__logsim_json\n"
            "  $__logsim_entries[$__logsim_job_index] = [ordered]@{\n"
            "    index = $__logsim_job_index\n"
            "    technique_id = $__logsim_job.technique_id\n"
            "    payload = $__logsim_job.payload\n"
            "    output = $__logsim_json\n"
            "    stdout = $__logsim_out\n"
            "    error = $__logsim_err\n"
            "    elapsed_ms = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - "
            "[long]$__logsim_job.t0)\n"
            "  }\n"
            "  try { $__logsim_job.ps.Dispose() } catch {}\n"
            "}\n"
        )

    count = len(actions)
    chunks.append(
        "$__logsim_results = @()\n"
        f"for ($__logsim_k = 0; $__logsim_k -lt {count}; $__logsim_k++) {{\n"
        "  if ($__logsim_entries.ContainsKey($__logsim_k)) { "
        "$__logsim_results += $__logsim_entries[$__logsim_k] }\n"
        "}\n"
        "$__logsim_chain = [ordered]@{ chain = $true; action = "
        + _ps_single_quote(action)
        + "; results = $__logsim_results }\n"
        "$__logsim_chain | ConvertTo-Json -Depth 12 -Compress\n"
    )
    return "".join(chunks)


# ── Executor backends ─────────────────────────────────────────────────────────

class WinRMAtomicExecutor:
    """Runs Invoke-AtomicTest on the live box over the WorkstationConnection.

    The connection is the ONLY path to the box (it owns creds + the pywinrm
    session); this executor just composes Atomic invocations and classifies the
    results. `atomic_psd1` defaults to the module path the installer/preflight
    already standardize on (connection.ATOMIC_PSD1).
    """

    name = "winrm_atomic"

    def __init__(self, connection, atomic_psd1: Optional[str] = None, default_timeout: int = 300,
                 delivery: str = "file"):
        self.connection = connection
        self.atomic_psd1 = atomic_psd1 or getattr(
            connection, "ATOMIC_PSD1",
            r"C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1")
        self.default_timeout = default_timeout
        # Delivery transport for the technique itself:
        #   "file"    — drop a .ps1 and run `powershell -File` (connection.run_ps_file).
        #               Avoids the `-EncodedCommand` signature that trips high-volume
        #               "Script Engine Activity" delivery-noise alerts and fragments
        #               the endpoint incident. Falls back to encoded on staging failure.
        #   "encoded" — pywinrm's `powershell -EncodedCommand` (connection.run_ps).
        self.delivery = delivery

    # -- invocation plumbing ---------------------------------------------------

    def _wrap(self, atomic_args: str) -> str:
        """Every call is a fresh process: suppress the progress stream (it corrupts
        WinRM stdout/exit handling) and Import-Module before Invoke-AtomicTest."""
        return (
            "$ProgressPreference='SilentlyContinue'; "
            f"Import-Module '{self.atomic_psd1}' -Force; "
            f"Invoke-AtomicTest {atomic_args}"
        )

    def _invoke(self, action: str, technique_id: str, atomic_args: str,
                test_numbers: Optional[str], ok_predicate) -> ExecResult:
        started = time.time()
        script = self._wrap(atomic_args)
        try:
            if self.delivery == "file" and hasattr(self.connection, "run_ps_file"):
                try:
                    rc, out, err = self.connection.run_ps_file(
                        script, timeout=self.default_timeout)
                except Exception:
                    # Staging (echo/certutil) failed — fall back to the encoded
                    # transport so the run still fires rather than aborting.
                    rc, out, err = self.connection.run_ps(
                        script, timeout=self.default_timeout)
            else:
                rc, out, err = self.connection.run_ps(script, timeout=self.default_timeout)
        except Exception as e:
            # Channel-level failure — cannot even attempt the action.
            raise ExecutorError(
                f"{action} {technique_id}: WinRM channel error: {e}") from e
        dur = time.time() - started

        # A terminated PowerShell host (Cortex still in prevent mode, or a crash)
        # surfaces as this rc with truncated output — flag it precisely so the
        # user knows to move the endpoint to Alert/Report mode.
        killed = rc == 3225419877
        ok = (not killed) and bool(ok_predicate(rc, out, err))
        detail = self._detail(action, ok, killed, rc, out, err)

        return ExecResult(
            executor=self.name, action=action, technique_id=technique_id,
            ok=ok, rc=rc, test_numbers=test_numbers, stdout=out, stderr=err,
            command=atomic_args, started_at=started, duration_s=dur, detail=detail,
        )

    @staticmethod
    def _detail(action, ok, killed, rc, out, err):
        if killed:
            return ("PowerShell host was terminated (rc=3225419877) — the Cortex agent "
                    "is still preventing, not alerting. Move the endpoint's prevention "
                    "profiles to Alert/Report mode.")
        if ok:
            return f"{action} succeeded (rc={rc})"
        snippet = (err or out or "").strip().replace("\r\n", " ")[:200]
        return f"{action} returned rc={rc}: {snippet or 'no output'}"

    def _tn_args(self, test_numbers: Optional[str]) -> str:
        return f" -TestNumbers {test_numbers}" if test_numbers else ""

    # -- public actions --------------------------------------------------------

    def show_details(self, technique_id: str, test_numbers: Optional[str] = None) -> ExecResult:
        """Non-executing: print the technique's test details. Safe readiness probe."""
        args = f"{technique_id}{self._tn_args(test_numbers)} -ShowDetailsBrief"
        return self._invoke("show_details", technique_id, args, test_numbers,
                            ok_predicate=lambda rc, out, err: rc == 0 and technique_id in out)

    def check_prereqs(self, technique_id: str, test_numbers: Optional[str] = None) -> ExecResult:
        """Non-executing: verify prerequisites are met."""
        args = f"{technique_id}{self._tn_args(test_numbers)} -CheckPrereqs"
        return self._invoke("check_prereqs", technique_id, args, test_numbers,
                            ok_predicate=lambda rc, out, err: "Prerequisites met" in out or rc == 0)

    def get_prereqs(self, technique_id: str, test_numbers: Optional[str] = None) -> ExecResult:
        """Resolve/install prerequisites for the technique."""
        args = f"{technique_id}{self._tn_args(test_numbers)} -GetPrereqs"
        return self._invoke("get_prereqs", technique_id, args, test_numbers,
                            ok_predicate=lambda rc, out, err: rc == 0)

    def execute(self, technique_id: str, test_numbers: Optional[str] = None,
                input_args: Optional[dict] = None, timeout: Optional[int] = None) -> ExecResult:
        """FIRE the technique for real. `test_numbers` (e.g. "1" or "1,2") should
        pin a specific, non-destructive, cleanup-capable atomic — never run all of
        a technique's tests blindly. `input_args` come from the step's shared
        `params` so the endpoint touches the same dest/port/app as the paired
        synthetic network logs."""
        ia = _input_args_to_ps_hashtable(input_args)
        args = f"{technique_id}{self._tn_args(test_numbers)}"
        if ia:
            args += f" -InputArgs {ia}"
        # Timeout override just for this call.
        prev = self.default_timeout
        if timeout:
            self.default_timeout = timeout
        try:
            return self._invoke("execute", technique_id, args, test_numbers,
                                ok_predicate=lambda rc, out, err: rc == 0)
        finally:
            self.default_timeout = prev

    def cleanup(self, technique_id: str, test_numbers: Optional[str] = None,
                input_args: Optional[dict] = None) -> ExecResult:
        """Run the technique's cleanup commands. Use the SAME input_args as execute
        so the cleanup targets what was created."""
        ia = _input_args_to_ps_hashtable(input_args)
        args = f"{technique_id}{self._tn_args(test_numbers)}"
        if ia:
            args += f" -InputArgs {ia}"
        args += " -Cleanup"
        return self._invoke("cleanup", technique_id, args, test_numbers,
                            ok_predicate=lambda rc, out, err: rc == 0)

    # -- builtin payloads (payloads.py) ----------------------------------------

    def run_builtin(self, payload: str, technique_id: str, params: dict,
                    action: str = "execute") -> ExecResult:
        """Run a built-in (non-Atomic) payload: a fixed script from payloads.py,
        delivered like the Atomic tests (file, falling back to encoded)."""
        from .payloads import PAYLOADS, parse_json_line, validate_params
        err_msg = validate_params(payload, params)
        if err_msg:
            return ExecResult(executor=self.name, action=action, technique_id=technique_id,
                              ok=False, detail=err_msg, command=f"builtin:{payload}")
        spec = PAYLOADS[payload]
        script = spec["cleanup" if action == "cleanup" else "execute"](params)
        started = time.time()
        try:
            if self.delivery == "file" and hasattr(self.connection, "run_ps_file"):
                try:
                    rc, out, err = self.connection.run_ps_file(script, timeout=self.default_timeout)
                except Exception:
                    rc, out, err = self.connection.run_ps(script, timeout=self.default_timeout)
            else:
                rc, out, err = self.connection.run_ps(script, timeout=self.default_timeout)
        except Exception as e:
            raise ExecutorError(f"{action} builtin:{payload}: WinRM channel error: {e}") from e
        parsed = parse_json_line(out) or {}
        if action == "cleanup":
            ok = bool(parsed.get("removed", rc == 0))
            detail = f"cleanup {'succeeded' if ok else 'left the file behind'} (rc={rc})"
        else:
            ok, detail = spec["judge"](rc, parsed)
        return ExecResult(executor=self.name, action=action, technique_id=technique_id,
                          ok=ok, rc=rc, stdout=out, stderr=err, command=f"builtin:{payload}",
                          started_at=started, duration_s=time.time() - started,
                          detail=detail, outputs=parsed)

    def _run_script(self, script: str) -> tuple:
        """Deliver one PowerShell body via file staging (falling back to encoded)."""
        if self.delivery == "file" and hasattr(self.connection, "run_ps_file"):
            try:
                return self.connection.run_ps_file(script, timeout=self.default_timeout)
            except Exception:
                return self.connection.run_ps(script, timeout=self.default_timeout)
        return self.connection.run_ps(script, timeout=self.default_timeout)

    def run_builtin_chain(self, actions, action: str = "execute") -> list:
        """Run several builtin payloads in ONE root powershell.exe process.

        `actions` is a list of {"payload", "technique_id", "params"} specs. Returns
        one ExecResult per action, in input order. Invalid specs become failed
        results without preventing the valid actions from composing. The single root
        hosts every action in an isolated scope, so endpoint telemetry from all of
        them shares one causal process tree.
        """
        from .payloads import PAYLOADS, parse_json_line, validate_params

        started = time.time()
        results = [None] * len(actions)
        valid = []
        for idx, a in enumerate(actions):
            payload = a.get("payload")
            tid = str(a.get("technique_id") or "")
            params = dict(a.get("params") or {})
            err_msg = validate_params(payload, params)
            if err_msg:
                results[idx] = ExecResult(
                    executor=self.name, action=action, technique_id=tid, ok=False,
                    detail=err_msg, command=f"builtin:{payload}")
            else:
                valid.append((idx, payload, tid, params, PAYLOADS[payload],
                              bool(a.get("background"))))
        if not valid:
            return results

        script = compose_builtin_chain_script(
            [{"payload": payload, "technique_id": tid, "params": params,
              "background": background}
             for (_idx, payload, tid, params, _spec, background) in valid],
            action=action)
        try:
            rc, out, err = self._run_script(script)
        except Exception as e:
            raise ExecutorError(
                f"{action} builtin chain: WinRM channel error: {e}") from e
        total_dur = time.time() - started

        killed = rc == 3225419877
        outer = parse_json_line(out) or {}
        entries = outer.get("results") if isinstance(outer.get("results"), list) else []
        by_index = {}
        for pos, entry in enumerate(entries):
            if isinstance(entry, dict):
                by_index[entry.get("index", pos)] = entry

        for pos, (idx, payload, tid, params, spec, background) in enumerate(valid):
            entry = by_index.get(pos)
            if killed:
                results[idx] = ExecResult(
                    executor=self.name, action=action, technique_id=tid, ok=False,
                    rc=rc, stdout=out, stderr=err, command=f"builtin:{payload}",
                    started_at=started, duration_s=total_dur,
                    detail=("PowerShell host was terminated (rc=3225419877) — the "
                            "Cortex agent is still preventing, not alerting. Move the "
                            "endpoint's prevention profiles to Alert/Report mode."))
                continue
            if entry is None:
                reason = (f"chain action produced no result (host rc={rc})"
                          + (f": {err[:160]}" if err else ""))
                results[idx] = ExecResult(
                    executor=self.name, action=action, technique_id=tid, ok=False,
                    rc=rc, stdout=out, stderr=err, command=f"builtin:{payload}",
                    started_at=started, duration_s=total_dur, detail=reason)
                continue

            parsed = entry.get("output")
            if not isinstance(parsed, dict):
                parsed = {}
            raw_stdout = entry.get("stdout") or ""
            action_error = entry.get("error") or ""
            elapsed_ms = entry.get("elapsed_ms")
            dur = (float(elapsed_ms) / 1000.0) if isinstance(elapsed_ms, (int, float)) else total_dur
            err_text = "\n".join(x for x in (err, action_error) if x)
            if action == "cleanup":
                if parsed:
                    ok = bool(parsed.get("removed", rc == 0))
                    detail = f"cleanup {'succeeded' if ok else 'failed'} (rc={rc})"
                else:
                    ok = bool(rc == 0 and not action_error)
                    detail = ("cleanup produced no JSON result"
                              + (f": {action_error[:160]}" if action_error else ""))
            elif not parsed:
                if action_error:
                    ok, detail = False, f"no result from payload: {action_error[:200]}"
                else:
                    ok, detail = spec["judge"](rc, parsed)
            else:
                ok, detail = spec["judge"](rc, parsed)
            results[idx] = ExecResult(
                executor=self.name, action=action, technique_id=tid, ok=ok, rc=rc,
                stdout=raw_stdout, stderr=err_text, command=f"builtin:{payload}",
                started_at=started, duration_s=dur, detail=detail, outputs=parsed)
        return results


class DryRunExecutor:
    """No-box backend: logs the intended technique and returns a synthetic OK
    result WITHOUT touching any target. Lets the synthetic-network + run-tracking
    path be developed and tested with no live box (pair with transport='stub')."""

    name = "dry_run"

    def __init__(self, sink=None):
        # sink: optional callable(str) for capturing the log line (defaults to print).
        self._sink = sink or (lambda line: print(line))

    def _record(self, action, technique_id, test_numbers, input_args) -> ExecResult:
        tn = f" test(s) {test_numbers}" if test_numbers else ""
        ia = f" input_args={input_args}" if input_args else ""
        line = f"[DRY-RUN] {action} {technique_id}{tn}{ia} — not executed (no box)"
        self._sink(line)
        return ExecResult(
            executor=self.name, action=action, technique_id=technique_id, ok=True,
            rc=0, test_numbers=test_numbers, command=f"{technique_id}{tn}".strip(),
            detail=line,
        )

    def show_details(self, technique_id, test_numbers=None):
        return self._record("show_details", technique_id, test_numbers, None)

    def check_prereqs(self, technique_id, test_numbers=None):
        return self._record("check_prereqs", technique_id, test_numbers, None)

    def get_prereqs(self, technique_id, test_numbers=None):
        return self._record("get_prereqs", technique_id, test_numbers, None)

    def execute(self, technique_id, test_numbers=None, input_args=None, timeout=None):
        return self._record("execute", technique_id, test_numbers, input_args)

    def cleanup(self, technique_id, test_numbers=None, input_args=None):
        return self._record("cleanup", technique_id, test_numbers, input_args)

    def run_builtin(self, payload, technique_id, params, action="execute"):
        """Record the payload; for wildfire_pe return plausible outputs (file name,
        a placeholder hash) so the paired network events still align in a dry run."""
        from .payloads import (validate_params, wildfire_file_path,
                               WILDFIRE_TEST_URL, WILDFIRE_DROP_DIR)
        err_msg = validate_params(payload, params)
        if err_msg:
            return ExecResult(executor=self.name, action=action, technique_id=technique_id,
                              ok=False, detail=err_msg, command=f"builtin:{payload}")
        res = self._record(action, technique_id, None, {"payload": payload, **params})
        if payload == "wildfire_pe" and action == "execute":
            path = wildfire_file_path(params["tag"])
            res.outputs = {"url": WILDFIRE_TEST_URL, "path": path,
                           "file_name": path.rsplit("\\", 1)[-1], "sha256": None,
                           "downloaded": True, "dry_run": True}
        elif payload == "download_cradle" and action == "execute":
            # Model remote vs local so the gated perimeter egress (and the scorecard)
            # can be exercised with no box: a url param => remote (host surfaced).
            url = params.get("url")
            remote = bool(url)
            outs = {"staged": True, "executed": True, "remote": remote,
                    "url": url or "file:///dry-run.ps1", "dry_run": True}
            if remote:
                try:
                    from urllib.parse import urlparse
                    outs["host"] = urlparse(url).hostname
                except Exception:
                    pass
            res.outputs = outs
        elif payload == "local_account_add" and action == "execute":
            # Model the created local account so the aligned 4720/4732 identity events
            # (gated on created / admin_added, named after this user) emit with no box.
            res.outputs = {"user": f"logsim{params['tag']}", "created": True,
                           "admin_added": True, "dry_run": True}
        elif payload == "certutil_urlcache" and action == "execute":
            # Model the loopback-only download: the same concrete artifact path and
            # a deterministic shape for the sha256 the real payload reports, so a
            # later staged_exec hand-off resolves and validates with no box.
            import hashlib
            tag = params["tag"]
            path = WILDFIRE_DROP_DIR + "\\" + f"logsim-{tag}-urlcache.cmd"
            body = (f"@echo off\r\necho logsim-urlcache-{tag}>"
                    f"\"{WILDFIRE_DROP_DIR}\\logsim-{tag}-urlcache.marker\"\r\n"
                    "exit /b 0\r\n").encode("ascii")
            sha = hashlib.sha256(body).hexdigest()
            marker = WILDFIRE_DROP_DIR + "\\" + f"logsim-{tag}-urlcache.marker"
            res.outputs = {"technique": "certutil_urlcache", "path": path,
                           "out": path, "file_name": path.rsplit("\\", 1)[-1],
                           "marker": marker,
                           "url": f"http://127.0.0.1:0/logsim-{tag}.cmd",
                           "bytes": len(body), "sha256": sha,
                           "expected_sha256": sha, "downloaded": True,
                           "hash_match": True, "served": 2, "local": True,
                           "dry_run": True}
        elif payload == "staged_exec" and action == "execute":
            src = params.get("path")
            expected = params.get("sha256") or ""
            marker = params.get("marker")
            if not isinstance(marker, str) or not marker:
                marker = (WILDFIRE_DROP_DIR + "\\" +
                          f"logsim-{params['tag']}-staged-exec.marker")
            is_str = isinstance(src, str) and bool(src)
            res.outputs = {"technique": "staged_exec",
                           "path": src if is_str else "",
                           "marker": marker,
                           "source_exists": is_str,
                           "expected_sha256": str(expected) if isinstance(expected, str) else "",
                           "executed": is_str, "hash_match": is_str,
                           "marker_created": is_str,
                           "exit_code": 0 if is_str else None,
                           "dry_run": True}
        res.command = f"builtin:{payload}"
        return res

    def run_builtin_chain(self, actions, action="execute"):
        """Dry-run a composed chain: one synthetic result per action, resolving any
        hand-off references from earlier synthetic outputs in this chain so the
        same artifact path/hash flows action-to-action as it does on a box."""
        outputs_by_index = {}
        results = []
        for idx, a in enumerate(actions, 1):
            params = resolve_handoff_params(dict(a.get("params") or {}),
                                            outputs_by_index)
            res = self.run_builtin(a.get("payload"),
                                   str(a.get("technique_id") or ""),
                                   params, action=action)
            outputs_by_index[idx] = res.outputs or {}
            results.append(res)
        return results


# ── Factory ───────────────────────────────────────────────────────────────────

def build_executor(connection, *, dry_run: Optional[bool] = None, sink=None):
    """Pick the backend. Explicit `dry_run` wins; otherwise a stub-transport
    connection implies DryRun (no box), a live one implies WinRMAtomic."""
    if dry_run is None:
        dry_run = getattr(connection, "transport", "winrm") == "stub"
    return DryRunExecutor(sink=sink) if dry_run else WinRMAtomicExecutor(connection)
