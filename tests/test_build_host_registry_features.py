"""Unit tests for the registry feature extractor.

These use a tiny synthetic ``.reg`` *fixture* only to exercise the parser. The
fixture is not training data and is never written to the training CSV.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from build_host_registry_features import extract_from_reg  # noqa: E402

FIXTURE = """Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run]
"One"="C:\\\\one.exe"
"Two"="C:\\\\two.exe"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce]
"Once"="C:\\\\once.exe"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run]
"Policy"="C:\\\\policy.exe"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{A}]
"DisplayName"="A"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{B}]
"DisplayName"="B"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths]
"C:\\\\temp"=dword:00000000

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe]
"Debugger"="cmd.exe"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows]
"AppInit_DLLs"="evil.dll"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]
"Shell"="explorer.exe, cmd.exe"
"Userinit"="C:\\\\Windows\\\\system32\\\\userinit.exe,"
"AutoAdminLogon"="1"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System]
"EnableLUA"=dword:00000000

[HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Services\\SvcHost]
"ImagePath"="%SystemRoot%\\\\system32\\\\svchost.exe -k netsvcs"
"Start"=dword:00000002

[HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Services\\DisabledSvc]
"ImagePath"="C:\\\\x.exe"
"Start"=dword:00000004

[HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Enum\\USBSTOR\\Disk&Ven_X]
"FriendlyName"="X"
"""


def test_extract_from_reg_counts_real_keys(tmp_path):
    reg = tmp_path / "fixture.reg"
    reg.write_text(FIXTURE, encoding="utf-16")

    f = extract_from_reg(reg)

    assert f["reg_run_values"] == 2
    assert f["reg_runonce_values"] == 1
    assert f["reg_policy_run_values"] == 1
    assert f["reg_services"] == 2
    assert f["reg_svchost_services"] == 1
    assert f["reg_disabled_services"] == 1
    assert f["reg_ifeo_subkeys"] == 1
    assert f["reg_ifeo_debuggers"] == 1
    assert f["reg_uninstall_entries"] == 2
    assert f["reg_usbstor_devices"] == 1
    assert f["reg_defender_exclusions"] == 1
    assert f["reg_appinit_dlls"] == 1
    assert f["reg_winlogon_shell_modified"] == 1
    assert f["reg_winlogon_userinit_modified"] == 0
    assert f["reg_autologon"] == 1
    assert f["reg_uac_enabled"] == 0


def test_extract_from_reg_marks_absent_keys_as_missing(tmp_path):
    reg = tmp_path / "empty.reg"
    reg.write_text("Windows Registry Editor Version 5.00\n", encoding="utf-16")

    f = extract_from_reg(reg)

    assert f["reg_services"] is None
    assert f["reg_run_values"] is None
    assert f["reg_uac_enabled"] is None
