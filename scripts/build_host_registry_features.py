r"""Extract Host registry-configuration features from hives or ``.reg`` exports.

The deployed Host model consumes 15 artifact-count features (EVTX, prefetch,
SRUM, Amcache, ...). Those cannot be computed from a registry-only dataset, so
this script defines a *separate*, registry-first feature block that is
computable from both sources in the same way:

  * binary Windows hives (``SOFTWARE`` + ``SYSTEM``), as found in a KAPE tree
  * a ``Windows Registry Editor Version 5.00`` ``.reg`` export

Only ``HKLM\\SOFTWARE`` and ``HKLM\\SYSTEM`` keys are used. Values that cannot be
read (missing hive, missing key) are emitted as empty strings, which pandas
reads as NaN, so the model can treat them as missing instead of zero.

Usage:
    python scripts\build_host_registry_features.py --hive-dir <dir with SOFTWARE/SYSTEM> ^
        --host Part1 --label 1 --output host_registry.csv --append
    python scripts\build_host_registry_features.py --reg-file registry1.reg ^
        --host Mendeley_PC1 --label 0 --output host_registry.csv --append
"""

from __future__ import annotations

import argparse
import csv
import re
import sys
from pathlib import Path

FEATURE_FIELDS = [
    "host", "label", "source_format",
    "reg_run_values", "reg_runonce_values", "reg_policy_run_values",
    "reg_services", "reg_svchost_services", "reg_disabled_services",
    "reg_ifeo_subkeys", "reg_ifeo_debuggers", "reg_uninstall_entries",
    "reg_usbstor_devices", "reg_defender_exclusions", "reg_appinit_dlls",
    "reg_winlogon_shell_modified", "reg_winlogon_userinit_modified",
    "reg_autologon", "reg_uac_enabled", "reg_svchost_groups",
    "reg_bho_subkeys",
]

SOFTWARE = r"HKEY_LOCAL_MACHINE\SOFTWARE"
SYSTEM = r"HKEY_LOCAL_MACHINE\SYSTEM"

RUN_PARENTS = {
    SOFTWARE + r"\Microsoft\Windows\CurrentVersion\Run",
    SOFTWARE + r"\Microsoft\Windows\CurrentVersion\RunOnce",
    SOFTWARE + r"\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    SOFTWARE + r"\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
}
POLICY_RUN_PARENTS = {
    SOFTWARE + r"\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
}
IFEO = SOFTWARE + r"\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
UNINSTALL = SOFTWARE + r"\Microsoft\Windows\CurrentVersion\Uninstall"
DEFENDER_EXCL = SOFTWARE + r"\Microsoft\Windows Defender\Exclusions\Paths"
APPINIT = SOFTWARE + r"\Microsoft\Windows NT\CurrentVersion\Windows"
WINLOGON = SOFTWARE + r"\Microsoft\Windows NT\CurrentVersion\Winlogon"
UAC = SOFTWARE + r"\Microsoft\Windows\CurrentVersion\Policies\System"
SVCHOST_GROUPS = SOFTWARE + r"\Microsoft\Windows NT\CurrentVersion\Svchost"
BHO = SOFTWARE + r"\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
SERVICES_RE = re.compile(
    re.escape(SYSTEM) + r"\\(?:CurrentControlSet|ControlSet00\d)\\Services$",
    re.IGNORECASE,
)

DWORD_RE = re.compile(r"^dword:([0-9a-fA-F]{1,8})$")
HEX2_RE = re.compile(r"^hex\(2\):(.*)$", re.IGNORECASE)


def empty_features() -> dict:
    return {name: None for name in FEATURE_FIELDS if name not in ("host", "label", "source_format")}


def _decode_hex2(data: str) -> str:
    """Decode a REG_EXPAND_SZ hex(2): payload used by .reg exports."""
    hexpart = data.split(":", 1)[1] if ":" in data else data
    hexpart = hexpart.replace(",", "").replace("\\", "").strip()
    try:
        raw = bytes.fromhex(hexpart)
    except ValueError:
        return ""
    return raw.decode("utf-16-le", errors="ignore").rstrip("\x00")


def _parse_value_line(line: str):
    """Return (name, raw_data) for a .reg value line, or (None, None)."""
    line = line.strip()
    if not line or line.startswith(";") or line.startswith("["):
        return None, None
    if line.startswith("@"):
        name = "@"
        rest = line[1:]
    elif line.startswith('"'):
        # Find the closing unescaped quote.
        i = 1
        while i < len(line):
            if line[i] == "\\":
                i += 2
                continue
            if line[i] == '"':
                break
            i += 1
        name = line[1:i]
        rest = line[i + 1:]
    else:
        return None, None
    rest = rest.lstrip()
    if not rest.startswith("="):
        return None, None
    return name, rest[1:].strip()


def _string_value(raw: str) -> str:
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1].replace(r"\\", "\\")
    if raw.startswith("hex(2):") or raw.startswith("hex(7):"):
        return _decode_hex2(raw)
    return raw


def _dword_value(raw: str):
    m = DWORD_RE.match(raw)
    if m:
        return int(m.group(1), 16)
    return None


def _norm(path: str) -> str:
    return path.strip().upper()


RUN_MAIN = {
    _norm(SOFTWARE + r"\Microsoft\Windows\CurrentVersion\Run"),
    _norm(SOFTWARE + r"\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
}
RUN_ONCE = {
    _norm(SOFTWARE + r"\Microsoft\Windows\CurrentVersion\RunOnce"),
    _norm(SOFTWARE + r"\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
}
POLICY_RUN = {_norm(p) for p in POLICY_RUN_PARENTS}
IFEO_N = _norm(IFEO)
APPINIT_N = _norm(APPINIT)
WINLOGON_N = _norm(WINLOGON)
UAC_N = _norm(UAC)
PARENT_BUCKETS = (
    ("uninstall", _norm(UNINSTALL)),
    ("defex", _norm(DEFENDER_EXCL)),
    ("svchost_groups", _norm(SVCHOST_GROUPS)),
    ("bho", _norm(BHO)),
    ("ifeo", IFEO_N),
)
USBSTOR_RE = re.compile(
    re.escape(_norm(SYSTEM)) + r"\\(?:CURRENTCONTROLSET|CONTROLSET00\d)\\ENUM\\USBSTOR$"
)
SERVICES_CHILD_RE = re.compile(
    re.escape(_norm(SYSTEM)) + r"\\(?:CURRENTCONTROLSET|CONTROLSET00\d)\\SERVICES\\([^\\]+)$"
)
USBSTOR_CHILD_RE = re.compile(
    re.escape(_norm(SYSTEM)) + r"\\(?:CURRENTCONTROLSET|CONTROLSET00\d)\\ENUM\\USBSTOR\\([^\\]+)$"
)


class _RegistryAccumulator:
    """Streaming counter for the registry features; used for .reg text."""

    def __init__(self) -> None:
        self.f = empty_features()
        self.children = {name: set() for name, _ in PARENT_BUCKETS}
        self.children["services"] = set()
        self.children["usbstor"] = set()
        self.run_main = 0
        self.run_once = 0
        self.policy_run = 0
        self.svchost_services: set[str] = set()
        self.disabled_services: set[str] = set()
        self.debuggers: set[str] = set()
        self.defender_exclusions = 0
        self.seen: set[str] = set()
        self._svc_parent: str | None = None
        self._usbstor_parent: str | None = None

    @staticmethod
    def _immediate_child(parent: str | None, key: str):
        if not parent or key == parent:
            return None
        prefix = parent + "\\"
        if not key.startswith(prefix):
            return None
        rest = key[len(prefix):]
        if "\\" in rest:
            return None
        return rest

    def on_key(self, key: str) -> None:
        kn = _norm(key)
        for bucket, parent in PARENT_BUCKETS:
            if kn == parent or kn.startswith(parent + "\\"):
                self.seen.add(bucket)
            child = self._immediate_child(parent, kn)
            if child is not None:
                self.children[bucket].add(child)
        svc_root = SERVICES_RE.match(kn)
        svc_child = SERVICES_CHILD_RE.match(kn)
        if svc_root:
            self.seen.add("services")
            self._svc_parent = kn
        elif svc_child:
            self.seen.add("services")
            self._svc_parent = kn.rsplit("\\", 1)[0]
            self.children["services"].add(svc_child.group(1))
        usb_root = USBSTOR_RE.match(kn)
        usb_child = USBSTOR_CHILD_RE.match(kn)
        if usb_root:
            self.seen.add("usbstor")
            self._usbstor_parent = kn
        elif usb_child:
            self.seen.add("usbstor")
            self._usbstor_parent = kn.rsplit("\\", 1)[0]
            self.children["usbstor"].add(usb_child.group(1))
        if kn in RUN_MAIN:
            self.seen.add("run_main")
        if kn in RUN_ONCE:
            self.seen.add("run_once")
        if kn in POLICY_RUN:
            self.seen.add("policy_run")
        if kn == APPINIT_N and self.f["reg_appinit_dlls"] is None:
            self.f["reg_appinit_dlls"] = 0
        if kn == WINLOGON_N:
            for field in (
                "reg_winlogon_shell_modified",
                "reg_winlogon_userinit_modified",
                "reg_autologon",
            ):
                if self.f[field] is None:
                    self.f[field] = 0

    def on_value(self, key: str, name: str, raw: str) -> None:
        if raw == "-":
            return
        kn = _norm(key)
        if kn in RUN_MAIN:
            self.run_main += 1
        elif kn in RUN_ONCE:
            self.run_once += 1
        elif kn in POLICY_RUN:
            self.policy_run += 1
        if kn == _norm(DEFENDER_EXCL):
            self.seen.add("defex")
            self.defender_exclusions += 1
        child = self._immediate_child(self._svc_parent, kn)
        if child is not None:
            if name == "ImagePath" and "svchost" in _string_value(raw).lower():
                self.svchost_services.add(child)
            elif name == "Start" and _dword_value(raw) == 4:
                self.disabled_services.add(child)
        if kn.startswith(IFEO_N + "\\"):
            rest = kn[len(IFEO_N) + 1:]
            if "\\" not in rest and name == "Debugger":
                self.debuggers.add(rest)
        if kn == APPINIT_N and name == "AppInit_DLLs":
            self.f["reg_appinit_dlls"] = 1 if _string_value(raw).strip() else 0
        elif kn == WINLOGON_N and name == "Shell":
            self.f["reg_winlogon_shell_modified"] = (
                1 if _string_value(raw).strip().lower() != "explorer.exe" else 0
            )
        elif kn == WINLOGON_N and name == "Userinit":
            userinit = _string_value(raw).strip().lower()
            self.f["reg_winlogon_userinit_modified"] = (
                1 if userinit and "userinit.exe" not in userinit else 0
            )
        elif kn == WINLOGON_N and name == "AutoAdminLogon":
            if _string_value(raw).strip() == "1":
                self.f["reg_autologon"] = 1
        elif kn == UAC_N and name == "EnableLUA":
            enable = _dword_value(raw)
            if enable is not None:
                self.f["reg_uac_enabled"] = 1 if enable else 0

    def finish(self) -> dict:
        def count(bucket):
            return len(self.children[bucket]) if bucket in self.seen else None

        self.f["reg_run_values"] = self.run_main if "run_main" in self.seen else None
        self.f["reg_runonce_values"] = self.run_once if "run_once" in self.seen else None
        self.f["reg_policy_run_values"] = self.policy_run if "policy_run" in self.seen else None
        self.f["reg_services"] = count("services")
        self.f["reg_svchost_services"] = len(self.svchost_services) if "services" in self.seen else None
        self.f["reg_disabled_services"] = len(self.disabled_services) if "services" in self.seen else None
        self.f["reg_ifeo_subkeys"] = count("ifeo")
        self.f["reg_ifeo_debuggers"] = len(self.debuggers) if "ifeo" in self.seen else None
        self.f["reg_uninstall_entries"] = count("uninstall")
        self.f["reg_usbstor_devices"] = count("usbstor")
        self.f["reg_defender_exclusions"] = (
            self.defender_exclusions if "defex" in self.seen else None
        )
        self.f["reg_svchost_groups"] = count("svchost_groups")
        self.f["reg_bho_subkeys"] = count("bho")
        return self.f


def extract_from_reg(reg_path: Path) -> dict:
    """Stream a UTF-16 ``.reg`` export and collect registry features."""
    acc = _RegistryAccumulator()
    current_key = ""
    pending: str | None = None
    with open(reg_path, "r", encoding="utf-16", errors="replace") as fh:
        for line in fh:
            text = line.rstrip("\r\n")
            if pending is not None:
                text = pending + text
                pending = None
            # Windows Registry Editor wraps long binary values with a trailing
            # backslash; join those lines before parsing.
            if text.endswith("\\") and not text.startswith("["):
                pending = text[:-1]
                continue
            stripped = text.strip()
            if not stripped:
                continue
            if stripped.startswith("["):
                if stripped.endswith("]"):
                    current_key = stripped[1:-1]
                    acc.on_key(current_key)
                continue
            name, raw = _parse_value_line(stripped)
            if name is not None:
                acc.on_value(current_key, name, raw)
    return acc.finish()


def _get_key(hive, path: str):
    try:
        return hive.get_key(path)
    except Exception:
        return None


def _iter_subkeys(key):
    if key is None:
        return
    try:
        yield from key.iter_subkeys()
    except Exception:
        return


def _key_value(key, name: str):
    if key is None:
        return None
    try:
        value = key.get_value(name)
    except Exception:
        return None
    if value is None:
        return None
    # regipy 6.x returns the bare value; older versions return a record.
    return getattr(value, "value", value)


def extract_from_hives(config_dir: Path) -> dict:
    """Collect the same features from ``SOFTWARE`` + ``SYSTEM`` hives."""
    try:
        from regipy.registry import RegistryHive
    except ImportError as exc:  # pragma: no cover - environment guard
        raise SystemExit("regipy is required to read binary hives: pip install regipy") from exc

    software_hive = config_dir / "SOFTWARE"
    system_hive = config_dir / "SYSTEM"
    if not software_hive.exists() and not system_hive.exists():
        raise FileNotFoundError(f"No SOFTWARE/SYSTEM hive under {config_dir}")
    sw = RegistryHive(str(software_hive)) if software_hive.exists() else None
    sy = RegistryHive(str(system_hive)) if system_hive.exists() else None

    f = empty_features()

    def subkey_count(hive, path):
        if hive is None:
            return None
        key = _get_key(hive, path)
        if key is None:
            return None
        return sum(1 for _ in _iter_subkeys(key))

    def value_count(hive, path):
        if hive is None:
            return None
        key = _get_key(hive, path)
        if key is None:
            return None
        try:
            return sum(1 for _ in key.iter_values())
        except Exception:
            return None

    f["reg_uninstall_entries"] = subkey_count(sw, r"\Microsoft\Windows\CurrentVersion\Uninstall")
    f["reg_defender_exclusions"] = value_count(
        sw, r"\Microsoft\Windows Defender\Exclusions\Paths"
    )
    f["reg_svchost_groups"] = subkey_count(sw, r"\Microsoft\Windows NT\CurrentVersion\Svchost")
    f["reg_bho_subkeys"] = subkey_count(
        sw, r"\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
    )
    f["reg_ifeo_subkeys"] = subkey_count(
        sw, r"\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    )

    main_runs = [
        value_count(sw, r"\Microsoft\Windows\CurrentVersion\Run"),
        value_count(sw, r"\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    main_runs = [v for v in main_runs if v is not None]
    f["reg_run_values"] = sum(main_runs) if main_runs else None
    once_runs = [
        value_count(sw, r"\Microsoft\Windows\CurrentVersion\RunOnce"),
        value_count(sw, r"\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    once_runs = [v for v in once_runs if v is not None]
    f["reg_runonce_values"] = sum(once_runs) if once_runs else None
    f["reg_policy_run_values"] = value_count(
        sw, r"\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
    )

    ifeo = _get_key(sw, r"\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
    debuggers = 0
    if ifeo is not None:
        for sub in _iter_subkeys(ifeo):
            if _key_value(sub, "Debugger"):
                debuggers += 1
    f["reg_ifeo_debuggers"] = debuggers if ifeo is not None else None

    appinit = _get_key(sw, r"\Microsoft\Windows NT\CurrentVersion\Windows")
    if appinit is not None:
        f["reg_appinit_dlls"] = 1 if str(_key_value(appinit, "AppInit_DLLs") or "").strip() else 0

    winlogon = _get_key(sw, r"\Microsoft\Windows NT\CurrentVersion\Winlogon")
    if winlogon is not None:
        shell = str(_key_value(winlogon, "Shell") or "").strip().lower()
        f["reg_winlogon_shell_modified"] = 0 if shell in ("", "explorer.exe") else 1
        userinit = str(_key_value(winlogon, "Userinit") or "").strip().lower()
        f["reg_winlogon_userinit_modified"] = (
            0 if not userinit or "userinit.exe" in userinit else 1
        )
        f["reg_autologon"] = 1 if str(_key_value(winlogon, "AutoAdminLogon") or "") == "1" else 0

    uac = _get_key(sw, r"\Microsoft\Windows\CurrentVersion\Policies\System")
    if uac is not None:
        enable_lua = _key_value(uac, "EnableLUA")
        if enable_lua is not None:
            f["reg_uac_enabled"] = 1 if int(enable_lua) else 0

    services = None
    for cs in ("ControlSet001", "CurrentControlSet", "ControlSet002"):
        services = _get_key(sy, rf"\{cs}\Services")
        if services is not None:
            break
    if services is not None:
        total = 0
        svchost = 0
        disabled = 0
        for svc in _iter_subkeys(services):
            total += 1
            try:
                image = str(_key_value(svc, "ImagePath") or "").lower()
                start = _key_value(svc, "Start")
                if "svchost" in image:
                    svchost += 1
                if start is not None and int(start) == 4:
                    disabled += 1
            except Exception:
                continue
        f["reg_services"] = total
        f["reg_svchost_services"] = svchost
        f["reg_disabled_services"] = disabled

    usbstor = None
    for cs in ("ControlSet001", "CurrentControlSet", "ControlSet002"):
        usbstor = _get_key(sy, rf"\{cs}\Enum\USBSTOR")
        if usbstor is not None:
            break
    f["reg_usbstor_devices"] = sum(1 for _ in _iter_subkeys(usbstor)) if usbstor is not None else None

    return f


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Host registry features from hives or .reg exports.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--hive-dir", help="Directory containing SOFTWARE and SYSTEM hives")
    source.add_argument("--reg-file", help="Windows Registry Editor .reg export (UTF-16)")
    parser.add_argument("--host", required=True, help="Host name for the output row")
    parser.add_argument("--label", type=int, required=True, choices=(0, 1))
    parser.add_argument("--output", required=True, help="Output CSV path")
    parser.add_argument("--append", action="store_true")
    args = parser.parse_args()

    if args.hive_dir:
        features = extract_from_hives(Path(args.hive_dir))
        source_format = "hive"
    else:
        features = extract_from_reg(Path(args.reg_file))
        source_format = "reg"

    row = {"host": args.host, "label": args.label, "source_format": source_format, **features}
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if args.append and output_path.exists() else "w"
    with open(output_path, mode, newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FEATURE_FIELDS)
        if mode == "w":
            writer.writeheader()
        writer.writerow(row)

    print(f"Wrote registry features for {args.host} (label={args.label}, {source_format}) to {output_path}")
    for key in FEATURE_FIELDS[3:]:
        print(f"  {key}: {features[key]}")


if __name__ == "__main__":
    sys.exit(main())
