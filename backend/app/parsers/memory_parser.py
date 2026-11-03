"""Normalise Volatility JSON and construct schema-safe forensic features.

Two dump-level schemas are supported:

* ``FULL_FEATURE_NAMES``     - all features built from the Volatility plugins
  (pslist, dlllist, handles, ldrmodules, malfind, psxview, modules, svcscan,
  callbacks, netscan).  Values that no Volatility 3 plugin can produce, or that
  are not present in the training dataset, are left as ``None`` (missing),
  never invented.
* ``PARTIAL_FEATURE_NAMES``  - the ten features that pslist + malfind alone yield,
  used when only a subset of the plugins was collected.
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

import pandas as pd

HANDLE_TYPE_ALIASES = {
    "nport": {"port", "alpc port"},
    "nfile": {"file"},
    "nevent": {"event"},
    "ndesktop": {"desktop"},
    "nkey": {"key"},
    "nthread": {"thread"},
    "ndirectory": {"directory"},
    "nsemaphore": {"semaphore"},
    "ntimer": {"timer"},
    "nsection": {"section"},
    "nmutant": {"mutant"},
}
PSXVIEW_SOURCES = {
    "not_in_pslist": "pslist",
    "not_in_eprocess_pool": "psscan",
    "not_in_ethread_pool": "thrdscan",
    "not_in_csrss_handles": "csrss",
}
# Volatility 3 has no equivalent of the Volatility 2 PspCidTable, session and
# desktop-thread views, so these stay missing instead of being guessed.
PSXVIEW_UNAVAILABLE = ("pspcid", "session", "deskthrd")

ARTIFACTS = {
    "pslist": "pslist.json",
    "dlllist": "dlllist.json",
    "handles": "handles.json",
    "ldrmodules": "ldrmodules.json",
    "malfind": "malfind.json",
    "psxview": "psxview.json",
    "modules": "modules.json",
    "svcscan": "svcscan.json",
    "callbacks": "callbacks.json",
    "cmdline": "cmdline.json",
    "netscan": "netscan.json",
}


FULL_FEATURE_NAMES = [
    "pslist.nproc", "pslist.nppid", "pslist.avg_threads", "pslist.nprocs64bit",
    "pslist.avg_handlers", "dlllist.ndlls", "dlllist.avg_dlls_per_proc",
    "handles.nhandles", "handles.avg_handles_per_proc", "handles.nport",
    "handles.nfile", "handles.nevent", "handles.ndesktop", "handles.nkey",
    "handles.nthread", "handles.ndirectory", "handles.nsemaphore", "handles.ntimer",
    "handles.nsection", "handles.nmutant", "ldrmodules.not_in_load",
    "ldrmodules.not_in_init", "ldrmodules.not_in_mem", "ldrmodules.not_in_load_avg",
    "ldrmodules.not_in_init_avg", "ldrmodules.not_in_mem_avg", "malfind.ninjections",
    "malfind.commitCharge", "malfind.protection", "malfind.uniqueInjections",
    "psxview.not_in_pslist", "psxview.not_in_eprocess_pool",
    "psxview.not_in_ethread_pool", "psxview.not_in_pspcid_list",
    "psxview.not_in_csrss_handles", "psxview.not_in_session",
    "psxview.not_in_deskthrd", "psxview.not_in_pslist_false_avg",
    "psxview.not_in_eprocess_pool_false_avg", "psxview.not_in_ethread_pool_false_avg",
    "psxview.not_in_pspcid_list_false_avg", "psxview.not_in_csrss_handles_false_avg",
    "psxview.not_in_session_false_avg",
    "psxview.not_in_deskthrd_false_avg", "modules.nmodules", "svcscan.nservices",
    "svcscan.kernel_drivers", "svcscan.fs_drivers", "svcscan.process_services",
    "svcscan.shared_process_services", "svcscan.interactive_process_services",
    "svcscan.nactive", "callbacks.ncallbacks", "callbacks.nanonymous", "callbacks.ngeneric",
    "netscan.nconns", "netscan.nconns_tcp", "netscan.nconns_udp",
    "netscan.nconns_listening", "netscan.nconns_established",
    "netscan.unique_remote_ports", "netscan.suspicious_ports",
    "netscan.avg_conns_per_proc",
]
PARTIAL_FEATURE_NAMES = [
    "pslist.nproc", "pslist.nppid", "pslist.avg_threads", "pslist.avg_handlers",
    "handles.nhandles", "handles.avg_handles_per_proc", "malfind.ninjections",
    "malfind.commitCharge", "malfind.protection", "malfind.uniqueInjections",
]
# Volatility 3 has no equivalent of the Volatility 2 PspCidTable, session and
# desktop-thread views, so these six columns stay null in the report and are
# excluded from the model instead of being guessed.
UNAVAILABLE_FULL_FEATURES = [
    "psxview.not_in_pspcid_list", "psxview.not_in_session", "psxview.not_in_deskthrd",
    "psxview.not_in_pspcid_list_false_avg", "psxview.not_in_session_false_avg",
    "psxview.not_in_deskthrd_false_avg",
]
# Network features are computable from windows.netscan but are not present in the
# training dataset (Obfuscated-MalMem2022), so they are reported in memory_features.json
# but excluded from the model — same pattern as the unavailable psxview columns.
NETSCAN_FEATURES = [
    "netscan.nconns", "netscan.nconns_tcp", "netscan.nconns_udp",
    "netscan.nconns_listening", "netscan.nconns_established",
    "netscan.unique_remote_ports", "netscan.suspicious_ports",
    "netscan.avg_conns_per_proc",
]
UNAVAILABLE_FULL_FEATURES = UNAVAILABLE_FULL_FEATURES + NETSCAN_FEATURES
MODEL_FULL_FEATURE_NAMES = [
    name for name in FULL_FEATURE_NAMES if name not in UNAVAILABLE_FULL_FEATURES
]


class MemoryParser:
    FULL_FEATURE_NAMES = FULL_FEATURE_NAMES
    PARTIAL_FEATURE_NAMES = PARTIAL_FEATURE_NAMES
    # Backwards-compatible alias: the partial schema is what a pslist+malfind case yields.
    DUMP_FEATURE_NAMES = PARTIAL_FEATURE_NAMES
    UNAVAILABLE_FULL_FEATURES = UNAVAILABLE_FULL_FEATURES
    MODEL_FULL_FEATURE_NAMES = MODEL_FULL_FEATURE_NAMES
    EXPECTED_PARENTS = {
        "smss.exe": {"system"}, "wininit.exe": {"smss.exe"},
        "services.exe": {"wininit.exe"}, "lsass.exe": {"wininit.exe"},
        "svchost.exe": {"services.exe"},
    }

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir)
        self.availability: dict[str, bool] = {name: False for name in ARTIFACTS}
        self.feature_completeness: float = 0.0
        self.missing_features: list[str] = []
        # Where handles.nhandles came from: the handles plugin when it was run,
        # otherwise the per-process Handles counter reported by pslist.
        self.handle_source: str = "windows.handles"

    # ------------------------------------------------------------------ loading
    @staticmethod
    def _load_json(path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-16-le", "latin-1"):
            try:
                text = path.read_text(encoding=encoding).strip()
            except UnicodeDecodeError:
                continue
            if not text:
                return []
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    return parsed
                if isinstance(parsed, dict):
                    for key in ("rows", "processes", "data", "records"):
                        if isinstance(parsed.get(key), list):
                            return parsed[key]
                    return [parsed]
            except json.JSONDecodeError:
                records = []
                for line in text.splitlines():
                    try:
                        value = json.loads(line)
                        if isinstance(value, dict):
                            records.append(value)
                    except json.JSONDecodeError:
                        continue
                if records:
                    return records
        return []

    @staticmethod
    def _value(row: dict[str, Any], *keys: str, default: Any = None) -> Any:
        lookup = {str(key).lower(): value for key, value in row.items()}
        for key in keys:
            if key.lower() in lookup:
                return lookup[key.lower()]
        return default

    @staticmethod
    def _number(value: Any, default: float = 0.0) -> float:
        try:
            return float(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _int(value: Any, default: int = 0) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _flag(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        return str(value).strip().lower() in {"true", "1", "yes"}

    def load_artifacts(self) -> dict[str, list[dict[str, Any]]]:
        """Read each plugin file. ``availability`` tracks the file, not the row count.

        A plugin that ran and found nothing is a real zero; a plugin that was never
        run is missing evidence. Conflating the two is what produced the old
        median-imputed vectors.
        """
        artifacts: dict[str, list[dict[str, Any]]] = {}
        self.availability = {}
        for name, filename in ARTIFACTS.items():
            path = self.data_dir / filename
            self.availability[name] = path.exists()
            artifacts[name] = self._load_json(path)
        return artifacts

    # ------------------------------------------------------------- 55 features
    @staticmethod
    def _mean(values: list[float]) -> float | None:
        return sum(values) / len(values) if values else None

    def build_full_feature_vector(self, artifacts: dict[str, list[dict[str, Any]]]) -> pd.DataFrame:
        """Compute the 55 dump features from whichever Volatility plugins ran."""
        pslist = artifacts.get("pslist") or []
        if not pslist:
            raise ValueError("pslist.json is empty: no dump-level features can be built.")
        dlllist = artifacts.get("dlllist") or []
        handles = artifacts.get("handles") or []
        ldrmodules = artifacts.get("ldrmodules") or []
        malfind = artifacts.get("malfind") or []
        psxview = artifacts.get("psxview") or []
        modules = artifacts.get("modules") or []
        svcscan = artifacts.get("svcscan") or []
        callbacks = artifacts.get("callbacks") or []
        netscan = artifacts.get("netscan") or []

        pids = [self._int(self._value(row, "PID", "Pid"), -1) for row in pslist]
        ppids = [self._int(self._value(row, "PPID", "Ppid"), -1) for row in pslist]
        threads = [self._number(self._value(row, "Threads", "ThreadCount")) for row in pslist]
        pslist_handles = [self._number(self._value(row, "Handles", "HandleCount")) for row in pslist]
        wow64 = [self._flag(self._value(row, "Wow64")) for row in pslist]
        nproc = len(pslist)

        protections = [str(self._value(row, "Protection", default="")).upper() for row in malfind]
        charges = [self._number(self._value(row, "CommitCharge")) for row in malfind]

        handle_types = [str(self._value(row, "Type", default="")).strip().lower() for row in handles]

        def ldrmodule_count(field: str) -> int:
            return sum(not self._flag(self._value(row, field)) for row in ldrmodules)

        not_in_load = ldrmodule_count("InLoad")
        not_in_init = ldrmodule_count("InInit")
        not_in_mem = ldrmodule_count("InMem")

        seen: dict[str, set[int]] = {source: set() for source in PSXVIEW_SOURCES.values()}
        for row in psxview:
            pid = self._int(self._value(row, "PID", "Pid"), -1)
            for source in PSXVIEW_SOURCES.values():
                if self._flag(self._value(row, source)):
                    seen[source].add(pid)
        psx_missing = {
            feature: len({pid for pid in pids if pid not in seen[source]})
            for feature, source in PSXVIEW_SOURCES.items()
        }

        service_types = [str(self._value(row, "Type", default="")).upper() for row in svcscan]
        service_states = [str(self._value(row, "State", default="")).upper() for row in svcscan]
        callback_modules = [self._value(row, "Module") for row in callbacks]
        callback_types = [str(self._value(row, "Type", default="")).strip() for row in callbacks]

        # ---------------------------------------------------------------- netscan
        # Vol3 netscan rows typically carry: Proto, LocalAddr, LocalPort,
        # ForeignAddr, ForeignPort, State, PID, Owner, Created.  Field names are
        # looked up case-insensitively and multiple aliases are tried so
        # different Vol3 renders still parse.
        net_protocols = [
            str(self._value(row, "Proto", "Protocol", default="")).upper() for row in netscan
        ]
        net_states = [str(self._value(row, "State", default="")).upper() for row in netscan]
        net_remote_ports = [
            self._int(
                self._value(row, "ForeignPort", "RemotePort", "Rport", default=-1)
            ) for row in netscan
        ]
        suspicious_remote_ports = {4444, 1337, 31337, 12345, 27374, 6667, 31338, 50000}
        nconns = len(netscan)
        nconns_tcp = sum("TCP" in p for p in net_protocols)
        nconns_udp = sum("UDP" in p for p in net_protocols)
        nconns_listening = sum("LISTEN" in s for s in net_states)
        nconns_established = sum("ESTABLISH" in s for s in net_states)
        unique_remote_ports = len({p for p in net_remote_ports if p >= 0})
        suspicious_ports = sum(p in suspicious_remote_ports for p in net_remote_ports if p >= 0)

        def per_process(count: int) -> float:
            return count / nproc if nproc else 0.0

        # The handles plugin enumerates every handle object; pslist reports the same
        # concept as a per-process counter. When the plugin was not run, the counter
        # is a real observation and keeps the ten-feature schema scoreable, but the
        # source is recorded because the two counts are not identical.
        if self.availability["handles"]:
            nhandles: float | None = float(len(handles))
            avg_handles: float | None = per_process(len(handles))
            self.handle_source = "windows.handles"
        else:
            nhandles = float(sum(pslist_handles)) if pslist_handles else None
            avg_handles = self._mean(pslist_handles)
            self.handle_source = "windows.pslist (Handles column)"

        values: dict[str, float | None] = {
            "pslist.nproc": float(nproc),
            "pslist.nppid": float(len({pid for pid in ppids if pid >= 0})),
            "pslist.avg_threads": self._mean(threads),
            "pslist.nprocs64bit": float(sum(not flag for flag in wow64)),
            "pslist.avg_handlers": self._mean(pslist_handles),
            "dlllist.ndlls": float(len(dlllist)) if self.availability["dlllist"] else None,
            "dlllist.avg_dlls_per_proc": per_process(len(dlllist)) if self.availability["dlllist"] else None,
            "handles.nhandles": nhandles,
            "handles.avg_handles_per_proc": avg_handles,
            "malfind.ninjections": float(len(malfind)) if self.availability["malfind"] else None,
            "malfind.commitCharge": float(sum(charges)) if self.availability["malfind"] else None,
            "malfind.protection": float(sum("EXECUTE_READWRITE" in item for item in protections))
            if self.availability["malfind"] else None,
            "malfind.uniqueInjections": float(len({
                self._int(self._value(row, "PID", "Pid"), -1) for row in malfind
            })) if self.availability["malfind"] else None,
            "ldrmodules.not_in_load": float(not_in_load) if self.availability["ldrmodules"] else None,
            "ldrmodules.not_in_init": float(not_in_init) if self.availability["ldrmodules"] else None,
            "ldrmodules.not_in_mem": float(not_in_mem) if self.availability["ldrmodules"] else None,
            "ldrmodules.not_in_load_avg": per_process(not_in_load) if self.availability["ldrmodules"] else None,
            "ldrmodules.not_in_init_avg": per_process(not_in_init) if self.availability["ldrmodules"] else None,
            "ldrmodules.not_in_mem_avg": per_process(not_in_mem) if self.availability["ldrmodules"] else None,
            "modules.nmodules": float(len(modules)) if self.availability["modules"] else None,
            "svcscan.nservices": float(len(svcscan)) if self.availability["svcscan"] else None,
            "svcscan.kernel_drivers": float(sum("SERVICE_KERNEL_DRIVER" in t for t in service_types))
            if self.availability["svcscan"] else None,
            "svcscan.fs_drivers": float(sum("SERVICE_FILE_SYSTEM_DRIVER" in t for t in service_types))
            if self.availability["svcscan"] else None,
            "svcscan.process_services": float(
                sum("SERVICE_WIN32_OWN_PROCESS" in t for t in service_types)
            ) if self.availability["svcscan"] else None,
            "svcscan.shared_process_services": float(
                sum("SERVICE_WIN32_SHARE_PROCESS" in t for t in service_types)
            ) if self.availability["svcscan"] else None,
            "svcscan.interactive_process_services": float(
                sum("SERVICE_INTERACTIVE_PROCESS" in t for t in service_types)
            ) if self.availability["svcscan"] else None,
            "svcscan.nactive": float(sum(state == "SERVICE_RUNNING" for state in service_states))
            if self.availability["svcscan"] else None,
            "callbacks.ncallbacks": float(len(callbacks)) if self.availability["callbacks"] else None,
            "callbacks.nanonymous": float(sum(
                module in (None, "", "-", "Unknown") for module in callback_modules
            )) if self.availability["callbacks"] else None,
            "callbacks.ngeneric": float(sum(kind == "GenericKernelCallback" for kind in callback_types))
            if self.availability["callbacks"] else None,
            "netscan.nconns": float(nconns) if self.availability["netscan"] else None,
            "netscan.nconns_tcp": float(nconns_tcp) if self.availability["netscan"] else None,
            "netscan.nconns_udp": float(nconns_udp) if self.availability["netscan"] else None,
            "netscan.nconns_listening": float(nconns_listening) if self.availability["netscan"] else None,
            "netscan.nconns_established": float(nconns_established) if self.availability["netscan"] else None,
            "netscan.unique_remote_ports": float(unique_remote_ports)
            if self.availability["netscan"] else None,
            "netscan.suspicious_ports": float(suspicious_ports)
            if self.availability["netscan"] else None,
            "netscan.avg_conns_per_proc": per_process(nconns)
            if self.availability["netscan"] else None,
        }
        for feature, aliases in HANDLE_TYPE_ALIASES.items():
            values[f"handles.{feature}"] = (
                float(sum(kind in aliases for kind in handle_types)) if self.availability["handles"] else None
            )
        for feature, count in psx_missing.items():
            values[f"psxview.{feature}"] = float(count) if self.availability["psxview"] else None
            values[f"psxview.{feature}_false_avg"] = per_process(count) if self.availability["psxview"] else None
        for feature in ("not_in_pspcid_list", "not_in_session", "not_in_deskthrd"):
            values[f"psxview.{feature}"] = None
            values[f"psxview.{feature}_false_avg"] = None

        ordered = [[values.get(name) for name in self.FULL_FEATURE_NAMES]]
        frame = pd.DataFrame(ordered, columns=self.FULL_FEATURE_NAMES, dtype="float64")
        self.missing_features = [name for name in self.FULL_FEATURE_NAMES
                                 if pd.isna(frame.iloc[0][name])]
        self.feature_completeness = round(
            (len(self.FULL_FEATURE_NAMES) - len(self.missing_features)) / len(self.FULL_FEATURE_NAMES), 4
        )
        return frame

    # ---------------------------------------------------------- per-process view
    def build_process_features(
        self, pslist: list[dict[str, Any]], malfind: list[dict[str, Any]], cmdline: list[dict[str, Any]]
    ) -> tuple[pd.DataFrame, dict[int, list[dict[str, Any]]]]:
        names: dict[int, str] = {}
        for row in pslist:
            pid = self._int(self._value(row, "PID", "Pid"), -1)
            if pid >= 0:
                names[pid] = str(self._value(row, "ImageFileName", "Process", default="UNKNOWN"))
        commands = {
            self._int(self._value(row, "PID", "Pid"), -1): str(self._value(row, "Args", "CommandLine", default=""))
            for row in cmdline
        }
        malfind_by_pid: dict[int, list[dict[str, Any]]] = {}
        for row in malfind:
            pid = self._int(self._value(row, "PID", "Pid"), -1)
            if pid >= 0:
                malfind_by_pid.setdefault(pid, []).append(row)
        records = []
        for row in pslist:
            pid = self._int(self._value(row, "PID", "Pid"), -1)
            if pid < 0:
                continue
            ppid = self._int(self._value(row, "PPID", "Ppid"), 0)
            name = names[pid]
            parent = names.get(ppid, "UNKNOWN")
            protection_entries = malfind_by_pid.get(pid, [])
            rwx_count = sum(
                "EXECUTE_READWRITE" in str(self._value(item, "Protection", default="")).upper()
                for item in protection_entries
            )
            expected = self.EXPECTED_PARENTS.get(name.lower())
            # A memory snapshot may not retain a short-lived boot parent; absence is
            # unavailable evidence, not proof of a lineage violation.
            lineage_valid = True if expected is None or parent == "UNKNOWN" else parent.lower() in expected
            records.append({
                "pid": pid, "ppid": ppid, "process_name": name, "parent_name": parent,
                "threads": self._number(self._value(row, "Threads", "ThreadCount")),
                "handles": self._number(self._value(row, "Handles", "HandleCount")),
                "rwx_count": rwx_count, "malfind_count": len(protection_entries),
                "lineage_valid": int(lineage_valid), "cmdline": commands.get(pid, ""),
            })
        return pd.DataFrame(records), malfind_by_pid

    def parse(self) -> tuple[pd.DataFrame, pd.DataFrame, dict[int, list[dict[str, Any]]]]:
        artifacts = self.load_artifacts()
        process_features, malfind_by_pid = self.build_process_features(
            artifacts["pslist"], artifacts["malfind"], artifacts["cmdline"]
        )
        dump_features = self.build_full_feature_vector(artifacts)
        return dump_features, process_features, malfind_by_pid

    def extract_features(self) -> pd.DataFrame:
        """Backward-compatible access to the per-process feature table."""
        artifacts = self.load_artifacts()
        return self.build_process_features(
            artifacts["pslist"], artifacts["malfind"], artifacts["cmdline"]
        )[0]

    # ------------------------------------------------------------- convenience
    def partial_view(self, dump_features: pd.DataFrame) -> pd.DataFrame:
        """The ten pslist+malfind features, for the reduced model."""
        return dump_features[self.PARTIAL_FEATURE_NAMES].copy()

    def provenance(self) -> dict[str, str]:
        """Which plugin each feature family comes from (reported next to the values)."""
        families = {
            "pslist": "windows.pslist", "dlllist": "windows.dlllist",
            "handles": self.handle_source,
            "ldrmodules": "windows.ldrmodules", "malfind": "windows.malfind",
            "psxview": "windows.psxview", "modules": "windows.modules",
            "svcscan": "windows.svcscan", "callbacks": "windows.callbacks",
            "netscan": "windows.netscan",
        }
        return families
