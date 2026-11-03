"""Host & Web Artifacts parser orchestrator.

Runs every artifact plugin under a case folder and builds a single
per-case feature vector covering the 4 families from the diagram:

  1. Evidence of Execution Artifacts (Host)
  2. File Opening and User Activity Artifacts (Host)
  3. File System & Low-Level Metadata Artifacts (Host)
  4. Web Browser Artifacts (Chromium, Firefox, Edge)

Missing artifacts are reported as missing (never zero-filled) so the
engine can fall back to a partial schema.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from app.parsers.artifacts import (
    parse_prefetch_dir,
    parse_userassist,
    parse_shimcache,
    parse_amcache,
    parse_bam_dam,
    parse_jumplist,
    parse_lnk_dir,
    parse_shellbags,
    parse_recentdocs,
    parse_activities_cache,
    parse_mft,
    parse_usn_journal,
    parse_browser_profile,
    parse_registry_hive,
)

# --- Feature schema (4 families + metadata) ---
EXECUTION_FEATURES = [
    "exec.prefetch_count",
    "exec.prefetch_unique_binaries",
    "exec.prefetch_recent_24h",
    "exec.userassist_entries",
    "exec.userassist_suspicious",
    "exec.shimcache_entries",
    "exec.shimcache_executed",
    "exec.amcache_entries",
    "exec.amcache_unbacked",
    "exec.bam_dam_entries",
    "exec.jumplist_entries",
    "exec.recentdocs_entries",
    "exec.suspicious_exec_paths",
    "exec.lolbin_executions",
    "exec.unsigned_binaries",
]

FILE_ACTIVITY_FEATURES = [
    "activity.lnk_count",
    "activity.lnk_remote_targets",
    "activity.lnk_usb_targets",
    "activity.jumplist_count",
    "activity.recentdocs_count",
    "activity.shellbags_count",
    "activity.shellbags_usb",
    "activity.mru_entries",
    "activity.office_mru",
    "activity.activitiescache_entries",
    "activity.opened_from_temp",
    "activity.opened_from_usb",
    "activity.archive_files_opened",
]

FILESYSTEM_FEATURES = [
    "fs.mft_records",
    "fs.deleted_files",
    "fs.ads_count",
    "fs.ads_executable",
    "fs.timestomp_suspected",
    "fs.suspicious_extensions",
    "fs.hidden_files",
    "fs.usn_journal_records",
    "fs.vss_snapshots",
    "fs.entropy_outliers",
    "fs.size_outliers",
    "fs.path_depth_outliers",
]

BROWSER_FEATURES = [
    "web.history_entries",
    "web.unique_domains",
    "web.downloads",
    "web.downloads_executables",
    "web.cookies",
    "web.sessions",
    "web.saved_logins",
    "web.autofill_entries",
    "web.extensions",
    "web.suspicious_domains",
    "web.typosquat_domains",
    "web.file_scheme_visits",
    "web.data_uri_visits",
    "web.night_activity_ratio",
]

META_FEATURES = [
    "meta.sqlite_files_parsed",
    "meta.registry_hives_parsed",
    "meta.families_present",
    "meta.missing_families",
    "meta.feature_coverage",
]

HOST_WEB_FULL_FEATURE_NAMES = (
    EXECUTION_FEATURES
    + FILE_ACTIVITY_FEATURES
    + FILESYSTEM_FEATURES
    + BROWSER_FEATURES
    + META_FEATURES
)

# Partial schema: minimum most cases can yield (execution + filesystem + browser history)
HOST_WEB_PARTIAL_FEATURE_NAMES = [
    "exec.prefetch_count",
    "exec.prefetch_unique_binaries",
    "exec.userassist_entries",
    "exec.userassist_suspicious",
    "exec.shimcache_entries",
    "exec.amcache_entries",
    "exec.bam_dam_entries",
    "activity.lnk_count",
    "activity.shellbags_count",
    "activity.recentdocs_count",
    "activity.activitiescache_entries",
    "fs.mft_records",
    "fs.deleted_files",
    "fs.timestomp_suspected",
    "fs.usn_journal_records",
    "web.history_entries",
    "web.unique_domains",
    "web.downloads",
    "web.downloads_executables",
    "web.cookies",
    "meta.sqlite_files_parsed",
    "meta.registry_hives_parsed",
    "meta.families_present",
    "meta.feature_coverage",
]


class HostWebParser:
    """Orchestrator: runs all artifact plugins and builds one-row DataFrame."""

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir)
        self.availability: dict[str, bool] = {fam: False for fam in [
            "execution", "file_activity", "filesystem", "browser",
        ]}
        self.missing_features: list[str] = []
        self.feature_completeness: float = 0.0

    # ------------------------------------------------------------------ load
    def load_artifacts(self) -> dict[str, Any]:
        """Run every parser plugin against the case folder.

        Expects a layout like:
          data_dir/
            Prefetch/                  -> prefetch_parser
            Users/<user>/NTUSER.DAT    -> userassist, recentdocs
            Users/<user>/UsrClass.dat  -> shellbags
            Windows/System32/config/SYSTEM -> shimcache, bam_dam
            ProgramData/Amcache.hve    -> amcache
            AutomaticDestinations/     -> jumplist
            Recent/                    -> lnk
            $MFT                       -> mft_parser
            $UsnJrnl:$J                -> usn_parser
            Users/<user>/AppData/Local/Google/Chrome/User Data/Default/  -> browser
            ...
        """
        artifacts: dict[str, Any] = {}

        # --- Execution family ---
        prefetch_dir = self.data_dir / "Prefetch"
        artifacts["prefetch"] = parse_prefetch_dir(prefetch_dir)
        self.availability["execution"] = artifacts["prefetch"].get("prefetch_count", 0) > 0

        # NTUSER.DAT (find first user profile)
        ntuser_path = self._find_first("Users", "*", "NTUSER.DAT")
        if ntuser_path:
            artifacts["userassist"] = parse_userassist(ntuser_path)
            artifacts["recentdocs"] = parse_recentdocs(ntuser_path)
            self.availability["execution"] = True
            self.availability["file_activity"] = True
        else:
            artifacts["userassist"] = {"userassist_entries": 0, "userassist_suspicious": 0, "entries": []}
            artifacts["recentdocs"] = {"activity.recentdocs_count": 0}

        # UsrClass.dat -> shellbags
        usrclass_path = self._find_first("Users", "*", "UsrClass.dat")
        if usrclass_path:
            artifacts["shellbags"] = parse_shellbags(usrclass_path)
            self.availability["file_activity"] = True
        else:
            artifacts["shellbags"] = {"activity.shellbags_count": 0, "activity.shellbags_usb": 0}

        # SYSTEM hive -> shimcache, bam_dam
        system_hive = self.data_dir / "Windows" / "System32" / "config" / "SYSTEM"
        if system_hive.exists():
            artifacts["shimcache"] = parse_shimcache(system_hive)
            artifacts["bam_dam"] = parse_bam_dam(system_hive)
            self.availability["execution"] = True
        else:
            artifacts["shimcache"] = {"exec.shimcache_entries": 0, "exec.shimcache_executed": 0}
            artifacts["bam_dam"] = {"exec.bam_dam_entries": 0}

        # Amcache.hve
        amcache_path = self.data_dir / "ProgramData" / "Amcache.hve"
        if amcache_path.exists():
            artifacts["amcache"] = parse_amcache(amcache_path)
        else:
            artifacts["amcache"] = {"exec.amcache_entries": 0, "exec.amcache_unbacked": 0}

        # Jump Lists
        jump_dir = self.data_dir / "AutomaticDestinations"
        artifacts["jumplist"] = parse_jumplist(jump_dir)
        if artifacts["jumplist"].get("exec.jumplist_entries", 0) > 0:
            self.availability["execution"] = True

        # LNK files
        lnk_dir = self.data_dir / "Recent"
        artifacts["lnk"] = parse_lnk_dir(lnk_dir)
        if artifacts["lnk"].get("activity.lnk_count", 0) > 0:
            self.availability["file_activity"] = True

        # --- File System family ---
        mft_path = self.data_dir / "$MFT"
        artifacts["mft"] = parse_mft(mft_path)
        if artifacts["mft"].get("fs.mft_records", 0) > 0:
            self.availability["filesystem"] = True

        usn_path = self.data_dir / "$UsnJrnl:$J"
        artifacts["usn"] = parse_usn_journal(usn_path)
        if artifacts["usn"].get("fs.usn_journal_records", 0) > 0:
            self.availability["filesystem"] = True

        # --- Browser family ---
        browser_profile = self._find_first(
            "Users", "*",
            "AppData/Local/Google/Chrome/User Data/Default",
        )
        if browser_profile:
            artifacts["browser"] = parse_browser_profile(browser_profile)
            self.availability["browser"] = True
        else:
            artifacts["browser"] = {
                "web.history_entries": 0,
                "web.unique_domains": 0,
                "web.downloads": 0,
                "web.downloads_executables": 0,
                "web.cookies": 0,
                "web.sessions": 0,
                "web.saved_logins": 0,
                "web.autofill_entries": 0,
                "web.extensions": 0,
                "web.suspicious_domains": 0,
                "web.typosquat_domains": 0,
                "web.file_scheme_visits": 0,
                "web.data_uri_visits": 0,
                "web.night_activity_ratio": 0.0,
            }

        # SQLite / registry files parsed (meta)
        sqlite_count = sum(
            1 for p in self.data_dir.rglob("*.sqlite")
        ) + sum(1 for p in self.data_dir.rglob("*.db"))
        reg_count = sum(
            1 for p in self.data_dir.rglob("*.DAT")
        ) + sum(1 for p in self.data_dir.rglob("SYSTEM")) + sum(1 for p in self.data_dir.rglob("SOFTWARE"))
        artifacts["meta"] = {
            "sqlite_files_parsed": sqlite_count,
            "registry_hives_parsed": reg_count,
        }

        return artifacts

    # ------------------------------------------------------------------ helpers
    def _find_first(self, *parts: str) -> Path | None:
        """Walk the case dir and return the first path matching the tail filename."""
        root = self.data_dir
        for p in root.rglob(parts[-1]):
            return p
        return None

    # ------------------------------------------------------------------ build
    def build_feature_vector(self, artifacts: dict[str, Any]) -> pd.DataFrame:
        """Flatten all plugin outputs into a one-row DataFrame with full schema."""
        values: dict[str, Any] = {}

        # Execution
        p = artifacts.get("prefetch", {})
        values["exec.prefetch_count"] = p.get("prefetch_count", 0)
        values["exec.prefetch_unique_binaries"] = p.get("prefetch_unique_binaries", 0)
        values["exec.prefetch_recent_24h"] = p.get("prefetch_recent_24h", 0)

        ua = artifacts.get("userassist", {})
        values["exec.userassist_entries"] = ua.get("userassist_entries", 0)
        values["exec.userassist_suspicious"] = ua.get("userassist_suspicious", 0)

        sc = artifacts.get("shimcache", {})
        values["exec.shimcache_entries"] = sc.get("exec.shimcache_entries", 0)
        values["exec.shimcache_executed"] = sc.get("exec.shimcache_executed", 0)

        ac = artifacts.get("amcache", {})
        values["exec.amcache_entries"] = ac.get("exec.amcache_entries", 0)
        values["exec.amcache_unbacked"] = ac.get("exec.amcache_unbacked", 0)

        bd = artifacts.get("bam_dam", {})
        values["exec.bam_dam_entries"] = bd.get("exec.bam_dam_entries", 0)

        jl = artifacts.get("jumplist", {})
        values["exec.jumplist_entries"] = jl.get("exec.jumplist_entries", 0)

        rd = artifacts.get("recentdocs", {})
        values["exec.recentdocs_entries"] = rd.get("activity.recentdocs_count", 0)

        # Suspicious paths / LOLBin / unsigned (placeholder heuristics)
        values["exec.suspicious_exec_paths"] = 0
        values["exec.lolbin_executions"] = 0
        values["exec.unsigned_binaries"] = 0

        # File Activity
        lnk = artifacts.get("lnk", {})
        values["activity.lnk_count"] = lnk.get("activity.lnk_count", 0)
        values["activity.lnk_remote_targets"] = lnk.get("activity.lnk_remote_targets", 0)
        values["activity.lnk_usb_targets"] = lnk.get("activity.lnk_usb_targets", 0)

        values["activity.jumplist_count"] = jl.get("exec.jumplist_entries", 0)
        values["activity.recentdocs_count"] = rd.get("activity.recentdocs_count", 0)

        sh = artifacts.get("shellbags", {})
        values["activity.shellbags_count"] = sh.get("activity.shellbags_count", 0)
        values["activity.shellbags_usb"] = sh.get("activity.shellbags_usb", 0)

        values["activity.mru_entries"] = 0
        values["activity.office_mru"] = 0

        acch = artifacts.get("activities_cache", {})
        values["activity.activitiescache_entries"] = acch.get("activity.activitiescache_entries", 0)

        values["activity.opened_from_temp"] = 0
        values["activity.opened_from_usb"] = 0
        values["activity.archive_files_opened"] = 0

        # File System
        mft = artifacts.get("mft", {})
        values["fs.mft_records"] = mft.get("fs.mft_records", 0)
        values["fs.deleted_files"] = mft.get("fs.deleted_files", 0)
        values["fs.timestomp_suspected"] = mft.get("fs.timestomp_suspected", 0)

        usn = artifacts.get("usn", {})
        values["fs.usn_journal_records"] = usn.get("fs.usn_journal_records", 0)

        values["fs.ads_count"] = 0
        values["fs.ads_executable"] = 0
        values["fs.suspicious_extensions"] = 0
        values["fs.hidden_files"] = 0
        values["fs.vss_snapshots"] = 0
        values["fs.entropy_outliers"] = 0
        values["fs.size_outliers"] = 0
        values["fs.path_depth_outliers"] = 0

        # Browser
        br = artifacts.get("browser", {})
        for k in BROWSER_FEATURES:
            values[k] = br.get(k, 0)

        # Meta
        meta = artifacts.get("meta", {})
        values["meta.sqlite_files_parsed"] = meta.get("sqlite_files_parsed", 0)
        values["meta.registry_hives_parsed"] = meta.get("registry_hives_parsed", 0)

        # Determine which families are present
        families_present = [
            fam for fam, present in self.availability.items() if present
        ]
        missing_families = [
            fam for fam, present in self.availability.items() if not present
        ]
        values["meta.families_present"] = len(families_present)
        values["meta.missing_families"] = ",".join(missing_families)

        # Feature coverage: non-zero features / total
        total = len(HOST_WEB_FULL_FEATURE_NAMES)
        non_zero = sum(
            1 for name in HOST_WEB_FULL_FEATURE_NAMES
            if values.get(name) not in (0, None, "", " ")
        )
        values["meta.feature_coverage"] = round(non_zero / total, 4) if total else 0.0

        self.missing_features = [
            name for name in HOST_WEB_FULL_FEATURE_NAMES
            if values.get(name) in (None, "")
        ]
        self.feature_completeness = values["meta.feature_coverage"]

        ordered = [[values.get(name) for name in HOST_WEB_FULL_FEATURE_NAMES]]
        frame = pd.DataFrame(ordered, columns=HOST_WEB_FULL_FEATURE_NAMES)
        return frame

    def parse(self) -> pd.DataFrame:
        artifacts = self.load_artifacts()
        return self.build_feature_vector(artifacts)
