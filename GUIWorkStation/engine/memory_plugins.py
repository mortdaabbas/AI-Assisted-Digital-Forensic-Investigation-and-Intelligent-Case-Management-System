"""Curated Volatility 3 plugin registry, checker helpers and feature formulas.

The registry is intentionally a curated allow-list rather than "run every
plugin in Volatility": Volatility 3 ships more than a hundred Windows plugins,
many of which are slow, redundant, gated behind extra inputs (for example YARA
rules), or write dumped files.  Machine Test only runs plugins declared here,
with explicit profile and optional-plugin tiers, per-plugin output caps, and
honest availability checks before a memory image is parsed.

The 49-feature model vector is grouped into nine Volatility plugin families
(pslist, dlllist, handles, ldrmodules, malfind, psxview, modules, svcscan,
callbacks).  Those are feature-source families, not the seven event-log
families in ``taxonomy.py``.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Iterable, Mapping, Sequence

DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024 * 1024

MEMORY_FULL_SCHEMA = "memory-full-v1"
MEMORY_PARTIAL_SCHEMA = "memory-partial-v1"

# Exact feature order expected by the full 49-feature memory model (#4).
FULL_FEATURE_NAMES = (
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
    "psxview.not_in_ethread_pool", "psxview.not_in_csrss_handles",
    "psxview.not_in_pslist_false_avg", "psxview.not_in_eprocess_pool_false_avg",
    "psxview.not_in_ethread_pool_false_avg", "psxview.not_in_csrss_handles_false_avg",
    "modules.nmodules", "svcscan.nservices", "svcscan.kernel_drivers",
    "svcscan.fs_drivers", "svcscan.process_services", "svcscan.shared_process_services",
    "svcscan.interactive_process_services", "svcscan.nactive", "callbacks.ncallbacks",
    "callbacks.nanonymous", "callbacks.ngeneric",
)

# Exact feature order expected by the 10-feature partial memory model (#5).
PARTIAL_FEATURE_NAMES = (
    "pslist.nproc", "pslist.nppid", "pslist.avg_threads", "pslist.avg_handlers",
    "handles.nhandles", "handles.avg_handles_per_proc", "malfind.ninjections",
    "malfind.commitCharge", "malfind.protection", "malfind.uniqueInjections",
)

# Informative-only network features (excluded from the 49-feature model inputs).
NETSCAN_FEATURE_NAMES = (
    "netscan.nconns", "netscan.nconns_tcp", "netscan.nconns_udp",
    "netscan.nconns_listening", "netscan.nconns_established",
    "netscan.unique_remote_ports", "netscan.suspicious_ports",
    "netscan.avg_conns_per_proc",
)
SUSPICIOUS_REMOTE_PORTS = frozenset({4444, 1337, 31337, 12345, 27374, 6667, 31338, 50000})

HANDLE_FEATURE_ALIASES: tuple[tuple[str, frozenset[str]], ...] = (
    ("nport", frozenset({"port", "alpc port"})),
    ("nfile", frozenset({"file"})),
    ("nevent", frozenset({"event"})),
    ("ndesktop", frozenset({"desktop"})),
    ("nkey", frozenset({"key"})),
    ("nthread", frozenset({"thread"})),
    ("ndirectory", frozenset({"directory"})),
    ("nsemaphore", frozenset({"semaphore"})),
    ("ntimer", frozenset({"timer"})),
    ("nsection", frozenset({"section"})),
    ("nmutant", frozenset({"mutant"})),
)

PSXVIEW_SOURCES: tuple[tuple[str, str], ...] = (
    ("not_in_pslist", "pslist"),
    ("not_in_eprocess_pool", "psscan"),
    ("not_in_ethread_pool", "thrdscan"),
    ("not_in_csrss_handles", "csrss"),
)


@dataclass(frozen=True)
class MemoryPluginSpec:
    """One allow-listed Volatility plugin and its Machine Test contract."""

    name: str
    family: str
    label: str
    purpose: str
    tier: str  # sanity | core | scoring | optional | gated
    profiles: tuple[str, ...] = ()
    model_features: tuple[str, ...] = ()
    default_timeout_seconds: int = 300
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
    selectable: bool = True
    requires_config: bool = False

    @property
    def short_name(self) -> str:
        return self.name.rsplit(".", 1)[-1]


def _features_with_prefix(prefix: str) -> tuple[str, ...]:
    return tuple(name for name in FULL_FEATURE_NAMES if name.startswith(prefix + "."))


_CATALOG: tuple[MemoryPluginSpec, ...] = (
    MemoryPluginSpec(
        name="windows.info",
        family="info",
        label="Kernel and symbol details",
        purpose="Always-first sanity check for kernel build, layers and symbol resolution.",
        tier="sanity",
        profiles=("fast", "full"),
        max_output_bytes=8 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.pslist",
        family="pslist",
        label="Process list",
        purpose="Enumerate processes, parent IDs, threads, handles and WOW64 state.",
        tier="core",
        profiles=("fast", "full"),
        model_features=_features_with_prefix("pslist"),
        max_output_bytes=32 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.malfind",
        family="malfind",
        label="Injected memory regions",
        purpose="Find executable memory regions that may contain injected code.",
        tier="core",
        profiles=("fast", "full"),
        model_features=_features_with_prefix("malfind"),
        max_output_bytes=64 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.dlllist",
        family="dlllist",
        label="Loaded modules per process",
        purpose="Count loaded DLL entries for the full 49-feature vector.",
        tier="scoring",
        profiles=("full",),
        model_features=_features_with_prefix("dlllist"),
    ),
    MemoryPluginSpec(
        name="windows.handles",
        family="handles",
        label="Process handle objects",
        purpose="Enumerate handle object types for the full 49-feature vector.",
        tier="scoring",
        profiles=("full",),
        model_features=_features_with_prefix("handles"),
        max_output_bytes=128 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.ldrmodules",
        family="ldrmodules",
        label="Loader module links",
        purpose="Compare load/init/memory module lists for hidden or unlinked modules.",
        tier="scoring",
        profiles=("full",),
        model_features=_features_with_prefix("ldrmodules"),
    ),
    MemoryPluginSpec(
        name="windows.psxview",
        family="psxview",
        label="Cross-view process checks",
        purpose="Compare process-list, pool-scan, thread-scan and csrss handle views.",
        tier="scoring",
        profiles=("full",),
        model_features=_features_with_prefix("psxview"),
        max_output_bytes=32 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.modules",
        family="modules",
        label="Kernel modules",
        purpose="Count loaded kernel modules for the full 49-feature vector.",
        tier="scoring",
        profiles=("full",),
        model_features=_features_with_prefix("modules"),
        max_output_bytes=32 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.svcscan",
        family="svcscan",
        label="Windows services",
        purpose="Enumerate service types and states for the full 49-feature vector.",
        tier="scoring",
        profiles=("full",),
        model_features=_features_with_prefix("svcscan"),
        max_output_bytes=32 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.callbacks",
        family="callbacks",
        label="Kernel callbacks",
        purpose="Enumerate registered kernel callbacks for the full 49-feature vector.",
        tier="scoring",
        profiles=("full",),
        model_features=_features_with_prefix("callbacks"),
        max_output_bytes=16 * 1024 * 1024,
    ),
    # Optional investigative plugins: analyst value, not part of the 49 features.
    MemoryPluginSpec(
        name="windows.psscan",
        family="psscan",
        label="Pool-scan process list",
        purpose="Find unlinked/hidden processes by pool scanning; compare with pslist.",
        tier="optional",
        max_output_bytes=64 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.pstree",
        family="pstree",
        label="Process tree",
        purpose="Show parent/child process relationships from memory.",
        tier="optional",
        max_output_bytes=32 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.cmdline",
        family="cmdline",
        label="Process command lines",
        purpose="Recover command lines from memory for malware/C2 triage.",
        tier="optional",
    ),
    MemoryPluginSpec(
        name="windows.netscan",
        family="netscan",
        label="Network connections",
        purpose="Enumerate network endpoints and listening sockets from memory.",
        tier="optional",
    ),
    MemoryPluginSpec(
        name="windows.netstat",
        family="netstat",
        label="Network state",
        purpose="Alternative network state view; useful when netscan output is sparse.",
        tier="optional",
    ),
    MemoryPluginSpec(
        name="windows.privileges",
        family="privileges",
        label="Token privileges",
        purpose="List process token privileges for privilege-escalation triage.",
        tier="optional",
    ),
    MemoryPluginSpec(
        name="windows.modscan",
        family="modscan",
        label="Pool-scan kernel modules",
        purpose="Find unlinked kernel modules by pool scanning.",
        tier="optional",
        max_output_bytes=32 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.driverscan",
        family="driverscan",
        label="Pool-scan drivers",
        purpose="Find unlinked driver objects by pool scanning.",
        tier="optional",
        max_output_bytes=32 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.mutantscan",
        family="mutantscan",
        label="Mutexes",
        purpose="Enumerate named mutexes that can reveal malware families or persistence.",
        tier="optional",
        max_output_bytes=128 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.svclist",
        family="svclist",
        label="Service list (alternate)",
        purpose="List services from the service list for cross-checking svcscan.",
        tier="optional",
        max_output_bytes=32 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.vadinfo",
        family="vadinfo",
        label="Virtual address descriptors",
        purpose="Inspect per-process VADs; large output and slower than malfind.",
        tier="optional",
        max_output_bytes=128 * 1024 * 1024,
    ),
    MemoryPluginSpec(
        name="windows.filescan",
        family="filescan",
        label="Pool-scan file objects",
        purpose="Enumerate file objects in memory; very large output on busy images.",
        tier="optional",
        max_output_bytes=128 * 1024 * 1024,
    ),
    # Gated plugins: visible to the catalog/checker but never selected by default.
    MemoryPluginSpec(
        name="windows.yarascan",
        family="yarascan",
        label="YARA memory scan",
        purpose="Requires analyst-supplied YARA rules; excluded from Machine Test profiles.",
        tier="gated",
        selectable=False,
        requires_config=True,
    ),
    MemoryPluginSpec(
        name="windows.vadyarascan",
        family="vadyarascan",
        label="YARA VAD scan",
        purpose="Requires analyst-supplied YARA rules; excluded from Machine Test profiles.",
        tier="gated",
        selectable=False,
        requires_config=True,
    ),
)
MEMORY_PLUGIN_CATALOG: dict[str, MemoryPluginSpec] = {spec.name: spec for spec in _CATALOG}
ALL_CURATED_PLUGIN_NAMES = tuple(spec.name for spec in _CATALOG)

MEMORY_PLUGIN_PROFILES: dict[str, dict[str, Any]] = {
    "fast": {
        "label": "Fast (10-feature partial)",
        "description": (
            "windows.info, windows.pslist and windows.malfind. Produces the "
            "10-feature partial vector for the default partial model."
        ),
        "schema": MEMORY_PARTIAL_SCHEMA,
        "feature_count": len(PARTIAL_FEATURE_NAMES),
    },
    "full": {
        "label": "Full (49-feature model)",
        "description": (
            "windows.info plus all nine scoring plugins (pslist, malfind, dlllist, "
            "handles, ldrmodules, psxview, modules, svcscan, callbacks). Produces "
            "the full 49-feature vector; slower on large images."
        ),
        "schema": MEMORY_FULL_SCHEMA,
        "feature_count": len(FULL_FEATURE_NAMES),
    },
}

for _profile_name in MEMORY_PLUGIN_PROFILES:
    MEMORY_PLUGIN_PROFILES[_profile_name]["plugins"] = tuple(
        spec.name for spec in _CATALOG if _profile_name in spec.profiles
    )

OPTIONAL_PLUGIN_NAMES = tuple(
    spec.name for spec in _CATALOG if spec.tier == "optional" and spec.selectable
)


def normalize_plugin_profile(value: Any) -> str:
    """Return a supported profile name; blank defaults to ``fast``."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return "fast"
    key = str(value).strip().lower()
    if key not in MEMORY_PLUGIN_PROFILES:
        allowed = ", ".join(sorted(MEMORY_PLUGIN_PROFILES))
        raise ValueError(f"Unsupported memory plugin profile {value!r}; choose one of: {allowed}.")
    return key


def normalize_optional_plugins(value: Any) -> tuple[str, ...]:
    """Validate analyst-selected deep plugins against the allow-list."""
    if value is None:
        return ()
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise ValueError(
            "memory_optional_plugins must be a JSON list of allow-listed "
            f"optional plugin names ({', '.join(OPTIONAL_PLUGIN_NAMES)})."
        )
    selected: list[str] = []
    invalid: list[str] = []
    for raw in value:
        name = str(raw).strip().lower()
        if not name or name in selected:
            continue
        spec = MEMORY_PLUGIN_CATALOG.get(name)
        if spec is None or spec.tier != "optional" or not spec.selectable:
            invalid.append(str(raw))
            continue
        selected.append(name)
    if invalid:
        raise ValueError(
            "Unsupported optional memory plugin(s): "
            f"{', '.join(invalid)}. Allowed: {', '.join(OPTIONAL_PLUGIN_NAMES)}."
        )
    return tuple(selected)


def selected_plugin_names(profile: str, optional_plugins: Sequence[str] = ()) -> tuple[str, ...]:
    profile_key = normalize_plugin_profile(profile)
    profile_plugins = tuple(MEMORY_PLUGIN_PROFILES[profile_key]["plugins"])
    extras = tuple(name for name in optional_plugins if name not in profile_plugins)
    return profile_plugins + extras


def plugin_spec(name: str) -> MemoryPluginSpec:
    return MEMORY_PLUGIN_CATALOG[str(name).strip().lower()]


# Volatility's argparse listing indents plugin entries by four spaces; wrapped
# descriptions are indented much further. Anchor on that so dotted prose tokens
# such as "e.g." in a description are never counted as plugins.
_PLUGIN_LINE = re.compile(r"^ {2,8}([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)(?:\s|$)")


def parse_volatility_plugins(help_text: str) -> list[str]:
    """Extract normalized Volatility plugin module paths from ``vol --help``.

    Help lines look like ``windows.pslist.PsList`` (optionally followed by a
    description).  The trailing class name is removed so catalog entries match
    the CLI plugin names used by Machine Test (for example ``windows.pslist``).
    Only indented ``Module.Class`` listing entries are accepted.
    """
    lines = help_text.splitlines()
    start = 0
    for index, line in enumerate(lines):
        if line.strip() == "Plugins:":
            start = index + 1
            break
    plugins: set[str] = set()
    for line in lines[start:]:
        match = _PLUGIN_LINE.match(line)
        if not match:
            continue
        token = match.group(1)
        parts = token.split(".")
        if len(parts) < 2:
            continue
        if parts[-1][:1].isupper():
            plugin = ".".join(parts[:-1]).lower()
        else:
            # A few Volatility plugins use a lowercase class-style suffix
            # (for example ``linux.tty_check.tty_check``); keep the full path.
            plugin = token.lower()
        plugins.add(plugin)
    return sorted(plugins)


def plugin_catalog_summary(discovered: Iterable[str], *, error: str | None = None) -> dict[str, Any]:
    """Build an honest availability summary for the UI and memory scans."""
    available = {str(name).strip().lower() for name in discovered if str(name).strip()}
    profiles: dict[str, dict[str, Any]] = {}
    for profile_name, profile in MEMORY_PLUGIN_PROFILES.items():
        plugins: list[dict[str, Any]] = []
        missing: list[str] = []
        for name in profile["plugins"]:
            spec = MEMORY_PLUGIN_CATALOG[name]
            is_available = name in available
            if not is_available:
                missing.append(name)
            plugins.append({
                "name": name,
                "label": spec.label,
                "purpose": spec.purpose,
                "feature_prefix": spec.family,
                "tier": spec.tier,
                "required": True,
                "available": is_available,
                "selectable": True,
            })
        profiles[profile_name] = {
            "label": profile["label"],
            "description": profile["description"],
            "schema": profile["schema"],
            "feature_count": profile["feature_count"],
            "available": not missing,
            "missing_plugins": missing,
            "plugins": plugins,
        }
    optional_plugins: list[dict[str, Any]] = []
    for name in OPTIONAL_PLUGIN_NAMES:
        spec = MEMORY_PLUGIN_CATALOG[name]
        optional_plugins.append({
            "name": name,
            "label": spec.label,
            "purpose": spec.purpose,
            "feature_prefix": spec.family,
            "tier": spec.tier,
            "required": False,
            "available": name in available,
            "selectable": True,
            "requires_config": False,
        })
    gated_plugins: list[dict[str, Any]] = []
    for spec in _CATALOG:
        if spec.tier != "gated":
            continue
        gated_plugins.append({
            "name": spec.name,
            "label": spec.label,
            "purpose": spec.purpose,
            "feature_prefix": spec.family,
            "tier": spec.tier,
            "required": False,
            "available": spec.name in available,
            "selectable": False,
            "requires_config": spec.requires_config,
        })
    return {
        "discovered": bool(available),
        "catalog_parsed": bool(available),
        "discovered_count": len(available),
        "profiles": profiles,
        "optional_plugins": optional_plugins,
        "gated_plugins": gated_plugins,
        "error": error,
    }


# ---------------------------------------------------------------------------
# Memory feature formulas (pure Python; mirrored from backend memory_parser.py)
# ---------------------------------------------------------------------------
def _value(row: Mapping[str, Any], *keys: str, default: Any = None) -> Any:
    lookup = {str(key).lower(): value for key, value in row.items()}
    for key in keys:
        if key.lower() in lookup:
            return lookup[key.lower()]
    return default


def _number(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            return default
        return number
    except (TypeError, ValueError):
        return default


def _int(value: Any, default: int = -1) -> int:
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return default


def _flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in {"true", "1", "yes"}


def _mean(values: Sequence[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def compute_partial_features(
    pslist: Sequence[Mapping[str, Any]],
    malfind: Sequence[Mapping[str, Any]],
) -> dict[str, float]:
    """Compute the ten pslist+malfind features used by the partial model."""
    pids = [_value(row, "PID", "Pid") for row in pslist]
    del pids  # kept for parity with the documented projection; not a feature
    ppids = [_int(_value(row, "PPID", "Ppid"), -1) for row in pslist]
    threads = [_number(_value(row, "Threads", "ThreadCount")) for row in pslist]
    handles = [_number(_value(row, "Handles", "HandleCount")) for row in pslist]
    nproc = len(pslist)
    avg_threads = _mean(threads)
    avg_handlers = _mean(handles)
    protections = [str(_value(row, "Protection", default="") or "").upper() for row in malfind]
    charges = [_number(_value(row, "CommitCharge")) for row in malfind]
    values = {
        "pslist.nproc": float(nproc),
        "pslist.nppid": float(len({ppid for ppid in ppids if ppid >= 0})),
        "pslist.avg_threads": avg_threads if threads else 0.0,
        "pslist.avg_handlers": avg_handlers if handles else 0.0,
        "handles.nhandles": float(sum(handles)),
        "handles.avg_handles_per_proc": avg_handlers if handles else 0.0,
        "malfind.ninjections": float(len(malfind)),
        "malfind.commitCharge": float(sum(charges)),
        "malfind.protection": float(sum("EXECUTE_READWRITE" in item for item in protections)),
        "malfind.uniqueInjections": float(
            len({_int(_value(row, "PID", "Pid"), -1) for row in malfind})
        ),
    }
    return {name: float(values[name]) for name in PARTIAL_FEATURE_NAMES}


def compute_full_features(
    artifacts: Mapping[str, Sequence[Mapping[str, Any]]],
) -> dict[str, float]:
    """Compute the 49 model features from the nine scoring plugins.

    ``artifacts`` is keyed by canonical plugin name (for example
    ``windows.pslist``).  A missing key is treated as an empty plugin result;
    the runner only calls this after every required scoring plugin succeeded,
    so an empty row list is a real zero, not missing evidence.
    """
    def rows(plugin: str) -> list[Mapping[str, Any]]:
        return [row for row in (artifacts.get(plugin) or []) if isinstance(row, Mapping)]

    pslist = rows("windows.pslist")
    dlllist = rows("windows.dlllist")
    handles = rows("windows.handles")
    ldrmodules = rows("windows.ldrmodules")
    malfind = rows("windows.malfind")
    psxview = rows("windows.psxview")
    modules = rows("windows.modules")
    svcscan = rows("windows.svcscan")
    callbacks = rows("windows.callbacks")

    pids = [_int(_value(row, "PID", "Pid"), -1) for row in pslist]
    ppids = [_int(_value(row, "PPID", "Ppid"), -1) for row in pslist]
    threads = [_number(_value(row, "Threads", "ThreadCount")) for row in pslist]
    pslist_handles = [_number(_value(row, "Handles", "HandleCount")) for row in pslist]
    wow64 = [_flag(_value(row, "Wow64")) for row in pslist]
    nproc = len(pslist)
    per_process = (lambda count: count / nproc if nproc else 0.0)

    protections = [str(_value(row, "Protection", default="") or "").upper() for row in malfind]
    charges = [_number(_value(row, "CommitCharge")) for row in malfind]
    handle_types = [str(_value(row, "Type", default="") or "").strip().lower() for row in handles]

    not_in_load = sum(not _flag(_value(row, "InLoad")) for row in ldrmodules)
    not_in_init = sum(not _flag(_value(row, "InInit")) for row in ldrmodules)
    not_in_mem = sum(not _flag(_value(row, "InMem")) for row in ldrmodules)

    seen: dict[str, set[int]] = {source: set() for _, source in PSXVIEW_SOURCES}
    for row in psxview:
        pid = _int(_value(row, "PID", "Pid"), -1)
        for _, source in PSXVIEW_SOURCES:
            if _flag(_value(row, source)):
                seen[source].add(pid)
    psx_missing = {
        feature: len({pid for pid in pids if pid not in seen[source]})
        for feature, source in PSXVIEW_SOURCES
    }

    service_types = [str(_value(row, "Type", default="") or "").upper() for row in svcscan]
    service_states = [str(_value(row, "State", default="") or "").upper() for row in svcscan]
    callback_modules = [_value(row, "Module") for row in callbacks]
    callback_types = [str(_value(row, "Type", default="") or "").strip() for row in callbacks]

    values: dict[str, float] = {
        "pslist.nproc": float(nproc),
        "pslist.nppid": float(len({ppid for ppid in ppids if ppid >= 0})),
        "pslist.avg_threads": _mean(threads),
        "pslist.nprocs64bit": float(sum(not flag for flag in wow64)),
        "pslist.avg_handlers": _mean(pslist_handles),
        "dlllist.ndlls": float(len(dlllist)),
        "dlllist.avg_dlls_per_proc": per_process(len(dlllist)),
        "handles.nhandles": float(len(handles)),
        "handles.avg_handles_per_proc": per_process(len(handles)),
        "malfind.ninjections": float(len(malfind)),
        "malfind.commitCharge": float(sum(charges)),
        "malfind.protection": float(sum("EXECUTE_READWRITE" in item for item in protections)),
        "malfind.uniqueInjections": float({_int(_value(row, "PID", "Pid"), -1) for row in malfind}.__len__()),
        "ldrmodules.not_in_load": float(not_in_load),
        "ldrmodules.not_in_init": float(not_in_init),
        "ldrmodules.not_in_mem": float(not_in_mem),
        "ldrmodules.not_in_load_avg": per_process(not_in_load),
        "ldrmodules.not_in_init_avg": per_process(not_in_init),
        "ldrmodules.not_in_mem_avg": per_process(not_in_mem),
        "modules.nmodules": float(len(modules)),
        "svcscan.nservices": float(len(svcscan)),
        "svcscan.kernel_drivers": float(sum("SERVICE_KERNEL_DRIVER" in item for item in service_types)),
        "svcscan.fs_drivers": float(sum("SERVICE_FILE_SYSTEM_DRIVER" in item for item in service_types)),
        "svcscan.process_services": float(sum("SERVICE_WIN32_OWN_PROCESS" in item for item in service_types)),
        "svcscan.shared_process_services": float(sum("SERVICE_WIN32_SHARE_PROCESS" in item for item in service_types)),
        "svcscan.interactive_process_services": float(sum("SERVICE_INTERACTIVE_PROCESS" in item for item in service_types)),
        "svcscan.nactive": float(sum(state == "SERVICE_RUNNING" for state in service_states)),
        "callbacks.ncallbacks": float(len(callbacks)),
        "callbacks.nanonymous": float(sum(
            module in (None, "", "-", "Unknown") for module in callback_modules
        )),
        "callbacks.ngeneric": float(sum(kind == "GenericKernelCallback" for kind in callback_types)),
    }
    for suffix, aliases in HANDLE_FEATURE_ALIASES:
        values[f"handles.{suffix}"] = float(sum(kind in aliases for kind in handle_types))
    for feature, count in psx_missing.items():
        values[f"psxview.{feature}"] = float(count)
        values[f"psxview.{feature}_false_avg"] = per_process(count)
    return {name: float(values[name]) for name in FULL_FEATURE_NAMES}


def compute_netscan_features(
    netscan: Sequence[Mapping[str, Any]],
    *,
    process_count: int = 0,
) -> dict[str, float]:
    """Compute the eight informative network features from ``windows.netscan``.

    These values are reported separately from the 49-feature model vector; the
    training dataset did not include network features.
    """
    rows = [row for row in netscan if isinstance(row, Mapping)]
    protocols = [str(_value(row, "Proto", "Protocol", default="") or "").upper() for row in rows]
    states = [str(_value(row, "State", default="") or "").upper() for row in rows]
    remote_ports = [
        _int(_value(row, "ForeignPort", "RemotePort", "Rport"), -1) for row in rows
    ]
    nconns = len(rows)
    nconns_tcp = sum("TCP" in proto for proto in protocols)
    nconns_udp = sum("UDP" in proto for proto in protocols)
    nconns_listening = sum("LISTEN" in state for state in states)
    nconns_established = sum("ESTABLISH" in state for state in states)
    valid_ports = [port for port in remote_ports if port >= 0]
    values = {
        "netscan.nconns": float(nconns),
        "netscan.nconns_tcp": float(nconns_tcp),
        "netscan.nconns_udp": float(nconns_udp),
        "netscan.nconns_listening": float(nconns_listening),
        "netscan.nconns_established": float(nconns_established),
        "netscan.unique_remote_ports": float(len(set(valid_ports))),
        "netscan.suspicious_ports": float(
            sum(port in SUSPICIOUS_REMOTE_PORTS for port in valid_ports)
        ),
        "netscan.avg_conns_per_proc": (
            nconns / process_count if process_count > 0 else 0.0
        ),
    }
    return {name: float(values[name]) for name in NETSCAN_FEATURE_NAMES}


__all__ = [
    "ALL_CURATED_PLUGIN_NAMES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "FULL_FEATURE_NAMES",
    "HANDLE_FEATURE_ALIASES",
    "MEMORY_FULL_SCHEMA",
    "MEMORY_PARTIAL_SCHEMA",
    "MEMORY_PLUGIN_CATALOG",
    "MEMORY_PLUGIN_PROFILES",
    "MemoryPluginSpec",
    "NETSCAN_FEATURE_NAMES",
    "OPTIONAL_PLUGIN_NAMES",
    "PARTIAL_FEATURE_NAMES",
    "PSXVIEW_SOURCES",
    "SUSPICIOUS_REMOTE_PORTS",
    "compute_full_features",
    "compute_netscan_features",
    "compute_partial_features",
    "normalize_optional_plugins",
    "normalize_plugin_profile",
    "parse_volatility_plugins",
    "plugin_catalog_summary",
    "plugin_spec",
    "selected_plugin_names",
]
