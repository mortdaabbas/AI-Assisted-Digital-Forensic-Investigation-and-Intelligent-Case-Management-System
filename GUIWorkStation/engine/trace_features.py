"""Deterministic WinMET/MALVADA behaviour-trace features (pure standard library).

The fourth engine classifies malware families from a bounded, schema-locked
feature vector derived from a single WinMET/MALVADA CAPEv2 JSON report.  This
module deliberately imports no third-party packages and has no knowledge of
labels, verdicts, thresholds or active models.

Feature schema: ``trace-behavior-v1`` (84 features).
"""
from __future__ import annotations

import functools
import math
from typing import Any, Mapping

TRACE_FEATURE_SCHEMA = "trace-behavior-v1"

API_BUCKETS: tuple[str, ...] = (
    "filesystem",
    "registry",
    "process",
    "threading",
    "synchronization",
    "memory",
    "crypto",
    "network",
    "services",
    "windows",
    "com",
    "device",
    "hooking",
    "notification",
    "misc",
)

SUMMARY_LISTS: tuple[str, ...] = (
    "files",
    "read_files",
    "write_files",
    "delete_files",
    "keys",
    "read_keys",
    "write_keys",
    "delete_keys",
    "executed_commands",
    "resolved_apis",
    "mutexes",
    "created_services",
    "started_services",
)

TRACE_FEATURE_NAMES: tuple[str, ...] = (
    # Process / process tree (10)
    "proc.count",
    "proc.root_count",
    "proc.max_depth",
    "proc.max_children",
    "proc.avg_calls_per_proc",
    "proc.max_calls_per_proc",
    "proc.empty_call_share",
    "proc.distinct_name_count",
    "proc.system_path_share",
    "proc.user_writable_path_share",
    # Call shape (10)
    "calls.total_log",
    "calls.distinct_api_log",
    "calls.distinct_category_count",
    "calls.failed_share",
    "calls.repeated_share",
    "calls.distinct_thread_log",
    "calls.distinct_caller_log",
    "calls.max_api_share",
    "calls.top10_api_share",
    "calls.api_entropy_norm",
    # API bucket shares (15)
    *(f"api_share.{bucket}" for bucket in API_BUCKETS),
    # CAPE behaviour summary lists (15)
    "summary.files_log",
    "summary.read_files_log",
    "summary.write_files_log",
    "summary.delete_files_log",
    "summary.keys_log",
    "summary.read_keys_log",
    "summary.write_keys_log",
    "summary.delete_keys_log",
    "summary.executed_commands_log",
    "summary.resolved_apis_log",
    "summary.mutexes_log",
    "summary.created_services_log",
    "summary.started_services_log",
    "summary.write_delete_share",
    "summary.command_share",
    # Path indicators (5)
    "path.temp_hits_log",
    "path.public_hits_log",
    "path.system_hits_log",
    "path.user_profile_hits_log",
    "path.unc_url_hits_log",
    # Registry (3)
    "registry.hkcu_share",
    "registry.hklm_share",
    "registry.autorun_hits_log",
    # Command lines (6)
    "cmd.count_log",
    "cmd.max_len_log",
    "cmd.powershell_share",
    "cmd.cmd_share",
    "cmd.encoded_share",
    "cmd.download_share",
    # Extra CAPE behaviour signals (3)
    "behavior.anomaly_log",
    "behavior.enhanced_log",
    "behavior.encryptedbuffers_log",
    # Call arguments (3)
    "args.avg_per_call",
    "args.empty_call_share",
    "args.long_string_call_share",
    # PE / file metadata (14)
    "pe.present",
    "pe.section_count",
    "pe.max_section_entropy",
    "pe.mean_section_entropy",
    "pe.high_entropy_section_share",
    "pe.executable_section_share",
    "pe.write_exec_section_share",
    "pe.import_dll_count",
    "pe.import_function_log",
    "pe.digital_signer_present",
    "pe.has_overlay",
    "pe.resource_log",
    "pe.export_log",
    "pe.dotnet_present",
)

TRACE_FEATURE_COUNT = len(TRACE_FEATURE_NAMES)
assert TRACE_FEATURE_COUNT == 84

_CATEGORY_FALLBACK: dict[str, str] = {
    **{bucket: bucket for bucket in API_BUCKETS if bucket != "notification"},
    "__notification__": "notification",
    "notification": "notification",
    "notify": "notification",
}

# Ordered API-name rules.  API names are checked before the coarse CAPE
# category because WinMET/CAPE often files Nt*/native APIs under
# "system" or "misc"; routing those semantically keeps the buckets stable.
_RULES: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "hooking",
        ("setwindowshookex", "callnexthookex", "unhookwindowshookex", "installhook", "sethook"),
        ("hook",),
    ),
    (
        "registry",
        (
            "reg", "ntopenkey", "ntcreatekey", "ntqueryvaluekey", "ntsetvaluekey",
            "ntenumeratekey", "ntenumeratives", "ntdeletekey", "ntdeletevaluekey",
            "ntquerykey", "ntflushkey", "ntloadkey", "ntrestorekey", "ntsavekey",
            "ntrenamekey", "ntnotifychangemultiplekeys",
        ),
        (),
    ),
    (
        "crypto",
        (
            "crypt", "bcrypt", "ncrypt", "cert", "pfx", "cng", "signtool",
        ),
        ("crypt",),
    ),
    (
        "network",
        (
            "socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto",
            "recvfrom", "gethostbyname", "gethostbyaddr", "getaddrinfo", "getnameinfo",
            "inet_addr", "inet_ntoa", "htons", "htonl", "ntohs", "ntohl", "select",
            "wsastartup", "wsacleanup", "wsasocket", "wsaconnect", "wsasend", "wsarecv",
            "internetopen", "internetconnect", "internetreadfile", "internetwritefile",
            "internetopenurl", "internetquerydataavailable", "httpsendrequest",
            "httpopenrequest", "httpaddrequestheaders", "httpsendrequestex", "winhttp",
            "wininet", "urldownloadtofile", "urlmon", "urlopenstream", "dnsquery",
            "dnsapi", "dnsflushresolvecache", "wsa", "gethostname", "setsockopt",
            "getsockopt", "shutdown", "ioctlsocket", "closesocket", "freeaddrinfo",
        ),
        (),
    ),
    (
        "com",
        (
            "coinitialize", "coinitializeex", "couninitialize", "cocreateinstance",
            "cocreateinstanceex", "cogetobject", "cogetclassobject", "cocreateguid",
            "cotaskmemalloc", "cotaskmemfree", "corewokenum", "oleinitialize",
            "oleuninitialize", "oleaut32", "olecreate", "oledele", "safearray",
            "sysallocstring", "sysfreestring", "sysstringlen", "sysstringbytelength",
            "variant", "idispatch", "clsidfromprogid", "progidfromclsid",
            "stringfromclsid", "clsidfromstring", "registeractiveobject",
            "dcom", "coinitialize", "createbindctx", "cogetapartmentobject",
        ),
        (),
    ),
    (
        "services",
        (
            "openscmanager", "openservice", "createservice", "startservice",
            "controlservice", "deleteservice", "closeservicehandle", "queryservicestatus",
            "enumservicesstatus", "changeserviceconfig", "registerservicectrlhandler",
            "startservicectrldispatcher", "notifyservicestatus", "setservicestatuse",
            "ntloaddriver", "ntunloaddriver", "createserviceex", "openscmanagerw",
            "openscmanagera", "lockservicedatabase", "unlockservicedatabase",
        ),
        (),
    ),
    (
        "memory",
        (
            "virtualalloc", "virtualfree", "virtualprotect", "virtualquery",
            "virtualallocex", "virtualfreeex", "virtualprotectex", "virtualqueryex",
            "virtualalloc2", "virtualallocfromapp", "heapalloc", "heapfree", "heaprealloc",
            "heapcreate", "heapdestroy", "heapvalidate", "heapwalk", "getprocessheap",
            "getprocessheaps", "localalloc", "localfree", "globalalloc", "globalfree",
            "rtlallocateheap", "rtlfreeheap", "rtlreallocateheap", "rtlcreateheap",
            "rtldestroyheap", "rtlgetprocessheap", "rtlheap", "ntallocatevirtualmemory",
            "ntfreevirtualmemory", "ntprotectvirtualmemory", "ntqueryvirtualmemory",
            "ntreadvirtualmemory", "ntwritevirtualmemory", "ntflushvirtualmemory",
            "writeprocessmemory", "readprocessmemory", "mapviewoffile", "mapviewoffileex",
            "unmapviewoffile", "unmapviewoffileex", "ntmapviewofsection", "ntunmapviewofsection",
            "createfilemapping", "openfilemapping", "flushviewoffile", "mallocs", "malloc",
            "calloc", "realloc", "free", "new", "delete", "ntallocatevm",
        ),
        (),
    ),
    (
        "synchronization",
        (
            "createevent", "openevent", "setevent", "resetevent", "pulseevent",
            "waitforsingleobject", "waitforsingleobjectex", "waitformultipleobjects",
            "waitformultipleobjectsex", "msgwaitformultipleobjects", "sleep", "sleepex",
            "createmutex", "createmutexex", "openmutex", "releasemutex", "releasemutexex",
            "createsemaphore", "createsemaphoreex", "opensemaphore", "releasesemaphore",
            "releasemutex", "initializecriticalsection", "initializecriticalsectionex",
            "entercriticalsection", "tryentercriticalsection", "leavecriticalsection",
            "deletecriticalsection", "initializeconditionvariable", "sleepconditionvariable",
            "wakeconditionvariable", "wakeallconditionvariable", "initonce", "ntcreateevent",
            "ntopenevent", "ntsetevent", "ntresetevent", "ntwaitforsingleobject",
            "ntwaitformultipleobjects", "ntcreatemutant", "ntopenmutant", "ntreleasemutant",
            "ntcreatesemaphore", "ntopensemaphore", "ntreleasesemaphore", "ntdelayexecution",
            "ntyield", "ntsignalandaitevent", "ntsignalandaiteventpair", "rtlentercriticalsection",
            "rtlleavecriticalsection", "srw", "acquiresrwlock", "releasesrwlock",
        ),
        (),
    ),
    (
        "threading",
        (
            "createthread", "createremotethread", "createremotethreadex", "exitthread",
            "terminatethread", "suspendthread", "resumethread", "getthreadcontext",
            "setthreadcontext", "getthreadid", "getcurrentthread", "getcurrentthreadid",
            "open_thread", "openthread", "queueuserapc", "queueuserapcex", "ntcreatethread",
            "ntcreatethreadex", "ntterminatethread", "ntsuspendprocess", "ntresumeprocess",
            "ntsuspendthread", "ntresumethread", "ntgetcontextthread", "ntsetcontextthread",
            "ntqueueapcthread", "ntqueueapcthreadex", "switchtothread", "setthreadpriority",
            "getthreadpriority", "setthreadaffinitymask", "setthreadidealprocessor",
            "setthreadinformation", "getthreadtimes", "ntcreateprocess", "ntcreateuserprocess",
            "ntcreateprocessex", "rtlcreateuserthread", "createremotethread", "ntcreatethread",
            "beginthreadex", "endthreadex", "getexitcodethread", "waitforthread",
        ),
        (),
    ),
    (
        "process",
        (
            "createprocess", "openprocess", "terminateprocess", "exitprocess",
            "getcurrentprocess", "getcurrentprocessid", "getprocessid", "getprocessimagefilename",
            "getprocessfilename", "getstartupinfo", "getcommandline", "getenvironment",
            "setenvironment", "getexitcodeprocess", "waitforprocess", "waitforsingleobject",
            "createprocessasuser", "createprocesswithtoken", "createprocesswithlogon",
            "shellexecute", "shellexecuteex", "winexec", "ntopenprocess", "ntterminateprocess",
            "ntqueryinformationprocess", "ntsetinformationprocess", "ntqueryprocessdebug",
            "ntcreateprocess", "ntcreateuserprocess", "ntreadprocessmemory", "ntwriteprocessmemory",
            "process32first", "process32next", "process32firstw", "process32nextw",
            "createtoolhelp32snapshot", "thread32first", "thread32next", "module32first",
            "module32next", "getprocessentry", "getprocessimage", "queryfullprocessimagename",
            "iswow64process", "iswow64process2", "getprocessmitigationpolicy",
            "setprocessmitigationpolicy", "getprocesshandlecount", "getprocessmemoryinfo",
            "getprocessiou", "getprocessaffinitymask", "setprocessaffinitymask",
            "getprocesspriority", "setpriorityclass", "getpriorityclass",
            "getguiresources", "getprocesswindowstation", "getprocessshutdownparameters",
            "getprocessversion", "getprocessworking", "getprocessworking",
            "checkremotedebuggerpresent", "debugactiveprocess", "ntdebugactiveprocess",
            "getprocessinformation", "setprocessinformation", "ntqueryinformationprocess",
        ),
        (),
    ),
    (
        "device",
        (
            "deviceiocontrol", "ntdeviceiocontrolfile", "ntfscontrolfile", "ntdevicefscontrolfile",
            "ntqueryvolumewinformationfile", "getvolumeinformationbyhandle", "getvolumenameforvolumemountpoint",
            "findfirstvolume", "findnextvolume", "findvolumecose", "ntopenobject",
            "ntopendirectoryobject", "ntopensymboliclinkobject", "ntquerysymboliclinkobject",
            "ntcreatedirectoryobject", "ntquerydirectoryobject", "ioctl", "scsi", "ata", "smart",
        ),
        ("physicaldrive", "deviceiocontrol"),
    ),
    (
        "filesystem",
        (
            "createfile", "openfile", "readfile", "writefile", "deletefile", "copyfile",
            "movefile", "movefileex", "removefile", "findfirstfile", "findnextfile",
            "findclose", "getfileattributes", "setfileattributes", "getfilesize",
            "getfilesizeex", "setfilepointer", "setfilepointerex", "setendoffile",
            "flushfilebuffers", "lockfile", "unlockfile", "createfilemapping",
            "getfullpathname", "getlongpathname", "getshortpathname", "gettemppath",
            "gettempfilename", "getwindowsdirectory", "getsystemdirectory", "getsystemwindowsdirectory",
            "getcurrentdirectory", "setcurrentdirectory", "createdirectory", "createdirectoryex",
            "removedirectory", "removedirectoryex", "getfiletime", "setfiletime",
            "getfiletype", "getfinalpathnamebyhandle", "getvolumeinformation",
            "getvolumepathname", "getdiskfreespace", "getdiskfreespaceex", "getdrivetype",
            "getlogicaldrives", "getlogicaldrive", "querydosdevice", "definedosdevice",
            "ntcreatefile", "ntopenfile", "ntreadfile", "ntwritefile", "ntdeletefile",
            "ntquerydirectoryfile", "ntqueryinformationfile", "ntsetinformationfile",
            "ntqueryattributesfile", "ntqueryfullattributesfile", "ntqueryeafile",
            "ntseteafile", "ntfscontrolfile", "ntdeviceiocontrolfile", "ntflushbuffersfile",
            "ntlockfile", "ntunlockfile", "ntcreatenamedpipefile", "ntcreatemailslotfile",
            "ntqueryvolumeinformationfile", "ntsetvolumeinformationfile", "ntquerydirectoryfileex",
            "ntopenfile", "ntcreatefile", "rtlgetfullpathname", "rtlntstatustodoserror",
            "shgetfolderpath", "shgetknownfolderpath", "pathfileexists", "pathfindfilename",
            "pathextractextension", "pathtrim", "createfile2", "openfilebyid",
            "reopenfile", "replacefile", "searchpath", "getmodulefilename",
        ),
        (),
    ),
    (
        "windows",
        (
            "findwindow", "findwindowex", "showwindow", "showwindowasync", "createwindow",
            "createwindowex", "destroywindow", "registerclass", "registerclassex",
            "unregisterclass", "setwindow", "getwindow", "getwindowtext", "setwindowtext",
            "getwindowlong", "setwindowlong", "getwindowrect", "getclientrect", "movewindow",
            "setwindowpos", "enumwindows", "enumchildwindows", "enumthreadwindows",
            "messagebox", "messageboxex", "getforegroundwindow", "setforegroundwindow",
            "sendmessage", "sendmessage", "postmessage", "postquitmessage", "getmessage",
            "peekmessage", "dispatchmessage", "translatemessage", "defwindowproc",
            "loadicon", "loadcursor", "loadstring", "loadmenu", "loadbitmap", "loadimage",
            "dialogbox", "createdialog", "enddialog", "getdlgitem", "setdlgitemtext",
            "getdlgitemtext", "getsystemmetrics", "systemparametersinfo", "keybd_event",
            "mouse_event", "setcursorpos", "getcursorpos", "getasynckeystate", "getkeystate",
            "getkeyboardstate", "getdc", "releasedc", "getwindowdc", "beginpaint", "endpaint",
            "invalidaterect", "updatewindow", "settimer", "killtimer", "getclipboard",
            "setclipboard", "emptyclipboard", "openclipboard", "closeclipboard",
            "getdesktopwindow", "getshellwindow", "gettopwindow", "getnextwindow",
            "iswindowvisible", "iswindow", "enablewindow", "setfocus", "getfocus",
            "getactivewindow", "setactivewindow", "bringwindowtotop", "setlayeredwindowattributes",
            "updatelayeredwindow", "registerhotkey", "unregisterhotkey", "getguithreadinfo",
            "getwindowthreadprocessid", "attachthreadinput", "getclassname", "getclasslong",
            "getwindowplacement", "setwindowplacement", "monitorfromwindow", "getmonitorinfo",
            "flashwindow", "flashwindowex", "drawtext", "fillrect", "bitblt", "stretchblt",
            "createcompatible", "createfont", "createbrush", "createpen", "selectobject",
            "deleteobject", "getstockobject", "getobject", "playsound", "sndplaysound",
        ),
        (),
    ),
    (
        "notification",
        ("__notification", "notification", "notify", "wndproc", "windowproc", "callback"),
        (),
    ),
)

# Prefix-only rules above use startswith(); a few exact APIs need substring
# routing where the generic prefix list is too specific.
_CONTAINS_OVERRIDES: tuple[tuple[str, str], ...] = (
    ("hook", "hooking"),
    ("process", "process"),
    ("thread", "threading"),
    ("registry", "registry"),
    ("socket", "network"),
    ("internet", "network"),
    ("winhttp", "network"),
    ("wininet", "network"),
    ("crypt", "crypto"),
    ("cert", "crypto"),
    ("mutex", "synchronization"),
    ("semaphore", "synchronization"),
    ("heap", "memory"),
    ("virtual", "memory"),
    ("service", "services"),
    ("driver", "services"),
    ("window", "windows"),
    ("dialog", "windows"),
    ("message", "windows"),
    ("clipboard", "windows"),
    ("file", "filesystem"),
    ("directory", "filesystem"),
    ("volume", "filesystem"),
    ("device", "device"),
)


@functools.lru_cache(maxsize=4096)
def _api_bucket_cached(raw_name: str, raw_category: str) -> str:
    # Some datasets prefix the API with its owning module (e.g. kernel32.dll.X).
    tail = raw_name.rsplit(".", 1)[-1] if "." in raw_name else raw_name
    names = (tail, raw_name) if tail != raw_name else (tail,)
    for candidate in names:
        if not candidate:
            continue
        for bucket, prefixes, _contains in _RULES:
            if any(candidate.startswith(prefix) for prefix in prefixes):
                return bucket
        for needle, bucket in _CONTAINS_OVERRIDES:
            if needle in candidate:
                return bucket
    if raw_category in _CATEGORY_FALLBACK:
        return _CATEGORY_FALLBACK[raw_category]
    if raw_category.startswith("__notification"):
        return "notification"
    return "misc"


def api_bucket_for(api: Any, category: Any = "") -> str:
    """Map one CAPE API call to one of the 15 fixed feature buckets.

    API-name patterns win over the coarse category so native ``Nt*`` /
    ``Reg*`` / allocation calls get semantic buckets even when CAPE files them
    under ``system`` or ``misc``.  The category is the fallback; unknown
    categories become ``misc``.
    """
    raw_name = str(api or "").strip().lower()
    raw_category = str(category or "").strip().lower()
    return _api_bucket_cached(raw_name, raw_category)


def _num(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return number


def _clamp01(value: Any) -> float:
    return min(1.0, max(0.0, _num(value)))


def _log1p(value: Any) -> float:
    return math.log1p(max(0.0, _num(value)))


def _section(summary: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = summary.get(key)
    return value if isinstance(value, Mapping) else {}


def features_from_summary(summary: Mapping[str, Any]) -> dict[str, float]:
    """Project a parser summary onto the fixed 84-feature ordered vector."""
    proc = _section(summary, "processes")
    calls = _section(summary, "calls")
    lists = _section(summary, "summary_lists")
    path = _section(summary, "path")
    registry = _section(summary, "registry")
    command = _section(summary, "command")
    behavior = _section(summary, "behavior")
    args = _section(summary, "args")
    pe = _section(summary, "pe")
    bucket_shares = calls.get("bucket_shares")
    bucket_shares = bucket_shares if isinstance(bucket_shares, Mapping) else {}

    f: dict[str, float] = {}
    # Process (10)
    f["proc.count"] = _num(proc.get("count"))
    f["proc.root_count"] = _num(proc.get("root_count"))
    f["proc.max_depth"] = _num(proc.get("max_depth"))
    f["proc.max_children"] = _num(proc.get("max_children"))
    f["proc.avg_calls_per_proc"] = _num(proc.get("avg_calls_per_proc"))
    f["proc.max_calls_per_proc"] = _num(proc.get("max_calls_per_proc"))
    f["proc.empty_call_share"] = _clamp01(proc.get("empty_call_share"))
    f["proc.distinct_name_count"] = _num(proc.get("distinct_name_count"))
    f["proc.system_path_share"] = _clamp01(proc.get("system_path_share"))
    f["proc.user_writable_path_share"] = _clamp01(proc.get("user_writable_path_share"))

    # Call shape (10)
    f["calls.total_log"] = _log1p(calls.get("total"))
    f["calls.distinct_api_log"] = _log1p(calls.get("distinct_api_count"))
    f["calls.distinct_category_count"] = _num(calls.get("distinct_category_count"))
    f["calls.failed_share"] = _clamp01(calls.get("failed_share"))
    f["calls.repeated_share"] = _clamp01(calls.get("repeated_share"))
    f["calls.distinct_thread_log"] = _log1p(calls.get("distinct_thread_count"))
    f["calls.distinct_caller_log"] = _log1p(calls.get("distinct_caller_count"))
    f["calls.max_api_share"] = _clamp01(calls.get("max_api_share"))
    f["calls.top10_api_share"] = _clamp01(calls.get("top10_api_share"))
    f["calls.api_entropy_norm"] = _clamp01(calls.get("api_entropy_norm"))

    # API bucket shares (15)
    for bucket in API_BUCKETS:
        f[f"api_share.{bucket}"] = _clamp01(bucket_shares.get(bucket))

    # Summary lists (15)
    for name in SUMMARY_LISTS:
        f[f"summary.{name}_log"] = _log1p(lists.get(name))
    f["summary.write_delete_share"] = _clamp01(summary.get("summary_write_delete_share"))
    f["summary.command_share"] = _clamp01(summary.get("summary_command_share"))

    # Path indicators (5)
    f["path.temp_hits_log"] = _log1p(path.get("temp"))
    f["path.public_hits_log"] = _log1p(path.get("public"))
    f["path.system_hits_log"] = _log1p(path.get("system"))
    f["path.user_profile_hits_log"] = _log1p(path.get("user_profile"))
    f["path.unc_url_hits_log"] = _log1p(path.get("unc_url"))

    # Registry (3)
    f["registry.hkcu_share"] = _clamp01(registry.get("hkcu_share"))
    f["registry.hklm_share"] = _clamp01(registry.get("hklm_share"))
    f["registry.autorun_hits_log"] = _log1p(registry.get("autorun_hits"))

    # Command lines (6)
    f["cmd.count_log"] = _log1p(command.get("count"))
    f["cmd.max_len_log"] = _log1p(command.get("max_len"))
    f["cmd.powershell_share"] = _clamp01(command.get("powershell_share"))
    f["cmd.cmd_share"] = _clamp01(command.get("cmd_share"))
    f["cmd.encoded_share"] = _clamp01(command.get("encoded_share"))
    f["cmd.download_share"] = _clamp01(command.get("download_share"))

    # Extra behaviour (3)
    f["behavior.anomaly_log"] = _log1p(behavior.get("anomaly"))
    f["behavior.enhanced_log"] = _log1p(behavior.get("enhanced"))
    f["behavior.encryptedbuffers_log"] = _log1p(behavior.get("encryptedbuffers"))

    # Arguments (3)
    f["args.avg_per_call"] = _num(args.get("avg_per_call"))
    f["args.empty_call_share"] = _clamp01(args.get("empty_call_share"))
    f["args.long_string_call_share"] = _clamp01(args.get("long_string_call_share"))

    # PE / file metadata (14)
    f["pe.present"] = 1.0 if _num(pe.get("present")) > 0 else 0.0
    f["pe.section_count"] = _num(pe.get("section_count"))
    f["pe.max_section_entropy"] = _num(pe.get("max_section_entropy"))
    f["pe.mean_section_entropy"] = _num(pe.get("mean_section_entropy"))
    f["pe.high_entropy_section_share"] = _clamp01(pe.get("high_entropy_section_share"))
    f["pe.executable_section_share"] = _clamp01(pe.get("executable_section_share"))
    f["pe.write_exec_section_share"] = _clamp01(pe.get("write_exec_section_share"))
    f["pe.import_dll_count"] = _num(pe.get("import_dll_count"))
    f["pe.import_function_log"] = _log1p(pe.get("import_function_count"))
    f["pe.digital_signer_present"] = 1.0 if _num(pe.get("digital_signer_present")) > 0 else 0.0
    f["pe.has_overlay"] = 1.0 if _num(pe.get("has_overlay")) > 0 else 0.0
    f["pe.resource_log"] = _log1p(pe.get("resource_count"))
    f["pe.export_log"] = _log1p(pe.get("export_count"))
    f["pe.dotnet_present"] = 1.0 if _num(pe.get("dotnet_present")) > 0 else 0.0

    # Guarantee fixed order/types even if a future caller passes partial data.
    return {name: round(float(f.get(name, 0.0)), 6) for name in TRACE_FEATURE_NAMES}


def feature_vector(summary: Mapping[str, Any]) -> list[float]:
    """Return the feature values as an ordered list for vector/CSV output."""
    values = features_from_summary(summary)
    return [values[name] for name in TRACE_FEATURE_NAMES]


__all__ = [
    "API_BUCKETS",
    "SUMMARY_LISTS",
    "TRACE_FEATURE_COUNT",
    "TRACE_FEATURE_NAMES",
    "TRACE_FEATURE_SCHEMA",
    "api_bucket_for",
    "feature_vector",
    "features_from_summary",
]
