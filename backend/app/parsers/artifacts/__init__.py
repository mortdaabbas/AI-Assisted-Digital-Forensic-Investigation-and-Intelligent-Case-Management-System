"""Host & Web artifact parser plugins.

Each module exposes a small set of functions that read a single artifact type
from an extracted case folder and return a dict of primitive counts / flags.
Never invent values: if a file is missing, return an empty dict or zeros.
"""
from __future__ import annotations

from app.parsers.artifacts.base import read_sqlite_readonly, read_registry_hive
from app.parsers.artifacts.sqlite_parser import parse_sqlite_file
from app.parsers.artifacts.registry_parser import parse_registry_hive
from app.parsers.artifacts.prefetch_parser import parse_prefetch_dir
from app.parsers.artifacts.userassist_parser import parse_userassist
from app.parsers.artifacts.browser_parser import parse_browser_profile
from app.parsers.artifacts.lnk_parser import parse_lnk_dir
from app.parsers.artifacts.shellbags_parser import parse_shellbags
from app.parsers.artifacts.mft_parser import parse_mft
from app.parsers.artifacts.usn_parser import parse_usn_journal
from app.parsers.artifacts.shimcache_parser import parse_shimcache
from app.parsers.artifacts.amcache_parser import parse_amcache
from app.parsers.artifacts.bam_dam_parser import parse_bam_dam
from app.parsers.artifacts.jumplist_parser import parse_jumplist
from app.parsers.artifacts.recentdocs_parser import parse_recentdocs
from app.parsers.artifacts.activities_cache_parser import parse_activities_cache

__all__ = [
    "read_sqlite_readonly",
    "read_registry_hive",
    "parse_sqlite_file",
    "parse_registry_hive",
    "parse_prefetch_dir",
    "parse_userassist",
    "parse_browser_profile",
    "parse_lnk_dir",
    "parse_shellbags",
    "parse_mft",
    "parse_usn_journal",
    "parse_shimcache",
    "parse_amcache",
    "parse_bam_dam",
    "parse_jumplist",
    "parse_recentdocs",
    "parse_activities_cache",
]
