#!/usr/bin/env python3
r"""
extract_features.py -- SNS Trace behavioral feature extractor.

Features (12):
    1. mean_entropy               file_write
    2. high_entropy_ratio         file_write (entropy >= 7)
    3. entropy_variance           file_write
    4. delete_count               file_op op=delete
    5. rename_count               file_op op=rename
    6. delete_create_ratio        delete / (create + 1)
    7. overwrite_ratio            FILE_OVERWRITE_IF+FILE_SUPERSEDE / (create + 1)
    8. archive_magic_any          first file_write at offset==0
    9. extension_similarity       Levenshtein between rename pairs
   10. target_ext_user_data_ratio ratio of target-extension events
   11. suspicious_path            image_path in suspicious location
   12. read_write_ratio           sum(read.size) / (sum(write.size) + 1)

FIXED BUGS vs previous version:
  Bug A: _fix_windows_paths_in_json left \t \r \b \f \n u unescaped (they were
         in the lookahead exclusion set), corrupting paths like \traces\ \runner\.
         Fixed: replaced json.loads entirely with direct regex field extraction.
  Bug B: code read pl.get("disposition") -- correct field is "create_disposition".
  Bug C: disposition values were "overwrite"/"replace"/"supersede" -- real values
         from SNS are "FILE_OVERWRITE_IF", "FILE_SUPERSEDE", "FILE_CREATE".

Usage:
    python3 extract_features.py
    python3 extract_features.py --root ~/sns_runs
    python3 extract_features.py --csv features.csv
    python3 extract_features.py --sample <sample_id>
    python3 extract_features.py --debug
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import re
import sys
from collections import defaultdict, Counter
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Iterator

if __package__:
    from .trace_validation import (
        TraceValidation, check_feature_values, clear_confirmed_legacy_pid_warning,
        print_validation_summary, read_run_markers, read_run_metadata, report_trace,
    )
else:
    from trace_validation import (
        TraceValidation, check_feature_values, clear_confirmed_legacy_pid_warning,
        print_validation_summary, read_run_markers, read_run_metadata, report_trace,
    )


TARGET_EXTENSIONS = {
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".pdf", ".txt", ".rtf", ".odt", ".ods",
    ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tiff",
    ".mp3", ".mp4", ".avi", ".mov", ".mkv", ".wav",
    ".zip", ".rar", ".7z", ".tar", ".gz",
    ".sql", ".db", ".mdb", ".sqlite",
    ".1cd", ".csv", ".json", ".xml",
    ".psd", ".ai", ".dwg",
}

ARCHIVE_MAGICS = {
    "ZIP":   ["504B0304", "504B0506", "504B0708"],
    "RAR":   ["526172211A0700", "526172211A070100"],
    "7Z":    ["377ABCAF271C"],
    "GZIP":  ["1F8B08"],
    "BZIP2": ["425A68"],
    "TAR":   ["7573746172"],
}

# Bug C fix: real values from SNS traces
OVERWRITE_DISPOSITIONS = {
    "FILE_OVERWRITE",
    "FILE_OVERWRITE_IF",
    "FILE_SUPERSEDE",
    "FILE_CREATE",
}

SUSPICIOUS_PATH_PARTS = [
    "\\Temp\\", "\\AppData\\", "\\Downloads\\",
    "\\Users\\Public\\", "\\ProgramData\\", "\\Windows\\Temp\\",
]
RE_DISK_ROOT = re.compile(r'^[A-Za-z]:\\[^\\]+\.[a-zA-Z]{2,4}$')

LEGIT_PATH_PATTERNS = [
    "\\Program Files\\Security Code\\",
    "\\Program Files\\VMware\\",
    "\\Program Files (x86)\\VMware\\",
    "\\Windows\\System32\\svchost.exe",
    "\\Windows\\System32\\services.exe",
    "\\Windows\\System32\\lsass.exe",
    "\\Windows\\System32\\wininit.exe",
    "\\Windows\\System32\\winlogon.exe",
    "\\Windows\\System32\\csrss.exe",
    "\\Windows\\System32\\smss.exe",
    "\\Windows\\System32\\dwm.exe",
    "\\Windows\\explorer.exe",
    "\\Windows\\System32\\SearchIndexer.exe",
    "\\sns_trace_marker\\",
    "\\runner\\",
    "\\Python311\\python.exe",
    "\\Windows\\System32\\WerFault.exe",
    "\\Windows\\SysWOW64\\WerFault.exe",
    "\\Windows\\System32\\WerFaultSecure.exe",
    "\\ProgramData\\Microsoft\\Windows\\WER\\",
    "\\Windows\\System32\\fontdrvhost.exe",
    "\\Windows\\System32\\dllhost.exe",
    "\\Windows\\System32\\conhost.exe",
    "\\Windows\\System32\\spoolsv.exe",
    "\\Windows\\System32\\LogonUI.exe",
    "\\Windows\\System32\\msdtc.exe",
    "\\Windows\\System32\\AggregatorHost.exe",
    "\\Windows\\System32\\SearchFilterHost.exe",
    "\\Windows\\System32\\SearchProtocolHost.exe",
    "\\Windows\\System32\\wbem\\WmiApSrv.exe",
    "\\Windows\\System32\\wbem\\wmiprvse.exe",
    "\\Common Files\\Security Code\\",
    "\\EdgeUpdate\\",
]

# Bug I fix: subset of LEGIT_PATH_PATTERNS covering crash/error-reporting
# helpers that legitimately do ONE thing (write a minidump, maybe a couple
# of log lines) and should NEVER show sustained heavy file_write/file_op
# activity. Real-world observed technique: a sample deliberately crashes
# its own main process so Windows spawns WerFault.exe as its child, then
# hollows/injects into that freshly-spawned WerFault.exe to do its actual
# encryption -- betting that analysis tooling whitelists "WerFault.exe" as
# noise (which is exactly what L1's crash_handler exclusion used to do,
# unconditionally). For this narrower set specifically, L4's suspicious-
# activity check below is allowed to override the whitelist. We deliberately
# do NOT extend this override to svchost.exe/lsass.exe/explorer.exe/etc. --
# those are constantly-busy real OS processes with legitimately high I/O
# volume, and blanket-overriding the whitelist for them would trade a
# missed-detection bug for a false-positive bug.
CRASH_HANDLER_OVERRIDE_PATTERNS = [
    "\\Windows\\System32\\WerFault.exe",
    "\\Windows\\SysWOW64\\WerFault.exe",
    "\\Windows\\System32\\WerFaultSecure.exe",
    "\\ProgramData\\Microsoft\\Windows\\WER\\",
]

WMI_CLIENT_PATTERNS = [
    "\\WMIC.exe", "\\powershell.exe", "\\pwsh.exe",
    "\\wscript.exe", "\\cscript.exe", "\\mshta.exe",
]
WMIPRVSE_PATTERN = "\\wmiprvse.exe"

log = logging.getLogger("features")


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
@dataclass
class Event:
    ts: float
    type: str
    pid: int
    payload: dict = field(default_factory=dict)


@dataclass
class FeatureRow:
    sample_id: str
    label: str = ""
    family: str = ""
    main_pid: int = 0
    vm_label: str = ""
    tree_size: int = 0
    tree_l1: int = 0
    tree_l2: int = 0
    tree_l3: int = 0
    tree_l4: int = 0
    total_events: int = 0
    mean_entropy: float = 0.0
    high_entropy_ratio: float = 0.0
    entropy_variance: float = 0.0
    delete_count: int = 0
    rename_count: int = 0
    delete_create_ratio: float = 0.0
    overwrite_ratio: float = 0.0
    archive_magic_any: int = 0
    extension_similarity: float = 0.0
    target_ext_user_data_ratio: float = 0.0
    suspicious_path: int = 0
    read_write_ratio: float = 0.0
    create_count: int = 0
    write_count: int = 0
    read_count: int = 0
    write_bytes_total: int = 0
    read_bytes_total: int = 0
    silent_overwrite_count: int = 0
    main_process_crashed: int = 0
    crash_handler_seen: int = 0
    runtime_sec: float = 0.0
    max_entropy: float = 0.0
    sample_dir: str = ""
    rans_dir: str = ""
    detonation_cwd_used: str = ""
    run_id: str = ""

    # --- Производные сочетания (см. таблицу "Сочетание -> Интерпретация") ---
    entropy_user_data_score: float = 0.0    # энтропия x пользовательские файлы
    rename_extension_risk: float = 0.0      # переименование x расстояние расширений
    pure_rename_no_write: int = 0           # переименование без записи содержимого (штатный batch-rename)
    overwrite_delete_risk: float = 0.0       # перезапись x удаление
    archive_signature_trust: float = 0.0     # сигнатура архива x структура записи

    trace_validity: str = "VALID"
    is_valid: int = 1
    validity_reasons: str = "[]"
    runtime_comment: str = ""


# ---------------------------------------------------------------------------
# Parser: direct regex field extraction (Bug A fix -- no json.loads)
#
# SNS Trace emits Windows paths with single backslashes:
#   "file_path":"C:\traces\..."
# This is invalid JSON. json.loads either raises Invalid \escape, or after
# partial-fix still corrupts paths by treating \t as TAB, \r as CR, etc.,
# because those letters were excluded from the lookahead in the old fix-regex.
# Solution: extract each field directly via regex, bypassing the JSON parser.
# ---------------------------------------------------------------------------
_RE_PAYLOAD_LINE = re.compile(r'\{"v":1,\s*"ts":')
_RE_NONFINITE_FIELDS = re.compile(
    r'"(ts|size|enropy|entropy)"\s*:\s*([-+]?(?:nan|inf(?:inity)?))(?=[\s,}])',
    re.IGNORECASE,
)

# Bug K fix: some process creations are logged by the SnCDD driver ONLY in
# this raw text form -- observed directly: a BlackBasta second-stage payload
# ("explorha.exe", masquerading as explorer.exe, dropped to a random %TEMP%
# subfolder) never got a corresponding JSON "process_start" payload anywhere
# in the trace, even though sibling processes in the very same trace (the
# sample itself, logman.exe, sns_trace_marker.exe) had both forms. Without
# recognizing this raw form, build_process_tree has no way to discover such
# children via the ppid chain at all -- not a whitelist/masquerade issue,
# a parsing blind spot upstream of it.
_RE_RAW_PROCESS_CREATE = re.compile(
    r'(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+).*?'
    r'process_create_handler\(\) process type <0x[0-9a-fA-F]+> '
    r'pid<(?P<pid>\d+)> obj_id<[^>]*> ppid<(?P<ppid>\d+)> '
    r'pobj_id<[^>]*> psprot<[^>]*> <(?P<image_path>[^>]*)>'
)
# Bug M fix: the raw driver text log's timestamp is in the guest VM's LOCAL
# time, not UTC (all JSON payload "ts" values, by contrast, are already
# correct UTC epoch floats). Confirmed empirically: for the same real-world
# event (a WerFault.exe process_start captured in BOTH the raw text form and
# a JSON payload), naively treating the raw string as UTC gave a timestamp
# exactly 10800.0 seconds (3.0 hours) later than the JSON-derived ground
# truth. Left uncorrected, this pushes pid_first_ts for raw-only-discovered
# children outside build_process_tree's L4 activity-time-window check,
# silently defeating the crash-handler-masquerade override for any case that
# (unlike explorha.exe) actually needs it -- observed directly: a
# WerFault.exe with 78596 real file_write events (mean entropy 3.82) stayed
# excluded purely because of this timestamp skew, not for lack of activity.
_RAW_LOG_TZ_OFFSET_HOURS = 3
_RE_STR_CACHE: dict[str, re.Pattern] = {}
_RE_NUM_CACHE: dict[str, re.Pattern] = {}


def _str_field(s: str, key: str) -> str:
    if key not in _RE_STR_CACHE:
        _RE_STR_CACHE[key] = re.compile(r'"' + re.escape(key) + r'"\s*:\s*"([^"]*)"')
    m = _RE_STR_CACHE[key].search(s)
    return m.group(1) if m else ""


def _num_field(s: str, key: str) -> str:
    if key not in _RE_NUM_CACHE:
        _RE_NUM_CACHE[key] = re.compile(
            r'"' + re.escape(key) + r'"\s*:\s*(-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?\d+)?)'
        )
    m = _RE_NUM_CACHE[key].search(s)
    return m.group(1) if m else ""


def _parse_payload(raw: str) -> dict:
    """Parse a payload string into a dict without using json.loads."""
    t = _str_field(raw, "type")
    if not t:
        return {}

    pid_s = _num_field(raw, "pid")
    ts_s  = _num_field(raw, "ts")

    d: dict = {
        "type": t,
        "pid":  int(pid_s)   if pid_s else 0,
        "ts":   float(ts_s)  if ts_s  else 0.0,
    }

    nonfinite_fields = _RE_NONFINITE_FIELDS.findall(raw)
    if nonfinite_fields:
        d["_nonfinite_fields"] = nonfinite_fields

    if t in ("process_start", "process_end"):
        ppid_s = _num_field(raw, "ppid")
        if ppid_s:
            d["ppid"] = int(ppid_s)
        img = _str_field(raw, "image_path")
        if img:
            d["image_path"] = img
        ec_s = _num_field(raw, "exit_code")
        if ec_s:
            d["exit_code"] = int(ec_s)

    elif t == "file_write":
        fp = _str_field(raw, "file_path")
        if fp:
            d["file_path"] = fp
        # Bug A fix: SNS writes "enropy" (typo); normalise to "entropy"
        ent_s = _num_field(raw, "enropy") or _num_field(raw, "entropy")
        if ent_s:
            d["entropy"] = float(ent_s)
        off_s = _num_field(raw, "offset")
        if off_s:
            d["offset"] = int(off_s)
        sz_s = _num_field(raw, "size")
        if sz_s:
            d["size"] = int(sz_s)
        fbh = _str_field(raw, "first_bytes_hex")
        if fbh:
            d["first_bytes_hex"] = fbh

    elif t == "file_read":
        fp = _str_field(raw, "file_path")
        if fp:
            d["file_path"] = fp
        sz_s = _num_field(raw, "size")
        if sz_s:
            d["size"] = int(sz_s)

    elif t == "file_op":
        op = _str_field(raw, "op")
        if op:
            d["op"] = op
        fp = _str_field(raw, "file_path")
        if fp:
            d["file_path"] = fp
        # Bug B fix: correct field name is "create_disposition", not "disposition"
        cd = _str_field(raw, "create_disposition")
        if cd:
            d["create_disposition"] = cd
        # "new_file_path" -- реальное имя поля для нового пути при rename,
        # подтверждено на benign_git_init_commit_001_events.txt. Остальные
        # ключи оставлены на случай, если встретятся в других версиях драйвера,
        # но пока ни разу не наблюдались ни в одном логе.
        for k in ("old_path", "new_path", "src_path", "dst_path", "new_file_path"):
            v = _str_field(raw, k)
            if v:
                d[k] = v

    return d


def iter_events(events_txt: Path | list[Path], *,
                checks: TraceValidation | None = None) -> Iterator[Event]:
    # Bug E fix: a sample's trace/ dir can contain more than one *_events.txt
    # (e.g. ETW session log rotation). Callers now pass a sorted list of all
    # matching files instead of a single arbitrarily-picked one; we read them
    # all in order so no segment is silently dropped.
    from datetime import datetime, timezone, timedelta

    paths = events_txt if isinstance(events_txt, (list, tuple)) else [events_txt]
    for path in paths:
        rejected_payloads = 0
        first_rejected = None
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line_no, line in enumerate(f, 1):
                if _RE_PAYLOAD_LINE.search(line):
                    i = line.find('{"v":1,')
                    if i < 0:
                        continue
                    try:
                        d = _parse_payload(line[i:])
                        ev = Event(ts=d["ts"], type=d["type"], pid=d["pid"], payload=d)
                    except (KeyError, ValueError, TypeError):
                        rejected_payloads += 1
                        if first_rejected is None:
                            first_rejected = line_no
                    else:
                        yield ev
                    continue

                # Bug K fallback -- see comment on _RE_RAW_PROCESS_CREATE above.
                m = _RE_RAW_PROCESS_CREATE.search(line)
                if not m:
                    continue
                try:
                    dt_local = datetime.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S.%f")
                    # Bug M fix: convert local guest-VM time -> UTC before
                    # tagging as UTC (see _RAW_LOG_TZ_OFFSET_HOURS comment).
                    dt_utc = dt_local - timedelta(hours=_RAW_LOG_TZ_OFFSET_HOURS)
                    ts = dt_utc.replace(tzinfo=timezone.utc).timestamp()
                except ValueError:
                    continue
                img = m.group("image_path")
                if img.startswith("\\??\\"):
                    img = img[4:]
                pid = int(m.group("pid"))
                yield Event(
                    ts=ts, type="process_start", pid=pid,
                    payload={"type": "process_start", "pid": pid,
                             "ppid": int(m.group("ppid")), "image_path": img, "ts": ts},
                )
        if checks is not None and rejected_payloads:
            checks.critical.append(
                f"{path.name}: повреждённых SNS-пейлоадов={rejected_payloads}, "
                f"первый в строке {first_rejected}"
            )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _matches_any(path: str, patterns: list[str]) -> bool:
    if not path:
        return False
    low = path.lower()
    return any(p.lower() in low for p in patterns)


def get_extension(path: str) -> str:
    if not path:
        return ""
    last_sep = max(path.rfind("\\"), path.rfind("/"))
    tail = path[last_sep + 1:]
    dot = tail.rfind(".")
    return tail[dot:].lower() if dot > 0 else ""


def is_suspicious_path(image_path: str) -> bool:
    if not image_path:
        return False
    for part in SUSPICIOUS_PATH_PARTS:
        if part.lower() in image_path.lower():
            return True
    return bool(RE_DISK_ROOT.match(image_path))


def check_archive_magic(hex_str: str) -> bool:
    if not hex_str:
        return False
    up = hex_str.upper()
    return any(up.startswith(m) for ms in ARCHIVE_MAGICS.values() for m in ms)


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(curr[j-1]+1, prev[j]+1, prev[j-1]+(0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


# ---------------------------------------------------------------------------
# Process tree (L1-L4)
# ---------------------------------------------------------------------------
@dataclass
class ProcessInfo:
    pid: int
    ppid: int = 0
    ts: float = 0.0
    image_path: str = ""


def build_process_tree(
    events_txt: Path | list[Path],
    root_pid: int,
    test_start_ts: float | None = None,
) -> tuple[set[int], dict[int, str], set[int]]:
    """
    Build extended process tree over 4 levels.
    Returns (tree, reasons, crash_handler_pids).

    L1 -- BFS descendants of root_pid via process_start.ppid
    L2 -- wmiprvse.exe in window if L1 contains a WMI client
    L3 -- processes spawned by system parents in first 10s, not whitelisted
    L4 -- processes with >100 file_write and mean_entropy>7, not whitelisted
    """
    processes: dict[int, ProcessInfo] = {}
    ppid_to_pids: dict[int, list[int]] = defaultdict(list)
    pid_writes: dict[int, list[float]] = defaultdict(list)
    pid_renames_deletes: dict[int, int] = defaultdict(int)
    pid_first_ts: dict[int, float] = {}

    for ev in iter_events(events_txt):
        if ev.pid > 0 and ev.pid not in pid_first_ts:
            pid_first_ts[ev.pid] = ev.ts
        if ev.type == "process_start":
            pid  = ev.payload.get("pid", 0)
            ppid = ev.payload.get("ppid", 0)
            if pid > 0:
                processes[pid] = ProcessInfo(
                    pid=pid, ppid=ppid, ts=ev.ts,
                    image_path=ev.payload.get("image_path", ""),
                )
                if ppid > 0:
                    ppid_to_pids[ppid].append(pid)
        elif ev.type == "file_write":
            ent = ev.payload.get("entropy")
            if ent is not None:
                pid_writes[ev.pid].append(ent)
        elif ev.type == "file_op":
            if ev.payload.get("op") in ("rename", "delete"):
                pid_renames_deletes[ev.pid] += 1

    # L1: BFS from root_pid
    tree: set[int] = {root_pid}
    reasons: dict[int, str] = {root_pid: "L1:root"}
    crash_handler_pids: set[int] = set()
    frontier = [root_pid]
    while frontier:
        nxt = []
        for parent in frontier:
            for child in ppid_to_pids.get(parent, []):
                if child not in tree:
                    child_info = processes.get(child)
                    # Bug H fix: a direct child used to be added unconditionally,
                    # even when it's a known OS/system helper (e.g. WerFault.exe
                    # spawned to write a crash dump when the sample itself
                    # crashes). Its I/O is not the sample's own behavior -- a
                    # multi-GB memory dump was getting counted as if it were
                    # the sample writing/encrypting files. L3/L4 already skip
                    # such paths; L1 now does the same instead of blindly
                    # following every parent-child edge.
                    if child_info and _matches_any(child_info.image_path, LEGIT_PATH_PATTERNS):
                        reasons[child] = f"L1:excluded_legit_child_of_{parent}"
                        crash_handler_pids.add(child)
                        continue
                    tree.add(child)
                    reasons[child] = f"L1:child_of_{parent}"
                    nxt.append(child)
        frontier = nxt

    if test_start_ts is None:
        test_start_ts = (processes[root_pid].ts if root_pid in processes
                         else pid_first_ts.get(root_pid, 0.0))

    window_start     = test_start_ts
    window_end       = test_start_ts + 60.0
    early_window_end = test_start_ts + 10.0

    # L2: wmiprvse if L1 contains a WMI client
    has_wmi = any(_matches_any(processes[p].image_path, WMI_CLIENT_PATTERNS)
                  for p in tree if p in processes)
    if has_wmi:
        for pid, info in processes.items():
            if pid not in tree and WMIPRVSE_PATTERN.lower() in info.image_path.lower():
                if window_start <= info.ts <= window_end:
                    tree.add(pid)
                    reasons[pid] = "L2:wmiprvse_in_window"

    SYSTEM_NAMES = {"system", "svchost.exe", "services.exe", "lsass.exe"}

    def _is_system_parent(ppid: int) -> bool:
        if ppid in (0, 4):
            return True
        if ppid in processes:
            img = processes[ppid].image_path.lower()
            return any(n in img for n in SYSTEM_NAMES)
        return False

    # L3: aliens spawned in first 10s of window
    for pid, info in processes.items():
        if pid in tree:
            continue
        if not (window_start <= info.ts <= early_window_end):
            continue
        if not _is_system_parent(info.ppid):
            continue
        if _matches_any(info.image_path, LEGIT_PATH_PATTERNS):
            continue
        tree.add(pid)
        reasons[pid] = f"L3:alien_from_ppid_{info.ppid}"

    # L4: suspicious activity in window -- either heavy high-entropy writes
    # (real encryption signature) or heavy rename/delete activity (shadow-copy
    # wipeouts, mass renaming to a ransom extension). For paths that are
    # *specifically* crash-handler-type (CRASH_HANDLER_OVERRIDE_PATTERNS),
    # this is allowed to override the LEGIT_PATH_PATTERNS exclusion, since a
    # real crash handler should never show this kind of volume -- if it does,
    # that's the sample hollowed/injected into it, not noise. Other legit
    # paths (svchost/lsass/explorer/etc.) keep the stricter behavior.
    #
    # Bug J fix: for the crash-handler-masquerade case specifically, don't
    # additionally require mean_h >= ENTROPY_THRESHOLD. Real-world ransomware
    # can show a bimodal/diluted entropy profile (partial-file encryption,
    # headers/padding writes mixed with genuinely encrypted chunks) that
    # drags the mean well below 7.0 even at tens of thousands of writes.
    # A real WerFault.exe/WerFaultSecure.exe never writes this often at all,
    # regardless of the content -- volume alone is already the anomaly here.
    WRITE_COUNT_THRESHOLD  = 100
    ENTROPY_THRESHOLD      = 7.0
    RENAME_DELETE_THRESHOLD = 50
    CRASH_HANDLER_WRITE_VOLUME_THRESHOLD = 500

    candidate_pids = set(pid_writes) | set(pid_renames_deletes)
    for pid in candidate_pids:
        if pid in tree:
            continue

        entropies = pid_writes.get(pid, [])
        n_writes = len(entropies)
        mean_h = sum(entropies) / n_writes if n_writes else 0.0
        n_rd = pid_renames_deletes.get(pid, 0)

        img = processes.get(pid, ProcessInfo(pid=pid)).image_path
        is_crash_handler_masquerade = _matches_any(img, CRASH_HANDLER_OVERRIDE_PATTERNS)

        if is_crash_handler_masquerade:
            suspicious = (
                (n_writes >= WRITE_COUNT_THRESHOLD and mean_h >= ENTROPY_THRESHOLD)
                or n_writes >= CRASH_HANDLER_WRITE_VOLUME_THRESHOLD
                or n_rd >= RENAME_DELETE_THRESHOLD
            )
        else:
            suspicious = (n_writes >= WRITE_COUNT_THRESHOLD and mean_h >= ENTROPY_THRESHOLD) \
                         or n_rd >= RENAME_DELETE_THRESHOLD
        if not suspicious:
            continue

        if not (window_start <= pid_first_ts.get(pid, 0.0) <= window_end):
            continue

        if _matches_any(img, LEGIT_PATH_PATTERNS) and not is_crash_handler_masquerade:
            continue

        tree.add(pid)
        crash_handler_pids.discard(pid)
        bits = []
        if n_writes:
            bits.append(f"writes={n_writes}_H={mean_h:.2f}")
        if n_rd:
            bits.append(f"renames_deletes={n_rd}")
        tag = "_OVERRIDE_crash_handler_masquerade" if is_crash_handler_masquerade else ""
        reasons[pid] = "L4:suspicious(" + ",".join(bits) + ")" + tag

    return tree, reasons, crash_handler_pids


# ---------------------------------------------------------------------------
# Feature extraction for one sample
# ---------------------------------------------------------------------------
def extract_for_sample(sample_dir: Path, vm_label: str,
                       checks: TraceValidation | None = None) -> FeatureRow | None:
    if checks is None:
        checks = TraceValidation()
    trace_dir = sample_dir / "trace"
    markers_path = trace_dir / "markers.jsonl"
    markers = read_run_markers(markers_path, checks)
    main_pid = markers.main_pid
    label, family = markers.label, markers.family
    sample_id = markers.sample_id or sample_dir.name
    test_start_ts = markers.start_ts
    meta, runtime_sec = read_run_metadata(sample_dir / "metadata.json", checks)

    events_txt = sorted(trace_dir.glob("*_events.txt"))
    if not events_txt:
        checks.critical.append("*_events.txt: файлов=0 — отсутствуют входные события")
    if not events_txt or not markers_path.is_file():
        return None
    if len(events_txt) > 1:
        log.info("Reading all TXT segments in %s: %s", trace_dir, [p.name for p in events_txt])

    if main_pid <= 0 or markers.failed:
        row = FeatureRow(sample_id=sample_id, label=label, family=family,
                         main_pid=0 if markers.failed else main_pid, vm_label=vm_label)
        return validated_row(row, checks)

    tree, reasons, crash_handler_pids = build_process_tree(events_txt, main_pid, test_start_ts)

    if log.isEnabledFor(logging.DEBUG):
        for pid in sorted(tree):
            log.debug("  tree pid=%d -- %s", pid, reasons.get(pid, "?"))
        for pid in sorted(crash_handler_pids):
            log.debug("  excluded crash-handler pid=%d -- %s", pid, reasons.get(pid, "?"))

    main_process_end_seen = False

    write_entropies: list[float] = []
    first_write_at_offset0: dict[str, str] = {}
    # Bug F fix (v2, offset-aware): some file_write events report the *current
    # total size of the region* rather than bytes transferred in that specific
    # call (memory-mapped writes -- every callback for a dirty page repeats a
    # similar/identical "size"). Naively summing "size" inflates write_bytes_total
    # by orders of magnitude, and naively counting every callback inflates
    # write_count the same way (observed directly: a WerFault-hollowed Chaos
    # process showed 91889 file_write callbacks against only 7 distinct files).
    # But collapsing every run of same-size writes unconditionally (the
    # original v1 fix) has its own failure mode: genuine block-based
    # encryption that writes real, distinct chunks of a fixed size (e.g. 64KB
    # at a time) looks identical to a page-write burst by size alone, and
    # would be undercounted the same way.
    # Fix: track (offset, size) per file in event order, and only collapse a
    # run into one logical write when the offset barely moves relative to the
    # declared size (page-write signature: offset delta << size, e.g. observed
    # offset+=512 while size stays 131072). A genuine sequential write of that
    # many distinct bytes advances offset by ~size each call and is summed in
    # full, same as before.
    file_write_ops: dict[str, list[tuple[int, int]]] = defaultdict(list)
    # Bug G: track overwrite-type creates that are never followed by a
    # matching file_write -- a sign the tracer missed the actual write call
    # (seen with memory-mapped writes). We can't recover the lost bytes, but
    # we can at least surface how often it happens instead of silently
    # losing the signal.
    overwrite_paths: set[str] = set()
    written_paths: set[str] = set()

    delete_count = rename_count = create_count = overwrite_count = 0
    write_count  = read_count  = 0
    write_bytes_total = read_bytes_total = 0
    rename_pairs: list[tuple[str, str]] = []
    target_ext_hits = total_file_events = total_events = 0
    main_image_path = ""

    main_pid_events = 0
    target_events_in_interval = 0
    known_events = 0
    event_issues = Counter()

    for ev in iter_events(events_txt, checks=checks):
        if ev.pid not in tree:
            continue
        total_events += 1
        known_event = ev.type in {"process_start", "process_end", "file_read", "file_write", "file_op"}
        known_events += int(known_event)
        if ev.pid == main_pid:
            main_pid_events += 1
            if (known_event and markers.start_ts is not None and markers.stop_ts is not None
                    and markers.start_ts <= ev.ts <= markers.stop_ts):
                target_events_in_interval += 1
        pl = ev.payload
        if not math.isfinite(ev.ts) or ev.ts <= 0:
            event_issues[("ts", repr(ev.ts), "отсутствует корректное время события", True)] += 1
        for key, raw_value in pl.get("_nonfinite_fields", ()):
            event_issues[(key, raw_value, "неконечное число в событии", True)] += 1
        if ev.type in ("file_read", "file_write"):
            if "size" not in pl:
                event_issues[("size", "None", "отсутствует размер операции I/O", False)] += 1
            elif pl["size"] < 0:
                event_issues[("size", repr(pl["size"]), "отрицательный размер операции I/O", True)] += 1
        if ev.type == "file_write":
            entropy = pl.get("entropy")
            if entropy is None:
                event_issues[("entropy", "None", "нет энтропии в событии записи", False)] += 1
            elif not 0 <= entropy <= 8:
                event_issues[("entropy", repr(entropy), "ожидается от 0 до 8 бит/байт", True)] += 1
            if not pl.get("file_path"):
                event_issues[("file_path", "''", "запись без пути не входит в счётчик логических записей", False)] += 1

        if ev.type == "process_start" and ev.pid == main_pid:
            main_image_path = pl.get("image_path", "") or main_image_path

        elif ev.type == "process_end" and ev.pid == main_pid:
            main_process_end_seen = True

        elif ev.type == "file_write":
            ent = pl.get("entropy")
            if ent is not None:
                write_entropies.append(ent)
            sz = pl.get("size", 0)
            fp  = pl.get("file_path", "")
            off = pl.get("offset", -1)
            if fp:
                try:
                    file_write_ops[fp].append((int(off), int(sz)))
                except (ValueError, TypeError):
                    pass
                written_paths.add(fp)
            if fp and off == 0 and fp not in first_write_at_offset0:
                first_write_at_offset0[fp] = pl.get("first_bytes_hex", "")
            if fp:
                total_file_events += 1
                if get_extension(fp) in TARGET_EXTENSIONS:
                    target_ext_hits += 1

        elif ev.type == "file_read":
            read_count += 1
            sz = pl.get("size", 0)
            try:
                read_bytes_total += int(sz)
            except (ValueError, TypeError):
                pass
            fp = pl.get("file_path", "")
            if fp:
                total_file_events += 1
                if get_extension(fp) in TARGET_EXTENSIONS:
                    target_ext_hits += 1

        elif ev.type == "file_op":
            op = pl.get("op", "")
            fp = pl.get("file_path", "")
            if op == "delete":
                delete_count += 1
            elif op == "rename":
                rename_count += 1
                # ФИКС: реальная схема rename-события от драйвера -- "file_path"
                # это СТАРЫЙ путь, а новый лежит в "new_file_path" (проверено на
                # benign_git_init_commit_001_events.txt: {"op":"rename",
                # "file_path":"...\\config.lock", "new_file_path":"...\\config"}).
                # Полей old_path/src_path/new_path/dst_path драйвер не отдаёт
                # вообще никогда -- из-за этого rename_pairs всегда оставался
                # пустым, и extension_similarity был 0.0 в 100% строк обоих
                # датасетов, даже когда rename_count был больше нуля.
                old_p = fp  # fp = pl.get("file_path") -- для rename это старый путь
                new_p = pl.get("new_file_path") or pl.get("new_path") or pl.get("dst_path")
                if old_p and new_p:
                    rename_pairs.append((get_extension(old_p), get_extension(new_p)))
            elif op == "create":
                create_count += 1
                # Bug B+C fix: correct field name and correct values
                cd = pl.get("create_disposition", "")
                if cd in OVERWRITE_DISPOSITIONS:
                    overwrite_count += 1
                    if fp:
                        overwrite_paths.add(fp)
            if fp:
                total_file_events += 1
                if get_extension(fp) in TARGET_EXTENSIONS:
                    target_ext_hits += 1

    for (name, value, reason, critical), count in event_issues.items():
        messages = checks.critical if critical else checks.warnings
        messages.append(f"{name}={value} — {reason} (событий: {count})")
    if clear_confirmed_legacy_pid_warning(meta, markers, target_events_in_interval, checks):
        log.info(
            "Перепроверка старого предупреждения: в TXT найден PID %d (%d событий в интервале прогона %s)",
            main_pid, target_events_in_interval, checks.reported_run_id or sample_id,
        )
    if total_events and not main_pid_events:
        checks.warnings.append(
            f"main_pid={main_pid!r}, событий PID=0 — есть только события других узлов дерева"
        )
    if total_events and not known_events:
        checks.warnings.append(
            f"total_events={total_events!r}, событий поддерживаемых типов=0"
        )
    # Bug F fix (generalised): a burst of *consecutive* file_write events to
    # the same file that all report the identical "size" is treated as one
    # write/flush being re-reported once per dirty page/offset (observed both
    # as a single constant value repeated for an entire file -- HellCat's own
    # self-copy -- and as several different constant values in back-to-back
    # runs, one run per underlying buffer/region -- WerFault.exe dumping a
    # crashed process's memory in per-region chunks). Each such run
    # contributes its size once. A size that recurs only in isolation (not
    # adjacent to an equal neighbour, e.g. fog's short repeated-length debug
    # log lines) is genuine per-call bytes and is summed normally, since
    # `sz != prev` is true right after any different-sized neighbour.
    # Bug F fix (v2, offset-aware) -- see comment above file_write_ops.
    # A "burst" is a run of consecutive file_write events on the same file
    # where the offset moves only a small fraction of the declared size
    # (page-write artifact -- one logical write, re-reported per dirty page).
    # Anything else (offset advances ~size or more, or size changes) starts
    # a new burst. Each burst contributes ONE to write_count and its real
    # observed byte span (max_end - min_offset) to write_bytes_total.
    PAGE_ARTIFACT_OFFSET_RATIO = 0.5

    for fp, ops in file_write_ops.items():
        burst_min = burst_max_end = None
        prev_offset = prev_size = None

        for offset, size in ops:
            is_continuation = (
                prev_size is not None and size == prev_size and size > 0
                and prev_offset is not None and offset >= 0
                and abs(offset - prev_offset) < size * PAGE_ARTIFACT_OFFSET_RATIO
            )
            if is_continuation:
                burst_min = min(burst_min, offset)
                burst_max_end = max(burst_max_end, offset + size)
            else:
                if burst_min is not None:
                    write_count += 1
                    write_bytes_total += burst_max_end - burst_min
                burst_min, burst_max_end = offset, offset + size
            prev_offset, prev_size = offset, size

        if burst_min is not None:
            write_count += 1
            write_bytes_total += burst_max_end - burst_min

    # Bug G: overwrite-type creates with no matching file_write anywhere for
    # that path -- the tracer saw the open-for-overwrite but never saw the
    # write itself (e.g. memory-mapped writes it doesn't hook).
    silent_overwrite_count = len(overwrite_paths - written_paths)

    row = FeatureRow(
        sample_id=sample_id, label=label, family=family,
        main_pid=main_pid, vm_label=vm_label,
        tree_size=len(tree), total_events=total_events,
        create_count=create_count, write_count=write_count,
        read_count=read_count, write_bytes_total=write_bytes_total,
        read_bytes_total=read_bytes_total,
        delete_count=delete_count, rename_count=rename_count,
        silent_overwrite_count=silent_overwrite_count,
        main_process_crashed=int(not main_process_end_seen),
        crash_handler_seen=int(bool(crash_handler_pids)),
    )
    for r in reasons.values():
        lvl = r.split(":")[0]
        if   lvl == "L1": row.tree_l1 += 1
        elif lvl == "L2": row.tree_l2 += 1
        elif lvl == "L3": row.tree_l3 += 1
        elif lvl == "L4": row.tree_l4 += 1

    if write_entropies:
        row.mean_entropy       = sum(write_entropies) / len(write_entropies)
        row.max_entropy        = max(write_entropies)
        # ПАТЧ: SnCDD измеряет энтропию не поверх готового файлового контента,
        # а поверх raw kernel-write буферов (NtWriteFile, 4 КБ страницы).
        # Эти буферы содержат зашифрованный контент вперемешку с заголовками
        # файловой системы, маппингами памяти и alignment-паддингом — поэтому
        # даже активно шифрующий ransomware (Chaos, Onyx — 87 МБ зашифрованных
        # файлов) имеет median entropy ~4.4 бит/байт, а не ~8 как ожидается.
        # Порог >= 7.0 давал 0.0000 для ransomware и 0.917 для benign-архиваторов
        # (git, 7zip, restic) — т.е. метрика работала НАОБОРОТ.
        # Эмпирически подобранный порог 5.0 даёт разрыв 0.931:
        #   ransomware (Chaos):  0.002 (0.2% буферов >= 5.0)
        #   benign (git):        0.933 (93.3% буферов >= 5.0)
        # Если SnCDD-драйвер будет обновлён и начнёт давать корректную
        # пофайловую энтропию — этот порог нужно пересмотреть.
        HIGH_ENTROPY_THRESHOLD = 5.0  # было 7.0, исправлено на основе реальных данных
        row.high_entropy_ratio = sum(1 for e in write_entropies
                                     if e >= HIGH_ENTROPY_THRESHOLD) / len(write_entropies)
        mean = row.mean_entropy
        row.entropy_variance   = sum((e - mean)**2 for e in write_entropies) / len(write_entropies)

    row.runtime_sec = runtime_sec
    sample_exe_path = meta.get("sample_exe")
    if isinstance(sample_exe_path, str) and sample_exe_path:
        parts = sample_exe_path.replace("/", "\\").split("\\")
        if len(parts) >= 3:
            row.sample_dir = "\\".join(parts[:-1])
            row.rans_dir = "\\".join(parts[:-2])
    row.detonation_cwd_used = meta.get("detonation_cwd_used") or ""

    row.delete_create_ratio = delete_count / (create_count + 1)
    row.overwrite_ratio     = overwrite_count / (create_count + 1)

    for hex_str in first_write_at_offset0.values():
        if check_archive_magic(hex_str):
            row.archive_magic_any = 1
            break

    if rename_pairs:
        sims = []
        for old_ext, new_ext in rename_pairs:
            max_len = max(len(old_ext), len(new_ext))
            sims.append(levenshtein(old_ext, new_ext) / max_len if max_len else 0.0)
        row.extension_similarity = sum(sims) / len(sims)

    if rename_count > len(rename_pairs):
        checks.warnings.append(
            f"extension_similarity={row.extension_similarity!r}, rename_count={rename_count}, "
            f"полных пар={len(rename_pairs)} — часть переименований без старого или нового пути"
        )

    if total_file_events > 0:
        row.target_ext_user_data_ratio = target_ext_hits / total_file_events

    row.suspicious_path  = 1 if is_suspicious_path(main_image_path) else 0
    row.read_write_ratio = (
        read_bytes_total / (write_bytes_total + 1) if write_bytes_total != -1 else math.nan
    )

    # --- Производные сочетания ---
    # 1. Энтропия x пользовательские файлы: высокая entropy учитывается
    #    сильнее, если она приходится на записи в user-data расширения, а не
    #    на системный/служебный I/O.
    row.entropy_user_data_score = row.mean_entropy * row.target_ext_user_data_ratio

    # 2. Переименование x расстояние расширений: extension_similarity in [0,1]
    #    (1 = расширение не изменилось), "расстояние" = 1 - similarity.
    #    Массовые переименования с сильно отличающимся новым расширением --
    #    риск; переименование без единой записи содержимого (write_count==0)
    #    больше похоже на штатный batch-rename, чем на шифрование+переименование.
    # extension_similarity, несмотря на название, УЖЕ является нормализованным
    # расстоянием редактирования (0 = расширение не изменилось, больше =
    # сильнее отличается) -- levenshtein(old,new)/max_len растёт с различием,
    # а не наоборот. Используем напрямую как "расстояние", БЕЗ инверсии --
    # (1 - similarity) давало бы высокий риск именно когда расширение НЕ
    # изменилось, что противоречит смыслу метрики.
    row.rename_extension_risk = row.rename_count * row.extension_similarity
    row.pure_rename_no_write = 1 if (row.rename_count > 0 and row.write_count == 0) else 0

    # 3. Перезапись x удаление: перезапись существующих файлов с последующим
    #    удалением исходников -- характерная последовательность для
    #    шифровальщиков (зашифровать в новый файл -> удалить оригинал).
    row.overwrite_delete_risk = row.overwrite_ratio * row.delete_create_ratio

    # 4. Сигнатура архива x структура записи: известная сигнатура контейнера
    #    (archive_magic_any) снижает подозрение только когда запись
    #    сконцентрирована (мало логических записей, а не разброс по многим
    #    файлам) И исходные файлы не перезаписывались. Используем write_count
    #    как обратный прокси "концентрации" -- чем он больше при том же
    #    archive_magic_any=1, тем меньше это похоже на честное создание
    #    одного архива и тем больше -- на массовую запись, замаскированную
    #    под архивную сигнатуру.
    row.archive_signature_trust = (
        row.archive_magic_any * (1.0 - row.overwrite_ratio) / (1 + row.write_count)
    )

    return validated_row(row, checks)


def validated_row(row: FeatureRow, checks: TraceValidation) -> FeatureRow:
    values = asdict(row)
    for name in ("trace_validity", "is_valid", "validity_reasons", "runtime_comment"):
        values.pop(name)
    check_feature_values(values, checks)
    row.trace_validity = checks.status
    row.is_valid = int(not checks.critical)
    row.validity_reasons = checks.as_columns()["validity_reasons"]
    row.runtime_comment = checks.runtime_comment
    return row


# ---------------------------------------------------------------------------
# Walk all runs
# ---------------------------------------------------------------------------
def find_run_dirs(sample_dir: Path) -> list[tuple[Path, str]]:
    """Находит плоские и вложенные прогоны, включая неполные записи."""
    found: list[tuple[Path, str]] = []
    for path in (sample_dir, *sorted(sample_dir.iterdir())):
        if (path / "trace").is_dir() or (path / "metadata.json").is_file():
            found.append((path, "" if path == sample_dir else path.name))
    return found


def process_all(root: Path, only_sample: str | None = None, *,
                runs_without_rows: list[Path] | None = None) -> list[FeatureRow]:
    rows: list[FeatureRow] = []
    if not root.is_dir():
        log.error("Results directory %s is unavailable", root)
        return rows
    for vm_dir in sorted(root.iterdir()):
        if not vm_dir.is_dir():
            continue
        for sample_dir in sorted(vm_dir.iterdir()):
            if not sample_dir.is_dir():
                continue
            if only_sample and only_sample not in sample_dir.name:
                continue

            run_dirs = find_run_dirs(sample_dir)
            if not run_dirs:
                checks = TraceValidation(critical=["trace/: каталог и метаданные прогона не найдены"])
                report_trace(checks, sample_dir.name, "", row_retained=False)
                if runs_without_rows is not None:
                    runs_without_rows.append(sample_dir)
                continue

            for run_dir, run_id in run_dirs:
                checks = TraceValidation()
                try:
                    row = extract_for_sample(run_dir, vm_dir.name, checks)
                except (OSError, ValueError, TypeError, ArithmeticError) as exc:
                    checks.critical.append(f"Извлечение признаков завершилось ошибкой: {exc}")
                    row = None
                if row is None:
                    if runs_without_rows is not None:
                        runs_without_rows.append(run_dir)
                else:
                    row.run_id = run_id
                    rows.append(row)
                report_trace(checks, row.sample_id if row else sample_dir.name,
                             run_id or checks.reported_run_id, row_retained=row is not None)
    return rows


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--root",   type=Path, default=Path.home() / "sns_runs")
    p.add_argument("--csv",    type=Path, default=None)
    p.add_argument("--sample", default=None)
    p.add_argument("--debug",  action="store_true")
    args = p.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    runs_without_rows: list[Path] = []
    rows = process_all(args.root.expanduser().resolve(), only_sample=args.sample,
                       runs_without_rows=runs_without_rows)
    if not rows:
        print("No features extracted", file=sys.stderr)
        print_validation_summary((), "Total runs with rows", len(runs_without_rows))
        return 1

    print(f"\nExtracted features for {len(rows)} samples")
    for lbl, cnt in Counter(r.label for r in rows).most_common():
        print(f"  {lbl or '(empty)':<20s} {cnt:>4d}")

    if args.csv:
        args.csv.parent.mkdir(parents=True, exist_ok=True)
        with args.csv.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(asdict(rows[0]).keys()))
            w.writeheader()
            for r in rows:
                w.writerow(asdict(r))
        print(f"\nCSV saved: {args.csv}")

    print_validation_summary((row.trace_validity for row in rows), "Total runs with rows",
                             len(runs_without_rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
