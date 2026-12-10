"""Diagnostic checks for feature rows built from saved SNS traces."""

from __future__ import annotations

import json
import math
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


@dataclass
class TraceValidation:
    critical: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    reported_run_id: str = ""
    runtime_comment: str = ""

    @property
    def status(self) -> str:
        if self.critical:
            return "INVALID"
        return "SUSPICIOUS" if self.warnings else "VALID"

    def as_columns(self) -> dict:
        return {
            "trace_validity": self.status,
            "is_valid": int(not self.critical),
            "validity_reasons": json.dumps(
                [f"[ERROR] {reason}" for reason in self.critical]
                + [f"[WARNING] {reason}" for reason in self.warnings],
                ensure_ascii=False,
            ),
            "runtime_comment": self.runtime_comment,
        }


@dataclass
class RunMarkers:
    main_pid: int = 0
    start_ts: float | None = None
    stop_ts: float | None = None
    label: str = ""
    family: str = ""
    sample_id: str = ""
    failed: bool = False


def read_run_markers(path: Path, checks: TraceValidation) -> RunMarkers:
    markers = RunMarkers()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        checks.critical.append(f"markers.jsonl={path.name!r} — файл недоступен: {exc}")
        return markers

    bad_lines = []
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            marker = json.loads(line)
            if not isinstance(marker, dict):
                raise ValueError("ожидается объект JSON")
        except ValueError:
            bad_lines.append(line_no)
            continue
        event = marker.get("event")
        run_id = marker.get("run_id")
        if not checks.reported_run_id and isinstance(run_id, str):
            checks.reported_run_id = run_id
        if event == "TestStart":
            markers.label = marker.get("label", "")
            markers.family = marker.get("family", "")
            markers.sample_id = marker.get("sample_id") or ""
        if event in ("TestStart", "TestStop"):
            key = "start_ts" if event == "TestStart" else "stop_ts"
            stamp = marker.get("utc_time")
            try:
                setattr(markers, key, datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp())
            except (ValueError, OverflowError, OSError):
                checks.warnings.append(f"{event}.utc_time={stamp!r} — время маркера не разобрано")
        if event == "TestPidAnnounce" or (event == "TestStop" and markers.main_pid == 0):
            value = marker.get("main_pid", 0)
            try:
                pid = int(value or 0)
                if isinstance(value, bool) or (isinstance(value, float) and pid != value):
                    raise ValueError("ожидается целое число")
                markers.main_pid = pid
            except (ValueError, TypeError, OverflowError):
                checks.critical.append(f"{event}.main_pid={value!r} — некорректный PID")
        if event == "TestStop" and marker.get("status") == "failed":
            markers.failed = True
            checks.critical.append(
                f"TestStop.status='failed' — прогон помечен как сбойный: {marker.get('reason')!r}"
            )

    if bad_lines:
        checks.warnings.append(
            f"markers.jsonl: повреждённых строк={len(bad_lines)}, первая={bad_lines[0]}"
        )
    if markers.start_ts is None:
        checks.warnings.append("TestStart.utc_time=None — начало по маркеру не установлено")
    if markers.stop_ts is None:
        checks.warnings.append("TestStop.utc_time=None — конец по маркеру не установлен")
    elif markers.start_ts is not None and markers.stop_ts < markers.start_ts:
        checks.critical.append(
            f"TestStop.utc_time={markers.stop_ts!r} < TestStart.utc_time={markers.start_ts!r}"
            " — нарушен порядок маркеров"
        )
    return markers


def format_runtime_comment(meta: dict, duration: float | None) -> str:
    if duration is None or duration < 0:
        observed = "Интервал наблюдения неизвестен"
    elif 0 < duration < 0.0005:
        observed = "Интервал наблюдения меньше 0.001 с"
    else:
        observed = f"Интервал наблюдения {duration:.3f} с"

    limit = meta.get("duration_sec")
    has_limit = type(limit) in (int, float) and 0 < limit < math.inf
    if has_limit:
        planned = f"Лимит ожидания главного процесса {limit} с"
    else:
        planned = "Лимит ожидания главного процесса не указан"

    exit_reason = meta.get("exit_reason")
    if exit_reason == "completed":
        outcome = "Раннер зафиксировал завершение главного процесса"
        if has_limit and duration is not None and 0 <= duration < limit:
            outcome += " до истечения лимита"
    elif exit_reason == "timeout":
        outcome = "Истёк лимит ожидания главного процесса"
    elif isinstance(exit_reason, str) and exit_reason:
        outcome = f"Завершение по метаданным ({exit_reason})"
    else:
        outcome = "Причина завершения не указана"
    exit_code = meta.get("exit_code")
    if type(exit_code) is int:
        outcome += f" (exit_code={exit_code})"
    return f"{observed}. {planned}. {outcome}."


def read_run_metadata(path: Path, checks: TraceValidation) -> tuple[dict, float]:
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(meta, dict):
            raise ValueError("ожидается объект JSON")
    except (OSError, ValueError) as exc:
        checks.critical.append(
            f"runtime_sec=0.0 — metadata.json недоступен или повреждён: {exc}"
        )
        checks.runtime_comment = format_runtime_comment({}, None)
        return {}, 0.0

    run_id = meta.get("run_id")
    if isinstance(run_id, str) and run_id:
        checks.reported_run_id = run_id
    start, stop = meta.get("start_ts"), meta.get("stop_ts")
    try:
        start_dt = datetime.fromisoformat(str(start).replace("Z", "+00:00"))
        stop_dt = datetime.fromisoformat(str(stop).replace("Z", "+00:00"))
        duration = (stop_dt - start_dt).total_seconds()
    except (ValueError, TypeError):
        checks.critical.append(
            f"runtime_sec=0.0 — не вычисляется из start_ts={start!r}, stop_ts={stop!r}"
        )
        duration = None
    else:
        if duration < 0:
            checks.critical.append(
                f"runtime_sec={round(duration, 3)!r} — stop_ts раньше start_ts (разница {duration!r} с)"
            )
        elif duration == 0:
            checks.warnings.append(
                "runtime_sec=0.0 — start_ts и stop_ts совпадают при доступной точности метаданных"
            )

    trace_result = meta.get("trace_result")
    if isinstance(trace_result, dict):
        stats = trace_result.get("filter_stats")
        if isinstance(stats, dict) and stats.get("contamination_warning"):
            checks.warnings.append(
                f"trace_result.filter_stats.contamination_warning={stats['contamination_warning']!r}"
            )
    checks.runtime_comment = format_runtime_comment(meta, duration)
    return meta, round(duration, 3) if duration is not None else 0.0


def clear_confirmed_legacy_pid_warning(meta: dict, markers: RunMarkers,
                                       target_events_in_interval: int,
                                       checks: TraceValidation) -> bool:
    """Recheck the old filter's PID warning against the decoded TXT."""
    if not target_events_in_interval or meta.get("sample_pid") != markers.main_pid:
        return False
    if markers.sample_id and meta.get("sample_id") != markers.sample_id:
        return False

    trace_result = meta.get("trace_result")
    stats = trace_result.get("filter_stats") if isinstance(trace_result, dict) else None
    if not isinstance(stats, dict) or "found_pids" in stats:
        return False
    if stats.get("target_pid") != markers.main_pid:
        return False

    warning = stats.get("contamination_warning")
    if (not isinstance(warning, str) or not warning.startswith("ни один из объявленных pid (")
            or ") не найден среди " not in warning):
        return False
    reason = f"trace_result.filter_stats.contamination_warning={warning!r}"
    if reason in checks.warnings:
        checks.warnings.remove(reason)
        return True
    return False


BOUNDED_RATIOS = {
    "high_entropy_ratio", "overwrite_ratio", "extension_similarity",
    "target_ext_user_data_ratio", "archive_signature_trust",
}
BINARY_FLAGS = {
    "archive_magic_any", "suspicious_path", "main_process_crashed",
    "crash_handler_seen", "pure_rename_no_write", "is_empty_window",
}
FILE_COUNTS = ("create_count", "delete_count", "rename_count", "write_count", "read_count")


def check_feature_values(row: dict, checks: TraceValidation, *, window: bool = False) -> None:
    identifiers = {"sample_id", "run_id", "vm_label", "label", "family", "sample_dir",
                   "rans_dir", "detonation_cwd_used"}
    for name, value in row.items():
        if name in identifiers or (window and (name.startswith("tree_") or name == "runtime_sec")):
            continue
        if not isinstance(value, (int, float)):
            continue
        if isinstance(value, float) and not math.isfinite(value):
            explanation = "ожидается конечное число"
        elif name in ("main_pid", "tree_size", "total_events") and value <= 0:
            explanation = {
                "main_pid": "нет положительного PID целевого процесса",
                "tree_size": "дерево должно содержать корневой PID",
                "total_events": "нет распознанных событий, отнесённых к дереву",
            }[name]
        elif value < 0:
            explanation = "по определению значение неотрицательно"
        elif name in BOUNDED_RATIOS and value > 1:
            explanation = "значение должно входить в [0, 1]"
        elif name in BINARY_FLAGS and value not in (0, 1):
            explanation = "двоичный флаг должен быть равен 0 или 1"
        elif name in ("mean_entropy", "max_entropy") and value > 8:
            explanation = "энтропия байтов должна входить в [0, 8] бит/байт"
        else:
            continue
        checks.critical.append(f"{name}={value!r} — {explanation}")

    if "total_events" in row:
        operations = sum(row[name] for name in FILE_COUNTS)
        if operations > row["total_events"]:
            checks.critical.append(
                f"total_events={row['total_events']!r} < сумма файловых счётчиков={operations!r}"
            )
    if row["mean_entropy"] > row["max_entropy"]:
        checks.critical.append(
            f"mean_entropy={row['mean_entropy']!r} > max_entropy={row['max_entropy']!r}"
        )
    for count, dependent in (
        ("rename_count", "extension_similarity"),
        ("read_count", "read_bytes_total"),
        ("write_count", "write_bytes_total"),
    ):
        if row[count] == 0 and row[dependent] != 0:
            checks.critical.append(
                f"{dependent}={row[dependent]!r} несовместим с {count}=0"
            )
    for name in ("silent_overwrite_count", "overwrite_count"):
        if name in row and row[name] > row["create_count"]:
            checks.critical.append(f"{name}={row[name]!r} > create_count={row['create_count']!r}")

    if "window_idx" in row:
        if row["window_end_sec"] < row["window_start_sec"]:
            checks.critical.append(
                f"window_end_sec={row['window_end_sec']!r} < window_start_sec={row['window_start_sec']!r}"
            )
        empty = int(all(row[name] == 0 for name in FILE_COUNTS))
        if row["is_empty_window"] != empty:
            checks.critical.append(
                f"is_empty_window={row['is_empty_window']!r} — по файловым счётчикам ожидается {empty}"
            )


def report_trace(checks: TraceValidation, sample_id: str, run_id: str,
                 *, row_retained: bool, window_idx: int | None = None) -> None:
    if checks.status == "VALID":
        return
    level = "ERROR" if checks.critical else "WARNING"
    scope = f" WINDOW {window_idx}" if window_idx is not None else " TRACE"
    print(f"[{level}] {checks.status}{scope}", file=sys.stderr)
    print(f"  sample_id: {sample_id}", file=sys.stderr)
    if run_id:
        print(f"  run_id: {run_id}", file=sys.stderr)
    for reason in checks.critical:
        print(f"  [ERROR] {reason}", file=sys.stderr)
    for reason in checks.warnings:
        print(f"  [WARNING] {reason}", file=sys.stderr)
    action = ("Строки сохранены для проверки." if row_retained
              else "Для прогона нет строк в выходном наборе.")
    print(f"  {action}", file=sys.stderr)


def print_validation_summary(statuses, total_label: str, without_rows: int) -> None:
    counts = Counter(statuses)
    print("\n========== DATASET VALIDATION SUMMARY ==========")
    print(f"{total_label:<20} {sum(counts.values()):>6}")
    for status in ("VALID", "SUSPICIOUS", "INVALID"):
        print(f"{status.title():<20} {counts[status]:>6}")
    if without_rows:
        print(f"Runs without rows:   {without_rows:>6}")
    print("Статус валидности не используется для удаления строк.")
    print("================================================")
