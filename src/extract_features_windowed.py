#!/usr/bin/env python3
"""
extract_features_windowed.py (v2) -- нарезает каждый сэмпл на СКОЛЬЗЯЩИЕ окна
(ширина window_sec, шаг step_sec < window_sec => окна перекрываются) и считает
ПОЛНЫЙ набор фичей -- тот же, что и extract_features_5_.py (все ratio-поля +
5 производных сочетаний), отдельно внутри каждого окна.

По умолчанию: ширина окна 1.0с, шаг 0.5с (окна перекрываются на 50%).

Использует те же функции парсинга/дерева процессов и те же константы
(TARGET_EXTENSIONS, OVERWRITE_DISPOSITIONS, get_extension, is_suspicious_path,
check_archive_magic, levenshtein), что и extract_features_5_.py -- импортирует
их напрямую из модуля, поэтому формулы совпадают.

Что исправлено в v2 по сравнению с первой версией
-------------------------------------------------
1. ЕДИНАЯ привязка записи к окнам. Раньше entropy / files_written / target_ext /
   offset0 считались по сырому ts записи, а write_count / write_bytes -- по ts
   "представителя" схлопнутого burst'а. Из-за этого появлялись окна с
   write_count=0, но entropy>0 и files_written>0 (и такие окна ещё и получали
   is_empty_window=1). Теперь burst занимает отрезок [t_первой, t_последней]
   записи, и write_count / write_bytes раскладываются по ВСЕМ окнам, которые
   этот отрезок пересекает (байты -- пропорционально пересечению). Окно, в
   которое попала хотя бы одна сырая запись, гарантированно имеет write_count>0.
2. Burst не склеивает длинную непрерывную запись. Постраничные дубли приходят
   за миллисекунды, поэтому burst обрывается, если пауза между записями
   больше --burst-gap-sec (0.5с). Раньше долгая запись одного файла
   (diskspd, большой архив) схлопывалась в одну точку, и остальные секунды
   выглядели как тишина.
3. Окна не уходят за конец прогона. Горизонт = TestStop (или runtime из
   metadata.json). События позже horizon + --max-tail-sec (1.0с) отбрасываются
   (раньше хвост был 120с, из-за чего появлялись окна через минуты после конца).
   Окна, которые начинаются после horizon, помечаются window_beyond_runtime=1,
   окно, которое выходит за horizon, -- window_partial=1.
4. Накопительные колонки считаются честно. Раньше это был cumsum по
   ПЕРЕКРЫВАЮЩИМСЯ окнам (каждое событие учитывалось дважды). Теперь
   *_cumulative = число уникальных событий/файлов с начала прогона до конца
   окна. renames_deletes_cumulative теперь = rename + delete (раньше -- только
   rename, вопреки названию). Старое поведение: --legacy-cumulative.
5. tree_l1..l4 считаются только по процессам, которые реально в дереве
   (раньше tree_l1 мог быть больше tree_size из-за исключённых
   WerFault и т.п.).
6. run_id никогда не пустой (для плоской раскладки -- "default").
7. Устойчивый разбор ISO-времени (7 знаков дроби, Python < 3.11).
8. Одна сломанная папка не роняет весь прогон; есть --jobs, прогресс, сводка
   по сэмплам (--summary-csv) и файл с отброшенными окнами.

Колонки: все 48 прежних колонок на месте и в том же порядке, новые добавлены в
конец (raw_write_events, raw_file_events, window_partial, window_beyond_runtime,
renames_cumulative, deletes_cumulative, qa_flags).

Использование:
    python3 extract_features_windowed.py /home/p-tomilova/sns_runs/vm_a_5min \\
        --window-sec 1 --step-sec 0.5 --csv features_windowed.csv --jobs 4
"""

from __future__ import annotations

import argparse
import bisect
import csv as csv_mod
import importlib.util
import json
import math
import re
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

if __package__:
    from .trace_validation import (
        TraceValidation, check_feature_values, print_validation_summary,
        read_run_markers, read_run_metadata, report_trace,
    )
else:
    from trace_validation import (
        TraceValidation, check_feature_values, print_validation_summary,
        read_run_markers, read_run_metadata, report_trace,
    )

EPS = 1e-9
NO_FILE_KEY = "\0no_file_path"      # записи без file_path всё равно считаем как запись

# Порядок колонок: старые 48 без изменений, новые -- в конце.
BASE_COLUMNS = [
    "sample_id", "run_id", "family", "label", "window_idx",
    "window_start_sec", "window_end_sec", "is_empty_window",
    "tree_size", "tree_l1", "tree_l2", "tree_l3", "tree_l4",
    "main_process_crashed", "crash_handler_seen", "suspicious_path",
    "runtime_sec", "sample_dir", "rans_dir", "detonation_cwd_used",
    "create_count", "delete_count", "rename_count", "overwrite_count",
    "write_count", "write_bytes_total", "read_count", "read_bytes_total",
    "silent_overwrite_count", "files_written_in_window",
    "mean_entropy", "max_entropy", "high_entropy_ratio", "entropy_variance",
    "delete_create_ratio", "overwrite_ratio", "archive_magic_any",
    "extension_similarity", "target_ext_user_data_ratio", "read_write_ratio",
    "entropy_user_data_score", "rename_extension_risk", "pure_rename_no_write",
    "overwrite_delete_risk", "archive_signature_trust",
    "files_written_cumulative", "renames_deletes_cumulative", "write_count_cumulative",
]
NEW_COLUMNS = [
    "raw_write_events", "raw_file_events", "window_partial", "window_beyond_runtime",
    "renames_cumulative", "deletes_cumulative", "qa_flags",
]
DIAGNOSTIC_COLUMNS = list(TraceValidation().as_columns())
COLUMNS = BASE_COLUMNS + NEW_COLUMNS + DIAGNOSTIC_COLUMNS

# Флаги, при которых окно считается НЕВАЛИДНЫМ (--drop-invalid их отбрасывает).
HARD_INVALID_FLAGS = {"beyond_runtime", "write_mismatch", "bytes_mismatch"}

SUMMARY_COLUMNS = [
    "sample_id", "run_id", "family", "label", "runtime_sec", "horizon_sec",
    "last_event_sec", "n_windows", "n_empty_windows", "empty_ratio",
    "n_partial_windows", "n_beyond_runtime_windows", "n_flagged_windows",
    "raw_write_events", "write_bursts", "write_bytes_total", "events_in_tree",
    "events_after_cutoff", "tree_size", "tree_excluded_legit", "status",
] + DIAGNOSTIC_COLUMNS


# --------------------------------------------------------------------------
# Загрузка модуля с базовыми функциями
# --------------------------------------------------------------------------
def load_features_module(path: Path):
    if __package__ and path.resolve() == Path(__file__).with_name("extract_features_5_.py").resolve():
        from . import extract_features_5_
        return extract_features_5_
    spec = importlib.util.spec_from_file_location("extract_features_5_", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Не удалось загрузить модуль из {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod   # обязательно ДО exec_module -- иначе dataclass падает
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------
# Разбор времени и маркеров
# --------------------------------------------------------------------------
_RE_FRAC = re.compile(r"(\.\d{6})\d+")


def parse_iso_ts(s) -> float | None:
    """ISO-8601 -> epoch seconds (UTC). Терпит 'Z', 7+ знаков дроби, наивное время (=UTC)."""
    if not s:
        return None
    s = str(s).strip().replace("Z", "+00:00")
    s = _RE_FRAC.sub(r"\1", s)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def parse_markers(markers_path: Path) -> tuple[int, float | None, float | None, str, str]:
    main_pid = 0
    test_start_ts: float | None = None
    test_stop_ts: float | None = None
    label = family = ""
    for line in markers_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev = m.get("event")
        if ev == "TestStart":
            label = m.get("label", "")
            family = m.get("family", "")
            ts = parse_iso_ts(m.get("utc_time", ""))
            if ts is not None:
                test_start_ts = ts
        elif ev == "TestPidAnnounce":
            main_pid = int(m.get("main_pid", 0) or 0)
        elif ev == "TestStop":
            if main_pid == 0:
                main_pid = int(m.get("main_pid", 0) or 0)
            ts = parse_iso_ts(m.get("utc_time", ""))
            if ts is not None:
                test_stop_ts = ts
    return main_pid, test_start_ts, test_stop_ts, label, family


# --------------------------------------------------------------------------
# Схлопывание write-бёрстов
# --------------------------------------------------------------------------
def collapse_bursts(ops: list[tuple[float, int, int]],
                    page_artifact_ratio: float = 0.5,
                    gap_sec: float = 0.5) -> list[tuple[float, float, int, int]]:
    """
    ops: [(t, offset, size), ...] для ОДНОГО файла, в порядке событий
         (t -- секунды от начала прогона).
    Возвращает [(t_first, t_last, bytes, n_raw_events), ...].

    Та же offset-aware логика схлопывания постраничных артефактов, что и в
    extract_features_5_.py: запись -- продолжение burst'а, если размер тот же и
    offset сдвинулся меньше чем на size*page_artifact_ratio. Дополнительно
    burst обрывается, если пауза с прошлой записью больше gap_sec (0 = выкл.):
    постраничные дубли приходят за миллисекунды, а долгая непрерывная запись
    не должна превращаться в одну точку.
    """
    results: list[tuple[float, float, int, int]] = []
    b_min = b_max_end = None
    b_t0 = b_t1 = None
    b_n = 0
    prev_offset = prev_size = None
    prev_t = None

    def flush():
        if b_min is not None:
            results.append((b_t0, b_t1, b_max_end - b_min, b_n))

    for t, offset, size in ops:
        is_continuation = (
            prev_size is not None and size == prev_size and size > 0
            and prev_offset is not None and offset >= 0
            and abs(offset - prev_offset) < size * page_artifact_ratio
            and not (gap_sec > 0 and prev_t is not None and (t - prev_t) > gap_sec)
        )
        if is_continuation:
            b_min = min(b_min, offset)
            b_max_end = max(b_max_end, offset + size)
            b_t0 = min(b_t0, t)
            b_t1 = max(b_t1, t)
            b_n += 1
        else:
            flush()
            b_min, b_max_end = offset, offset + size
            b_t0 = b_t1 = t
            b_n = 1
        prev_offset, prev_size, prev_t = offset, size, t

    flush()
    return results


# --------------------------------------------------------------------------
# Основной анализ одного прогона
# --------------------------------------------------------------------------
def _f(x, default=0.0) -> float:
    try:
        return float(x)
    except (ValueError, TypeError):
        return default


def analyze_sample(sample_dir: Path, feat, window_sec: float, step_sec: float | None = None,
                   sample_id_override: str | None = None, *,
                   max_tail_sec: float = 1.0, burst_gap_sec: float = 0.5,
                   high_entropy_threshold: float = 5.0,
                   legacy_cumulative: bool = False,
                   info: dict | None = None) -> list[dict]:
    """
    sample_id_override: если задан, идёт в колонку "sample_id" ВМЕСТО
    sample_dir.name (sample_dir может быть подпапкой run_id).
    info: если передан dict -- в него кладётся сводка по сэмплу (для --summary-csv).
    """
    if info is None:
        info = {}
    info["status"] = "ok"
    sid = sample_id_override or sample_dir.name
    info["sample_id"] = sid

    trace_dir = sample_dir / "trace"
    markers_path = trace_dir / "markers.jsonl"
    events_paths = sorted(trace_dir.glob("*_events.txt"))
    if not markers_path.exists() or not events_paths:
        info["status"] = "skip: нет markers.jsonl или *_events.txt"
        return []

    main_pid, test_start_ts, test_stop_ts, label, family = parse_markers(markers_path)
    info["family"], info["label"] = family or "?", label or "?"
    if main_pid == 0:
        info["status"] = "skip: main_pid не найден в маркерах"
        return []

    tree, reasons, crash_handler_pids = feat.build_process_tree(
        events_paths, main_pid, test_start_ts
    )
    if test_start_ts is None:
        first_ts = None
        for ev in feat.iter_events(events_paths):
            if ev.pid in tree and math.isfinite(ev.ts):
                first_ts = ev.ts
                break
        test_start_ts = first_ts or 0.0

    # --- сэмпл-уровневые метаданные (одинаковы для всех окон) ---
    # Считаем только процессы, реально входящие в дерево: reasons содержит и
    # исключённых (L1:excluded_legit_child_of_..., WerFault и т.п.).
    tree_size = len(tree)
    lv = {"L1": 0, "L2": 0, "L3": 0, "L4": 0}
    excluded_legit = 0
    for pid, reason in reasons.items():
        if pid not in tree:
            excluded_legit += 1
            continue
        key = (reason or "").split(":", 1)[0]
        if key in lv:
            lv[key] += 1
    crash_handler_seen = int(bool(crash_handler_pids))
    info["tree_size"], info["tree_excluded_legit"] = tree_size, excluded_legit

    runtime_sec = 0.0
    sample_dir_path = rans_dir_path = detonation_cwd_used = ""
    meta_path = sample_dir / "metadata.json"
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            meta = {}
        if not isinstance(meta, dict):
            meta = {}
        t0 = parse_iso_ts(meta.get("start_ts"))
        t1 = parse_iso_ts(meta.get("stop_ts"))
        if t0 is not None and t1 is not None:
            runtime_sec = round(t1 - t0, 3)
        sample_exe_path = meta.get("sample_exe") or ""
        if sample_exe_path:
            parts = sample_exe_path.replace("/", "\\").split("\\")
            if len(parts) >= 3:
                sample_dir_path = "\\".join(parts[:-1])
                rans_dir_path = "\\".join(parts[:-2])
        detonation_cwd_used = meta.get("detonation_cwd_used") or ""

    # --- горизонт прогона (секунды от начала) и жёсткая отсечка событий ---
    horizon: float | None = None
    if test_stop_ts is not None and test_stop_ts > test_start_ts:
        horizon = test_stop_ts - test_start_ts
    elif runtime_sec > 0:
        horizon = runtime_sec
    cutoff = (horizon + max_tail_sec) if horizon is not None else None
    info["runtime_sec"] = runtime_sec
    info["horizon_sec"] = round(horizon, 3) if horizon is not None else ""

    step = step_sec if step_sec is not None else window_sec

    def win_range(e0: float, e1: float) -> range:
        """Индексы окон [k*step, k*step+window), пересекающих отрезок [e0, e1]
        (для точки e0==e1 -- окна, содержащие её)."""
        if e1 < 0:
            return range(0)
        k_min = max(0, math.floor((e0 - window_sec) / step + EPS) + 1)
        k_max = math.floor(e1 / step + EPS)
        if k_max < k_min:
            return range(0)
        return range(k_min, k_max + 1)

    # --- пооконные сырые ингредиенты ---
    win_write_entropies: dict[int, list[float]] = defaultdict(list)
    win_delete: dict[int, int] = defaultdict(int)
    win_rename: dict[int, int] = defaultdict(int)
    win_create: dict[int, int] = defaultdict(int)
    win_overwrite: dict[int, int] = defaultdict(int)
    win_read_count: dict[int, int] = defaultdict(int)
    win_read_bytes: dict[int, int] = defaultdict(int)
    win_target_ext_hits: dict[int, int] = defaultdict(int)
    win_total_file_events: dict[int, int] = defaultdict(int)
    win_rename_pairs: dict[int, list[tuple[str, str]]] = defaultdict(list)
    win_offset0_hex: dict[int, list[str]] = defaultdict(list)
    win_written_paths: dict[int, set[str]] = defaultdict(set)
    win_overwrite_paths: dict[int, set[str]] = defaultdict(set)
    win_raw_writes: dict[int, int] = defaultdict(int)
    win_raw_events: dict[int, int] = defaultdict(int)

    file_write_ops: dict[str, list[tuple[float, int, int]]] = defaultdict(list)
    rename_times: list[float] = []
    delete_times: list[float] = []
    first_write_at: dict[str, float] = {}

    main_image_path = ""
    main_process_end_seen = False
    last_e = 0.0
    events_in_tree = events_after_cutoff = 0

    for ev in feat.iter_events(events_paths):
        if ev.pid not in tree or ev.pid in crash_handler_pids:
            continue
        if not math.isfinite(ev.ts):
            continue
        e = ev.ts - test_start_ts
        if e < 0:
            continue
        if cutoff is not None and e > cutoff:
            events_after_cutoff += 1
            continue
        events_in_tree += 1
        last_e = max(last_e, e)
        pl = ev.payload
        ws = win_range(e, e)   # окно перекрываются -- событие в нескольких окнах

        if ev.type == "process_start" and ev.pid == main_pid:
            main_image_path = pl.get("image_path", "") or main_image_path

        elif ev.type == "process_end" and ev.pid == main_pid:
            main_process_end_seen = True

        elif ev.type == "file_write":
            ent = pl.get("entropy")
            fp = pl.get("file_path", "")
            offset = pl.get("offset", -1)
            size = pl.get("size", 0)
            try:
                file_write_ops[fp or NO_FILE_KEY].append((e, int(offset), int(size)))
            except (ValueError, TypeError):
                file_write_ops[fp or NO_FILE_KEY].append((e, -1, 0))
            if fp:
                first_write_at.setdefault(fp, e)
            entf = None
            if ent is not None:
                try:
                    entf = float(ent)
                except (ValueError, TypeError):
                    entf = None
            for w in ws:
                win_raw_writes[w] += 1
                win_raw_events[w] += 1
                if entf is not None:
                    win_write_entropies[w].append(entf)
                if fp:
                    win_written_paths[w].add(fp)
                    win_total_file_events[w] += 1
                    if feat.get_extension(fp) in feat.TARGET_EXTENSIONS:
                        win_target_ext_hits[w] += 1
                    if offset == 0:
                        win_offset0_hex[w].append(pl.get("first_bytes_hex", ""))

        elif ev.type == "file_read":
            fp = pl.get("file_path", "")
            try:
                sz = int(pl.get("size", 0))
            except (ValueError, TypeError):
                sz = 0
            for w in ws:
                win_raw_events[w] += 1
                win_read_count[w] += 1
                win_read_bytes[w] += sz
                if fp:
                    win_total_file_events[w] += 1
                    if feat.get_extension(fp) in feat.TARGET_EXTENSIONS:
                        win_target_ext_hits[w] += 1

        elif ev.type == "file_op":
            op = pl.get("op", "")
            fp = pl.get("file_path", "")
            # Реальное имя поля нового пути при rename -- "new_file_path";
            # "file_path" -- СТАРЫЙ путь (см. комментарий в extract_features_5_.py).
            old_p = fp
            new_p = pl.get("new_file_path") or pl.get("new_path") or pl.get("dst_path")
            cd = pl.get("create_disposition", "")
            is_overwrite_cd = cd in feat.OVERWRITE_DISPOSITIONS
            if op == "delete":
                delete_times.append(e)
            elif op == "rename":
                rename_times.append(e)
            for w in ws:
                win_raw_events[w] += 1
                if op == "delete":
                    win_delete[w] += 1
                elif op == "rename":
                    win_rename[w] += 1
                    if old_p and new_p:
                        win_rename_pairs[w].append(
                            (feat.get_extension(old_p), feat.get_extension(new_p)))
                elif op == "create":
                    win_create[w] += 1
                    if is_overwrite_cd:
                        win_overwrite[w] += 1
                        if fp:
                            win_overwrite_paths[w].add(fp)
                if fp:
                    win_total_file_events[w] += 1
                    if feat.get_extension(fp) in feat.TARGET_EXTENSIONS:
                        win_target_ext_hits[w] += 1

    has_any_activity = (
        file_write_ops or rename_times or delete_times
        or any(win_create.values()) or any(win_read_count.values())
    )
    info["events_in_tree"], info["events_after_cutoff"] = events_in_tree, events_after_cutoff
    info["last_event_sec"] = round(last_e, 3)
    if not has_any_activity:
        info["status"] = "skip: в дереве процессов нет файловой активности"
        return []

    # --- Схлопываем write-бёрсты ГЛОБАЛЬНО по файлу (бёрст, накрывший границу
    #     окна, иначе посчитался бы дважды) и раскладываем по ВСЕМ окнам,
    #     которые пересекает отрезок бёрста. Байты -- пропорционально
    #     пересечению (точечный бёрст целиком попадает в каждое покрывающее окно,
    #     так же как и любое другое событие). ---
    win_write_count: dict[int, int] = defaultdict(int)
    win_write_bytes: dict[int, float] = defaultdict(float)
    burst_starts: list[float] = []
    n_bursts = 0
    total_bytes = 0
    for fp, ops in file_write_ops.items():
        for t0, t1, nbytes, n_raw in collapse_bursts(ops, gap_sec=burst_gap_sec):
            n_bursts += 1
            total_bytes += nbytes
            burst_starts.append(t0)
            span = t1 - t0
            for w in win_range(t0, t1):
                win_write_count[w] += 1
                if span <= EPS:
                    win_write_bytes[w] += nbytes
                else:
                    a, b = w * step, w * step + window_sec
                    overlap = min(b, t1) - max(a, t0)
                    # окно, пересекающее бёрст только по границе, получает 0 байт --
                    # но бёрст в нём всё равно "активен" (write_count учтён)
                    # минимум -- доля одного сырого события (граничное окно)
                    win_write_bytes[w] += max(nbytes * max(overlap, 0.0) / span,
                                              nbytes / max(n_raw, 1))
    burst_starts.sort()
    rename_times.sort()
    delete_times.sort()
    first_write_sorted = sorted(first_write_at.values())
    info["write_bursts"], info["write_bytes_total"] = n_bursts, total_bytes
    info["raw_write_events"] = sum(len(v) for v in file_write_ops.values())

    suspicious_path = 1 if feat.is_suspicious_path(main_image_path) else 0
    main_process_crashed = int(not main_process_end_seen)

    n_windows = max(1, int(math.floor(last_e / step + EPS)) + 1)

    rows: list[dict] = []
    files_seen_cumulative: set[str] = set()
    legacy_renames = legacy_writes = 0

    for w in range(n_windows):
        w_start = w * step
        w_end = w_start + window_sec

        entropies = win_write_entropies.get(w, [])
        mean_entropy = sum(entropies) / len(entropies) if entropies else 0.0
        max_entropy_w = max(entropies) if entropies else 0.0
        # Порог 5.0 (а не 7): SnCDD меряет энтропию по сырым kernel-write буферам,
        # у активного ransomware медиана ~4.4 бит/байт -- см. extract_features_5_.py.
        high_entropy_ratio = (
            sum(1 for x in entropies if x >= high_entropy_threshold) / len(entropies)
        ) if entropies else 0.0
        entropy_variance = (
            sum((x - mean_entropy) ** 2 for x in entropies) / len(entropies)
        ) if entropies else 0.0

        create_count = win_create.get(w, 0)
        delete_count = win_delete.get(w, 0)
        rename_count = win_rename.get(w, 0)
        overwrite_count = win_overwrite.get(w, 0)
        write_count = win_write_count.get(w, 0)
        wb = win_write_bytes.get(w, 0.0)
        write_bytes = int(round(wb))
        if write_count > 0 and wb > 0 and write_bytes == 0:
            write_bytes = 1
        read_count = win_read_count.get(w, 0)
        read_bytes = win_read_bytes.get(w, 0)
        target_ext_hits = win_target_ext_hits.get(w, 0)
        total_file_events = win_total_file_events.get(w, 0)
        raw_writes = win_raw_writes.get(w, 0)
        raw_events = win_raw_events.get(w, 0)

        delete_create_ratio = delete_count / (create_count + 1)
        overwrite_ratio = overwrite_count / (create_count + 1)
        read_write_ratio = read_bytes / (write_bytes + 1) if write_bytes != -1 else math.nan
        target_ext_user_data_ratio = (target_ext_hits / total_file_events) if total_file_events > 0 else 0.0

        archive_magic_any = 0
        for hex_str in win_offset0_hex.get(w, []):
            if feat.check_archive_magic(hex_str):
                archive_magic_any = 1
                break

        pairs = win_rename_pairs.get(w, [])
        if pairs:
            sims = []
            for old_ext, new_ext in pairs:
                max_len = max(len(old_ext), len(new_ext))
                sims.append(feat.levenshtein(old_ext, new_ext) / max_len if max_len else 0.0)
            extension_similarity = sum(sims) / len(sims)
        else:
            extension_similarity = 0.0

        silent_overwrite_count = len(
            win_overwrite_paths.get(w, set()) - win_written_paths.get(w, set())
        )

        # --- 5 производных сочетаний (формулы как в extract_features_5_.py) ---
        entropy_user_data_score = mean_entropy * target_ext_user_data_ratio
        rename_extension_risk = rename_count * extension_similarity
        pure_rename_no_write = 1 if (rename_count > 0 and write_count == 0) else 0
        overwrite_delete_risk = overwrite_ratio * delete_create_ratio
        archive_signature_trust = archive_magic_any * (1.0 - overwrite_ratio) / (1 + write_count)

        files_in_window = win_written_paths.get(w, set())

        # --- накопительные колонки ---
        if legacy_cumulative:
            # старое поведение: cumsum по перекрывающимся окнам
            files_seen_cumulative |= files_in_window
            legacy_renames += rename_count
            legacy_writes += write_count
            files_cum = len(files_seen_cumulative)
            renames_cum = legacy_renames           # только rename, как раньше
            deletes_cum = 0
            renames_deletes_cum = legacy_renames
            writes_cum = legacy_writes
        else:
            # уникальные события с начала прогона до конца окна [0, w_end)
            files_cum = bisect.bisect_left(first_write_sorted, w_end - EPS)
            renames_cum = bisect.bisect_left(rename_times, w_end - EPS)
            deletes_cum = bisect.bisect_left(delete_times, w_end - EPS)
            renames_deletes_cum = renames_cum + deletes_cum
            writes_cum = bisect.bisect_left(burst_starts, w_end - EPS)

        # Окно пустое, если нет ни записи, ни чтения, ни create/delete/rename.
        # Флаг считается всегда (строки отбрасываются только по --drop-empty-windows).
        is_empty_window = 1 if (
            write_count == 0 and create_count == 0 and delete_count == 0
            and rename_count == 0 and read_count == 0
        ) else 0

        # --- привязка к горизонту прогона ---
        beyond = int(horizon is not None and w_start >= horizon - EPS)
        partial = int(horizon is not None and w_end > horizon + EPS)

        # --- встроенная проверка согласованности окна ---
        flags = []
        if beyond:
            flags.append("beyond_runtime")
        if (raw_writes > 0) != (write_count > 0):
            flags.append("write_mismatch")
        if write_count > 0 and write_bytes == 0:
            flags.append("bytes_mismatch")
        if entropies and raw_writes == 0:
            flags.append("entropy_without_write")

        rows.append({
            "sample_id": sid,
            "run_id": "",  # заполняется в main()
            "family": family or "?",
            "label": label or "?",
            "window_idx": w,
            "window_start_sec": round(w_start, 2),
            "window_end_sec": round(w_end, 2),
            "is_empty_window": is_empty_window,

            "tree_size": tree_size,
            "tree_l1": lv["L1"], "tree_l2": lv["L2"], "tree_l3": lv["L3"], "tree_l4": lv["L4"],
            "main_process_crashed": main_process_crashed,
            "crash_handler_seen": crash_handler_seen,
            "suspicious_path": suspicious_path,
            "runtime_sec": runtime_sec,
            "sample_dir": sample_dir_path,
            "rans_dir": rans_dir_path,
            "detonation_cwd_used": detonation_cwd_used,

            "create_count": create_count,
            "delete_count": delete_count,
            "rename_count": rename_count,
            "overwrite_count": overwrite_count,
            "write_count": write_count,
            "write_bytes_total": write_bytes,
            "read_count": read_count,
            "read_bytes_total": read_bytes,
            "silent_overwrite_count": silent_overwrite_count,
            "files_written_in_window": len(files_in_window),

            "mean_entropy": round(mean_entropy, 3),
            "max_entropy": round(max_entropy_w, 3),
            "high_entropy_ratio": round(high_entropy_ratio, 3),
            "entropy_variance": round(entropy_variance, 5),
            "delete_create_ratio": round(delete_create_ratio, 5),
            "overwrite_ratio": round(overwrite_ratio, 5),
            "archive_magic_any": archive_magic_any,
            "extension_similarity": round(extension_similarity, 3),
            "target_ext_user_data_ratio": round(target_ext_user_data_ratio, 5),
            "read_write_ratio": round(read_write_ratio, 5),

            "entropy_user_data_score": round(entropy_user_data_score, 3),
            "rename_extension_risk": round(rename_extension_risk, 3),
            "pure_rename_no_write": pure_rename_no_write,
            "overwrite_delete_risk": round(overwrite_delete_risk, 5),
            "archive_signature_trust": round(archive_signature_trust, 5),

            "files_written_cumulative": files_cum,
            "renames_deletes_cumulative": renames_deletes_cum,
            "write_count_cumulative": writes_cum,

            # --- новые колонки (в конце) ---
            "raw_write_events": raw_writes,
            "raw_file_events": raw_events,
            "window_partial": partial,
            "window_beyond_runtime": beyond,
            "renames_cumulative": renames_cum,
            "deletes_cumulative": deletes_cum,
            "qa_flags": "|".join(flags),
        })

    info["n_windows"] = len(rows)
    info["n_empty_windows"] = sum(r["is_empty_window"] for r in rows)
    info["empty_ratio"] = round(info["n_empty_windows"] / len(rows), 3)
    info["n_partial_windows"] = sum(r["window_partial"] for r in rows)
    info["n_beyond_runtime_windows"] = sum(r["window_beyond_runtime"] for r in rows)
    info["n_flagged_windows"] = sum(1 for r in rows if r["qa_flags"])
    return rows


# --------------------------------------------------------------------------
# main + параллельный запуск
# --------------------------------------------------------------------------
_FEAT = None


def _init_worker(features_path: str):
    global _FEAT
    _FEAT = load_features_module(Path(features_path))


def _run_one(job: tuple) -> dict:
    """Обрабатывает один прогон; ошибки не пробрасывает наверх."""
    (run_dir, run_id, sample_name, window_sec, step_sec, kw) = job
    run_dir = Path(run_dir)
    info: dict = {"sample_id": sample_name, "run_id": run_id or "default"}
    parent = TraceValidation()
    try:
        if hasattr(_FEAT, "validated_row"):
            vm_dir = run_dir.parent.parent if run_id else run_dir.parent
            _FEAT.extract_for_sample(run_dir, vm_dir.name, parent)
        else:
            markers = read_run_markers(run_dir / "trace" / "markers.jsonl", parent)
            read_run_metadata(run_dir / "metadata.json", parent)
            if markers.main_pid <= 0:
                parent.critical.append(f"main_pid={markers.main_pid!r} — PID не установлен")
    except Exception as exc:
        parent.critical.append(f"Ошибка оценки прогона: {exc}")

    try:
        rows = analyze_sample(run_dir, _FEAT, window_sec, step_sec,
                              sample_id_override=sample_name, info=info, **kw)
        for row in rows:
            row["run_id"] = run_id or "default"
            checks = TraceValidation(
                critical=parent.critical.copy(), warnings=parent.warnings.copy(),
                runtime_comment=parent.runtime_comment,
            )
            check_feature_values(row, checks, window=True)
            flags = set(row["qa_flags"].split("|"))
            for flag in ("beyond_runtime", "write_mismatch"):
                if flag in flags:
                    checks.critical.append(f"Окно {row['window_idx']}: {flag}")
            for flag in ("bytes_mismatch", "entropy_without_write"):
                if flag in flags:
                    checks.warnings.append(f"Окно {row['window_idx']}: {flag}")
            row.update(checks.as_columns())
        error = None
    except Exception as exc:
        error = info["status"] = f"error: {type(exc).__name__}: {exc}"
        parent.critical.append(error)
        rows = []
    info.update(parent.as_columns())
    return {"rows": rows, "info": info, "error": error, "validation": parent}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results_dir")
    ap.add_argument("--window-sec", type=float, default=1.0,
                    help="Ширина окна в секундах (по умолчанию 1)")
    ap.add_argument("--step-sec", type=float, default=0.5,
                    help="Шаг между окнами (по умолчанию 0.5 -- окна 1с перекрываются на 50%%). "
                         "Равный --window-sec даёт не перекрывающиеся окна.")
    ap.add_argument("--features-module", default=None)
    ap.add_argument("--csv", metavar="PATH", default="features_windowed.csv")
    ap.add_argument("--summary-csv", metavar="PATH", default=None,
                    help="Сводка по сэмплам (по умолчанию <csv>_summary.csv)")
    ap.add_argument("--max-tail-sec", type=float, default=1.0,
                    help="Сколько секунд после конца прогона (TestStop) ещё учитывать "
                         "события (по умолчанию 1.0)")
    ap.add_argument("--burst-gap-sec", type=float, default=0.5,
                    help="Пауза между записями в один файл, после которой write-burst "
                         "обрывается (по умолчанию 0.5; 0 = не ограничивать)")
    ap.add_argument("--high-entropy-threshold", type=float, default=5.0)
    ap.add_argument("--drop-empty-windows", action="store_true",
                    help="Не писать окна без единого файлового события (is_empty_window=1).")
    ap.add_argument("--drop-invalid", action="store_true",
                    help="Не писать окна с жёсткими QA-флагами "
                         "(beyond_runtime, write_mismatch, bytes_mismatch).")
    ap.add_argument("--legacy-cumulative", action="store_true",
                    help="Старое поведение *_cumulative: cumsum по перекрывающимся окнам, "
                         "renames_deletes_cumulative = только rename.")
    ap.add_argument("--jobs", type=int, default=1,
                    help="Сколько процессов использовать (по умолчанию 1)")
    args = ap.parse_args()

    if not all(math.isfinite(value) and value > 0 for value in (args.step_sec, args.window_sec)):
        ap.error("--window-sec и --step-sec должны быть конечными числами больше нуля")
    if args.step_sec > args.window_sec:
        print(f"Предупреждение: --step-sec ({args.step_sec}) больше --window-sec "
              f"({args.window_sec}) -- между окнами появятся необработанные промежутки.",
              file=sys.stderr)

    features_path = (Path(args.features_module) if args.features_module
                     else Path(__file__).parent / "extract_features_5_.py")
    if not features_path.exists():
        print(f"Не найден extract_features_5_.py по пути {features_path}. "
              f"Укажите --features-module.", file=sys.stderr)
        sys.exit(1)

    root = Path(args.results_dir)
    if not root.is_dir():
        print(f"Не найдена папка: {root}", file=sys.stderr)
        sys.exit(1)

    kw = dict(max_tail_sec=args.max_tail_sec, burst_gap_sec=args.burst_gap_sec,
              high_entropy_threshold=args.high_entropy_threshold,
              legacy_cumulative=args.legacy_cumulative)

    # find_run_dirs понимает и плоскую раскладку (sample/trace), и sample/<run_id>/trace
    feat_main = load_features_module(features_path)
    jobs: list[tuple] = []
    for sample_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        run_dirs = feat_main.find_run_dirs(sample_dir)
        if not run_dirs:
            print(f"-- {sample_dir.name}: не найдено trace/markers.jsonl "
                  f"(ни напрямую, ни во вложенных run_id-папках)", file=sys.stderr)
            continue
        for run_dir, run_id in run_dirs:
            jobs.append((str(run_dir), run_id, sample_dir.name,
                         args.window_sec, args.step_sec, kw))

    if not jobs:
        print("Не найдено ни одного прогона.", file=sys.stderr)
        sys.exit(1)

    if args.jobs > 1:
        with ProcessPoolExecutor(max_workers=args.jobs, initializer=_init_worker,
                                 initargs=(str(features_path),)) as ex:
            results = list(ex.map(_run_one, jobs, chunksize=1))
    else:
        _init_worker(str(features_path))
        results = [_run_one(j) for j in jobs]

    all_rows: list[dict] = []
    dropped: list[dict] = []
    summaries: list[dict] = []
    n_samples = n_err = 0
    total_before = total_empty_drop = total_invalid_drop = 0

    for job, res in zip(jobs, results):
        sample_name, run_id = job[2], job[1]
        info, rows = res["info"], res["rows"]
        tag = f"{sample_name}" + (f" (run={run_id[:8]})" if run_id else "")
        info.setdefault("run_id", run_id or "default")
        summaries.append(info)
        report_trace(res["validation"], sample_name, run_id or res["validation"].reported_run_id,
                     row_retained=bool(rows))
        if res["error"]:
            n_err += 1
            print(f"!! {tag}: {res['error']}", file=sys.stderr)
            continue
        if not rows:
            print(f"-- {tag}: {info.get('status', 'нет окон')}")
            continue

        total_before += len(rows)
        kept = []
        for r in rows:
            flags = set(filter(None, r["qa_flags"].split("|")))
            if args.drop_invalid and flags & HARD_INVALID_FLAGS:
                r2 = dict(r); r2["drop_reason"] = "invalid:" + r["qa_flags"]
                dropped.append(r2); total_invalid_drop += 1
            elif args.drop_empty_windows and r["is_empty_window"]:
                r2 = dict(r); r2["drop_reason"] = "empty"
                dropped.append(r2); total_empty_drop += 1
            else:
                kept.append(r)
        if not kept:
            print(f"-- {tag}: все {len(rows)} окон отброшены фильтрами")
            continue
        n_samples += 1
        all_rows.extend(kept)
        notes = []
        if info["n_empty_windows"] and not args.drop_empty_windows:
            notes.append(f"пустых={info['n_empty_windows']}")
        if info["n_flagged_windows"]:
            notes.append(f"с QA-флагами={info['n_flagged_windows']}")
        if info["events_after_cutoff"]:
            notes.append(f"событий после отсечки={info['events_after_cutoff']}")
        print(f"OK {tag}: {len(kept)} окон (ширина {args.window_sec}с, шаг {args.step_sec}с)"
              + (", " + ", ".join(notes) if notes else ""))

    if not all_rows:
        print("Ни по одному сэмплу не удалось построить окна.", file=sys.stderr)
        sys.exit(1)

    if total_before:
        if args.drop_empty_windows:
            print(f"\nОтброшено пустых окон: {total_empty_drop}/{total_before} "
                  f"({100.0 * total_empty_drop / total_before:.1f}%)")
        if args.drop_invalid:
            print(f"Отброшено невалидных окон: {total_invalid_drop}/{total_before} "
                  f"({100.0 * total_invalid_drop / total_before:.1f}%)")

    csv_path = Path(args.csv)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv_mod.DictWriter(f, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(all_rows)

    summary_path = Path(args.summary_csv) if args.summary_csv else \
        csv_path.with_name(csv_path.stem + "_summary.csv")
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with open(summary_path, "w", newline="", encoding="utf-8") as f:
        w = csv_mod.DictWriter(f, fieldnames=SUMMARY_COLUMNS, extrasaction="ignore", restval="")
        w.writeheader()
        w.writerows(summaries)

    if dropped:
        dropped_path = csv_path.with_name(csv_path.stem + "_dropped.csv")
        with open(dropped_path, "w", newline="", encoding="utf-8") as f:
            w = csv_mod.DictWriter(f, fieldnames=COLUMNS + ["drop_reason"], extrasaction="ignore")
            w.writeheader()
            w.writerows(dropped)
        print(f"Отброшенные окна: {dropped_path}")

    print(f"\nПрогонов: {n_samples} (ошибок: {n_err}), строк-окон: {len(all_rows)}")
    print(f"CSV сохранён: {csv_path}")
    print(f"Сводка по сэмплам: {summary_path}")
    print_validation_summary(
        (row["trace_validity"] for row in all_rows),
        "Total windows",
        sum(not result["rows"] for result in results),
    )


if __name__ == "__main__":
    main()
