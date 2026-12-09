#!/usr/bin/env python3
"""
extract_features_windowed.py -- нарезает каждый сэмпл на СКОЛЬЗЯЩИЕ окна
(ширина window_sec, шаг step_sec < window_sec => окна перекрываются) и считает
ПОЛНЫЙ набор фичей -- тот же самый, что и extract_features_5_.py (все
ratio-поля + 5 производных сочетаний), отдельно внутри каждого окна.

По умолчанию: ширина окна 1.0с, шаг 0.5с (окна перекрываются на 50%) -- так
одно и то же событие обычно попадает сразу в ДВА соседних окна, а не в одно;
это даёт вдвое больше точек по времени и сглаживает эффект "событие оказалось
на самой границе окна и не попало никуда".

Использует те же самые функции парсинга/дерева процессов и те же константы
(TARGET_EXTENSIONS, OVERWRITE_DISPOSITIONS, get_extension, is_suspicious_path,
check_archive_magic, levenshtein), что и extract_features_5_.py -- импортирует
их напрямую из модуля, поэтому формулы гарантированно совпадают, а не
"похожи".

Использование:
    python3 extract_features_windowed.py /home/p-tomilova/sns_runs/vm_a_5min \
        --window-sec 1 --step-sec 0.5 --csv features_windowed.csv
"""

from __future__ import annotations

import argparse
import csv as csv_mod
import importlib.util
import math
import sys
from collections import defaultdict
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


def load_features_module(path: Path):
    spec = importlib.util.spec_from_file_location("extract_features_5_", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Не удалось загрузить модуль из {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod   # обязательно ДО exec_module -- иначе dataclass падает
    spec.loader.exec_module(mod)
    return mod


def parse_markers(markers_path: Path) -> tuple[int, float | None, float | None, str, str]:
    markers = read_run_markers(markers_path, TraceValidation())
    return markers.main_pid, markers.start_ts, markers.stop_ts, markers.label, markers.family


def _collapse_bursts_with_ts(ops: list[tuple[float, int, int]],
                              page_artifact_ratio: float = 0.5) -> list[tuple[float, int]]:
    """
    ops: [(ts, offset, size), ...] для ОДНОГО файла, в порядке событий.
    Возвращает [(repr_ts, bytes), ...] -- та же offset-aware логика схлопывания
    постраничных артефактов, что и в extract_features_5_.py, только тут ещё
    нужно протащить representative ts для последующей раскладки по окнам.
    """
    results: list[tuple[float, int]] = []
    burst_min = burst_max_end = None
    burst_repr_ts = None
    prev_offset = prev_size = None

    def flush():
        if burst_min is not None:
            results.append((burst_repr_ts, burst_max_end - burst_min))

    for ts, offset, size in ops:
        is_continuation = (
            prev_size is not None and size == prev_size and size > 0
            and prev_offset is not None and offset >= 0
            and abs(offset - prev_offset) < size * page_artifact_ratio
        )
        if is_continuation:
            burst_min = min(burst_min, offset)
            burst_max_end = max(burst_max_end, offset + size)
        else:
            flush()
            burst_min, burst_max_end = offset, offset + size
            burst_repr_ts = ts
        prev_offset, prev_size = offset, size

    flush()
    return results


def analyze_sample(sample_dir: Path, feat, window_sec: float, step_sec: float | None = None,
                    sample_id_override: str | None = None) -> list[dict]:
    # sample_id_override: если задан, идёт в колонку "sample_id" ВМЕСТО
    # sample_dir.name -- нужно, когда sample_dir на самом деле указывает на
    # подпапку прогона (названную run_id), а не на папку сэмпла (новый
    # формат раскладки, см. find_run_dirs() в extract_features_5_.py).
    trace_dir = sample_dir / "trace"
    markers_path = trace_dir / "markers.jsonl"
    events_paths = sorted(trace_dir.glob("*_events.txt"))
    if not markers_path.exists() or not events_paths:
        return []

    main_pid, test_start_ts, test_stop_ts, label, family = parse_markers(markers_path)
    if main_pid <= 0:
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

    # --- Сэмпл-уровневые метаданные (одинаковы для всех окон этого сэмпла) ---
    tree_size = len(tree)
    tree_l1 = tree_l2 = tree_l3 = tree_l4 = 0
    for pid, reason in reasons.items():
        lvl = (reason or "").split(":", 1)[0]
        if lvl == "L1":
            tree_l1 += 1
        elif lvl == "L2":
            tree_l2 += 1
        elif lvl == "L3":
            tree_l3 += 1
        elif lvl == "L4":
            tree_l4 += 1
    crash_handler_seen = int(bool(crash_handler_pids))

    meta, runtime_sec = read_run_metadata(sample_dir / "metadata.json", TraceValidation())
    sample_dir_path = rans_dir_path = ""
    sample_exe_path = meta.get("sample_exe")
    if isinstance(sample_exe_path, str) and sample_exe_path:
        parts = sample_exe_path.replace("/", "\\").split("\\")
        if len(parts) >= 3:
            sample_dir_path = "\\".join(parts[:-1])
            rans_dir_path = "\\".join(parts[:-2])
    detonation_cwd_used = meta.get("detonation_cwd_used") or ""

    # Жёсткая верхняя граница по TestStop -- без неё переиспользование PID
    # способно раздуть число окон на порядки.
    MAX_TAIL_PAD_SEC = 120.0
    hard_cutoff = (test_stop_ts + MAX_TAIL_PAD_SEC) if test_stop_ts is not None else None

    step = step_sec if step_sec is not None else window_sec

    def windows_for(ts: float) -> list[int]:
        """Все индексы скользящих окон, которые покрывают момент ts.
        Окно k -- это [k*step, k*step+window_sec). Событие в момент e=ts-start
        попадает в окно k, если k*step <= e < k*step+window_sec, т.е.
        k принадлежит ( (e-window_sec)/step , e/step ]."""
        e = ts - test_start_ts
        if e < 0:
            return []
        lo = (e - window_sec) / step
        hi = e / step
        k_min = max(0, math.floor(lo) + 1)
        k_max = math.floor(hi)
        if k_max < k_min:
            return []
        return list(range(k_min, k_max + 1))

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

    file_write_ops: dict[str, list[tuple[float, int, int]]] = defaultdict(list)

    main_image_path = ""
    main_process_end_seen = False
    last_ts = test_start_ts

    for ev in feat.iter_events(events_paths):
        if ev.pid not in tree or ev.pid in crash_handler_pids or not math.isfinite(ev.ts):
            continue
        elapsed = ev.ts - test_start_ts
        if elapsed < 0:
            continue
        if hard_cutoff is not None and ev.ts > hard_cutoff:
            continue
        last_ts = max(last_ts, ev.ts)
        pl = ev.payload
        # Окна перекрываются -- одно событие обычно попадает сразу в
        # НЕСКОЛЬКО соседних окон (при window_sec/step_sec=2 -- в два).
        ws = windows_for(ev.ts)

        if ev.type == "process_start" and ev.pid == main_pid:
            main_image_path = pl.get("image_path", "") or main_image_path

        elif ev.type == "process_end" and ev.pid == main_pid:
            main_process_end_seen = True

        elif ev.type == "file_write":
            ent = pl.get("entropy")
            fp = pl.get("file_path", "")
            offset = pl.get("offset", -1)
            size = pl.get("size", 0)
            if fp:
                try:
                    file_write_ops[fp].append((ev.ts, int(offset), int(size)))
                except (ValueError, TypeError):
                    pass
            for w in ws:
                if ent is not None:
                    win_write_entropies[w].append(ent)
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
                win_read_count[w] += 1
                win_read_bytes[w] += sz
                if fp:
                    win_total_file_events[w] += 1
                    if feat.get_extension(fp) in feat.TARGET_EXTENSIONS:
                        win_target_ext_hits[w] += 1

        elif ev.type == "file_op":
            op = pl.get("op", "")
            fp = pl.get("file_path", "")
            # ФИКС: old_path/src_path/new_path/dst_path драйвер не отдаёт вообще
            # никогда -- реальное имя поля для нового пути при rename это
            # "new_file_path", "file_path" -- это СТАРЫЙ путь (см. комментарий
            # и фикс в extract_features_5_.py, сюда этот фикс раньше не долетел --
            # из-за этого old_p был всегда None, win_rename_pairs всегда пуст,
            # extension_similarity/rename_extension_risk были константой 0.0
            # по ВСЕМ прогонам, не только по gunra).
            old_p = fp
            new_p = pl.get("new_file_path") or pl.get("new_path") or pl.get("dst_path")
            cd = pl.get("create_disposition", "")
            is_overwrite_cd = cd in feat.OVERWRITE_DISPOSITIONS
            for w in ws:
                if op == "delete":
                    win_delete[w] += 1
                elif op == "rename":
                    win_rename[w] += 1
                    if old_p and new_p:
                        win_rename_pairs[w].append((feat.get_extension(old_p), feat.get_extension(new_p)))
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
        file_write_ops or any(win_rename.values()) or any(win_delete.values())
        or any(win_create.values()) or any(win_read_count.values())
    )
    if not has_any_activity:
        return []

    # --- Схлопываем write-бёрсты ГЛОБАЛЬНО по файлу (иначе бёрст, накрывший
    #     границу окна, посчитался бы дважды), бакетируем результат по всем
    #     окнам, покрывающим представительный ts бёрста ---
    win_write_count: dict[int, int] = defaultdict(int)
    win_write_bytes: dict[int, int] = defaultdict(int)
    for fp, ops in file_write_ops.items():
        for repr_ts, nbytes in _collapse_bursts_with_ts(ops):
            for w in windows_for(repr_ts):
                win_write_count[w] += 1
                win_write_bytes[w] += nbytes

    suspicious_path = 1 if feat.is_suspicious_path(main_image_path) else 0
    main_process_crashed = int(not main_process_end_seen)

    total_elapsed = last_ts - test_start_ts
    n_windows = max(1, int(total_elapsed // step) + 1)

    rows: list[dict] = []
    files_seen_cumulative: set[str] = set()
    renames_cumulative = 0
    write_count_cumulative = 0

    for w in range(n_windows):
        w_start = w * step
        w_end = w_start + window_sec

        entropies = win_write_entropies.get(w, [])
        mean_entropy = sum(entropies) / len(entropies) if entropies else 0.0
        max_entropy_w = max(entropies) if entropies else 0.0
        # ПАТЧ: порог снижен с 7 до 5.0 — см. аналогичный комментарий в
        # extract_features_5_.py. SnCDD измеряет энтропию по raw kernel-write
        # буферам (NtWriteFile), а не по готовому файловому контенту. Даже
        # активно шифрующий ransomware (Chaos, Onyx, 87 МБ) имеет медианную
        # энтропию буферов ~4.4 бит/байт — порог 7 давал 0 для ransomware и
        # ~0.93 для benign-архиваторов (инвертированная метрика). Порог 5.0
        # даёт разрыв 0.93 в нужную сторону.
        high_entropy_ratio = (sum(1 for e in entropies if e >= 5.0) / len(entropies)) if entropies else 0.0
        entropy_variance = (
            sum((e - mean_entropy) ** 2 for e in entropies) / len(entropies)
        ) if entropies else 0.0

        create_count = win_create.get(w, 0)
        delete_count = win_delete.get(w, 0)
        rename_count = win_rename.get(w, 0)
        overwrite_count = win_overwrite.get(w, 0)
        write_count = win_write_count.get(w, 0)
        write_bytes = win_write_bytes.get(w, 0)
        read_count = win_read_count.get(w, 0)
        read_bytes = win_read_bytes.get(w, 0)
        target_ext_hits = win_target_ext_hits.get(w, 0)
        total_file_events = win_total_file_events.get(w, 0)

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

        # --- 5 производных сочетаний (те же формулы, что в extract_features_5_.py) ---
        entropy_user_data_score = mean_entropy * target_ext_user_data_ratio
        # extension_similarity уже является нормализованным расстоянием
        # редактирования (0=не изменилось, больше=сильнее отличается) --
        # используем напрямую, без инверсии (см. комментарий в extract_features_5_.py)
        rename_extension_risk = rename_count * extension_similarity
        pure_rename_no_write = 1 if (rename_count > 0 and write_count == 0) else 0
        overwrite_delete_risk = overwrite_ratio * delete_create_ratio
        archive_signature_trust = archive_magic_any * (1.0 - overwrite_ratio) / (1 + write_count)

        files_in_window = win_written_paths.get(w, set())
        files_seen_cumulative |= files_in_window
        renames_cumulative += rename_count
        write_count_cumulative += write_count

        # Окно считается пустым, если в нём вообще не было ни одного
        # файлового события любого типа -- ни записи, ни чтения, ни
        # create/delete/rename. Такие окна сейчас пишутся в CSV как строки
        # с нулевыми фичами под тем же лейблом (ransomware/benign), что и
        # активные окна того же сэмпла -- это не ошибка формулы (все ratio
        # корректно считаются как 0), но статистически это "тишина", а не
        # сигнал о поведении сэмпла. Флаг считается ВСЕГДА (не только при
        # --drop-empty-windows), чтобы его можно было учитывать в анализе
        # (например, отдельно смотреть долю тишины на сэмпл), даже если
        # сами строки не отбрасываются.
        is_empty_window = 1 if (
            write_count == 0 and create_count == 0 and delete_count == 0
            and rename_count == 0 and read_count == 0
        ) else 0

        rows.append({
            "sample_id": sample_id_override or sample_dir.name,
            "run_id": "",  # заполняется в main() -- имя run_id-подпапки, если она есть
            "family": family or "?",
            "label": label or "?",
            "window_idx": w,
            "window_start_sec": round(w_start, 2),
            "window_end_sec": round(w_end, 2),
            "is_empty_window": is_empty_window,

            # структурные метаданные сэмпла (повторяются в каждой строке)
            "tree_size": tree_size,
            "tree_l1": tree_l1, "tree_l2": tree_l2, "tree_l3": tree_l3, "tree_l4": tree_l4,
            "main_process_crashed": main_process_crashed,
            "crash_handler_seen": crash_handler_seen,
            "suspicious_path": suspicious_path,
            "runtime_sec": runtime_sec,
            "sample_dir": sample_dir_path,
            "rans_dir": rans_dir_path,
            "detonation_cwd_used": detonation_cwd_used,

            # пооконные сырые счётчики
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

            # пооконные ratio-фичи (идентичные формулы с extract_features_5_.py)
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

            # 5 производных сочетаний
            "entropy_user_data_score": round(entropy_user_data_score, 3),
            "rename_extension_risk": round(rename_extension_risk, 3),
            "pure_rename_no_write": pure_rename_no_write,
            "overwrite_delete_risk": round(overwrite_delete_risk, 5),
            "archive_signature_trust": round(archive_signature_trust, 5),

            # нарастающий итог -- для сравнения "мгновенно" vs "накоплено"
            "files_written_cumulative": len(files_seen_cumulative),
            "renames_deletes_cumulative": renames_cumulative,
            "write_count_cumulative": write_count_cumulative,
        })

    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results_dir")
    ap.add_argument("--window-sec", type=float, default=1.0,
                     help="Ширина окна в секундах (по умолчанию 1)")
    ap.add_argument("--step-sec", type=float, default=0.5,
                     help="Шаг между окнами в секундах (по умолчанию 0.5 -- "
                          "окна шириной 1с перекрываются на 50%%). "
                          "Укажите равным --window-sec для не перекрывающихся окон.")
    ap.add_argument("--features-module", default=None)
    ap.add_argument("--csv", metavar="PATH", default="features_windowed.csv")
    ap.add_argument("--drop-empty-windows", action="store_true",
                     help="Не писать в CSV окна без единого файлового события "
                          "(is_empty_window=1). По умолчанию выключено -- такие "
                          "окна попадают в CSV как обычно, просто с колонкой "
                          "is_empty_window=1, чтобы их можно было отфильтровать "
                          "позже вручную (pandas и т.п.) без перезапуска скрипта.")
    args = ap.parse_args()
    for flag, value in (("--window-sec", args.window_sec), ("--step-sec", args.step_sec)):
        if not math.isfinite(value) or value <= 0:
            ap.error(f"{flag} должен быть положительным конечным числом")

    if args.step_sec > args.window_sec:
        print(f"Предупреждение: --step-sec ({args.step_sec}) больше --window-sec "
              f"({args.window_sec}) -- между окнами появятся необработанные "
              f"промежутки времени.", file=sys.stderr)

    features_path = (Path(args.features_module) if args.features_module
                      else Path(__file__).parent / "extract_features_5_.py")
    if not features_path.exists():
        print(f"Не найден extract_features_5_.py по пути {features_path}. "
              f"Укажите --features-module.", file=sys.stderr)
        sys.exit(1)
    if __package__ and args.features_module is None:
        from . import extract_features_5_ as feat
    else:
        feat = load_features_module(features_path)

    root = Path(args.results_dir)
    if not root.is_dir():
        print(f"Не найдена папка: {root}", file=sys.stderr)
        sys.exit(1)

    all_rows = []
    n_samples = 0
    runs_without_rows = 0
    total_windows_before_drop = 0
    total_dropped_empty = 0
    for sample_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        # find_run_dirs -- поддерживает и старую плоскую раскладку
        # (sample_dir/trace/...), и новую, с подпапкой на каждый run_id
        # (sample_dir/<run_id>/trace/...) -- см. комментарий в
        # extract_features_5_.py. Если под одним sample_dir лежит НЕСКОЛЬКО
        # run_id-подпапок (повторные прогоны того же сэмпла), каждая
        # обрабатывается отдельно.
        run_dirs = feat.find_run_dirs(sample_dir)
        if not run_dirs:
            checks = TraceValidation(critical=["trace/: каталог и метаданные прогона не найдены"])
            report_trace(checks, sample_dir.name, "", row_retained=False)
            runs_without_rows += 1
            continue

        for run_dir, run_id in run_dirs:
            parent = TraceValidation()
            try:
                # Агрегированная оценка считается для той же папки прогона,
                # без соединения по sample_id или чтения старого CSV.
                if hasattr(feat, "validated_row"):
                    feat.extract_for_sample(run_dir, root.name, parent)
                else:
                    markers = read_run_markers(run_dir / "trace" / "markers.jsonl", parent)
                    read_run_metadata(run_dir / "metadata.json", parent)
                    if markers.main_pid <= 0:
                        parent.critical.append(f"main_pid={markers.main_pid!r} — PID не установлен")
            except (OSError, ValueError, TypeError, ArithmeticError) as exc:
                parent.critical.append(f"Агрегированная оценка прогона завершилась ошибкой: {exc}")

            try:
                rows = analyze_sample(run_dir, feat, args.window_sec, args.step_sec,
                                      sample_id_override=sample_dir.name)
            except (OSError, ValueError, TypeError, ArithmeticError) as exc:
                parent.critical.append(f"Извлечение окон завершилось ошибкой: {exc}")
                rows = []

            total_windows_before_drop += len(rows)
            n_empty = sum(1 for row in rows if row["is_empty_window"])
            if args.drop_empty_windows and n_empty:
                rows = [row for row in rows if not row["is_empty_window"]]
                total_dropped_empty += n_empty
            diagnostic_run_id = run_id or parent.reported_run_id
            report_trace(parent, sample_dir.name, diagnostic_run_id, row_retained=bool(rows))

            label_suffix = f" (run={run_id[:8]})" if run_id else ""
            if not rows:
                runs_without_rows += 1
                if n_empty and args.drop_empty_windows:
                    print(f"-- {sample_dir.name}{label_suffix}: все {n_empty} окон пустые, "
                          f"отброшены целиком (--drop-empty-windows)")
                else:
                    print(f"-- {sample_dir.name}{label_suffix}: окна не сформированы "
                          "(см. входные события, PID и файловые операции)", file=sys.stderr)
                continue

            for row in rows:
                row["run_id"] = run_id
                local = TraceValidation()
                check_feature_values(row, local, window=True)
                report_trace(local, sample_dir.name, diagnostic_run_id, row_retained=True,
                             window_idx=row["window_idx"])
                combined = TraceValidation(
                    critical=parent.critical + local.critical,
                    warnings=parent.warnings + local.warnings,
                    runtime_comment=parent.runtime_comment,
                )
                row.update(combined.as_columns())
            n_samples += 1
            all_rows.extend(rows)
            empty_note = f", из них пустых={n_empty}" if n_empty and not args.drop_empty_windows else ""
            print(f"OK {sample_dir.name}{label_suffix}: {len(rows)} окон "
                  f"(ширина {args.window_sec}с, шаг {args.step_sec}с){empty_note}")

    if not all_rows:
        print("Ни по одному сэмплу не удалось построить окна.", file=sys.stderr)
        print_validation_summary((), "Total windows", runs_without_rows)
        sys.exit(1)

    # Никаких молчаливых потерь: если фильтровали -- явно печатаем, сколько
    # и какая доля от всех построенных окон ушла в отброс.
    if args.drop_empty_windows and total_windows_before_drop:
        pct = 100.0 * total_dropped_empty / total_windows_before_drop
        print(f"\nОтброшено пустых окон (--drop-empty-windows): "
              f"{total_dropped_empty}/{total_windows_before_drop} ({pct:.1f}%)")

    fieldnames = list(all_rows[0].keys())
    csv_path = Path(args.csv)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv_mod.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(all_rows)

    print(f"\nСэмплов: {n_samples}, всего строк-окон: {len(all_rows)}")
    print(f"CSV сохранён: {csv_path}")
    print_validation_summary((row["trace_validity"] for row in all_rows), "Total windows",
                             runs_without_rows)


if __name__ == "__main__":
    main()
