#!/usr/bin/env python3
"""
encryption_speed.py — сколько файлов реально затрагивается за N секунд с
момента старта, по каждому сэмплу. Отвечает на вопрос "как быстро шифруют
разные семейства", чтобы выбирать окно детекции по фактам, а не на глаз.

Использует тот же regex-парсер событий и ту же логику построения дерева
процессов (build_process_tree), что и extract_features_5_.py — чтобы не
разъезжаться в трактовке одних и тех же данных. Файл extract_features_5_.py
должен лежать рядом (или укажите путь через --features-module).

Использование:
    python3 encryption_speed.py /home/p-tomilova/sns_runs/vm_a_5min
    python3 encryption_speed.py /home/p-tomilova/sns_runs/vm_a_5min \
        --checkpoints 0.5,1,2,3,5,10,20,30,60 \
        --csv encryption_speed.csv

Ничего не трогает и не меняет — чисто read-only анализ уже собранных трасс.
"""

from __future__ import annotations

import argparse
import csv as csv_mod
import importlib.util
import json
import sys
from pathlib import Path


def load_features_module(path: Path):
    """Импортирует extract_features_5_.py как модуль, не выполняя его __main__."""
    spec = importlib.util.spec_from_file_location("extract_features_5_", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Не удалось загрузить модуль из {path}")
    mod = importlib.util.module_from_spec(spec)
    # ВАЖНО: регистрируем модуль в sys.modules ДО exec_module — иначе
    # декоратор @dataclass внутри extract_features_5_.py падает при попытке
    # резолвить свои же type hints через sys.modules.get(cls.__module__).
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def parse_markers(markers_path: Path) -> tuple[int, float | None, str, str]:
    """Возвращает (main_pid, test_start_ts, label, family) из markers.jsonl."""
    main_pid = 0
    test_start_ts: float | None = None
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
            utc = m.get("utc_time", "")
            try:
                from datetime import datetime
                test_start_ts = datetime.fromisoformat(utc.replace("Z", "+00:00")).timestamp()
            except Exception:
                pass
        elif ev == "TestPidAnnounce":
            main_pid = int(m.get("main_pid", 0) or 0)
        elif ev == "TestStop":
            if main_pid == 0:
                main_pid = int(m.get("main_pid", 0) or 0)
    return main_pid, test_start_ts, label, family


def analyze_sample(sample_dir: Path, feat, checkpoints: list[float]) -> dict | None:
    trace_dir = sample_dir / "trace"
    markers_path = trace_dir / "markers.jsonl"
    events_paths = sorted(trace_dir.glob("*_events.txt"))

    if not markers_path.exists() or not events_paths:
        return None

    main_pid, test_start_ts, label, family = parse_markers(markers_path)
    if main_pid == 0:
        return None

    tree, _reasons, crash_handler_pids = feat.build_process_tree(
        events_paths, main_pid, test_start_ts
    )

    if test_start_ts is None:
        # Фолбэк: время первого события затронутого процесса
        first_ts = None
        for ev in feat.iter_events(events_paths):
            if ev.pid in tree:
                first_ts = ev.ts
                break
        test_start_ts = first_ts or 0.0

    # first-touch время (в секундах от старта) на каждый уникальный файл
    write_first_touch: dict[str, float] = {}
    rename_del_first_touch: dict[str, float] = {}
    # Bug F fix (offset-aware, same as extract_features_5_.py/windowed.py):
    # раньше здесь суммировался сырой "size" на каждое событие без дедупликации
    # постраничных артефактов -- давало многомиллиардные (!) total_bytes_written
    # для сэмплов, реально записавших единицы-десятки МБ. Собираем (offset,size)
    # по файлу и схлопываем так же, как в основном экстракторе.
    file_write_ops: dict[str, list[tuple[int, int]]] = {}

    for ev in feat.iter_events(events_paths):
        if ev.pid not in tree or ev.pid in crash_handler_pids:
            continue
        elapsed = ev.ts - test_start_ts
        if elapsed < 0:
            continue

        if ev.type == "file_write":
            fp = ev.payload.get("file_path")
            if not fp:
                continue
            if fp not in write_first_touch or elapsed < write_first_touch[fp]:
                write_first_touch[fp] = elapsed
            offset = ev.payload.get("offset", -1)
            size = ev.payload.get("size", 0)
            try:
                file_write_ops.setdefault(fp, []).append((int(offset), int(size)))
            except (ValueError, TypeError):
                pass

        elif ev.type == "file_op":
            op = ev.payload.get("op", "")
            if op not in ("rename", "delete"):
                continue
            fp = (ev.payload.get("new_path") or ev.payload.get("dst_path")
                  or ev.payload.get("old_path") or ev.payload.get("src_path")
                  or ev.payload.get("file_path"))
            if not fp:
                continue
            if fp not in rename_del_first_touch or elapsed < rename_del_first_touch[fp]:
                rename_del_first_touch[fp] = elapsed

    if not write_first_touch and not rename_del_first_touch:
        return None

    def _collapsed_bytes(ops: list[tuple[int, int]], page_artifact_ratio: float = 0.5) -> int:
        total = 0
        burst_min = burst_max_end = None
        prev_offset = prev_size = None
        for offset, size in ops:
            is_continuation = (
                prev_size is not None and size == prev_size and size > 0
                and prev_offset is not None and offset >= 0
                and abs(offset - prev_offset) < size * page_artifact_ratio
            )
            if is_continuation:
                burst_min = min(burst_min, offset)
                burst_max_end = max(burst_max_end, offset + size)
            else:
                if burst_min is not None:
                    total += burst_max_end - burst_min
                burst_min, burst_max_end = offset, offset + size
            prev_offset, prev_size = offset, size
        if burst_min is not None:
            total += burst_max_end - burst_min
        return total

    total_bytes_written = sum(_collapsed_bytes(ops) for ops in file_write_ops.values())

    write_times = sorted(write_first_touch.values())
    rd_times = sorted(rename_del_first_touch.values())
    last_event_elapsed = max(write_times[-1] if write_times else 0,
                              rd_times[-1] if rd_times else 0)

    def cumulative_at(sorted_times: list[float], t: float) -> int:
        # число элементов с first-touch <= t (sorted_times уже отсортирован)
        lo, hi = 0, len(sorted_times)
        while lo < hi:
            mid = (lo + hi) // 2
            if sorted_times[mid] <= t:
                lo = mid + 1
            else:
                hi = mid
        return lo

    row = {
        "sample_id": sample_dir.name,
        "family": family or "?",
        "label": label or "?",
        "total_files_written": len(write_first_touch),
        "total_files_renamed_deleted": len(rename_del_first_touch),
        "total_bytes_written": total_bytes_written,
        "last_event_elapsed_sec": round(last_event_elapsed, 2),
    }
    for cp in checkpoints:
        row[f"files_written_by_{cp}s"] = cumulative_at(write_times, cp)
        row[f"files_renamed_deleted_by_{cp}s"] = cumulative_at(rd_times, cp)
    return row


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results_dir", help="Папка вида .../sns_runs/<vm_label>/")
    ap.add_argument("--features-module", default=None,
                     help="Путь к extract_features_5_.py (по умолчанию — ищем рядом со скриптом)")
    ap.add_argument("--checkpoints", default="0.5,1,2,3,5,10,20,30,60",
                     help="Секунды от старта, через запятую")
    ap.add_argument("--csv", metavar="PATH", help="Сохранить полную таблицу в CSV")
    args = ap.parse_args()

    checkpoints = [float(x) for x in args.checkpoints.split(",")]

    features_path = (Path(args.features_module) if args.features_module
                      else Path(__file__).parent / "extract_features_5_.py")
    if not features_path.exists():
        print(f"Не найден extract_features_5_.py по пути {features_path}. "
              f"Укажите путь через --features-module.", file=sys.stderr)
        sys.exit(1)
    feat = load_features_module(features_path)

    root = Path(args.results_dir)
    if not root.is_dir():
        print(f"Не найдена папка: {root}", file=sys.stderr)
        sys.exit(1)

    rows = []
    for sample_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        row = analyze_sample(sample_dir, feat, checkpoints)
        if row:
            rows.append(row)

    if not rows:
        print("Ни по одному сэмплу не удалось построить кривую "
              "(нет валидных markers.jsonl + *_events.txt).", file=sys.stderr)
        sys.exit(1)

    # Печатаем компактную таблицу: sample | family | last_event | по чекпоинтам
    header = ["sample_id", "family", "last_ev_s"] + [f"@{c}s" for c in checkpoints]
    widths = [34, 14, 9] + [6] * len(checkpoints)

    def fmt_row(vals):
        return " ".join(str(v)[:w].ljust(w) for v, w in zip(vals, widths))

    print("\nФайлы записаны (file_write), накопительно, по времени с момента старта:\n")
    print(fmt_row(header))
    print("-" * sum(widths))
    for r in rows:
        vals = [r["sample_id"][:34], r["family"], r["last_event_elapsed_sec"]]
        vals += [r[f"files_written_by_{c}s"] for c in checkpoints]
        print(fmt_row(vals))

    print("\nПереименовано/удалено (file_op rename|delete), накопительно:\n")
    print(fmt_row(header))
    print("-" * sum(widths))
    for r in rows:
        vals = [r["sample_id"][:34], r["family"], r["last_event_elapsed_sec"]]
        vals += [r[f"files_renamed_deleted_by_{c}s"] for c in checkpoints]
        print(fmt_row(vals))

    print(f"\nВсего проанализировано сэмплов: {len(rows)}")

    if args.csv:
        csv_path = Path(args.csv)
        csv_path.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = list(rows[0].keys())
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            w = csv_mod.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            w.writerows(rows)
        print(f"Полная таблица (с байтами и т.д.): {csv_path}")


if __name__ == "__main__":
    main()
