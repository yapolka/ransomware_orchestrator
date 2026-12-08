#!/usr/bin/env python3
"""
debug_events_parse.py — почему encryption_speed.py не увидел события для
конкретного сэмпла. Проверяет по шагам: markers.jsonl -> main_pid,
iter_events -> сколько строк вообще распозналось, какие pid и типы событий
встречаются, совпадает ли main_pid хоть с чем-то.

Использование:
    python3 debug_events_parse.py \
        /home/p-tomilova/sns_runs/vm_a_5min/ChaosRansomware_954d8fcd6b74d76999f9ec033ca855ffdab6595be23039f03bc4c6017fa3932c \
        --features-module extract_features_5_.py
"""
import argparse
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path


def load_features_module(path: Path):
    spec = importlib.util.spec_from_file_location("extract_features_5_", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample_dir")
    ap.add_argument("--features-module", default=None)
    args = ap.parse_args()

    features_path = (Path(args.features_module) if args.features_module
                      else Path(__file__).parent / "extract_features_5_.py")
    if not features_path.exists():
        print(f"Не найден {features_path}, укажите --features-module", file=sys.stderr)
        sys.exit(1)
    feat = load_features_module(features_path)

    sample_dir = Path(args.sample_dir)
    trace_dir = sample_dir / "trace"
    markers_path = trace_dir / "markers.jsonl"
    events_paths = sorted(trace_dir.glob("*_events.txt"))

    print(f"=== {sample_dir.name} ===")
    print(f"markers.jsonl существует: {markers_path.exists()}")
    print(f"*_events.txt файлов найдено: {len(events_paths)} -> {[p.name for p in events_paths]}")
    for p in events_paths:
        print(f"    {p.name}: {p.stat().st_size} bytes")

    if not markers_path.exists() or not events_paths:
        print("Дальше идти нет смысла — файлов не хватает буквально.")
        return

    # --- Шаг 1: парсим markers.jsonl вручную, показываем всё как есть ---
    print("\n--- markers.jsonl, построчно ---")
    main_pid = 0
    test_start_ts = None
    for line in markers_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
        except json.JSONDecodeError as e:
            print(f"  !! строка не парсится как JSON: {e} | raw={line[:200]!r}")
            continue
        print(f"  {m}")
        if m.get("event") == "TestPidAnnounce":
            main_pid = int(m.get("main_pid", 0) or 0)
        elif m.get("event") == "TestStart":
            utc = m.get("utc_time", "")
            try:
                from datetime import datetime
                test_start_ts = datetime.fromisoformat(utc.replace("Z", "+00:00")).timestamp()
            except Exception as e:
                print(f"  !! не удалось распарсить utc_time={utc!r}: {e}")

    print(f"\nmain_pid = {main_pid}")
    print(f"test_start_ts = {test_start_ts}")

    if main_pid == 0:
        print("\n!! main_pid == 0 -- вот и причина: analyze_sample() возвращает None "
              "сразу после парсинга маркеров, ничего дальше не смотрит.")

    # --- Шаг 2: сырой прогон iter_events, без фильтрации по дереву ---
    print("\n--- iter_events() по *_events.txt, первые 500k строк ---")
    total = 0
    type_counts = Counter()
    pid_counts = Counter()
    sample_lines = []
    for ev in feat.iter_events(events_paths):
        total += 1
        type_counts[ev.type] += 1
        pid_counts[ev.pid] += 1
        if len(sample_lines) < 5:
            sample_lines.append(ev)
        if total >= 500_000:
            print("  (остановился на 500k событий, для скорости диагностики)")
            break

    print(f"Всего событий распознано iter_events: {total}")
    print(f"Типы событий: {dict(type_counts)}")
    print(f"Топ-10 pid по числу событий: {pid_counts.most_common(10)}")
    print(f"main_pid ({main_pid}) встречается в событиях: {pid_counts.get(main_pid, 0)} раз")
    print("\nПервые 5 распознанных событий:")
    for ev in sample_lines:
        print(f"  ts={ev.ts} type={ev.type} pid={ev.pid} payload={ev.payload}")

    if total == 0:
        print("\n!! iter_events НЕ нашёл вообще ни одного события в файле(ах). "
              "Значит, формат строк в этом *_events.txt не совпадает с тем, что "
              "ожидает _RE_PAYLOAD_LINE / _parse_payload в extract_features_5_.py. "
              "Посмотрите сырые строки файла напрямую:")
        for p in events_paths:
            print(f"\n  head -5 {p}:")
            with p.open(encoding="utf-8", errors="replace") as f:
                for i, line in enumerate(f):
                    if i >= 5:
                        break
                    print(f"    {line.rstrip()[:300]}")
        return

    # --- Шаг 3: build_process_tree и что от него осталось ---
    if main_pid != 0:
        print("\n--- build_process_tree ---")
        tree, reasons, crash_handler_pids = feat.build_process_tree(
            events_paths, main_pid, test_start_ts
        )
        print(f"Размер дерева (tree): {len(tree)} -> {sorted(tree)[:20]}")
        print(f"crash_handler_pids (исключены): {sorted(crash_handler_pids)[:20]}")
        overlap = set(tree) & set(pid_counts.keys())
        print(f"Пересечение дерева с реально встреченными pid в событиях: {sorted(overlap)[:20]}")
        if not overlap:
            print("\n!! Дерево процессов не пересекается ни с одним pid из реальных "
                  "событий -- вот источник пустого результата в encryption_speed.py.")


if __name__ == "__main__":
    main()
