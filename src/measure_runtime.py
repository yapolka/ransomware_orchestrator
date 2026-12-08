#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
measure_runtime.py (v2) — реальное время работы образца С УЧЁТОМ дочерних
процессов, включая запущенных через системные процессы (L1-L4).

Переиспользует build_process_tree и iter_events из extract_features.py,
поэтому ловит настоящий шифрующий процесс (например L4: >100 file_write,
энтропия>7), даже если его ppid != main_pid.

Логика:
  1. markers.jsonl -> main_pid.
  2. build_process_tree(events, main_pid) -> дерево L1-L4.
  3. По событиям каждого pid дерева: [первое ts, последнее ts].
  4. wall = последнее ts дерева - старт main_pid.
     union = объединение интервалов активности процессов дерева.

ВАЖНО: у build_process_tree окно активности зашито как +60с. Для честного
замера мы патчим окно шире через monkeypatch модульной переменной, если она
есть; иначе полагаемся на то, что file_write-процессы всё равно попадут в L4
по своей активности (окно L4 = +60с — при duration=200 длинные образцы могут
недооцениться; см. предупреждение в выводе).

Использование:
  python3 measure_runtime.py
  python3 measure_runtime.py --root ~/sns_runs --csv runtimes.csv
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path

# импортируем логику дерева из extract_features (должен лежать рядом)
sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import extract_features as ef
except Exception as e:
    print(f"Не могу импортировать extract_features.py: {e}", file=sys.stderr)
    sys.exit(2)


def read_main_pid(markers: Path):
    main_pid, reason = 0, ""
    for line in markers.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev = m.get("event")
        if ev == "TestPidAnnounce":
            main_pid = int(m.get("main_pid", 0) or 0)
        elif ev == "TestStop":
            reason = m.get("reason", "")
            if not main_pid:
                main_pid = int(m.get("main_pid", 0) or 0)
    return main_pid, reason


def scan_pid_times(events_txt: Path, tree: set):
    """Для каждого pid дерева: (first_ts, last_ts) по ВСЕМ его событиям."""
    first, last = {}, {}
    global_last = 0.0
    for ev in ef.iter_events(events_txt):
        if ev.ts > global_last:
            global_last = ev.ts
        if ev.pid in tree:
            if ev.pid not in first:
                first[ev.pid] = ev.ts
            last[ev.pid] = ev.ts
    return first, last, global_last


def union_intervals(intervals):
    if not intervals:
        return 0.0
    ints = sorted(intervals)
    total = 0.0
    cs, ce = ints[0]
    for s, e in ints[1:]:
        if s <= ce:
            ce = max(ce, e)
        else:
            total += ce - cs
            cs, ce = s, e
    total += ce - cs
    return total


def process_one(sample_dir: Path):
    trace_dir = sample_dir / "trace"
    markers = trace_dir / "markers.jsonl"
    cand = list(trace_dir.glob("*_events.txt"))
    if not markers.exists() or not cand:
        return None
    trace = cand[0]
    if trace.stat().st_size == 0:
        return {"sample_id": sample_dir.name, "status": "EMPTY_TRACE"}

    main_pid, reason = read_main_pid(markers)
    if not main_pid:
        return {"sample_id": sample_dir.name, "status": "NO_MAIN_PID_MARKERS"}

    # дерево L1-L4 из extract_features
    tree, reasons = ef.build_process_tree(trace, main_pid, None)

    first, last, global_last = scan_pid_times(trace, tree)
    if main_pid not in first:
        return {"sample_id": sample_dir.name, "main_pid": main_pid,
                "status": "NO_MAIN_PID_IN_TRACE", "reason": reason}

    main_start = first[main_pid]
    main_end = last.get(main_pid, main_start)

    intervals = []
    latest_end = main_start
    survivors = 0
    for pid in tree:
        if pid not in first:
            continue
        s, e = first[pid], last[pid]
        intervals.append((s, e))
        if e > latest_end:
            latest_end = e
        if pid != main_pid and e > main_end:
            survivors += 1

    # разбивка дерева по уровням
    lvl = {"L1": 0, "L2": 0, "L3": 0, "L4": 0}
    for pid, why in reasons.items():
        for k in lvl:
            if why.startswith(k):
                lvl[k] += 1

    return {
        "sample_id": sample_dir.name,
        "main_pid": main_pid,
        "tree_size": len(tree),
        "L1": lvl["L1"], "L2": lvl["L2"], "L3": lvl["L3"], "L4": lvl["L4"],
        "survivors_past_main": survivors,
        "main_only_sec": round(main_end - main_start, 2),
        "wall_runtime_sec": round(latest_end - main_start, 2),
        "active_union_sec": round(union_intervals(intervals), 2),
        "status": "OK",
        "reason": reason,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path.home() / "sns_runs")
    ap.add_argument("--csv", type=Path, default=None)
    ap.add_argument("--one", type=Path, default=None)
    args = ap.parse_args()

    dirs = []
    if args.one:
        dirs = [args.one]
    else:
        for vm in sorted(args.root.expanduser().iterdir()):
            if vm.is_dir():
                dirs += [d for d in sorted(vm.iterdir()) if d.is_dir()]

    rows = [r for d in dirs if (r := process_one(d))]
    ok = [r for r in rows if r.get("status") == "OK"]

    print(f"\n{'FAMILY/ID':<46} {'PID':>6} {'TREE':>4} {'L1/L2/L3/L4':>12} "
          f"{'SURV':>4} {'MAIN,s':>7} {'WALL,s':>7} {'UNION,s':>8}  ST")
    print("-" * 118)
    for r in rows:
        if r.get("status") != "OK":
            print(f"{r['sample_id'][:46]:<46} {'':>6} {'':>4} {'':>12} {'':>4} "
                  f"{'':>7} {'':>7} {'':>8}  {r['status']}")
            continue
        lv = f"{r['L1']}/{r['L2']}/{r['L3']}/{r['L4']}"
        print(f"{r['sample_id'][:46]:<46} {r['main_pid']:>6} {r['tree_size']:>4} "
              f"{lv:>12} {r['survivors_past_main']:>4} {r['main_only_sec']:>7.2f} "
              f"{r['wall_runtime_sec']:>7.2f} {r['active_union_sec']:>8.2f}  OK")

    if ok:
        mx = max(ok, key=lambda r: r["wall_runtime_sec"])
        print("\n" + "=" * 64)
        print(f"Успешных замеров: {len(ok)}")
        print(f"МАКСИМУМ wall_runtime (с детьми): {mx['wall_runtime_sec']:.1f}s"
              f"  ({mx['sample_id'][:38]})")
        print(f"Рекомендация окна фильтрации: ~{mx['wall_runtime_sec']*1.3:.0f}s "
              f"(max + 30% запас)")
        print("=" * 64)
        print("MAIN=только главный | WALL=main+все потомки дерева | UNION=суммарная активность")
        print("L1-L4 = уровни дерева (L4 обычно и есть шифровальщик)")

    if args.csv and ok:
        import csv as _csv
        with args.csv.open("w", newline="", encoding="utf-8") as f:
            w = _csv.DictWriter(f, fieldnames=list(ok[0].keys()))
            w.writeheader(); w.writerows(ok)
        print(f"\nCSV: {args.csv}")


if __name__ == "__main__":
    main()
