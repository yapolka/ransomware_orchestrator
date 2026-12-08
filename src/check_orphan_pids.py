#!/usr/bin/env python3
"""
check_orphan_pids.py -- для конкретных pid, не попавших в дерево (нет
process_start/ppid-связи с main_pid), смотрит: какие типы событий у них,
какие файлы/пути они трогают, и есть ли среди них хоть один file_write
с высокой entropy по ПОЛЬЗОВАТЕЛЬСКИМ файлам (не системным/драйверным).

Использование:
    python3 check_orphan_pids.py <sample_dir> --pids 1444,4320 \
        --features-module extract_features_5_.py
"""
import argparse
import importlib.util
import sys
from collections import Counter
from pathlib import Path


def load_features_module(path):
    spec = importlib.util.spec_from_file_location("extract_features_5_", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample_dir")
    ap.add_argument("--pids", required=True, help="через запятую")
    ap.add_argument("--features-module", default=None)
    args = ap.parse_args()

    features_path = (Path(args.features_module) if args.features_module
                      else Path(__file__).parent / "extract_features_5_.py")
    feat = load_features_module(features_path)

    pids = {int(x) for x in args.pids.split(",")}
    sample_dir = Path(args.sample_dir)
    events_paths = sorted((sample_dir / "trace").glob("*_events.txt"))

    for pid in sorted(pids):
        print(f"\n=== pid {pid} ===")
        type_counts = Counter()
        distinct_paths = set()
        writes_with_entropy = []
        user_file_writes = []

        for ev in feat.iter_events(events_paths):
            if ev.pid != pid:
                continue
            type_counts[ev.type] += 1
            fp = ev.payload.get("file_path", "")
            if fp:
                distinct_paths.add(fp)
            if ev.type == "file_write":
                ent = ev.payload.get("entropy")
                if ent is not None:
                    writes_with_entropy.append(ent)
                low = fp.lower()
                if ("\\windows\\" not in low and "\\programdata\\" not in low
                        and "\\program files" not in low):
                    user_file_writes.append((fp, ent))

        print(f"  типы событий: {dict(type_counts)}")
        print(f"  уникальных путей: {len(distinct_paths)}")
        print(f"  примеры путей: {list(distinct_paths)[:8]}")
        if writes_with_entropy:
            print(f"  file_write с entropy: {len(writes_with_entropy)}, "
                  f"mean={sum(writes_with_entropy)/len(writes_with_entropy):.2f}, "
                  f"max={max(writes_with_entropy):.2f}")
        else:
            print("  file_write с entropy: 0 (значит, только file_op -- create/section_acquire и т.п., без записи данных)")
        print(f"  записи НЕ в Windows/ProgramData/Program Files (потенциально пользовательские файлы): "
              f"{len(user_file_writes)}")
        for fp, ent in user_file_writes[:10]:
            print(f"    {fp}  entropy={ent}")


if __name__ == "__main__":
    main()
