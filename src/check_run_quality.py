#!/usr/bin/env python3
"""
check_run_quality.py — контроль качества данных после прогонов SNS-стенда.

Сканирует HOST_OUTPUT_DIR/VM_LABEL/<sample_id>/ и для каждого сэмпла даёт
однозначный вердикт: OK / WARN / FAIL, вместо того чтобы молча включать
неполные данные в датасет (именно так родилась сегодняшняя путаница с
выводом "шифровальщики ничего не делают").

Использование:
    python3 check_run_quality.py /home/p-tomilova/sns_runs/vm_a_5min
    python3 check_run_quality.py /home/p-tomilova/sns_runs/vm_a_5min --json report.json
    python3 check_run_quality.py /home/p-tomilova/sns_runs/vm_a_5min --verbose

Ничего не трогает и не меняет — чисто read-only отчёт.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__:
    from .extract_features_5_ import find_run_dirs
    from .xml_to_txt import validate_events_txt
else:
    from extract_features_5_ import find_run_dirs
    from xml_to_txt import validate_events_txt

# Ниже — сигнатуры проблем, которые мы сегодня реально ловили в guest_runner.log.
# Если видим их в логе — это WARN даже при формально успешном прогоне: значит,
# что-то по дороге деградировало (например, ETL не скопировался, но READY_FOR_PULL
# всё равно записался — так и задумано, "лучше частичные данные, чем зависший батч").
KNOWN_ISSUE_MARKERS = {
    "detonation_cwd не существует": "detonation_cwd отсутствовал на снапшоте — образец запущен с cwd по умолчанию, не с honeypot-деревом",
    "Копирование ETL зависло": "копирование ETL упёрлось в таймаут — трасса для этого прогона отсутствует/неполная",
    "не является валидным PE-файлом": "из архива выбран не тот файл (не PE) — образец не запустился",
    "create_process_error_216": "несовпадение архитектуры при CreateProcess — образец не запустился",
    "КРИТИЧЕСКАЯ ОШИБКА": "необработанное исключение внутри guest_runner",
}

MIN_TRACE_XML_BYTES = 200   # пустой/почти пустой XML — подозрительно мало событий
MIN_MARKERS_LINES = 1       # markers.jsonl должен содержать хотя бы старт-маркер


def load_json_safe(path: Path) -> dict | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return payload if isinstance(payload, dict) else None
    except Exception:
        return None


def check_one_sample(sample_dir: Path, verbose: bool, *,
                     sample_id: str | None = None, run_id: str = "") -> dict:
    sample_id = sample_id or sample_dir.name
    report = {
        "sample_id": sample_id,
        "run_id": run_id,
        "verdict": "OK",
        "reasons": [],
        "warnings": [],
        "files": {},
    }

    def fail(msg: str):
        report["verdict"] = "FAIL"
        report["reasons"].append(msg)

    def warn(msg: str):
        if report["verdict"] == "OK":
            report["verdict"] = "WARN"
        report["warnings"].append(msg)

    trace_dir = sample_dir / "trace"

    # --- 1. READY_FOR_PULL.json: сам факт, что guest_runner дошёл до конца ---
    ready = sample_dir / "READY_FOR_PULL.json"
    if not ready.exists():
        fail("READY_FOR_PULL.json отсутствует — прогон не завершился на стороне гостя "
             "(таймаут/краш/не долетело на хост)")
    report["files"]["READY_FOR_PULL.json"] = ready.exists()

    # --- 2. metadata.json / smoke_test.json — статус самого прогона ---
    meta = load_json_safe(sample_dir / "metadata.json")
    if meta is None:
        warn("metadata.json отсутствует или не парсится")
    else:
        exit_reason = meta.get("exit_reason") or meta.get("reason")
        sample_pid = meta.get("sample_pid")
        if sample_pid in (None, 0, "0"):
            fail(f"sample_pid=0/None в metadata.json (exit_reason={exit_reason!r}) "
                 f"— CreateProcess, похоже, не сработал")
        if verbose:
            report["files"]["metadata.exit_reason"] = exit_reason

    smoke = load_json_safe(sample_dir / "smoke_test.json")
    if smoke is not None:
        status = smoke.get("status")
        if status and status != "OK":
            warn(f"smoke_test.json status={status!r} (не OK)")

    # --- 3. guest_runner.log — грепаем на известные сигнатуры проблем ---
    log_path = sample_dir / "guest_runner.log"
    if not log_path.exists():
        warn("guest_runner.log отсутствует (не доехал на хост) — часть диагностики недоступна")
    else:
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        for marker, explanation in KNOWN_ISSUE_MARKERS.items():
            if marker in log_text:
                warn(f"в логе найдено: '{marker}' — {explanation}")

    # --- 4. markers.jsonl — реально ли был запуск и трассировка ---
    markers_path = trace_dir / "markers.jsonl"
    if not markers_path.exists():
        fail("markers.jsonl отсутствует — маркеры не пришли на хост "
             "(не значит, что их не было в госте — см. guest_runner.log)")
    else:
        lines = [l for l in markers_path.read_text(encoding="utf-8", errors="replace")
                 .splitlines() if l.strip()]
        if len(lines) < MIN_MARKERS_LINES:
            fail(f"markers.jsonl пуст ({len(lines)} строк)")
        else:
            types = []
            for l in lines:
                try:
                    types.append(json.loads(l).get("type") or json.loads(l).get("event"))
                except Exception:
                    pass
            if verbose:
                report["files"]["markers_lines"] = len(lines)
            has_start = any(t and "start" in str(t).lower() for t in types)
            has_stop = any(t and "stop" in str(t).lower() for t in types)
            if not has_start:
                warn("в markers.jsonl нет старт-маркера")
            if not has_stop:
                warn("в markers.jsonl нет стоп-маркера (не обязательно критично — "
                     "фильтрация умеет считать forced-stop)")

    # После конвертации может остаться только TXT.
    txt_candidates = sorted(trace_dir.glob("*_events.txt"))
    valid_txt = False
    for txt_path in txt_candidates:
        try:
            validate_events_txt(txt_path)
        except (OSError, ValueError) as exc:
            warn(f"{txt_path.name}: {exc}")
        else:
            report["files"].setdefault("trace_txt_bytes", {})[txt_path.name] = txt_path.stat().st_size
            valid_txt = True

    if not valid_txt:
        xml_candidates = sorted(trace_dir.glob("*_trace.xml"))
        if not xml_candidates:
            fail("Нет пригодного *_events.txt или исходного *_trace.xml")
        else:
            size = max(path.stat().st_size for path in xml_candidates)
            report["files"]["trace_xml_bytes"] = size
            if size < MIN_TRACE_XML_BYTES:
                fail(f"*_trace.xml подозрительно мал ({size} байт) — событий почти нет")

    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results_dir", help="Папка вида .../sns_runs/<vm_label>/")
    ap.add_argument("--json", metavar="PATH", help="Сохранить полный отчёт в JSON")
    ap.add_argument("--verbose", action="store_true", help="Больше деталей по каждому сэмплу")
    args = ap.parse_args()

    root = Path(args.results_dir)
    if not root.is_dir():
        print(f"Не найдена папка: {root}", file=sys.stderr)
        sys.exit(1)

    sample_dirs = sorted(p for p in root.iterdir() if p.is_dir())
    if not sample_dirs:
        print(f"В {root} не найдено ни одной папки с сэмплами.", file=sys.stderr)
        sys.exit(1)

    reports = []
    for sample_dir in sample_dirs:
        runs = find_run_dirs(sample_dir) or [(sample_dir, "")]
        for run_dir, run_id in runs:
            reports.append(check_one_sample(run_dir, args.verbose,
                                            sample_id=sample_dir.name, run_id=run_id))

    ok = [r for r in reports if r["verdict"] == "OK"]
    warn = [r for r in reports if r["verdict"] == "WARN"]
    fail = [r for r in reports if r["verdict"] == "FAIL"]

    print(f"\n{'='*70}")
    print(f"Проверено сэмплов: {len(reports)}   OK: {len(ok)}   WARN: {len(warn)}   FAIL: {len(fail)}")
    print(f"{'='*70}\n")

    for r in reports:
        mark = {"OK": "✓", "WARN": "~", "FAIL": "✗"}[r["verdict"]]
        run_suffix = f" / {r['run_id']}" if r["run_id"] else ""
        print(f"[{mark}] {r['verdict']:5s} {r['sample_id']}{run_suffix}")
        for reason in r["reasons"]:
            print(f"        FAIL: {reason}")
        for w in r["warnings"]:
            print(f"        warn: {w}")
        if args.verbose and r["files"]:
            print(f"        info: {r['files']}")

    if fail:
        print(f"\n⚠ {len(fail)} сэмпл(ов) с FAIL — эти прогоны нужно перезапустить, "
              f"НЕ включать в датасет как есть.")
    if warn:
        print(f"⚠ {len(warn)} сэмпл(ов) с WARN — данные есть, но частичные/подозрительные, "
              f"смотреть глазами перед использованием.")

    if args.json:
        json_path = Path(args.json)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(reports, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"\nПолный отчёт: {json_path}")

    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
