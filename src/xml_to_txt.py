#!/usr/bin/env python3
"""
xml_to_txt.py — конвертирует SNS *_trace.xml в человекочитаемый event_log.txt.

Формат каждой строки:
  <TIMESTAMP>  L<LEVEL>  PID=<N>  TID=<N>  [<Module>]  <message>

Обходит все папки sns_runs/{vm}/{sample}/trace/*_trace.xml и рядом
кладёт {sample_id}_events.txt.

Usage:
    python3 xml_to_txt.py                       # обрабатывает ~/sns_runs
    python3 xml_to_txt.py --root ~/sns_runs
    python3 xml_to_txt.py --only vm_a_5min      # только одна VM
    python3 xml_to_txt.py --workers 4           # параллельность
    python3 xml_to_txt.py --overwrite           # пересобрать уже готовые
    python3 xml_to_txt.py path/to/one.xml       # одиночный файл
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import re
import sys
import time
from pathlib import Path


# --- Regex-ы для потокового парсинга XML ---
RE_EVENT_START  = re.compile(r"<Event\b")
RE_EVENT_END    = re.compile(r"</Event>")
RE_SYSTIME      = re.compile(r'SystemTime="([^"]+)"')
RE_LEVEL        = re.compile(r'<Level>(\d+)</Level>')
RE_PID          = re.compile(r'ProcessID="(\d+)"')
RE_TID          = re.compile(r'ThreadID="(\d+)"')
RE_EVENTID      = re.compile(r'<EventID>(\d+)</EventID>')
RE_BIN_DATA     = re.compile(r'<BinaryEventData>([0-9A-Fa-f]+)</BinaryEventData>')

# --- Разбор payload'а ---
RE_SNS_MODULE = re.compile(r'^\[([A-Za-z][A-Za-z0-9]{1,10})\]\s*(.*)$', re.DOTALL)
RE_SNS_TS     = re.compile(
    r'^\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+(.*)$', re.DOTALL
)


def format_ts(iso_ts: str) -> str:
    """
    ISO datetime → компактный формат для лога.
    '2026-07-07T15:16:37.500000000+02:59' → '2026-07-07 15:16:37.500'
    """
    if not iso_ts:
        return "?"
    # Обрезаем TZ
    s = iso_ts.split('+')[0].split('Z')[0]
    # Меняем T на пробел
    s = s.replace('T', ' ')
    # Обрезаем до миллисекунд (3 знака после точки)
    m = re.match(r'(.*?\.\d{3})\d*$', s)
    if m:
        s = m.group(1)
    return s


def decode_payload(hex_str: str) -> str:
    try:
        return bytes.fromhex(hex_str).decode('utf-8', errors='replace')
    except Exception:
        return ""


def iter_events(xml_path: Path):
    """Потоковый итератор <Event>...</Event>."""
    buf: list[str] = []
    in_event = False
    with open(xml_path, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            if RE_EVENT_START.search(line):
                buf = [line]
                in_event = True
                continue
            if in_event:
                buf.append(line)
                if RE_EVENT_END.search(line):
                    yield "".join(buf)
                    buf = []
                    in_event = False


def event_to_line(event_str: str) -> str:
    """Один <Event> → одна строка текста."""
    ts_m    = RE_SYSTIME.search(event_str)
    lvl_m   = RE_LEVEL.search(event_str)
    pid_m   = RE_PID.search(event_str)
    tid_m   = RE_TID.search(event_str)
    eid_m   = RE_EVENTID.search(event_str)
    data_m  = RE_BIN_DATA.search(event_str)

    ts    = format_ts(ts_m.group(1)) if ts_m else "?"
    level = lvl_m.group(1)   if lvl_m else "?"
    pid   = pid_m.group(1)   if pid_m else "?"
    tid   = tid_m.group(1)   if tid_m else "?"
    eid   = eid_m.group(1)   if eid_m else "?"

    module  = "-"
    message = "(no payload)"

    if data_m:
        payload = decode_payload(data_m.group(1)).strip()
        if payload:
            # Убираем внутренний SNS timestamp — он такой же как SystemTime
            ts_match = RE_SNS_TS.match(payload)
            if ts_match:
                payload = ts_match.group(1).strip()
            # Вытащим модуль [SnXX] в отдельную колонку
            mod_match = RE_SNS_MODULE.match(payload)
            if mod_match:
                module  = mod_match.group(1)
                payload = mod_match.group(2).strip()
            # Все переводы строк → пробел, чтобы одно событие — одна строка
            message = re.sub(r'\s+', ' ', payload)

    return (f"{ts}  L{level}  EID={eid:<5}  PID={pid:<6}  TID={tid:<6}  "
            f"[{module:<8}]  {message}")


def convert_xml_to_txt(xml_path: Path, txt_path: Path) -> tuple[int, int]:
    """Возвращает (написано строк, пропущено пустых)."""
    written = 0
    skipped = 0
    with open(txt_path, 'w', encoding='utf-8') as fout:
        for event_str in iter_events(xml_path):
            try:
                line = event_to_line(event_str)
                fout.write(line + '\n')
                written += 1
            except Exception:
                skipped += 1
    return written, skipped


def find_xml_files(root: Path, only: str | None = None) -> list[Path]:
    """Находит все *_trace.xml в root/{vm}/{sample}/trace/."""
    if only:
        vm_dirs = [root / only]
    else:
        vm_dirs = [p for p in root.iterdir() if p.is_dir()]

    files: list[Path] = []
    for vm in vm_dirs:
        if not vm.exists():
            continue
        files.extend(vm.glob("*/trace/*_trace.xml"))
    return sorted(files)


def process_one(args_tuple):
    xml_path, overwrite = args_tuple
    txt_path = xml_path.with_name(xml_path.stem.replace("_trace", "") + "_events.txt")

    if txt_path.exists() and not overwrite:
        return xml_path, txt_path, -1, -1, 0.0, "skipped"

    t0 = time.monotonic()
    try:
        written, skipped = convert_xml_to_txt(xml_path, txt_path)
        return xml_path, txt_path, written, skipped, time.monotonic() - t0, None
    except Exception as e:
        return xml_path, txt_path, 0, 0, time.monotonic() - t0, str(e)


def main():
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", type=Path, default=None,
                   help="Одиночный XML-файл (иначе — обход --root)")
    p.add_argument("--root", type=Path, default=Path.home() / "sns_runs",
                   help="Корень для обхода (~/sns_runs)")
    p.add_argument("--only", default=None,
                   help="Обрабатывать только эту VM-подпапку (например vm_a_5min)")
    p.add_argument("--workers", type=int, default=3,
                   help="Параллельность (по умолчанию 3)")
    p.add_argument("--overwrite", action="store_true",
                   help="Пересобирать уже готовые _events.txt")
    args = p.parse_args()

    # Одиночный режим
    if args.target is not None:
        if not args.target.exists():
            print(f"Файл не найден: {args.target}")
            sys.exit(1)
        if args.target.is_dir():
            print("Ожидаю XML-файл, а не папку. Используй --root для обхода.")
            sys.exit(1)
        xml_path = args.target
        txt_path = xml_path.with_name(xml_path.stem.replace("_trace", "") + "_events.txt")
        print(f"Конвертирую: {xml_path}")
        t0 = time.monotonic()
        written, skipped = convert_xml_to_txt(xml_path, txt_path)
        print(f"OK: {written} строк, {skipped} пропущено ({time.monotonic()-t0:.1f}s)")
        print(f"→ {txt_path}")
        return

    # Батч-режим
    root = args.root.expanduser().resolve()
    if not root.exists():
        print(f"Корень не найден: {root}")
        sys.exit(1)

    xml_files = find_xml_files(root, only=args.only)
    if not xml_files:
        print(f"Не найдено ни одного *_trace.xml в {root}")
        sys.exit(1)

    print(f"Найдено файлов: {len(xml_files)}")
    print(f"Workers: {args.workers}, overwrite: {args.overwrite}")
    print()

    t0 = time.monotonic()
    ok = skip = fail = 0
    tasks = [(f, args.overwrite) for f in xml_files]

    with cf.ProcessPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(process_one, t): t[0] for t in tasks}
        done = 0
        for fut in cf.as_completed(futures):
            done += 1
            xml_path, txt_path, written, skipped, elapsed, err = fut.result()
            rel = xml_path.relative_to(root) if xml_path.is_relative_to(root) else xml_path
            if err == "skipped":
                skip += 1
                print(f"[{done}/{len(xml_files)}] SKIP {rel} (уже есть)")
            elif err:
                fail += 1
                print(f"[{done}/{len(xml_files)}] FAIL {rel}: {err}")
            else:
                ok += 1
                print(f"[{done}/{len(xml_files)}] OK   {rel}: "
                      f"{written} строк ({elapsed:.1f}s)")

    print(f"\nИтого: OK={ok}  SKIP={skip}  FAIL={fail}  ({time.monotonic()-t0:.1f}s)")


if __name__ == "__main__":
    main()
