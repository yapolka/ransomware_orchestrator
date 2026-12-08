#!/usr/bin/env python3
"""
xml_to_txt.py — конвертирует SNS *_trace.xml в человекочитаемый event_log.txt.

Формат каждой строки:
  <TIMESTAMP>  L<LEVEL>  EID=<N>  PID=<N>  TID=<N>  [<Module>]  <message>

Обходит плоские и вложенные папки прогонов. Кладёт {sample_id}_events.txt
рядом с трассой и удаляет проверенный *_trace.xml.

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
import filecmp
import math
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from xml.parsers import expat

if __package__:
    from .extract_features_5_ import iter_events as iter_feature_events
    from .trace_validation import TraceValidation
else:
    from extract_features_5_ import iter_events as iter_feature_events
    from trace_validation import TraceValidation


# --- Regex-ы для потокового парсинга XML ---
RE_EVENT_TAG = re.compile(r"<Event(?=[\s>])|</Event\s*>")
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
    starts = written = 0

    def count_event(name, attrs):
        nonlocal starts
        if name.rsplit("}", 1)[-1] == "Event":
            starts += 1

    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartElementHandler = count_event
    with xml_path.open(encoding="utf-8-sig") as source:
        for line in source:
            parser.Parse(line, False)
            pos = 0
            for tag in RE_EVENT_TAG.finditer(line):
                if tag[0].startswith("</"):
                    if not buf:
                        raise ValueError("Закрытие Event без начала")
                    buf.append(line[pos:tag.end()])
                    written += 1
                    yield "".join(buf)
                    buf = []
                else:
                    if buf:
                        raise ValueError("Вложенный или незавершённый Event")
                    buf = [tag[0]]
                pos = tag.end()
            if buf:
                buf.append(line[pos:])
    parser.Parse("", True)
    if starts != written or buf:
        raise ValueError(f"Распознано {written} из {starts} XML-событий")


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
    with txt_path.open("w", encoding="utf-8") as fout:
        for event_str in iter_events(xml_path):
            if "<BinaryEventData>" in event_str and "</BinaryEventData>" in event_str:
                data = event_str.split("<BinaryEventData>", 1)[1].split("</BinaryEventData>", 1)[0]
                if data and (not RE_BIN_DATA.fullmatch(f"<BinaryEventData>{data}</BinaryEventData>")
                             or len(data) % 2):
                    raise ValueError(f"Некорректный BinaryEventData в XML-событии {written + 1}")
            fout.write(event_to_line(event_str) + "\n")
            written += 1
        fout.flush()
        os.fsync(fout.fileno())
    return written, 0


RE_TXT_EVENT = re.compile(
    r"(?:\?|\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?:-\d{2}:\d{2})?)"
    r"  L(?:\d+|\?)(?:\s+EID=(?:\d+|\?))?\s+PID=(?:\d+|\?)\s+TID=(?:\d+|\?)\s+"
    r"\[[^\]\r\n]+\]  .*"
)


def validate_events_txt(path: Path, expected_count: int | None = None) -> None:
    """Проверяет формат конвертера и наличие событий для экстрактора."""
    count = 0
    with path.open(encoding="utf-8") as source:
        for count, line in enumerate(source, 1):
            if not RE_TXT_EVENT.fullmatch(line.rstrip("\r\n")):
                raise ValueError(f"TXT: неожиданный формат события в строке {count}")
    if not count:
        raise ValueError("TXT: нет строк событий")
    if expected_count is not None and count != expected_count:
        raise ValueError(f"TXT: прочитано {count} событий, ожидалось {expected_count}")
    checks = TraceValidation()
    usable = False
    for ev in iter_feature_events(path, checks=checks):
        if (ev.pid > 0 and math.isfinite(ev.ts) and ev.ts > 0
                and ev.type in {"process_start", "process_end", "file_read", "file_write", "file_op"}):
            usable = True
    if checks.critical:
        raise ValueError(" | ".join(checks.critical))
    if not usable:
        raise ValueError("TXT: нет событий с PID и временем, пригодных для извлечения признаков")


def find_xml_files(root: Path, only: str | None = None) -> list[Path]:
    """Находит итоговые XML в плоской и вложенной раскладках."""
    vm_dirs = [root / only] if only else [path for path in root.iterdir() if path.is_dir()]
    files: list[Path] = []
    for vm in vm_dirs:
        files.extend(vm.glob("*/trace/*_trace.xml"))
        files.extend(vm.glob("*/*/trace/*_trace.xml"))
    resolved_root = root.resolve()
    return sorted(path for path in files if path.parent.resolve().is_relative_to(resolved_root))


def events_txt_path(xml_path: Path) -> Path:
    return xml_path.with_name(xml_path.stem.replace("_trace", "") + "_events.txt")


def fingerprint(path: Path) -> tuple[int, int, int, int, int]:
    stat = path.lstat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def process_one(args_tuple):
    xml_path, overwrite, *options = args_tuple
    keep_xml = bool(options and options[0])
    txt_path = events_txt_path(xml_path)
    t0 = time.monotonic()
    temp_path = None
    try:
        if xml_path.is_symlink() or not xml_path.is_file():
            raise ValueError("Ожидается обычный XML-файл")
        if any(other != xml_path and events_txt_path(other) == txt_path
               for other in xml_path.parent.glob("*.xml")):
            raise ValueError(f"Несколько исходных XML соответствуют одному TXT: {txt_path.name}")
        source_version = fingerprint(xml_path)
        with tempfile.NamedTemporaryFile(dir=txt_path.parent, delete=False) as temp:
            temp_path = Path(temp.name)
        written, skipped = convert_xml_to_txt(xml_path, temp_path)
        validate_events_txt(temp_path, written)
        if fingerprint(xml_path) != source_version:
            raise ValueError("XML изменился во время конвертации")

        temp_version = fingerprint(temp_path)
        if overwrite:
            temp_path.replace(txt_path)
            txt_version = fingerprint(txt_path)
            if txt_version[:4] != temp_version[:4]:
                raise ValueError("TXT изменился при публикации")
        else:
            try:
                # Атомарная публикация без перезаписи чужого результата.
                txt_path.hardlink_to(temp_path)
            except FileExistsError:
                if txt_path.is_symlink() or not txt_path.is_file():
                    raise ValueError("Существующий TXT не является обычным файлом")
                existing_version = fingerprint(txt_path)
                if not filecmp.cmp(temp_path, txt_path, shallow=False):
                    raise ValueError("Существующий TXT отличается от результата конвертации")
                txt_version = existing_version
            else:
                txt_version = fingerprint(txt_path)
                if txt_version[:4] != temp_version[:4]:
                    raise ValueError("TXT изменился при публикации")

        if not keep_xml and xml_path.name.endswith("_trace.xml"):
            if fingerprint(xml_path) != source_version or fingerprint(txt_path) != txt_version:
                raise ValueError("XML или TXT изменился перед удалением XML")
            xml_path.unlink()
        return xml_path, txt_path, written, skipped, time.monotonic() - t0, None
    except (OSError, ValueError, expat.ExpatError) as e:
        return xml_path, txt_path, 0, 0, time.monotonic() - t0, str(e)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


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
    p.add_argument("--keep-xml", action="store_true",
                   help="Сохранить итоговый XML после проверки TXT")
    args = p.parse_args()

    # Одиночный режим
    if args.target is not None:
        if not args.target.exists():
            print(f"Файл не найден: {args.target}")
            sys.exit(1)
        if args.target.is_dir():
            print("Ожидаю XML-файл, а не папку. Используй --root для обхода.")
            sys.exit(1)
        print(f"Конвертирую: {args.target}")
        _, txt_path, written, skipped, elapsed, err = process_one(
            (args.target, args.overwrite, args.keep_xml)
        )
        if err:
            print(f"FAIL: {args.target}: {err}", file=sys.stderr)
            sys.exit(1)
        print(f"OK: {written} строк, {skipped} пропущено ({elapsed:.1f}s)")
        print(f"→ {txt_path}")
        return

    # Батч-режим
    root = args.root.expanduser().resolve()
    if not root.is_dir():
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
    ok = fail = 0
    tasks = [(f, args.overwrite, args.keep_xml) for f in xml_files]

    with cf.ProcessPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(process_one, t): t[0] for t in tasks}
        done = 0
        for fut in cf.as_completed(futures):
            done += 1
            xml_path, txt_path, written, skipped, elapsed, err = fut.result()
            rel = xml_path.relative_to(root) if xml_path.is_relative_to(root) else xml_path
            if err:
                fail += 1
                print(f"[{done}/{len(xml_files)}] FAIL {rel}: {err}")
            else:
                ok += 1
                print(f"[{done}/{len(xml_files)}] OK   {rel}: "
                      f"{written} строк ({elapsed:.1f}s)")

    print(f"\nИтого: OK={ok}  FAIL={fail}  ({time.monotonic()-t0:.1f}s)")
    if fail:
        sys.exit(1)


if __name__ == "__main__":
    main()
