#!/usr/bin/env python3
"""
validate_ransomware_binaries.py

Предварительная (без VM) проверка архивов шифровальщиков из test_plan:
распаковывает каждый архив, находит кандидат-исполняемый файл (та же логика
выбора, что и в prepare_sample() из guest_runner_poc.py) и читает PE-заголовок,
чтобы определить архитектуру (Machine type) ДО того, как тратится время VM
на revert/boot/detonation/ETL.

Зачем: разбор BlackBastaRansomware_f039.../fff35c2... показал, что оба образца
32-битные (WOW64) и не дают пригодной трассы SnCDD в принципе — это выясняется
только после полного прогона (~10-25 минут VM-времени на сэмпл). Этот скрипт
даёт тот же ответ за секунды, локально, без VM.

Использование:
    python3 validate_ransomware_binaries.py --test-plan test_plan.json \
        --samples-dir /path/to/local/copy/of/rans_real

    # или просто просканировать папку с архивами без test_plan:
    python3 validate_ransomware_binaries.py --scan-dir /path/to/rans_real

Требования:
    - Доступен 7z (Linux: `7z`/`7zz`/`7za` из p7zip-full; Windows: 7z.exe)
      ИЛИ установлен пакет `py7zr` (pip install py7zr --break-system-packages)
      для .7z архивов; .zip с паролем тоже пробуем через тот же 7z.
    - Архивы должны быть физически доступны с той машины, где запускается
      скрипт (архивы шифровальщиков сейчас лежат ТОЛЬКО внутри снапшота VM,
      не на Linux-хосте — либо смонтируйте диск VM (см. _disk_mount_rescue в
      host_orchestrator_poc.py), либо держите отдельную host-side копию
      архивов для целей валидации, либо запустите этот скрипт внутри гостя,
      он не использует ничего Windows-специфичного, кроме поиска 7z.exe).

Вывод: таблица в stdout + отчёт JSON (--report, по умолчанию
validation_report.json) со статусом по каждому сэмплу.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, asdict
from pathlib import Path

# ---------------------------------------------------------------------------
# PE machine-type парсинг — идентично guest_runner_poc.py::prepare_sample(),
# чтобы результат был согласован с тем, что реально увидит guest_runner.
# ---------------------------------------------------------------------------
_MACHINE_NAMES = {
    0x014C: "I386 (x86-32)",
    0x8664: "AMD64 (x64)",
    0xAA64: "ARM64",
    0x01C4: "ARMNT (32-bit ARM)",
    0x0200: "IA64",
}

# Семьи, для которых уже подтверждено, что 32-bit/WOW64 всё равно даёт
# пригодную трассу (инъекция в 64-bit host-процесс, напр. svchost).
# Синхронизировать вручную с allow_32bit_wow64 в test_plan.
KNOWN_WOW64_OK_FAMILIES = {"chaos", "onyx"}


@dataclass
class ValidationResult:
    sample_id: str
    archive: str
    family: str | None
    archive_found: bool
    extracted_ok: bool
    candidate_exe: str | None
    machine_hex: str | None
    machine_name: str | None
    verdict: str  # OK | WARN_32BIT_KNOWN_OK | WARN_32BIT_UNCONFIRMED | WARN_UNKNOWN_ARCH | ERROR
    detail: str


def find_7z() -> str | None:
    for name in ("7z", "7zz", "7za", "7z.exe"):
        p = shutil.which(name)
        if p:
            return p
    # типичный путь на Windows-госте
    win_default = r"C:\Program Files\7-Zip\7z.exe"
    if os.path.exists(win_default):
        return win_default
    return None


def extract_archive(sevenzip: str, archive_path: Path, password: str,
                    out_dir: Path, timeout: int = 60) -> tuple[bool, str]:
    r = subprocess.run(
        [sevenzip, "x", str(archive_path), f"-o{out_dir}", f"-p{password}",
         "-y", "-aoa"],
        capture_output=True, text=True, timeout=timeout,
    )
    if r.returncode != 0:
        return False, (r.stdout or r.stderr or "")[-400:]
    return True, ""


def pick_candidate(extract_dir: Path) -> Path | None:
    """Та же эвристика выбора файла, что в prepare_sample()."""
    candidates = [
        f for f in extract_dir.iterdir()
        if f.is_file() and f.suffix.lower() not in (".txt", ".json", ".log")
    ]
    if not candidates:
        return None
    if len(candidates) > 1:
        exe_named = [f for f in candidates if f.suffix.lower() == ".exe"]
        if exe_named:
            candidates = exe_named
        else:
            candidates = [max(candidates, key=lambda f: f.stat().st_size)]
    return candidates[0]


def read_pe_machine(exe_path: Path) -> tuple[str | None, str | None, str]:
    """Возвращает (machine_hex, machine_name, error_detail)."""
    try:
        with open(exe_path, "rb") as f:
            head = f.read(1024)
    except OSError as e:
        return None, None, f"read_error: {e}"

    if len(head) < 64 or head[:2] != b"MZ":
        return None, None, "no_MZ_signature"

    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    if not (0 < e_lfanew < len(head) - 6) or head[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None, None, "no_PE_header_at_e_lfanew"

    machine = int.from_bytes(head[e_lfanew + 4:e_lfanew + 6], "little")
    machine_hex = f"0x{machine:04X}"
    machine_name = _MACHINE_NAMES.get(machine, "неизвестно")
    return machine_hex, machine_name, ""


def validate_one(sevenzip: str, sample: dict, samples_dir: Path,
                 work_root: Path) -> ValidationResult:
    sample_id = sample.get("sample_id", "?")
    archive_name = sample.get("archive")
    family = sample.get("family")
    password = sample.get("archive_password", "infected")

    if not archive_name:
        return ValidationResult(sample_id, "", family, False, False, None,
                                None, None, "ERROR", "нет поля 'archive' в записи")

    matches = list(samples_dir.rglob(archive_name))
    if not matches:
        return ValidationResult(sample_id, archive_name, family, False, False,
                                None, None, None, "ERROR",
                                f"архив не найден под {samples_dir}")
    archive_path = matches[0]

    extract_dir = work_root / sample_id
    extract_dir.mkdir(parents=True, exist_ok=True)
    ok, err = extract_archive(sevenzip, archive_path, password, extract_dir)
    if not ok:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return ValidationResult(sample_id, archive_name, family, True, False,
                                None, None, None, "ERROR",
                                f"7z extract failed: {err}")

    candidate = pick_candidate(extract_dir)
    if candidate is None:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return ValidationResult(sample_id, archive_name, family, True, True,
                                None, None, None, "ERROR",
                                "в архиве не найден файл-кандидат")

    machine_hex, machine_name, pe_err = read_pe_machine(candidate)
    shutil.rmtree(extract_dir, ignore_errors=True)

    if pe_err:
        return ValidationResult(sample_id, archive_name, family, True, True,
                                candidate.name, None, None, "ERROR",
                                f"невалидный PE: {pe_err}")

    family_lc = (family or "").strip().lower()
    if machine_hex == "0x8664":
        verdict = "OK"
        detail = "нативный 64-bit — трассировка SnCDD ожидается полноценной"
    elif machine_hex == "0x014C":
        if family_lc in KNOWN_WOW64_OK_FAMILIES:
            verdict = "WARN_32BIT_KNOWN_OK"
            detail = (f"32-bit/WOW64, но семья '{family}' уже подтверждённо "
                      f"работает через инъекцию в 64-bit host-процесс")
        else:
            verdict = "WARN_32BIT_UNCONFIRMED"
            detail = ("32-bit/WOW64, поведение неизвестно — guest_runner "
                      "заблокирует детонацию, пока явно не выставлен "
                      "allow_32bit_wow64=true в test_plan")
    else:
        verdict = "WARN_UNKNOWN_ARCH"
        detail = f"необычная архитектура ({machine_name}), проверить вручную"

    return ValidationResult(sample_id, archive_name, family, True, True,
                            candidate.name, machine_hex, machine_name,
                            verdict, detail)


def load_samples(test_plan_path: Path | None, scan_dir: Path | None) -> list[dict]:
    if test_plan_path:
        with open(test_plan_path, encoding="utf-8") as f:
            data = json.load(f)
        samples = data if isinstance(data, list) else data.get("samples", [])
        return [s for s in samples if s.get("archive")]

    # --scan-dir: без test_plan, просто все .7z/.zip в папке
    samples = []
    for ext in ("*.7z", "*.zip"):
        for p in scan_dir.rglob(ext):
            samples.append({
                "sample_id": p.stem,
                "archive": p.name,
                "family": None,
                "archive_password": "infected",
            })
    return samples


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--test-plan", type=Path, help="test_plan.json со списком сэмплов")
    ap.add_argument("--scan-dir", type=Path,
                    help="альтернатива --test-plan: просто просканировать папку на .7z/.zip")
    ap.add_argument("--samples-dir", type=Path,
                    help="где физически искать архивы (рекурсивно). "
                         "По умолчанию — то же, что --scan-dir, либо тек. директория")
    ap.add_argument("--report", type=Path, default=Path("validation_report.json"))
    ap.add_argument("--sevenzip", help="путь к 7z, если не находится автоматически")
    args = ap.parse_args()

    if not args.test_plan and not args.scan_dir:
        ap.error("укажите --test-plan или --scan-dir")

    sevenzip = args.sevenzip or find_7z()
    if not sevenzip:
        print("ОШИБКА: 7z не найден (проверь PATH или поставь p7zip-full: "
              "apt install p7zip-full). Можно указать явно через --sevenzip.",
              file=sys.stderr)
        sys.exit(1)
    print(f"Использую 7z: {sevenzip}")

    samples_dir = args.samples_dir or args.scan_dir or Path(".")
    samples = load_samples(args.test_plan, args.scan_dir)
    if not samples:
        print("Нет сэмплов с полем 'archive' для проверки.", file=sys.stderr)
        sys.exit(1)
    print(f"Найдено {len(samples)} сэмпл(ов) для проверки.\n")

    results: list[ValidationResult] = []
    with tempfile.TemporaryDirectory(prefix="rans_validate_") as tmp:
        work_root = Path(tmp)
        for i, sample in enumerate(samples, 1):
            sid = sample.get("sample_id", "?")
            print(f"[{i}/{len(samples)}] {sid} ...", end=" ", flush=True)
            res = validate_one(sevenzip, sample, samples_dir, work_root)
            results.append(res)
            print(res.verdict)

    # Сводная таблица
    print("\n" + "=" * 100)
    print(f"{'sample_id':<55} {'family':<10} {'machine':<10} {'verdict':<25}")
    print("-" * 100)
    for r in results:
        print(f"{r.sample_id[:54]:<55} {(r.family or '-')[:9]:<10} "
              f"{(r.machine_hex or '-'):<10} {r.verdict:<25}")
    print("=" * 100)

    counts: dict[str, int] = {}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    print("\nИтого:", ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))

    ok_count = counts.get("OK", 0) + counts.get("WARN_32BIT_KNOWN_OK", 0)
    print(f"\nГотовы к прогону без изменений: {ok_count}/{len(results)}")
    blocked = counts.get("WARN_32BIT_UNCONFIRMED", 0)
    if blocked:
        print(f"Будут заблокированы guest_runner (нужен allow_32bit_wow64=true "
              f"или замена сэмпла): {blocked}")
    errored = counts.get("ERROR", 0)
    if errored:
        print(f"Ошибки (архив/пароль/распаковка/PE) — разобрать вручную: {errored}")

    args.report.write_text(
        json.dumps([asdict(r) for r in results], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"\nПолный отчёт: {args.report}")


if __name__ == "__main__":
    main()
