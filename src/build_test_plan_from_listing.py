"""
build_test_plan_from_listing.py

Чисто host-side, без VM: превращает archives_list.json (результат
list_rans_archives.py) в черновик test_plan.json — по одной записи на архив,
с угаданной по имени family, готовый для ручной правки, а затем для
проверки через run_validate_a.sh (архитектура/PE) и, если всё ок, для
боевого прогона через run_a.sh.

Использование:
    python3 build_test_plan_from_listing.py archives_list.json \
        -o test_plan_draft.json

Дальше:
    1. Открыть test_plan_draft.json руками, проверить/поправить family для
       записей с family=null (скрипт не смог угадать по имени), при
       необходимости убрать ненужные записи или подправить duration_sec.
    2. ./run_validate_a.sh test_plan_draft.json   — проверить архитектуру
       ВСЕХ записей одним разом (без detonation).
    3. По отчёту решить, какие записи оставить в боевом test_plan для run_a.sh.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

# Известные семьи (по опыту разбора текущего датасета + текущих test_plan).
# Ключ — что ищем (lowercase, без пробелов) в имени файла, значение — как
# писать в поле "family". Порядок важен: более специфичные строки — раньше.
KNOWN_FAMILIES = [
    ("blackbasta", "BlackBasta"),
    ("blackcat", "BlackCat"),
    ("alphv", "ALPHV"),
    ("hellcat", "HellCat"),
    ("chaos", "Chaos"),
    ("onyx", "Onyx"),
    ("venus", "Venus"),
    ("gunra", "gunra"),
    ("fog", "Fog"),
    ("dragonforce", "DragonForce"),
    ("lockbit", "LockBit"),
    ("akira", "Akira"),
    ("play", "Play"),
    ("medusa", "Medusa"),
    ("royal", "Royal"),
    ("conti", "Conti"),
    ("ransomhub", "RansomHub"),
]

# Семьи, для которых уже подтверждено, что 32-bit/WOW64 всё равно даёт
# пригодную трассу (инъекция в 64-bit host-процесс). Синхронизировать
# вручную с validate_ransomware_binaries.py::KNOWN_WOW64_OK_FAMILIES.
KNOWN_WOW64_OK_FAMILIES = {"chaos", "onyx"}


def guess_family(name: str) -> str | None:
    name_lc = name.lower()
    for needle, family in KNOWN_FAMILIES:
        if needle in name_lc:
            return family
    return None


def make_sample_id(name: str) -> str:
    """Имя архива без расширения, санитизировано под sample_id."""
    stem = re.sub(r"\.(7z|zip)$", "", name, flags=re.IGNORECASE)
    return stem


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("listing", type=Path, help="archives_list.json от list_rans_archives.py")
    ap.add_argument("-o", "--out", type=Path, default=Path("test_plan_draft.json"))
    ap.add_argument("--duration-sec", type=int, default=60,
                    help="duration_sec для всех записей (по умолчанию 60 — "
                         "это ПЕРВЫЙ проход-валидация, не боевой прогон "
                         "с большим payload)")
    ap.add_argument("--archive-password", default="infected")
    args = ap.parse_args()

    items = json.loads(args.listing.read_text(encoding="utf-8"))
    if isinstance(items, dict):
        items = [items]

    samples = []
    unknown_family_count = 0
    seen_ids: dict[str, int] = {}

    for item in items:
        archive_name = item.get("Name")
        directory = item.get("DirectoryName")
        if not archive_name or not directory:
            continue

        sample_id = make_sample_id(archive_name)
        # На случай коллизий sample_id (одинаковое имя файла в разных папках)
        if sample_id in seen_ids:
            seen_ids[sample_id] += 1
            sample_id = f"{sample_id}_dup{seen_ids[sample_id]}"
        else:
            seen_ids[sample_id] = 0

        family = guess_family(archive_name)
        if family is None:
            unknown_family_count += 1

        family_lc = (family or "").lower()

        samples.append({
            "sample_id": sample_id,
            "archive": archive_name,
            "name": sample_id,
            "label": "ransomware",
            "family": family,  # null -- нужно проверить руками
            "args": [],
            "duration_sec": args.duration_sec,
            "archive_password": args.archive_password,
            "rans_dir": directory,
            "allow_32bit_wow64": family_lc in KNOWN_WOW64_OK_FAMILIES,
        })

    plan = {
        "_notes": [
            f"Автосгенерировано из {args.listing.name} ({len(samples)} архивов найдено "
            f"на снапшоте VM). Это ЧЕРНОВИК -- проверьте руками перед использованием:",
            f"  - {unknown_family_count} записей с family=null -- family не удалось "
            f"угадать по имени файла, проставьте вручную (или удалите запись, если "
            f"это не нужный сэмпл).",
            "  - allow_32bit_wow64=true выставлен только для Chaos/Onyx (единственные "
            "подтверждённые сейчас исключения из правила «32-bit блокируем»). Для "
            "остальных семей, если validate_a покажет 0x014C -- решать отдельно "
            "(BlackBasta, например, уже разобран и исключён из датасета, см. "
            "blackbasta_manager_note.md).",
            "  - duration_sec=60 -- это значение для ПЕРВОГО прохода/валидации, не "
            "для боевого сбора данных с большим payload (там нужно больше, см. "
            "test_plan_payload_variation.json).",
            "",
            "Следующий шаг: ./run_validate_a.sh <этот файл> -- проверит PE/архитектуру "
            "всех записей одним разом, без detonation.",
        ],
        "samples": samples,
    }

    args.out.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Записей: {len(samples)}")
    print(f"  family угадана: {len(samples) - unknown_family_count}")
    print(f"  family=null (нужна ручная проверка): {unknown_family_count}")
    print(f"Черновик test_plan: {args.out}")
    if unknown_family_count:
        print("\nЗаписи с неизвестной family:")
        for s in samples:
            if s["family"] is None:
                print(f"  - {s['sample_id']}  (архив: {s['archive']})")


if __name__ == "__main__":
    main()
