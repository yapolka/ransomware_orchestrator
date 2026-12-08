"""
validate_in_guest.py

Host-side запуск validate_ransomware_binaries.py ВНУТРИ гостевой VM —
архивы шифровальщиков лежат только там (RANS_DIR в guest_runner_poc.py),
отдельная host-side копия не нужна и не заводится.

Переиспользует Config/VMwareController из host_orchestrator_poc.py (тот же
vmware_config_a.json, тот же способ работы с vmrun), но НЕ гоняет полный
цикл revert→detonation→ETL — только:
  revert (для чистоты) → start → wait_for_tools → copy validate-скрипт и
  test_plan в гостя → запустить (synchronous, с ожиданием) → забрать
  JSON-отчёт на хост → stop VM.

По времени — это боевой revert+boot (обычно 1-2 минуты) плюс сама
распаковка ~14 архивов (секунды-десятки секунд), НЕ полные 10-25 минут
detonation+ETL+tracerpt на сэмпл, которые тратит обычный host_orchestrator.

Использование:
    python3 validate_in_guest.py --config configs/vmware_config_a.json \
        --test-plan test_plans/test_plan_payload_variation.json \
        --report validation_report.json

    # samples-dir-guest по умолчанию — общий родитель всех rans_dir из
    # test_plan (обычно C:\\Users\\admin_ansible\\Desktop\\rans_real);
    # можно переопределить явно:
    python3 validate_in_guest.py --config ... --test-plan ... \
        --samples-dir-guest "C:\\Users\\admin_ansible\\Desktop\\rans_real"
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

# validate_in_guest.py должен лежать рядом с host_orchestrator_poc.py (в src/),
# чтобы этот импорт сработал без лишней настройки PYTHONPATH.
sys.path.insert(0, str(Path(__file__).parent))
from host_orchestrator_poc import Config, VMwareController  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("validate_in_guest")

GUEST_VALIDATOR_PATH = "C:\\runner\\validate_ransomware_binaries.py"
GUEST_TEST_PLAN_PATH = "C:\\runner\\_validate_test_plan.json"
GUEST_REPORT_PATH = "C:\\runner\\_validate_report.json"


def common_rans_dir_prefix(test_plan_path: Path) -> str | None:
    """Общий родительский Windows-путь для всех rans_dir из test_plan
    (чтобы validate_ransomware_binaries.py искал архивы рекурсивно оттуда,
    не заботясь про то, что часть сэмплов лежит в подпапках
    rans/ malware_samples/ ransomware/gunra/ ransomware/venus/ и т.д.)."""
    with open(test_plan_path, encoding="utf-8") as f:
        data = json.load(f)
    samples = data if isinstance(data, list) else data.get("samples", [])
    dirs = [s.get("rans_dir") for s in samples if s.get("rans_dir")]
    if not dirs:
        return None
    parts_list = [d.rstrip("\\").split("\\") for d in dirs]
    common: list[str] = []
    for parts in zip(*parts_list):
        if len(set(parts)) == 1:
            common.append(parts[0])
        else:
            break
    return "\\".join(common) if common else None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True, help="vmware_config_a.json (или _b.json)")
    ap.add_argument("--test-plan", required=True, type=Path)
    ap.add_argument("--samples-dir-guest",
                    help="Windows-путь внутри гостя, где искать архивы "
                         "(по умолчанию — общий родитель всех rans_dir из test_plan)")
    ap.add_argument("--report", type=Path, default=Path("validation_report.json"),
                    help="куда сохранить отчёт на хосте")
    ap.add_argument("--validator-script", type=Path,
                    default=Path(__file__).parent / "validate_ransomware_binaries.py")
    ap.add_argument("--skip-revert", action="store_true",
                    help="не откатывать VM к чистому снапшоту перед проверкой "
                         "(быстрее, но VM должна быть уже в рабочем состоянии)")
    args = ap.parse_args()

    if not args.validator_script.exists():
        log.error("validate_ransomware_binaries.py не найден рядом: %s",
                  args.validator_script)
        sys.exit(1)
    if not args.test_plan.exists():
        log.error("test_plan не найден: %s", args.test_plan)
        sys.exit(1)

    samples_dir_guest = args.samples_dir_guest or common_rans_dir_prefix(args.test_plan)
    if not samples_dir_guest:
        log.error("Не удалось определить samples-dir-guest — ни один сэмпл в "
                  "test_plan не содержит rans_dir. Укажите --samples-dir-guest явно.")
        sys.exit(1)
    log.info("samples-dir-guest: %s", samples_dir_guest)

    cfg = Config.from_file(args.config)
    vm = VMwareController(vmx=cfg.VMX_PATH, user=cfg.GUEST_USER,
                          password=cfg.GUEST_PASSWORD, vmrun=cfg.VMRUN)

    try:
        if not args.skip_revert:
            vm.revert_to_snapshot(cfg.CLEAN_SNAPSHOT)
        vm.start(gui=cfg.GUI, boot_wait=cfg.VM_BOOT_WAIT)
        vm.wait_for_tools(timeout=cfg.TOOLS_TIMEOUT,
                          probe_timeout=cfg.TOOLS_PROBE_TIMEOUT,
                          poll=cfg.TOOLS_POLL_INTERVAL)
        vm.ensure_guest_dir(cfg.GUEST_RUNNER_DIR)

        log.info("Копирую валидатор и test_plan в гостя ...")
        vm.copy_to_guest(str(args.validator_script), GUEST_VALIDATOR_PATH)
        vm.copy_to_guest(str(args.test_plan), GUEST_TEST_PLAN_PATH)

        log.info("Запускаю валидацию в госте (без detonation, только 7z + PE-заголовки) ...")
        vm.run_program(
            cfg.GUEST_PYTHON,
            args=[
                GUEST_VALIDATOR_PATH,
                "--test-plan", GUEST_TEST_PLAN_PATH,
                "--samples-dir", samples_dir_guest,
                "--report", GUEST_REPORT_PATH,
            ],
            wait=True,
            timeout=600,
        )

        log.info("Забираю отчёт на хост ...")
        args.report.parent.mkdir(parents=True, exist_ok=True)
        if not vm.copy_from_guest(GUEST_REPORT_PATH, str(args.report)):
            log.error("Не удалось скопировать отчёт из гостя (%s)", GUEST_REPORT_PATH)
            sys.exit(1)

        log.info("Готово: %s", args.report)

        results = json.loads(args.report.read_text(encoding="utf-8"))
        print("\n" + "=" * 100)
        print(f"{'sample_id':<55} {'family':<10} {'machine':<10} {'verdict':<25}")
        print("-" * 100)
        for r in results:
            print(f"{r['sample_id'][:54]:<55} {(r.get('family') or '-')[:9]:<10} "
                  f"{(r.get('machine_hex') or '-'):<10} {r['verdict']:<25}")
        print("=" * 100)

    finally:
        try:
            if vm.is_running():
                vm.stop(hard=True)
        except Exception as e:
            log.warning("Не удалось выключить VM: %s", e)


if __name__ == "__main__":
    main()
