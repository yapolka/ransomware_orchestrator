"""
list_rans_archives.py

Host-side: поднимает VM, просит гостя (PowerShell Get-ChildItem, БЕЗ
распаковки и без чтения PE — просто листинг файловой системы) перечислить
все .7z/.zip под указанной папкой (по умолчанию весь rans_real), забирает
список на хост как JSON. Быстрее validate_in_guest.py — не трогает 7z вообще,
только смотрит, что физически лежит на диске.

Использование:
    python3 list_rans_archives.py --config configs/vmware_config_a.json \
        --out archives_list.json

    # другая папка:
    python3 list_rans_archives.py --config ... \
        --root "C:\\Users\\admin_ansible\\Desktop\\rans_real" --out archives_list.json
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from host_orchestrator_poc import Config, VMwareController  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("list_rans_archives")

GUEST_LISTING_PATH = "C:\\runner\\archives_list.json"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True, help="vmware_config_a.json (или _b.json)")
    ap.add_argument("--root", default=r"C:\Users\admin_ansible\Desktop\rans_real",
                    help="Windows-папка в госте, которую сканировать рекурсивно")
    ap.add_argument("--out", type=Path, default=Path("archives_list.json"),
                    help="куда сохранить список на хосте")
    ap.add_argument("--skip-revert", action="store_true", default=True,
                    help="листинг ничего не меняет в VM, поэтому по умолчанию "
                         "revert НЕ делаем (экономим время); передайте "
                         "--no-skip-revert, если хотите откатить на всякий случай")
    ap.add_argument("--no-skip-revert", dest="skip_revert", action="store_false")
    args = ap.parse_args()

    cfg = Config.from_file(args.config)
    vm = VMwareController(vmx=cfg.VMX_PATH, user=cfg.GUEST_USER,
                          password=cfg.GUEST_PASSWORD, vmrun=cfg.VMRUN)

    try:
        if not args.skip_revert:
            vm.revert_to_snapshot(cfg.CLEAN_SNAPSHOT)
        if not vm.is_running():
            vm.start(gui=cfg.GUI, boot_wait=cfg.VM_BOOT_WAIT)
        vm.wait_for_tools(timeout=cfg.TOOLS_TIMEOUT,
                          probe_timeout=cfg.TOOLS_PROBE_TIMEOUT,
                          poll=cfg.TOOLS_POLL_INTERVAL)
        vm.ensure_guest_dir(cfg.GUEST_RUNNER_DIR)

        log.info("Сканирую %s в госте (Get-ChildItem, без распаковки) ...", args.root)
        ps_cmd = (
            f"$items = Get-ChildItem -Path '{args.root}' -Recurse "
            f"-Include *.7z,*.zip -File -ErrorAction SilentlyContinue | "
            f"Select-Object Name, DirectoryName, FullName, Length; "
            f"if ($items -eq $null) {{ $items = @() }}; "
            f"$items | ConvertTo-Json -Depth 3 | "
            f"Out-File -FilePath '{GUEST_LISTING_PATH}' -Encoding UTF8"
        )
        vm.run_powershell(ps_cmd, wait=True, timeout=120)

        log.info("Забираю список на хост ...")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        if not vm.copy_from_guest(GUEST_LISTING_PATH, str(args.out)):
            log.error("Не удалось скопировать %s из гостя", GUEST_LISTING_PATH)
            sys.exit(1)

        raw = args.out.read_text(encoding="utf-8-sig", errors="replace").strip()
        if not raw or raw == "null":
            data = []
        else:
            data = json.loads(raw)
            if isinstance(data, dict):  # PowerShell не оборачивает в [] единственный элемент
                data = [data]
        args.out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

        log.info("Найдено архивов: %d", len(data))
        for item in data:
            print(f"  {item.get('DirectoryName', '?')}\\{item.get('Name', '?')} "
                  f"({item.get('Length', 0)} bytes)")
        log.info("Список сохранён: %s", args.out)

    finally:
        try:
            if vm.is_running():
                vm.stop(hard=True)
        except Exception as e:
            log.warning("Не удалось выключить VM: %s", e)


if __name__ == "__main__":
    main()
