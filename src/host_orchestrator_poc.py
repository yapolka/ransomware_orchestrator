"""
host_orchestrator_poc.py  (исправленная версия)

Proof-of-concept: Host orchestration для VMware.
Host: Linux. Guest: Windows VM.

Реализует пункт 10.1 из design_marker_provider.md:
  - откат VM к clean snapshot
  - запуск VM
  - ожидание VMware Tools (с правильным retry)
  - создание рабочей директории в guest
  - передача single_run_config.json в guest
  - запуск guest_runner_poc.py внутри guest
  - ожидание READY_FOR_PULL.json
  - забор артефактов с guest на host
  - выключение VM

Требования:
  - Linux host с VMware Workstation (vmrun в PATH или задан в конфиге)
  - VMware Tools установлены в Windows-guest
  - Python 3.8+

Исправления по сравнению с исходным PoC:
  1. Пути вынесены в конфиг-файл (vmware_config.json) или CLI
  2. wait_for_tools: короткий probe-timeout + корректный общий timeout
  3. run_program nowait: добавлено ожидание запуска с probe-проверкой
  4. _pull_artifacts: file_exists_in_guest перед копированием
  5. copy_from_guest: явный check=False, результат проверяется вручную
  6. Создание C:\\runner: retry-логика
  7. Проверка существования vmrun при старте
  8. Улучшенное логирование ошибок
"""

import subprocess
import json
import os
import re
import sys
import tempfile
import time
import uuid
import logging
import argparse
from pathlib import Path
from datetime import datetime, timezone

if __package__:
    from .vmware_credentials import load_guest_password, redact_guest_password
else:
    from vmware_credentials import load_guest_password, redact_guest_password

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("host_orchestrator")


# ---------------------------------------------------------------------------
# Конфигурация
# ---------------------------------------------------------------------------
class Config:
    """
    Настройки среды. Заполни под свою машину.

    Можно переопределить через vmware_config.json рядом со скриптом,
    или передать пути напрямую через CLI (--vmx, --output-dir и т.д.).
    """
    VMX_PATH: str = "/home/user/VMs/Win10-LTSC2021x64/Win10-LTSC2021x64.vmx"
    CLEAN_SNAPSHOT: str = "clean"
    GUEST_USER: str = "admin_ansible"
    GUEST_PASSWORD: str = ""
    VMRUN: str = "/usr/bin/vmrun"               # или просто "vmrun" если в PATH
    HOST_OUTPUT_DIR: Path = Path("/home/user/sns_runs")

    GUEST_WORK_DIR: str = "C:\\traces"           # директория артефактов внутри guest
    GUEST_RUNNER_DIR: str = "C:\\runner"         # директория runner-а внутри guest
    GUEST_RUNNER_PATH: str = "C:\\runner\\guest_runner_poc.py"
    GUEST_PYTHON: str = "C:\\Python311\\python.exe"

    # Timeouts
    READY_TIMEOUT: int = 1500        # общий срок до READY_FOR_PULL (сек)
    ARTIFACT_PULL_TIMEOUT: int = 180  # общий срок выгрузки файлов через VMware Tools (сек)
    TOOLS_TIMEOUT: int = 300        # сколько ждём VMware Tools (сек)
    TOOLS_PROBE_TIMEOUT: int = 15   # таймаут одной probe-попытки (сек)
    TOOLS_POLL_INTERVAL: int = 10   # пауза между probe-попытками (сек)
    POLL_INTERVAL: int = 5          # пауза между проверками READY_FOR_PULL (сек)
    VM_BOOT_WAIT: int = 30          # начальная пауза после vmrun start (сек)
    GUI: bool = False
    ETL_WAIT_SEC: int = 0
    SNTRACE_LOG_DIR: str = r"C:\ProgramData\Security Code\Secret Net Studio\Logs"
    # Параллельный режим
    VM_LABEL: str = "vm_a_5min"     # имя папки в sns_runs для этой VM
    DURATION_OVERRIDE: int = 0      # если > 0, перебивает duration_sec из test_plan
    POST_KILL_WAIT_OVERRIDE: int = 0  # если > 0, перебивает post_kill_wait_sec
    TRACERPT_TIMEOUT: int = 600     # таймаут tracerpt в госте (сек)

    @classmethod
    def from_file(cls, path: str, *, require_guest_password: bool = True) -> "Config":
        """Загружает конфиг из JSON-файла (переопределяет только указанные поля)."""
        cfg = cls()
        if not os.path.exists(path):
            # Раньше здесь тихо возвращались дефолты-заглушки (HOST_OUTPUT_DIR
            # вида /home/user/... и т.п.) без единого предупреждения — из-за
            # этого можно было часами гонять прогоны не с тем конфигом/снапшотом,
            # даже не подозревая об этом. Теперь падаем сразу и явно.
            raise FileNotFoundError(
                f"Конфиг-файл не найден: '{path}' (cwd={os.getcwd()}). "
                f"Проверь путь через --config или наличие файла рядом со скриптом."
            )
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for key, val in data.items():
            attr = key.upper()
            if attr == "GUEST_PASSWORD":
                log.warning("Удалите устаревшее поле guest_password из %s. Используется VMWARE_GUEST_PASSWORD.", path)
                continue
            if hasattr(cfg, attr):
                if attr == "HOST_OUTPUT_DIR":
                    setattr(cfg, attr, Path(val))
                else:
                    setattr(cfg, attr, val)
            else:
                log.warning("Неизвестный ключ в конфиг-файле: %s", key)
        for key in ("READY_TIMEOUT", "ARTIFACT_PULL_TIMEOUT", "TRACERPT_TIMEOUT",
                    "POLL_INTERVAL", "TOOLS_PROBE_TIMEOUT"):
            value = getattr(cfg, key)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{key.lower()} должен быть целым положительным числом секунд")
        if cfg.TRACERPT_TIMEOUT >= cfg.READY_TIMEOUT:
            raise ValueError(
                f"tracerpt_timeout={cfg.TRACERPT_TIMEOUT} должен быть меньше "
                f"ready_timeout={cfg.READY_TIMEOUT}. Ожидание READY включает и другие стадии."
            )
        cfg.GUEST_PASSWORD = load_guest_password(path, required=require_guest_password)
        log.info("Конфиг загружен из %s", path)
        return cfg


# ---------------------------------------------------------------------------
# Обёртка над vmrun
# ---------------------------------------------------------------------------
class VMwareController:
    """Управляет VMware VM через vmrun CLI."""

    def __init__(self, vmx: str, user: str, password: str, vmrun: str = "vmrun"):
        self.vmx = vmx
        self.user = user
        self.password = password
        self.vmrun = vmrun
        self._check_vmrun()

    def _check_vmrun(self) -> None:
        """Проверяет доступность vmrun перед первым использованием."""
        if not os.path.isfile(self.vmrun) and not self._in_path(self.vmrun):
            raise FileNotFoundError(
                f"vmrun не найден: '{self.vmrun}'\n"
                f"Проверь Config.VMRUN или установи VMware Workstation."
            )

    @staticmethod
    def _in_path(name: str) -> bool:
        import shutil
        return shutil.which(name) is not None

    def _run(
        self,
        *args,
        check: bool = True,
        timeout: float = 120,
    ) -> subprocess.CompletedProcess:
        cmd = [self.vmrun, "-T", "ws"] + list(args)
        safe_cmd = redact_guest_password(" ".join(str(arg) for arg in cmd), self.password)
        log.debug("vmrun: %s", safe_cmd)
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"vmrun команда зависла (>{timeout}s): {safe_cmd}") from None
        if check and result.returncode != 0:
            stdout = redact_guest_password(result.stdout.strip(), self.password)
            stderr = redact_guest_password(result.stderr.strip(), self.password)
            raise RuntimeError(
                f"vmrun завершился с ошибкой (exit {result.returncode}):\n"
                f"  cmd:    {safe_cmd}\n"
                f"  stdout: {stdout}\n"
                f"  stderr: {stderr}"
            )
        return result

    # --- Snapshots ---

    def list_snapshots(self) -> list:
        result = self._run("listSnapshots", self.vmx)
        lines = result.stdout.strip().splitlines()
        return [ln.strip() for ln in lines[1:] if ln.strip()]

    def revert_to_snapshot(self, snapshot_name: str) -> None:
        log.info("Откат VM к snapshot '%s' ...", snapshot_name)
        self._run("revertToSnapshot", self.vmx, snapshot_name, timeout=120)
        log.info("Откат выполнен.")

    # --- VM lifecycle ---

    def start(self, gui: bool = True, boot_wait: int = 30) -> None:
        mode = "gui" if gui else "nogui"
        log.info("Запуск VM (%s) ...", mode)
        self._run("start", self.vmx, mode, timeout=180)
        log.info("VM запущена. Ждём %d сек начальной загрузки ...", boot_wait)
        time.sleep(boot_wait)

    def stop(self, hard: bool = False) -> None:
        mode = "hard" if hard else "soft"
        log.info("Выключение VM (%s) ...", mode)
        self._run("stop", self.vmx, mode, timeout=60)
        log.info("VM выключена.")

    def is_running(self) -> bool:
        result = self._run("list", timeout=15)
        return self.vmx.lower() in result.stdout.lower()

    # --- Файлы ---

    def copy_to_guest(self, host_path: str, guest_path: str) -> None:
        log.info("Host -> Guest: %s  ->  %s", host_path, guest_path)
        self._run(
            "-gu", self.user, "-gp", self.password,
            "copyFileFromHostToGuest",
            self.vmx, host_path, guest_path,
        )

    def copy_from_guest(self, guest_path: str, host_path: str,
                        timeout: float = 600) -> bool:
        """
        Копирует файл из guest на host.
        Возвращает True при успехе, False при ошибке (не бросает исключение).
        timeout=600 (10 мин) — для больших XML (100+ МБ) 120 сек не хватает.
        """
        log.info("Guest -> Host: %s  ->  %s", guest_path, host_path)
        try:
            result = self._run(
                "-gu", self.user, "-gp", self.password,
                "copyFileFromGuestToHost",
                self.vmx, guest_path, host_path,
                check=False, timeout=timeout,
            )
        except TimeoutError as e:
            log.warning("copyFileFromGuestToHost таймаут (%.1f с): %s",
                        timeout, guest_path)
            return False
        if result.returncode != 0:
            log.warning(
                "Не удалось скопировать '%s': %s",
                guest_path,
                redact_guest_password(result.stderr.strip() or result.stdout.strip(), self.password),
            )
            return False
        return True

    def file_exists_in_guest(self, guest_path: str, *, timeout: float = 20) -> bool:
        try:
            result = self._run(
                "-gu", self.user, "-gp", self.password,
                "fileExistsInGuest",
                self.vmx, guest_path,
                check=False,
                timeout=timeout,
            )
        except TimeoutError:
            raise TimeoutError(f"VMware Tools: проверка файла не ответила за {timeout:.1f} с") from None
        output = f"{result.stdout or ''}\n{result.stderr or ''}".casefold()
        if "the file exists" in output and result.returncode == 0:
            return True
        if result.returncode == 0 or any(
            message in output
            for message in ("file does not exist", "file doesn't exist", "file was not found", "file not found")
        ):
            return False
        raise OSError(f"VMware Tools: fileExistsInGuest завершился с кодом {result.returncode}")

    # --- Запуск программ ---

    def run_program(
        self,
        program: str,
        args: list = None,
        wait: bool = True,
        timeout: int = 300,
    ) -> None:
        """Запускает программу внутри guest."""
        args = args or []
        flags = []
        if not wait:
            flags.append("-nowait")

        cmd_parts = (
            ["-gu", self.user, "-gp", self.password,
             "runProgramInGuest", self.vmx]
            + flags
            + [program]
            + [str(a) for a in args]
        )
        log.info("Запуск в guest: %s %s", program, " ".join(str(a) for a in args))
        self._run(*cmd_parts, timeout=timeout)

    def run_powershell(self, command: str, wait: bool = True, timeout: int = 60) -> None:
        """Запускает PowerShell-команду внутри guest."""
        self.run_program(
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            args=["-NonInteractive", "-Command", command],
            wait=wait,
            timeout=timeout,
        )

    def ensure_guest_dir(self, guest_dir: str, retries: int = 3) -> None:
        """
        Создаёт директорию внутри guest. Retry-логика на случай,
        если Tools ещё не полностью готовы.
        """
        for attempt in range(1, retries + 1):
            try:
                self.run_powershell(
                    f"New-Item -Path '{guest_dir}' -ItemType Directory -Force | Out-Null",
                    wait=True,
                    timeout=30,
                )
                log.info("Директория в guest создана: %s", guest_dir)
                return
            except Exception as exc:
                log.warning(
                    "ensure_guest_dir: попытка %d/%d неудачна: %s",
                    attempt, retries, exc,
                )
                if attempt < retries:
                    time.sleep(10)
        raise RuntimeError(f"Не удалось создать директорию в guest: {guest_dir}")

    def wait_for_tools(self, timeout: int = 300, probe_timeout: int = 15, poll: int = 10) -> None:
        """
        Ждёт готовности VMware Tools через listProcessesInGuest.
        checkToolsState возвращает installed вместо running — ненадёжно.
        """
        log.info("Ожидание VMware Tools (timeout=%ds) ...", timeout)
        deadline = time.time() + timeout
        attempt = 0
        while time.time() < deadline:
            attempt += 1
            try:
                result = self._run(
                    "-gu", self.user, "-gp", self.password,
                    "listProcessesInGuest", self.vmx,
                    check=False, timeout=probe_timeout,
                )
                if "Process list:" in result.stdout:
                    log.info("VMware Tools готовы (попытка %d).", attempt)
                    time.sleep(3)
                    return
            except Exception as exc:
                log.debug("Tools probe %d: %s", attempt, exc)
            if time.time() + poll > deadline:
                break
            time.sleep(poll)
        raise TimeoutError(f"VMware Tools не ответили за {timeout} секунд.")


# ---------------------------------------------------------------------------
# Host Orchestrator
# ---------------------------------------------------------------------------
class ReadyWaitError(TimeoutError):
    """Маркер готовности недоступен в пределах срока ожидания."""


class HostOrchestrator:
    """
    Управляет batch-прогоном по test_plan.json.
    Для каждого sample: откат -> старт -> конфиг -> runner -> ждать -> pull -> стоп.
    """

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.vm = VMwareController(
            vmx=cfg.VMX_PATH,
            user=cfg.GUEST_USER,
            password=cfg.GUEST_PASSWORD,
            vmrun=cfg.VMRUN,
        )
        cfg.HOST_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Один прогон
    # ------------------------------------------------------------------
    def _disk_mount_rescue(self, missing: list[tuple[str, Path]]) -> dict:
        """
        Резервный канал восстановления файлов в обход vmrun/VMware Tools:
        монтирует ТЕКУЩИЙ диск VM напрямую через `vmware-mount` (VM должна
        быть уже выключена к этому моменту) и копирует оттуда всё, что не
        удалось забрать обычным путём.

        Нужен для двух разных ситуаций:
        - гостевая ОС перестаёт отвечать вообще (агрессивное шифрование
          профиля у gunra/dragonforce) -- vmrun бессилен целиком;
        - гостевая ОС жива и говорит "completed", но конкретные файлы не
          докопировались даже с ретраями (Venus) -- возможно, сам образец
          в этот момент ещё держит файл открытым/просматривает C:\\traces.

        Требует настроенный passwordless sudo для vmware-mount. Если чего-то
        не хватает (утилиты, прав, раздела) -- тихо логирует предупреждение
        и возвращает пустой результат, никогда не бросает исключение и не
        блокирует остальной батч.
        """
        results: dict[str, str] = {}
        if not missing:
            return results

        mount_point = None
        try:
            mount_point = tempfile.mkdtemp(prefix="vm_rescue_")

            vmx_text = Path(self.vm.vmx).read_text(errors="replace")
            m = re.search(r'scsi0:0\.fileName\s*=\s*"([^"]+)"', vmx_text)
            if not m:
                log.warning("disk-rescue: не нашёл scsi0:0.fileName в .vmx, пропускаю")
                return results
            vmdk_path = str(Path(self.vm.vmx).parent / m.group(1))

            r = subprocess.run(["sudo", "vmware-mount", "-p", vmdk_path],
                                capture_output=True, text=True, timeout=60)
            part_num, best_size = None, -1
            for line in r.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 6 and parts[0].isdigit():
                    try:
                        size = int(parts[2])
                    except ValueError:
                        continue
                    if size > best_size:
                        best_size, part_num = size, int(parts[0])
            if part_num is None:
                log.warning("disk-rescue: не нашёл раздел на диске (%s)", vmdk_path)
                return results

            r = subprocess.run(
                ["sudo", "vmware-mount", vmdk_path, str(part_num), mount_point],
                capture_output=True, text=True, timeout=120,
            )
            if r.returncode != 0:
                log.warning("disk-rescue: монтирование не удалось: %s",
                            (r.stderr or "").strip()[:300])
                return results

            log.info("disk-rescue: диск смонтирован (%s), забираю %d файл(ов)...",
                     mount_point, len(missing))
            for guest_path, dest_path in missing:
                rel = guest_path.split(":", 1)[-1].replace("\\", "/").lstrip("/")
                src = Path(mount_point) / rel
                try:
                    if not src.exists():
                        log.warning("disk-rescue: %s не найден и на диске", guest_path)
                        continue
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    subprocess.run(["sudo", "cp", str(src), str(dest_path)],
                                    check=True, timeout=120)
                    subprocess.run(
                        ["sudo", "chown", f"{os.getuid()}:{os.getgid()}", str(dest_path)],
                        capture_output=True,
                    )
                    log.info("disk-rescue: восстановлен %s (%d bytes)",
                             dest_path.name, dest_path.stat().st_size)
                    results[dest_path.name] = "rescued"
                except Exception as e:
                    log.warning("disk-rescue: не удалось скопировать %s: %s", guest_path, e)
        except Exception as e:
            log.warning("disk-rescue: общая ошибка, пропускаю: %s", e)
        finally:
            if mount_point:
                try:
                    subprocess.run(["sudo", "vmware-mount", "-d", mount_point],
                                    capture_output=True, timeout=60)
                    os.rmdir(mount_point)
                except Exception:
                    pass

        return results

    def run_one(self, sample: dict, *, keep_trace_xml: bool = False) -> dict:
        run_id = str(uuid.uuid4())
        converted_trace: tuple[Path, Path] | None = None
        log.info("=" * 60)
        log.info("sample_id=%s  run_id=%s", sample["sample_id"], run_id)
        log.info("=" * 60)

        result = {
            "run_id": run_id,
            "sample_id": sample["sample_id"],
            "status": "unknown",
            "started_at": datetime.now(timezone.utc).isoformat(),
        }

        try:
            # 1. Откат к clean snapshot
            self.vm.revert_to_snapshot(self.cfg.CLEAN_SNAPSHOT)

            # 2. Запуск VM (boot_wait задаётся в конфиге)
            self.vm.start(gui=self.cfg.GUI, boot_wait=self.cfg.VM_BOOT_WAIT)

            # 3. Ждём VMware Tools с правильным probe-timeout
            self.vm.wait_for_tools(
                timeout=self.cfg.TOOLS_TIMEOUT,
                probe_timeout=self.cfg.TOOLS_PROBE_TIMEOUT,
                poll=self.cfg.TOOLS_POLL_INTERVAL,
            )

            # 4. Создаём C:\runner в guest
            self.vm.ensure_guest_dir(self.cfg.GUEST_RUNNER_DIR)

            # 5. Создаём single_run_config.json
            #    Сохраняем во временный файл рядом со скриптом (не в sns_runs)
            sample_id = sample["sample_id"]
            duration = (
                self.cfg.DURATION_OVERRIDE
                if self.cfg.DURATION_OVERRIDE > 0
                else sample.get("duration_sec", 60)
            )
            # post_kill_wait_sec: cascade of override → sample → default
            post_kill_wait = (
                self.cfg.POST_KILL_WAIT_OVERRIDE
                if self.cfg.POST_KILL_WAIT_OVERRIDE > 0
                else sample.get("post_kill_wait_sec", 30)
            )
            run_config = {
                "run_id":             run_id,
                "sample_id":          sample_id,
                "sample_name":        sample.get("name", sample_id),
                "sample_exe":         sample.get("exe", ""),
                "sample_args":        sample.get("args", []),
                "label":              sample.get("label", "unknown"),
                "family":             sample.get("family"),
                "duration_sec":       duration,
                "post_kill_wait_sec": post_kill_wait,
                "kill_tree_on_stop":  sample.get("kill_tree_on_stop", True),
                "tracerpt_timeout":   self.cfg.TRACERPT_TIMEOUT,
                "local_work_dir":     f"{self.cfg.GUEST_WORK_DIR}\\{run_id}",
                # Поля для боевых шифровальщиков
                "archive":            sample.get("archive"),
                "archive_password":   sample.get("archive_password", "infected"),
                "rans_dir":           sample.get("rans_dir"),
                "detonation_cwd":     sample.get("detonation_cwd"),
                # ФИКС (BlackBasta f039/fff разбор): guest_runner теперь по
                # умолчанию блокирует детонацию 32-bit/WOW64 сэмплов ДО
                # запуска (см. prepare_sample). Семьи, которые реально
                # работают через WOW64-инъекцию (Chaos, Onyx → svchost),
                # должны явно выставить этот флаг в своей записи test_plan.
                "allow_32bit_wow64":  bool(sample.get("allow_32bit_wow64", False)),
                # Метод запуска сэмпла (диагностика anti-sandbox):
                #   None / "createprocess" — стандартный CreateProcessW+SUSPENDED (default)
                #   "shellexecute"         — ShellExecuteW, родитель explorer.exe
                #   "wmi"                  — WMI Win32_Process.Create, родитель wmiprvse.exe
                #   "schtask"              — Task Scheduler /run, родитель svchost.exe
                # no_suspend / shell_wrap / desktop работают только с createprocess.
                "launch_method": sample.get("launch_method") or "createprocess",
            }
            # Сохраняем во временную папку tmp/ (не в корень скрипта и не в
            # sns_runs) -- удалим после копирования. tmp/ специально отделена
            # от остального, чтобы даже если очистка когда-то не сработает
            # (например, при жёстком крахе прогона), мусор не разбредался по
            # рабочей папке, а копился в одном месте, которое можно спокойно
            # чистить целиком (`rm -rf tmp/*`), не рискуя задеть что-то нужное.
            script_dir = Path(__file__).parent
            tmp_dir = script_dir / "tmp"
            tmp_dir.mkdir(parents=True, exist_ok=True)
            config_host_path = str(tmp_dir / f"_tmp_run_config_{run_id}.json")
            with open(config_host_path, "w", encoding="utf-8") as f:
                json.dump(run_config, f, indent=2, ensure_ascii=False)
            log.info(
                "Конфиг: sample_id=%s duration=%ds post_kill=%ds vm_label=%s",
                sample_id, duration, post_kill_wait, self.cfg.VM_LABEL,
            )

            # 6. Копируем конфиг в guest, сразу удаляем с хоста
            guest_config_path = f"{self.cfg.GUEST_RUNNER_DIR}\\single_run_config.json"
            try:
                self.vm.copy_to_guest(config_host_path, guest_config_path)
            finally:
                try:
                    os.remove(config_host_path)
                except Exception:
                    pass

            # 6b. Копируем свежую версию guest_runner_poc.py
            host_runner_path = str(script_dir / "guest_runner_poc.py")
            if os.path.isfile(host_runner_path):
                self.vm.copy_to_guest(host_runner_path, self.cfg.GUEST_RUNNER_PATH)
                log.info("Свежий guest_runner скопирован в VM.")

            # 7. Запускаем через PowerShell Start-Process (vmrun -nowait не работает).
            #    Start-Process запускает Python как отдельный фоновый процесс
            #    и сразу возвращает управление. vmrun ждёт только PowerShell
            #    (завершается за секунду). Python работает дальше сам.
            runner_log = f"{self.cfg.GUEST_RUNNER_DIR}\\runner_stdout_{run_id}.log"
            runner_err = f"{self.cfg.GUEST_RUNNER_DIR}\\runner_stderr_{run_id}.log"
            ps_cmd = (
                f"Start-Process "
                f"-FilePath '{self.cfg.GUEST_PYTHON}' "
                f"-ArgumentList @("
                f"'{self.cfg.GUEST_RUNNER_PATH}',"
                f"'--config','{guest_config_path}'"
                f") "
                f"-NoNewWindow "
                f"-RedirectStandardOutput '{runner_log}' "
                f"-RedirectStandardError '{runner_err}'"
            )
            self.vm.run_powershell(ps_cmd, wait=True, timeout=30)
            log.info("guest_runner запущен. Ждём READY_FOR_PULL ...")

            # 8. Ждём READY_FOR_PULL
            guest_ready = (
                f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\READY_FOR_PULL.json"
            )
            self._wait_for_ready(guest_ready)

            if self.cfg.ETL_WAIT_SEC > 0:
                log.info("Пауза %d сек на дозапись ETL ...", self.cfg.ETL_WAIT_SEC)
                time.sleep(self.cfg.ETL_WAIT_SEC)

            # 9. Папка: sns_runs/{vm_label}/{sample_id}/{run_id}/
            #          trace/ — ETL и маркеры
            # ВАЖНО: раньше здесь было только sample_id, без run_id -- при
            # повторных прогонах ОДНОГО И ТОГО ЖЕ сэмпла (разный payload,
            # тот же архив/hash) второй прогон молча перетирал результат
            # первого на диске хоста. Для стратегии "несколько прогонов на
            # семью с вариацией payload" (см. бриф по расширению датасета)
            # это было бы потерей данных без единого предупреждения.
            host_run_dir = self.cfg.HOST_OUTPUT_DIR / self.cfg.VM_LABEL / sample_id / run_id
            host_run_dir.mkdir(parents=True, exist_ok=True)
            host_etl_dir = host_run_dir / "trace"
            host_etl_dir.mkdir(parents=True, exist_ok=True)
            log.info("Папка прогона: %s", host_run_dir)

            pull_results = self._pull_artifacts(
                run_id, host_run_dir, host_etl_dir, sample_id
            )
            result.update(host_run_dir=str(host_run_dir), vm_label=self.cfg.VM_LABEL,
                          duration_sec=duration, pulled_files=pull_results)
            if "timeout" in pull_results.values():
                result.update(
                    status="failed", timeout_stage="artifact_pull",
                    error=f"Срок выгрузки файлов истёк ({self.cfg.ARTIFACT_PULL_TIMEOUT} с)",
                )
                log.error("%s. Уже полученные артефакты: %s", result["error"], host_run_dir)
                return result

            # 10. Конвертация ETL → XML теперь делается в госте (guest_runner),
            #     на хост приходит только {sample_id}_trace.xml (отфильтрованный).
            xml_trace = host_etl_dir / f"{sample_id}_trace.xml"
            if xml_trace.exists():
                log.info("XML trace (по маркерам): %d bytes", xml_trace.stat().st_size)
            log.info("Артефакты сохранены: %s", host_run_dir)

            # Автоматическая конвертация _trace.xml → _events.txt
            xml_trace = host_etl_dir / f"{sample_id}_trace.xml"
            if xml_trace.exists() and xml_trace.stat().st_size > 200:
                try:
                    import subprocess as _sp
                    xml_to_txt_script = Path(__file__).parent / "xml_to_txt.py"
                    convert_cmd = ["python3", str(xml_to_txt_script), str(xml_trace), "--overwrite"]
                    if keep_trace_xml:
                        convert_cmd.append("--keep-xml")
                    r = _sp.run(
                        convert_cmd,
                        capture_output=True, text=True, timeout=300,
                    )
                    if r.returncode == 0:
                        txt = xml_trace.with_name(xml_trace.stem.replace("_trace", "") + "_events.txt")
                        if txt.exists():
                            log.info("events.txt создан: %d bytes", txt.stat().st_size)
                            if not xml_trace.exists():
                                converted_trace = (xml_trace, txt)
                        else:
                            log.warning("xml_to_txt: успех, но _events.txt не найден")
                    else:
                        log.warning("xml_to_txt exit=%d: %s", r.returncode, (r.stderr or "").strip()[:200])
                except _sp.TimeoutExpired:
                    log.warning("xml_to_txt timeout")
                except Exception as _e:
                    log.warning("xml_to_txt error: %s", _e)
            else:
                log.info("Пропускаю xml_to_txt: trace.xml слишком мал (%d bytes)",
                         xml_trace.stat().st_size if xml_trace.exists() else 0)
            result["status"] = "success"

        except ReadyWaitError as exc:
            log.error("Ошибка прогона %s: %s", run_id, exc)
            result.update(status="failed", timeout_stage="ready_wait", error=str(exc))
        except Exception as exc:
            log.error("Ошибка прогона %s: %s", run_id, exc, exc_info=True)
            result["status"] = "failed"
            result["error"] = str(exc)
            # Пытаемся забрать логи для диагностики: runner_stdout/stderr
            # (создаются сразу при Start-Process) + guest_runner.log
            # (подробный DEBUG-лог из work_dir, если процесс успел его завести).
            # С ретраями — канал vmrun/VMware Tools периодически даёт
            # "Unknown error" под нагрузкой, без повторов диагностика
            # молча терялась именно тогда, когда нужнее всего.
            try:
                diag_dir = (
                    self.cfg.HOST_OUTPUT_DIR
                    / self.cfg.VM_LABEL
                    / result.get("sample_id", run_id)
                    / run_id
                )
                diag_dir.mkdir(parents=True, exist_ok=True)
                diag_files = [
                    (f"{self.cfg.GUEST_RUNNER_DIR}\\runner_stdout_{run_id}.log",
                     f"runner_stdout_{run_id}.log"),
                    (f"{self.cfg.GUEST_RUNNER_DIR}\\runner_stderr_{run_id}.log",
                     f"runner_stderr_{run_id}.log"),
                    (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\guest_runner.log",
                     "guest_runner.log"),
                ]
                RETRIES, BACKOFF_SEC = 3, 5
                for gpath, lname in diag_files:
                    exists = False
                    for attempt in range(1, RETRIES + 1):
                        try:
                            exists = self.vm.file_exists_in_guest(gpath)
                            break
                        except Exception as e:
                            log.warning("  диагностика file_exists(%s) попытка %d/%d: %s",
                                        lname, attempt, RETRIES, e)
                            if attempt < RETRIES:
                                time.sleep(BACKOFF_SEC)
                    if not exists:
                        log.warning("  диагностика: %s отсутствует в госте", lname)
                        continue
                    for attempt in range(1, RETRIES + 1):
                        if self.vm.copy_from_guest(
                            gpath, str(diag_dir / lname), timeout=self.cfg.TOOLS_PROBE_TIMEOUT,
                        ):
                            log.info("  диагностика: %s скопирован", lname)
                            break
                        log.warning("  диагностика copy(%s) попытка %d/%d не удалась",
                                    lname, attempt, RETRIES)
                        if attempt < RETRIES:
                            time.sleep(BACKOFF_SEC)
            except Exception as de:
                log.warning("Диагностика: %s", de)

        finally:
            try:
                if result.get("timeout_stage") or self.vm.is_running():
                    self.vm.stop(hard=True)
            except Exception as e:
                log.warning("Не удалось выключить VM: %s", e)
                result.update(status="failed", vm_stop_error=str(e))

            # Резервное восстановление через прямое монтирование диска --
            # безусловно, независимо от того, был ли успех или исключение
            # выше: покрывает и тотальный отказ (gunra/dragonforce, гостевая
            # ОС не отвечает вообще), и точечные пропуски отдельных файлов
            # при формально успешном прогоне (Venus). VM уже выключена
            # строкой выше, значит диск свободен для монтирования.
            try:
                sample_id_safe = result.get("sample_id", run_id)
                rescue_run_dir = self.cfg.HOST_OUTPUT_DIR / self.cfg.VM_LABEL / sample_id_safe / run_id
                rescue_etl_dir = rescue_run_dir / "trace"
                rescue_run_dir.mkdir(parents=True, exist_ok=True)
                rescue_etl_dir.mkdir(parents=True, exist_ok=True)

                standard_artifacts = [
                    (f"{self.cfg.GUEST_RUNNER_DIR}\\runner_stdout_{run_id}.log",
                     rescue_run_dir / f"runner_stdout_{run_id}.log"),
                    (f"{self.cfg.GUEST_RUNNER_DIR}\\runner_stderr_{run_id}.log",
                     rescue_run_dir / f"runner_stderr_{run_id}.log"),
                    (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\guest_runner.log",
                     rescue_run_dir / "guest_runner.log"),
                    (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\metadata.json",
                     rescue_run_dir / "metadata.json"),
                    (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\smoke_test.json",
                     rescue_run_dir / "smoke_test.json"),
                    (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\READY_FOR_PULL.json",
                     rescue_run_dir / "READY_FOR_PULL.json"),
                    (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\markers.jsonl",
                     rescue_etl_dir / "markers.jsonl"),
                    (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\{sample_id_safe}_trace.xml",
                     rescue_etl_dir / f"{sample_id_safe}_trace.xml"),
                ]
                # Успешная конвертация могла штатно удалить исходный XML.
                if converted_trace is not None:
                    source_xml, events_txt = converted_trace
                    if events_txt.is_file() and events_txt.stat().st_size > 0:
                        standard_artifacts = [(g, d) for g, d in standard_artifacts if d != source_xml]
                missing = [(g, d) for g, d in standard_artifacts
                           if not d.exists() or d.stat().st_size == 0]
                if missing and not (result.get("timeout_stage") or result.get("vm_stop_error")):
                    log.info("Обнаружено %d недостающих файлов, пробую disk-rescue...",
                             len(missing))
                    rescued = self._disk_mount_rescue(missing)
                    if rescued:
                        result.setdefault("pulled_files", {}).update(rescued)
            except Exception as e:
                log.warning("disk-rescue: не удалось выполнить восстановление: %s", e)

            result["finished_at"] = datetime.now(timezone.utc).isoformat()

        return result

    # ------------------------------------------------------------------
    # Multi-Launcher: перебор методов запуска для диагностики anti-sandbox
    # ------------------------------------------------------------------
    # Полная матрица методов и их характеристика (родитель процесса).
    # "parent" — информационное поле, реальный родитель зависит от ОС/версии.
    _ALL_LAUNCH_METHODS = {
        "createprocess": "python.exe (прямой CreateProcessW, baseline)",
        "cmd":           "cmd.exe (cmd /c wrapper)",
        "powershell":    "powershell.exe (& 'sample.exe')",
        "shellexecute":  "explorer/Shell (ShellExecuteW, как двойной клик)",
        "wmi":           "wmiprvse.exe (WMI Win32_Process.Create)",
        "schtask":       "svchost.exe (Task Scheduler /run)",
        "explorer":      "explorer.exe (.lnk + ShellExecuteW)",
        "no_suspend":    "python.exe без CREATE_SUSPENDED",
        "shell_wrap":    "cmd.exe (shell_wrap через CreateProcessW)",
        "desktop":       "python.exe с WinSta0\\Default desktop",
    }

    def _run_multi_launcher_sample(self, sample: dict) -> dict:
        """
        Прогоняет один сэмпл всеми указанными методами запуска, откатывая
        снапшот перед каждым. После всех прогонов пишет multi_launcher_summary.json
        в папку первого успешного run или в папку последнего прогона.

        Поле "multi_launcher" в записи test_plan:
          {
            "enabled": true,
            "methods": ["createprocess", "cmd", "powershell", "shellexecute",
                        "wmi", "schtask", "explorer"],
            "success_min_xml_bytes": 102400,   // 100 КБ (default)
            "success_min_marker_lines": 3       // default: есть start+pid+stop
          }

        Возвращает агрегированный result-dict (статус последнего прогона) + поле
        "multi_launcher_summary" с результатами по каждому методу.
        """
        ml_cfg = sample.get("multi_launcher", {})
        methods = ml_cfg.get("methods", list(self._ALL_LAUNCH_METHODS.keys())[:7])
        min_xml  = ml_cfg.get("success_min_xml_bytes",    100 * 1024)  # 100 КБ
        min_mkrs = ml_cfg.get("success_min_marker_lines", 3)

        log.info("=== Multi-Launcher: %d методов для %s ===",
                 len(methods), sample.get("sample_id", "?"))

        summary = {
            "sample_id":          sample.get("sample_id"),
            "methods_attempted":  methods,
            "results":            {},
            "successful_methods": [],
            "best_method":        None,
        }
        last_result = {}

        for method in methods:
            log.info("--- Multi-Launcher: метод '%s' ---", method)

            # Строим синтетический sample-dict с нужным launch_method.
            # Для "no_suspend"/"shell_wrap"/"desktop" выставляем соответствующий флаг,
            # а launch_method оставляем "createprocess".
            synthetic = dict(sample)
            synthetic.pop("multi_launcher", None)  # убираем чтобы run_one не зациклился

            # Уникальный sample_id чтобы результаты каждого метода сохранялись
            # в отдельной подпапке и не перетирали друг друга.
            base_id = sample.get("sample_id", "sample")
            synthetic["sample_id"] = f"{base_id}__ml_{method}"

            # Сброс флагов — ставим только нужный
            synthetic.pop("no_suspend",    None)
            synthetic.pop("shell_wrap",    None)
            synthetic.pop("desktop",       None)
            synthetic.pop("launch_method", None)

            if method == "no_suspend":
                synthetic["launch_method"] = "createprocess"
                synthetic["no_suspend"]    = True
            elif method == "shell_wrap":
                synthetic["launch_method"] = "createprocess"
                synthetic["shell_wrap"]    = True
            elif method == "desktop":
                synthetic["launch_method"] = "createprocess"
                synthetic["desktop"]       = True
            else:
                synthetic["launch_method"] = method

            # Экспериментальный отчёт измеряет исходный размер XML.
            result = self.run_one(synthetic, keep_trace_xml=True)
            last_result = result

            # Оцениваем успешность по размеру trace.xml и числу строк markers.jsonl
            host_run_dir = Path(result.get("host_run_dir", ""))
            xml_size   = 0
            mkr_lines  = 0
            if host_run_dir.exists():
                trace_dir = host_run_dir / "trace"
                xmls = list(trace_dir.glob("*_trace.xml")) if trace_dir.exists() else []
                if xmls:
                    xml_size = xmls[0].stat().st_size
                mkr = trace_dir / "markers.jsonl" if trace_dir.exists() else None
                if mkr and mkr.exists():
                    try:
                        mkr_lines = sum(1 for ln in mkr.read_text(encoding="utf-8").splitlines() if ln.strip())
                    except Exception:
                        pass

            success = (xml_size >= min_xml) and (mkr_lines >= min_mkrs)

            summary["results"][method] = {
                "success":         success,
                "run_id":          result.get("run_id"),
                "host_run_dir":    str(host_run_dir),
                "xml_size_bytes":  xml_size,
                "xml_size_mb":     round(xml_size / (1024 * 1024), 2),
                "marker_lines":    mkr_lines,
                "exit_status":     result.get("status"),
                "parent_hint":     self._ALL_LAUNCH_METHODS.get(method, method),
            }

            if success:
                summary["successful_methods"].append(method)
                log.info(
                    "Multi-Launcher [%s] SUCCESS: xml=%.1f МБ, markers=%d",
                    method, xml_size / (1024 * 1024), mkr_lines,
                )
            else:
                log.info(
                    "Multi-Launcher [%s] FAIL: xml=%.1f КБ, markers=%d",
                    method, xml_size / 1024, mkr_lines,
                )

        # Лучший метод — по размеру XML (больше событий = богаче трасса)
        if summary["successful_methods"]:
            summary["best_method"] = max(
                summary["successful_methods"],
                key=lambda m: summary["results"][m]["xml_size_bytes"],
            )
            log.info(
                "Multi-Launcher итог: %d/%d методов успешны, лучший → %s",
                len(summary["successful_methods"]), len(methods), summary["best_method"],
            )
        else:
            log.warning(
                "Multi-Launcher итог: НИ ОДИН из %d методов не дал достаточной трассы "
                "(xml>%d байт + markers>%d строк)", len(methods), min_xml, min_mkrs,
            )

        # Пишем summary рядом с последним прогоном
        try:
            summary_dir = Path(last_result.get("host_run_dir", "")) if last_result else None
            if summary_dir and summary_dir.exists():
                # Поднимаемся на уровень sample_id, чтобы summary был рядом со всеми прогонами
                # sns_runs/{vm_label}/{sample_id}__ml_{method}/{run_id}/ → поднимаемся на 2
                parent = summary_dir.parent.parent
                parent.mkdir(parents=True, exist_ok=True)
                summary_path = parent / f"{sample.get('sample_id', 'sample')}_ml_summary.json"
                summary_path.write_text(
                    json.dumps(summary, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
                log.info("Multi-Launcher summary: %s", summary_path)
                last_result["multi_launcher_summary_path"] = str(summary_path)
        except Exception as e:
            log.warning("Не удалось записать ml_summary.json: %s", e)

        last_result["multi_launcher_summary"] = summary
        return last_result

    # ------------------------------------------------------------------
    # Batch
    # ------------------------------------------------------------------
    def run_batch(self, test_plan_path: str) -> list:
        with open(test_plan_path, encoding="utf-8") as f:
            plan = json.load(f)

        samples = plan if isinstance(plan, list) else plan.get("samples", [])
        if not samples:
            log.error("test_plan пустой или имеет неправильный формат.")
            sys.exit(1)

        log.info("test_plan загружен: %d samples", len(samples))

        results = []
        manifest_path = self.cfg.HOST_OUTPUT_DIR / "batch_manifest.json"

        for i, sample in enumerate(samples, 1):
            log.info("--- Sample %d/%d: %s ---", i, len(samples), sample.get("sample_id", "?"))

            ml_cfg = sample.get("multi_launcher", {})
            if ml_cfg.get("enabled", False):
                r = self._run_multi_launcher_sample(sample)
            else:
                r = self.run_one(sample)
            results.append(r)
            # Пишем manifest после каждого прогона, чтобы не терять прогресс
            manifest_path.write_text(
                json.dumps(results, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

        ok = sum(1 for r in results if r["status"] == "success")
        log.info("Batch завершён: %d/%d успешно. Manifest: %s", ok, len(results), manifest_path)
        return results

    # ------------------------------------------------------------------
    # Вспомогательные методы
    # ------------------------------------------------------------------
    def _wait_for_ready(self, guest_flag: str) -> None:
        log.info("Ожидание READY_FOR_PULL.json (timeout=%ds) ...", self.cfg.READY_TIMEOUT)
        last_info = time.monotonic()
        deadline = last_info + self.cfg.READY_TIMEOUT
        failures = 0
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                if self.vm.file_exists_in_guest(
                    guest_flag, timeout=min(self.cfg.TOOLS_PROBE_TIMEOUT, remaining),
                ):
                    log.info("READY_FOR_PULL.json найден!")
                    return
            except OSError as exc:
                failures += 1
                log.warning("Проверка READY_FOR_PULL не удалась (%d/3): %s", failures, exc)
                if failures == 3:
                    raise ReadyWaitError("VMware Tools: три ошибки подряд при проверке READY_FOR_PULL") from exc
            else:
                failures = 0
            now = time.monotonic()
            remaining = deadline - now
            if now - last_info >= 30:
                log.info("Ждём READY_FOR_PULL ... (осталось ~%ds)", remaining)
                last_info = now
            if remaining > 0:
                time.sleep(min(self.cfg.POLL_INTERVAL, remaining))
        raise ReadyWaitError(
            f"READY_FOR_PULL не появился за {self.cfg.READY_TIMEOUT} секунд."
        )

    def _pull_artifacts(
        self,
        run_id: str,
        host_run_dir: Path,
        host_etl_dir: Path,
        sample_id: str,
    ) -> dict:
        """
        Структура на хосте:
          sns_runs/{vm_label}/{sample_id}/
            metadata.json
            smoke_test.json
            READY_FOR_PULL.json
            guest_runner.log
            trace/
              markers.jsonl
              {sample_id}_trace.xml   ← отфильтрованный по маркерам (start<=t<=stop)

        Note: {sample_id}_full.xml остаётся в госте и НЕ забирается на хост.
        Полный XML нужен только внутри гостя для потоковой фильтрации.
        VM всё равно откатывается на снапшот — файл исчезнет.
        """
        artifact_map = [
            # служебные файлы — в корень папки образца
            (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\metadata.json",      host_run_dir),
            (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\smoke_test.json",     host_run_dir),
            (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\READY_FOR_PULL.json", host_run_dir),
            (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\guest_runner.log",    host_run_dir),
            # трасса и маркеры — в подпапку trace/
            (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\markers.jsonl",       host_etl_dir),
            (f"{self.cfg.GUEST_WORK_DIR}\\{run_id}\\{sample_id}_trace.xml", host_etl_dir),
            
        ]

        deadline = time.monotonic() + self.cfg.ARTIFACT_PULL_TIMEOUT
        retries, backoff_sec = 3, 5

        def remaining_time() -> float:
            return max(0.0, deadline - time.monotonic())

        results = {}
        for guest_path, dest_dir in artifact_map:
            filename = guest_path.split("\\")[-1]
            dest_path = dest_dir / filename

            exists = False
            for attempt in range(1, retries + 1):
                remaining = remaining_time()
                if not remaining:
                    break
                try:
                    exists = self.vm.file_exists_in_guest(
                        guest_path, timeout=min(self.cfg.TOOLS_PROBE_TIMEOUT, remaining),
                    )
                    break
                except OSError as exc:
                    log.warning("Проверка %s (%d/%d): %s", filename, attempt, retries, exc)
                    if attempt < retries:
                        time.sleep(min(backoff_sec, remaining_time()))

            if not exists:
                results[filename] = "missing" if remaining_time() else "timeout"
                log.warning("%s: %s", filename, results[filename])
                continue

            ok = False
            temporary = dest_path.with_name(f".{filename}.part")
            for attempt in range(1, retries + 1):
                remaining = remaining_time()
                if not remaining:
                    break
                try:
                    if self.vm.copy_from_guest(guest_path, str(temporary), timeout=remaining):
                        temporary.replace(dest_path)
                        ok = True
                        break
                    log.warning("Копирование %s не удалось (%d/%d)", filename, attempt, retries)
                finally:
                    temporary.unlink(missing_ok=True)
                if attempt < retries:
                    time.sleep(min(backoff_sec, remaining_time()))

            if ok:
                log.info("OK: %s → %s/", filename, dest_dir.name)
                results[filename] = "ok"
            else:
                results[filename] = "error" if remaining_time() else "timeout"
                log.error("%s: %s", filename, results[filename])

        ok_count = sum(1 for v in results.values() if v == "ok")
        log.info("Pull завершён: %d/%d файлов.", ok_count, len(artifact_map))
        return results


# ---------------------------------------------------------------------------
# Smoke-тест VMware среды
# ---------------------------------------------------------------------------
def smoke_test(cfg: Config) -> None:
    log.info("=== Smoke-тест VMware окружения ===")

    # 1. vmrun доступен
    vm = VMwareController(cfg.VMX_PATH, cfg.GUEST_USER, cfg.GUEST_PASSWORD, cfg.VMRUN)
    log.info("vmrun найден: %s", cfg.VMRUN)

    # 2. .vmx файл существует
    if os.path.isfile(cfg.VMX_PATH):
        log.info(".vmx файл найден: %s", cfg.VMX_PATH)
    else:
        log.error(".vmx файл НЕ найден: %s", cfg.VMX_PATH)

    # 3. Список snapshot-ов
    try:
        snapshots = vm.list_snapshots()
        log.info("Snapshot-ы в VM: %s", snapshots)
        if cfg.CLEAN_SNAPSHOT in snapshots:
            log.info("Snapshot '%s' — OK", cfg.CLEAN_SNAPSHOT)
        else:
            log.warning(
                "Snapshot '%s' НЕ НАЙДЕН. Создай его в VMware Workstation.",
                cfg.CLEAN_SNAPSHOT,
            )
    except Exception as e:
        log.error("Не удалось получить список snapshot-ов: %s", e)

    # 4. Статус VM
    try:
        running = vm.is_running()
        log.info("VM сейчас запущена: %s", running)
    except Exception as e:
        log.error("Не удалось получить статус VM: %s", e)

    # 5. HOST_OUTPUT_DIR
    try:
        cfg.HOST_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        log.info("HOST_OUTPUT_DIR доступна: %s", cfg.HOST_OUTPUT_DIR)
    except Exception as e:
        log.error("Проблема с HOST_OUTPUT_DIR: %s", e)

    log.info("=== Smoke-тест завершён ===")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="VMware Host Orchestrator PoC (Linux host, пункт 10.1)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры:
  # Проверить окружение (VM не трогает):
  python host_orchestrator_poc.py --smoke

  # Прогнать test_plan.json:
  python host_orchestrator_poc.py --test-plan test_plan.json

  # Переопределить .vmx и output:
  python host_orchestrator_poc.py --vmx /path/to/Win10.vmx --output-dir /data/runs

  # Использовать внешний конфиг-файл:
  python host_orchestrator_poc.py --config vmware_config.json
""",
    )
    parser.add_argument("--test-plan", default="test_plan.json", help="Путь к test_plan.json")
    parser.add_argument("--config", default="vmware_config.json",
                        help="JSON-файл с настройками (переопределяет Config)")
    parser.add_argument("--smoke", action="store_true",
                        help="Только проверить vmrun/snapshot/пути (VM не запускает)")
    parser.add_argument("--vmx", help="Путь к .vmx файлу (переопределяет конфиг)")
    parser.add_argument("--output-dir", help="Директория для артефактов на host")
    parser.add_argument("--snapshot", help="Имя clean snapshot")
    parser.add_argument("--vm-label", default=None,
                        help="Метка VM: имя подпапки в sns_runs (например vm_a_5min)")
    parser.add_argument("--duration-override", type=int, default=0,
                        help="Перебить duration_sec из test_plan (сек). 0 = не перебивать")
    parser.add_argument("--debug", action="store_true", help="Включить DEBUG логирование")
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)
        log.debug("DEBUG режим включён.")

    # Загружаем конфиг
    cfg = Config.from_file(args.config, require_guest_password=not args.smoke)

    # CLI переопределения
    if args.vmx:
        cfg.VMX_PATH = args.vmx
    if args.output_dir:
        cfg.HOST_OUTPUT_DIR = Path(args.output_dir)
    if args.snapshot:
        cfg.CLEAN_SNAPSHOT = args.snapshot
    if args.vm_label:
        cfg.VM_LABEL = args.vm_label
    if args.duration_override:
        cfg.DURATION_OVERRIDE = args.duration_override

    if args.smoke:
        smoke_test(cfg)
        return

    # Проверяем test_plan
    if not os.path.exists(args.test_plan):
        # Создаём пример для первого запуска
        example = [
            {
                "sample_id": "notepad_poc_001",
                "exe": "C:\\Windows\\System32\\notepad.exe",
                "name": "Notepad_PoC_run_001",
                "label": "legitimate",
                "family": None,
                "args": [],
                "duration_sec": 10,
            },
            {
                "sample_id": "cmd_poc_001",
                "exe": "C:\\Windows\\System32\\cmd.exe",
                "name": "CMD_PoC_run_001",
                "label": "legitimate",
                "family": None,
                "args": ["/c", "dir C:\\"],
                "duration_sec": 15,
            },
        ]
        with open(args.test_plan, "w", encoding="utf-8") as f:
            json.dump(example, f, indent=2, ensure_ascii=False)
        log.info("Создан пример test_plan.json: %s", args.test_plan)

    orch = HostOrchestrator(cfg)
    orch.run_batch(args.test_plan)


if __name__ == "__main__":
    main()
