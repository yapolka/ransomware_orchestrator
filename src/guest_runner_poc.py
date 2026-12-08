"""
guest_runner_poc.py  (версия 6)

Pipeline для боевых сэмплов и легитимных программ:

  Для боевых сэмплов (поле "archive" в конфиге):
    1. Читает конфиг (archive, rans_dir, archive_password)
    2. Распаковывает 7z архив через 7z.exe с паролем
    3. Находит исполняемый файл внутри (без расширения), добавляет .exe
    4. marker START
    5. CreateProcess(CREATE_SUSPENDED) → PID
    6. marker PID
    7. ResumeThread → wait/timeout
    8. marker STOP
    9. Копирует сырой ETL → {sample_id}.etl

  Для легитимных (нет поля "archive"):
    Шаги 4-9 сразу, sample_exe берётся из конфига напрямую.

  10. metadata.json, smoke_test.json
  11. READY_FOR_PULL.json
"""

import ctypes
import ctypes.wintypes
import json
import logging
import os
import shutil
import subprocess
import argparse
import threading
from datetime import datetime, timezone
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("guest_runner")

# ---------------------------------------------------------------------------
# Пути
# ---------------------------------------------------------------------------
SNS_MARKER_EXE  = r"C:\tools\sns_trace_marker\sns_trace_marker\sns_trace_marker.exe"
SNS_SESSION     = "SnTrace"
SNTRACE_LOG_DIR = r"C:\ProgramData\Security Code\Secret Net Studio\Logs"
SEVEN_ZIP_EXE   = r"C:\Program Files\7-Zip\7z.exe"
TRACERPT_EXE    = r"C:\Windows\System32\tracerpt.exe"
LOGMAN_EXE      = r"C:\Windows\System32\logman.exe"

# Папка с архивами шифровальщиков
RANS_DIR        = r"C:\Users\admin_ansible\Desktop\rans_real\rans"

# ---------------------------------------------------------------------------
# Windows API
# ---------------------------------------------------------------------------
CREATE_SUSPENDED   = 0x00000004
CREATE_NEW_CONSOLE = 0x00000010
WAIT_TIMEOUT       = 0x00000102

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb",              ctypes.wintypes.DWORD),
        ("lpReserved",      ctypes.wintypes.LPWSTR),
        ("lpDesktop",       ctypes.wintypes.LPWSTR),
        ("lpTitle",         ctypes.wintypes.LPWSTR),
        ("dwX",             ctypes.wintypes.DWORD),
        ("dwY",             ctypes.wintypes.DWORD),
        ("dwXSize",         ctypes.wintypes.DWORD),
        ("dwYSize",         ctypes.wintypes.DWORD),
        ("dwXCountChars",   ctypes.wintypes.DWORD),
        ("dwYCountChars",   ctypes.wintypes.DWORD),
        ("dwFillAttribute", ctypes.wintypes.DWORD),
        ("dwFlags",         ctypes.wintypes.DWORD),
        ("wShowWindow",     ctypes.wintypes.WORD),
        ("cbReserved2",     ctypes.wintypes.WORD),
        ("lpReserved2",     ctypes.wintypes.LPBYTE),
        ("hStdInput",       ctypes.wintypes.HANDLE),
        ("hStdOutput",      ctypes.wintypes.HANDLE),
        ("hStdError",       ctypes.wintypes.HANDLE),
    ]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess",    ctypes.wintypes.HANDLE),
        ("hThread",     ctypes.wintypes.HANDLE),
        ("dwProcessId", ctypes.wintypes.DWORD),
        ("dwThreadId",  ctypes.wintypes.DWORD),
    ]

kernel32.CreateProcessW.restype  = ctypes.wintypes.BOOL
kernel32.CreateProcessW.argtypes = [
    ctypes.wintypes.LPCWSTR, ctypes.wintypes.LPWSTR,
    ctypes.c_void_p, ctypes.c_void_p,
    ctypes.wintypes.BOOL, ctypes.wintypes.DWORD,
    ctypes.c_void_p, ctypes.wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
]
kernel32.ResumeThread.restype         = ctypes.wintypes.DWORD
kernel32.ResumeThread.argtypes        = [ctypes.wintypes.HANDLE]
kernel32.WaitForSingleObject.restype  = ctypes.wintypes.DWORD
kernel32.WaitForSingleObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]
kernel32.GetExitCodeProcess.restype   = ctypes.wintypes.BOOL
kernel32.GetExitCodeProcess.argtypes  = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]
kernel32.TerminateProcess.restype     = ctypes.wintypes.BOOL
kernel32.TerminateProcess.argtypes    = [ctypes.wintypes.HANDLE, ctypes.wintypes.UINT]
kernel32.CloseHandle.restype          = ctypes.wintypes.BOOL
kernel32.CloseHandle.argtypes         = [ctypes.wintypes.HANDLE]

# --- Диагностика сессии/интерактивности запуска -----------------------------
# Нужно проверить гипотезу: "gunra шифрует при ручном запуске, но не через
# оркестратор" -- частая причина у ransomware-семей с anti-sandbox-проверками
# -- запуск НЕ в интерактивной сессии/рабочем столе (session 0 или сессия,
# отличная от активной консольной), что легко детектируется самим сэмплом.
try:
    kernel32.ProcessIdToSessionId.restype  = ctypes.wintypes.BOOL
    kernel32.ProcessIdToSessionId.argtypes = [ctypes.wintypes.DWORD, ctypes.POINTER(ctypes.wintypes.DWORD)]
    kernel32.WTSGetActiveConsoleSessionId.restype  = ctypes.wintypes.DWORD
    kernel32.WTSGetActiveConsoleSessionId.argtypes = []
    kernel32.GetCurrentProcessId.restype  = ctypes.wintypes.DWORD
    kernel32.GetCurrentProcessId.argtypes = []
    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _user32.GetForegroundWindow.restype  = ctypes.wintypes.HWND
    _user32.GetForegroundWindow.argtypes = []
except Exception as _e:  # pragma: no cover -- не должно случиться на Windows
    _user32 = None
    log.warning("Не удалось подключить диагностику сессии: %s", _e)

# shell32 — нужен для launch_method="shellexecute" (ShellExecuteW имитирует
# двойной клик: родитель процесса explorer.exe, сессия/рабочий стол
# интерактивные автоматически — максимально близко к ручному запуску).
try:
    _shell32_launch = ctypes.WinDLL("shell32", use_last_error=True)
    _shell32_launch.ShellExecuteW.restype  = ctypes.wintypes.HINSTANCE
    _shell32_launch.ShellExecuteW.argtypes = [
        ctypes.wintypes.HWND,
        ctypes.wintypes.LPCWSTR,  # lpOperation
        ctypes.wintypes.LPCWSTR,  # lpFile
        ctypes.wintypes.LPCWSTR,  # lpParameters
        ctypes.wintypes.LPCWSTR,  # lpDirectory
        ctypes.c_int,             # nShowCmd
    ]
except Exception as _e:
    _shell32_launch = None
    log.warning("Не удалось подключить shell32 для ShellExecuteW: %s", _e)


def log_launch_environment_diagnostics() -> dict:
    """
    Логирует (не меняет поведение!) сессию, в которой реально работает сам
    guest_runner_poc.py в момент запуска сэмпла: session id процесса,
    активная консольная сессия, наличие foreground-окна. Если session id
    процесса != активной консольной сессии -- значит детонация идёт НЕ на
    видимом интерактивном рабочем столе, что для некоторых сэмплов может
    значить другое поведение (anti-sandbox проверка интерактивности), чем
    при ручном запуске с залогиненного рабочего стола.
    Результат кладётся в run_info/metadata.json как "launch_env_diag", чтобы
    можно было сверять по прогонам без необходимости лезть в VM руками.
    """
    info: dict = {}
    try:
        our_pid = kernel32.GetCurrentProcessId()
        sess = ctypes.wintypes.DWORD(0)
        if kernel32.ProcessIdToSessionId(our_pid, ctypes.byref(sess)):
            info["our_session_id"] = sess.value
    except Exception as e:
        info["our_session_id_error"] = str(e)
    try:
        info["active_console_session_id"] = kernel32.WTSGetActiveConsoleSessionId()
    except Exception as e:
        info["active_console_session_id_error"] = str(e)
    try:
        if _user32:
            fg = _user32.GetForegroundWindow()
            info["has_foreground_window"] = bool(fg)
    except Exception as e:
        info["foreground_window_error"] = str(e)

    log.info("Диагностика сессии запуска: %s", info)
    our_sess = info.get("our_session_id")
    active_sess = info.get("active_console_session_id")
    if our_sess is not None and active_sess is not None and our_sess != active_sess:
        log.warning(
            "guest_runner работает в сессии %s, а активная консольная сессия "
            "-- %s. Детонация идёт НЕ в интерактивном рабочем столе -- "
            "некоторые сэмплы (кандидат: gunra) могут вести себя иначе "
            "(anti-sandbox проверка интерактивности/foreground-окна), чем "
            "при ручном запуске с реального рабочего стола.",
            our_sess, active_sess,
        )
    return info


# --- Process enumeration (Toolhelp32) --------------------------------------
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = -1  # ctypes сравнит правильно
PROCESS_TERMINATE           = 0x0001
PROCESS_QUERY_LIMITED_INFO  = 0x1000
PROCESS_SYNCHRONIZE         = 0x00100000
STILL_ACTIVE                = 0x103

MAX_PATH = 260

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize",              ctypes.wintypes.DWORD),
        ("cntUsage",            ctypes.wintypes.DWORD),
        ("th32ProcessID",       ctypes.wintypes.DWORD),
        ("th32DefaultHeapID",   ctypes.c_void_p),
        ("th32ModuleID",        ctypes.wintypes.DWORD),
        ("cntThreads",          ctypes.wintypes.DWORD),
        ("th32ParentProcessID", ctypes.wintypes.DWORD),
        ("pcPriClassBase",      ctypes.wintypes.LONG),
        ("dwFlags",             ctypes.wintypes.DWORD),
        ("szExeFile",           ctypes.wintypes.WCHAR * MAX_PATH),
    ]

kernel32.CreateToolhelp32Snapshot.restype  = ctypes.wintypes.HANDLE
kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
kernel32.Process32FirstW.restype  = ctypes.wintypes.BOOL
kernel32.Process32FirstW.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype   = ctypes.wintypes.BOOL
kernel32.Process32NextW.argtypes  = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.OpenProcess.restype  = ctypes.wintypes.HANDLE
kernel32.OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]


def enum_processes() -> list[dict]:
    """Возвращает [{pid, ppid, name}, ...] по всей системе."""
    result = []
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (0, INVALID_HANDLE_VALUE, 0xFFFFFFFF):
        return result
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            return result
        while True:
            result.append({
                "pid":  int(pe.th32ProcessID),
                "ppid": int(pe.th32ParentProcessID),
                "name": pe.szExeFile,
            })
            if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                break
    finally:
        kernel32.CloseHandle(snap)
    return result


def find_process_tree(root_pid: int, all_procs: list[dict] | None = None) -> list[dict]:
    """
    Возвращает [{pid, ppid, name}, ...] — корневой процесс и все его потомки
    (транзитивно). NB: PID могут переиспользоваться — это snapshot на момент вызова.
    """
    if all_procs is None:
        all_procs = enum_processes()
    by_ppid: dict[int, list[dict]] = {}
    for p in all_procs:
        by_ppid.setdefault(p["ppid"], []).append(p)

    tree: list[dict] = []
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        # Сам процесс
        for p in all_procs:
            if p["pid"] == pid:
                tree.append(p)
                break
        # Его дети
        for child in by_ppid.get(pid, []):
            stack.append(child["pid"])
    return tree


def is_process_alive(pid: int) -> bool:
    """Проверка через OpenProcess + GetExitCodeProcess."""
    h = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFO, False, pid
    )
    if not h:
        return False
    try:
        ec = ctypes.wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(h, ctypes.byref(ec)):
            return False
        return ec.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(h)


def terminate_process_tree(root_pid: int) -> int:
    """Убивает дерево процессов root_pid. Возвращает число убитых."""
    tree = find_process_tree(root_pid)
    killed = 0
    # Убиваем в обратном порядке — детей первыми
    for p in reversed(tree):
        pid = p["pid"]
        h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
        if not h:
            continue
        try:
            if kernel32.TerminateProcess(h, 1):
                killed += 1
        finally:
            kernel32.CloseHandle(h)
    return killed


# ---------------------------------------------------------------------------
# Распаковка 7z и подготовка exe
# ---------------------------------------------------------------------------
def prepare_sample(config: dict) -> str:
    """
    Распаковывает 7z архив шифровальщика и возвращает путь к .exe.
    Если в конфиге нет поля 'archive' — возвращает sample_exe напрямую.
    """
    archive_name = config.get("archive")
    if not archive_name:
        # Легитимный sample — exe указан напрямую
        return config["sample_exe"]

    rans_dir = config.get("rans_dir") or RANS_DIR
    # ВАЖНО: используем "ключ отсутствует" (default) отдельно от "ключ есть,
    # но пустая строка" (сознательно "без пароля") -- раньше `config.get(...)
    # or "infected"` путал эти два случая: явно заданный "" (для архивов без
    # пароля вообще) тоже подставлял "infected", ломая распаковку архивов,
    # которые в принципе не зашифрованы.
    password = config["archive_password"] if "archive_password" in config else "infected"
    archive_path = str(Path(rans_dir) / archive_name)

    if not os.path.exists(archive_path):
        raise FileNotFoundError(f"Архив не найден: {archive_path}")

    if not os.path.exists(SEVEN_ZIP_EXE):
        raise FileNotFoundError(f"7z.exe не найден: {SEVEN_ZIP_EXE}")

    # Имя папки = имя архива без .7z
    sample_id   = config["sample_id"]
    extract_dir = str(Path(rans_dir) / sample_id)

    log.info("Распаковываем: %s → %s", archive_name, extract_dir)
    r = subprocess.run(
        [
            SEVEN_ZIP_EXE, "x",
            archive_path,
            f"-o{extract_dir}",
            f"-p{password}",
            "-y",           # overwrite all
            "-aoa",         # overwrite mode
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"7z распаковка завершилась с ошибкой {r.returncode}: {r.stdout[-300:]}"
        )
    log.info("Распаковка успешна.")

    # Ищем файл внутри распакованной папки (без расширения или любой файл)
    extract_path = Path(extract_dir)
    candidates = [
        f for f in extract_path.iterdir()
        if f.is_file() and f.suffix.lower() not in (".txt", ".json", ".log")
    ]
    if not candidates:
        raise FileNotFoundError(
            f"Не найден исполняемый файл в {extract_dir}: {list(extract_path.iterdir())}"
        )

    if len(candidates) > 1:
        # В архиве больше одного файла — раньше здесь молча брался
        # candidates[0] (порядок iterdir() ничем не гарантирован), из-за
        # чего иногда выбирался не тот файл (DLL/конфиг/бинарник другой
        # архитектуры) и CreateProcess потом падал с непонятной
        # WinError=216 (ERROR_EXE_MACHINE_TYPE_MISMATCH) уже на этапе
        # запуска. Логируем все варианты, чтобы это было видно сразу.
        log.warning(
            "В архиве %s найдено %d файлов-кандидатов: %s",
            archive_name, len(candidates),
            [f"{f.name} ({f.stat().st_size}b)" for f in candidates],
        )
        # Предпочитаем файл, у которого уже есть расширение .exe
        exe_named = [f for f in candidates if f.suffix.lower() == ".exe"]
        if exe_named:
            candidates = exe_named
        else:
            # иначе — самый большой файл (эвристика: полезная нагрузка
            # обычно крупнее конфигов/лоадеров-заглушек)
            candidates = [max(candidates, key=lambda f: f.stat().st_size)]

    # Берём первый (после фильтрации выше — как правило единственный)
    raw_file = candidates[0]
    log.info("Найден файл: %s", raw_file.name)

    # Добавляем .exe если его нет
    if raw_file.suffix.lower() != ".exe":
        exe_path = raw_file.with_suffix(".exe")
        raw_file.rename(exe_path)
        log.info("Переименован → %s", exe_path.name)
    else:
        exe_path = raw_file
        log.info("Файл уже имеет .exe: %s", exe_path.name)

    # Санити-чек: похож ли файл вообще на валидный PE (MZ + PE-заголовок)?
    # Если нет — лучше упасть здесь с понятным сообщением, чем потом
    # ловить загадочный create_process_error_216/193 в run_sample_suspended.
    _MACHINE_NAMES = {
        0x014c: "I386 (x86-32)",
        0x8664: "AMD64 (x64)",
        0xAA64: "ARM64",
        0x01c4: "ARMNT (32-bit ARM)",
        0x0200: "IA64",
    }
    try:
        with open(exe_path, "rb") as _f:
            _head = _f.read(1024)
        if len(_head) < 64 or _head[:2] != b"MZ":
            log.error(
                "Выбранный файл %s не похож на PE-исполняемый (нет MZ-сигнатуры, "
                "первые байты: %r) — вероятно, в prepare_sample выбран не тот "
                "файл из архива", exe_path.name, _head[:16],
            )
            raise RuntimeError(
                f"{exe_path.name} не является валидным PE-файлом (нет MZ-сигнатуры)"
            )
        # e_lfanew (смещение PE-заголовка) лежит по offset 0x3C, 4 байта LE
        e_lfanew = int.from_bytes(_head[0x3C:0x40], "little")
        if 0 < e_lfanew < len(_head) - 6 and _head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
            machine = int.from_bytes(_head[e_lfanew + 4:e_lfanew + 6], "little")
            log.info(
                "PE machine type: 0x%04X (%s)",
                machine, _MACHINE_NAMES.get(machine, "неизвестно"),
            )
            # Помечаем архитектуру в config -- write_metadata() прокидывает
            # это в metadata.json, чтобы на этапе extract_features_*.py можно
            # было либо скорректировать энтропийные фичи для WOW64-записей,
            # либо подать архитектуру моделью как явный признак (см. бриф
            # "BlackBasta: 32-бит/64-бит" -- то же самое нужно и для gunra,
            # и для любого другого сэмпла, а не только для BlackBasta).
            config["pe_machine_type"] = f"0x{machine:04X}"
            config["pe_machine_name"] = _MACHINE_NAMES.get(machine, "неизвестно")
            config["is_wow64"] = (machine == 0x014C)
            # ПРЕДУПРЕЖДЕНИЕ: 32-bit (WOW64) сэмплы на x64 Windows не
            # перехватываются SnCDD напрямую. Трасса будет непустой ТОЛЬКО
            # если сэмпл инжектируется в 64-bit процесс (как Chaos→svchost).
            # Если сэмпл шифрует файлы самостоятельно в WOW64-пространстве —
            # events.txt будет содержать только чужие события из ETL-буфера
            # (подтверждено на BlackBastaRansomware_fff35c2: 2 прогона подряд,
            # pid сэмпла отсутствует среди всех событий trace.xml; та же
            # картина у BlackBastaRansomware_f039eaac... — трасса содержит
            # только фазу дроппера, дочерний процесс, куда уходит реальное
            # шифрование, SnCDD не видит вовсе).
            #
            # ИЗМЕНЕНО (2026-08-06): раньше здесь был жёсткий стоп ДО
            # детонации по умолчанию (после разбора BlackBasta f039/fff) --
            # экономил VM-время на заведомо непригодной для энтропийных фич
            # трассе, но как побочный эффект блокировал ЛЮБОЙ 32-bit сэмпл
            # целиком, включая такие, где сама цель прогона -- не финальные
            # энтропийные фичи, а, например, диагностика (проверялось на
            # gunra_..._diag_baseline -- сэмпл ни разу не был запущен, потому
            # что заблокирован тут же, до CreateProcess). Решение: 32-bit
            # сэмплы больше НЕ блокируются -- собираем их в датасет наравне
            # с 64-bit, архитектура помечена в config/metadata.json
            # (pe_machine_type/pe_machine_name/is_wow64) чуть выше, коррекцию
            # или явный признак архитектуры для модели делаем на этапе
            # extract_features_*.py, а не отбрасываем данные здесь.
            if machine == 0x014C:
                log.warning(
                    "32-bit (WOW64, 0x014C) сэмпл: %s. SnCDD не перехватывает "
                    "файловые операции такого процесса напрямую -- трасса "
                    "валидна без искажений только если сэмпл инжектируется в "
                    "64-bit процесс (как Chaos/Onyx → svchost); иначе "
                    "энтропийные фичи будут занижены транслятором WOW64 "
                    "(подтверждено на BlackBasta f039/fff). Прогон "
                    "продолжается -- архитектура помечена в metadata.json "
                    "(is_wow64=true) для последующей коррекции/учёта фичей.",
                    exe_path.name,
                )
        else:
            log.warning(
                "MZ-сигнатура есть, но PE-заголовок по e_lfanew=0x%X не найден "
                "(файл может быть повреждён или это не PE32/PE32+)", e_lfanew,
            )
    except OSError as _e:
        log.warning("Не удалось прочитать заголовок %s для проверки: %s", exe_path.name, _e)

    # ФИКС (найдено на ChaosRansomware/OnyxRansomware): если detonation_cwd не
    # задан явно в конфиге, часть боевых сэмплов падает необработанным
    # CLR-исключением (exit_code=0xE0434352) на этапе самокопирования/дропа,
    # если рабочая директория процесса -- не папка, где лежит сам exe (ранее
    # использовался snapshot_payload_100x30 по умолчанию). Подставляем папку
    # распаковки как cwd по умолчанию -- это устраняет краш (проверено вручную
    # на Chaos и Onyx: без фикса -- 0xE0434352 в первые секунды и 0 реальной
    # активности; с фиксом -- дроппер отрабатывает штатно, exit_code=1).
    if not config.get("detonation_cwd"):
        config["detonation_cwd"] = str(exe_path.parent)
        log.info(
            "detonation_cwd не задан явно, беру папку распаковки: %s",
            config["detonation_cwd"],
        )

    # ЗАЩИТА (2026-08-06, после разбора ChaosRansomware_954d8fcd...,
    # run_id=0da0f3dd-2e6a-4e6a-9c3c-bd3360dbc443): фикс выше срабатывал
    # только когда detonation_cwd вообще отсутствовал в конфиге. Но если
    # test_plan (например, унаследованный из старого шаблона ДО этого фикса)
    # ЯВНО указывает detonation_cwd на что-то другое -- например, на
    # payload-папку snapshot_payload_100x30 для варьирования набора файлов
    # (см. "Проблема №1" брифа) -- фикс выше не применяется вообще, и сэмпл
    # падает тем же 0xE0434352 ещё до какой-либо файловой активности
    # (именно это и произошло: detonation_cwd_used=snapshot_payload_100x30 в
    # metadata.json -> exit_code=0xE0434352, 0 файловой активности).
    #
    # ИЗМЕНЕНО: раньше принудительная подстановка папки exe применялась
    # только к известным cwd-чувствительным семьям (Chaos, Onyx -- где краш
    # уже подтверждён руками). Но само значение detonation_cwd=
    # snapshot_payload_100x30, скорее всего, попадает в config не потому,
    # что конкретно для Chaos/Onyx кто-то сознательно выбрал этот cwd, а
    # потому что это унаследованный дефолт из старого шаблона test_plan,
    # который может стоять и у любого другого сэмпла -- у остальных семей
    # он просто пока не пойман за руку тем же крашем, а не гарантированно
    # безопасен. Поэтому папка exe теперь принудительная для ЛЮБОГО
    # сэмпла, а не только для Chaos/Onyx. Если для какого-то конкретного
    # сэмпла точно известно, что нестандартный cwd ему безопасен и нужен --
    # используйте config["force_detonation_cwd"]=true в его записи
    # test_plan, чтобы обойти эту защиту.
    #
    # Варьировать payload между прогонами (Проблема №1 брифа) через
    # detonation_cwd в любом случае неправильный механизм -- это не то, что
    # реально контролирует, какие файлы сэмпл шифрует (большинство семей
    # сканируют Documents/Downloads/... независимо от cwd). Правильный путь
    # -- физическое размещение варьируемого набора файлов в целевых папках
    # жертвы, см. открытый пункт "workload.selection -- задокументированное
    # намерение, а не рабочий механизм" в blackbasta_findings.md.
    _safe_cwd = str(exe_path.parent)
    if config["detonation_cwd"] != _safe_cwd:
        log.warning(
            "detonation_cwd=%r указывает не на папку exe (сэмпл: %s, "
            "семья: %r) -- на Chaos/Onyx это подтверждённая причина краша "
            "0xE0434352, для остальных семей риск не проверен, но и не "
            "исключён (значение похоже на унаследованный дефолт из старого "
            "шаблона test_plan, а не на сознательный выбор именно для "
            "этого сэмпла). Принудительно переключаю на %r. Если для этого "
            "конкретного сэмпла точно известно, что другой cwd безопасен -- "
            'установите config["force_detonation_cwd"]=true в его записи '
            "test_plan.",
            config["detonation_cwd"], exe_path.name, config.get("family"),
            _safe_cwd,
        )
        if not config.get("force_detonation_cwd", False):
            config["detonation_cwd"] = _safe_cwd

    return str(exe_path)


# ---------------------------------------------------------------------------
# sns_marker_tracer
# ---------------------------------------------------------------------------
def _run_marker(args: list, timeout: int = 15) -> bool:
    if not os.path.exists(SNS_MARKER_EXE):
        log.warning("sns_marker_tracer не найден: %s", SNS_MARKER_EXE)
        return False
    cmd = [SNS_MARKER_EXE] + args
    log.info("marker: %s", " ".join(str(x) for x in cmd))
    try:
        r = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True)
        if r.returncode != 0:
            log.warning("marker exit=%d stderr=%s", r.returncode, r.stderr.strip()[:200])
            return False
        return True
    except Exception as e:
        log.warning("marker error: %s", e)
        return False


def marker_start(out: str, config: dict, sample_exe: str) -> bool:
    """
    Записывает TestStart-маркер в markers.jsonl.

    ПАТЧ (проблема BlackBasta_fff35c2): _run_marker() возвращал True при
    exit=0, но не проверял, что маркер реально дописался в файл. Если
    sns_trace_marker отработал (exit=0), но запись ушла НЕ в тот файл /
    не записалась из-за буферизации / рейс-кондишна при одновременном
    завершении другого прогона — filter_xml_by_markers() получал пустой
    markers.jsonl и выхватывал произвольный временной срез из общей
    SnTrace.etl-сессии. Отсюда LoadError у BlackBasta: 77 строк, всё
    чужие PID.

    Фикс: после вызова _run_marker() читаем markers.jsonl и проверяем, что
    там действительно появилось событие TestStart с нашим run_id. При
    неудаче — ещё две попытки с задержкой 0.5с перед каждой.
    """
    import time as _t

    def _call() -> bool:
        return _run_marker([
            "start",
            "--session",     SNS_SESSION,
            "--out",         out,
            "--run-id",      config["run_id"],
            "--sample-id",   config["sample_id"],
            "--sample-name", config.get("sample_name", config["sample_id"]),
            "--sample-path", sample_exe,
            "--label",       config.get("label", "unknown"),
            "--family",      config.get("family") or "none",
        ])

    def _verify() -> bool:
        """Проверяем, что TestStart с нашим run_id реально оказался в файле."""
        try:
            with open(out, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    if (str(obj.get("event", "")).lower() == "teststart"
                            and str(obj.get("run_id", "")) == config["run_id"]):
                        return True
        except FileNotFoundError:
            pass
        except Exception as e:
            log.warning("marker_start verify error: %s", e)
        return False

    MARKER_RETRIES = 3
    for attempt in range(1, MARKER_RETRIES + 1):
        if attempt > 1:
            _t.sleep(0.5)
        ok = _call()
        if ok and _verify():
            if attempt > 1:
                log.info("marker_start: OK на попытке %d", attempt)
            return True
        log.warning("marker_start: попытка %d/%d: ok=%s, verify=%s",
                    attempt, MARKER_RETRIES, ok, _verify() if ok else "—")

    log.error(
        "marker_start: не удалось записать TestStart после %d попыток. "
        "filter_xml_by_markers() не получит корректные временные границы — "
        "трасса может содержать события ЧУЖИХ прогонов (тот же баг, что "
        "BlackBastaRansomware_fff35c2_events.txt, 77 строк, чужие PID).",
        MARKER_RETRIES,
    )
    return False


def marker_pid(out: str, config: dict, pid: int, parent_pid: int) -> bool:
    return _run_marker([
        "pid",
        "--session",    SNS_SESSION,
        "--out",        out,
        "--run-id",     config["run_id"],
        "--pid",        str(pid),
        "--parent-pid", str(parent_pid),
    ])


def marker_stop(out: str, config: dict, pid: int,
                status: str, reason: str, exit_code: int) -> bool:
    return _run_marker([
        "stop",
        "--session",   SNS_SESSION,
        "--out",       out,
        "--run-id",    config["run_id"],
        "--pid",       str(pid),
        "--status",    status,
        "--reason",    reason,
        "--exit-code", str(exit_code),
    ])


# ---------------------------------------------------------------------------
# CREATE_SUSPENDED launch
# ---------------------------------------------------------------------------
def _snapshot_dir_files(dir_path: str) -> dict:
    """pid->mtime снимок файлов в папке, для диффа до/после запуска."""
    snap = {}
    try:
        for name in os.listdir(dir_path):
            full = os.path.join(dir_path, name)
            if os.path.isfile(full):
                try:
                    snap[full] = os.path.getmtime(full)
                except OSError:
                    pass
    except OSError:
        pass
    return snap


def _is_pe_file(path: str) -> bool:
    """Тот же MZ/PE-заголовок-чек, что и в prepare_sample()/validate_ransomware_binaries.py."""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
        if len(head) < 64 or head[:2] != b"MZ":
            return False
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        if not (0 < e_lfanew):
            return False
        with open(path, "rb") as f:
            f.seek(e_lfanew)
            sig = f.read(4)
        return sig == b"PE\x00\x00"
    except OSError:
        return False


def find_dropped_payload(sample_exe: str, before_snap: dict) -> str | None:
    """
    После завершения главного процесса ищет НОВЫЕ или ИЗМЕНИВШИЕСЯ PE-файлы
    в его же папке — признак двухстадийного дроппера, который распаковывает
    payload на диск и завершается сам, ни разу его не запустив (подтверждено
    на HellCat_6924479c: главный процесс пишет payload.exe 5.5MB чанками,
    затем process_end exit_code=0, payload.exe так и не стартует — реальная
    ransomware-логика лежит нетронутой на диске).

    Возвращает путь к самому большому новому/изменившемуся PE-файлу
    (эвристика: настоящий payload обычно крупнее случайных конфигов/DLL),
    или None, если ничего похожего не найдено.
    """
    folder = os.path.dirname(sample_exe) or "."
    after_snap = _snapshot_dir_files(folder)
    candidates = []
    for path, mtime in after_snap.items():
        if os.path.normcase(path) == os.path.normcase(sample_exe):
            continue
        if path not in before_snap or before_snap[path] != mtime:
            if _is_pe_file(path):
                try:
                    size = os.path.getsize(path)
                except OSError:
                    size = 0
                candidates.append((size, path))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][1]


def _snapshot_scheduled_tasks() -> set[str]:
    """Множество полных имён задач в Task Scheduler (снимок до/после
    детонации). Нужно, чтобы отловить второй паттерн персистентности,
    похожий на find_dropped_payload(), но через Task Scheduler вместо
    прямого дропа PE-файла: BlackBasta f039ea дропает копию себя в Temp,
    регистрирует scheduled task 'explorha' -- но сама задача НИ РАЗУ не
    выстреливает в окне трассы (~50с), поэтому шифрование не попадает в
    трассировку вообще, хотя технически "успех" (exit_code=0)."""
    names: set[str] = set()
    try:
        r = subprocess.run(
            ["schtasks", "/query", "/fo", "csv", "/nh"],
            capture_output=True, text=True, timeout=20,
        )
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                # CSV-формат: "\Folder\TaskName","Next Run Time","Status"
                parts = line.split('","')
                if parts:
                    names.add(parts[0].strip('"'))
    except Exception as e:
        log.warning("schtasks /query error: %s", e)
    return names


def find_dropped_scheduled_task(before_tasks: set) -> str | None:
    """Ищет НОВУЮ задачу, появившуюся во время детонации (не было до запуска
    сэмпла) -- отфильтровывает штатные системные задачи в \\Microsoft\\...,
    которые Windows сама может регистрировать в фоне и это не имеет
    отношения к сэмплу."""
    after_tasks = _snapshot_scheduled_tasks()
    new_tasks = after_tasks - before_tasks
    candidates = [t for t in new_tasks if not t.lower().startswith("\\microsoft\\")]
    if not candidates:
        return None
    return sorted(candidates)[0]


# ---------------------------------------------------------------------------
# Альтернативные методы запуска (диагностика anti-sandbox)
# ---------------------------------------------------------------------------

def _wait_pid_polling(pid: int, budget_sec: int) -> tuple[str, int]:
    """
    Ждёт завершения процесса с известным PID через polling is_process_alive().
    Используется методами запуска, которые не возвращают процессный хэндл
    (shellexecute, wmi, schtask_launch).

    Возвращает (exit_reason, exit_code).
    exit_reason: "completed" | "timeout"
    exit_code: реальный код или -1 если не удалось получить через OpenProcess.
    """
    import time as _t

    deadline = _t.monotonic() + budget_sec
    while _t.monotonic() < deadline:
        if not is_process_alive(pid):
            exit_reason = "completed"
            break
        _t.sleep(1.0)
    else:
        exit_reason = "timeout"
        log.info("Polling timeout — убиваю дерево pid=%d", pid)
        terminate_process_tree(pid)

    # Пробуем получить exit code через OpenProcess (может уже закрыт)
    exit_code = -1
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFO, False, pid)
    if h:
        ec = ctypes.wintypes.DWORD(0)
        if kernel32.GetExitCodeProcess(h, ctypes.byref(ec)):
            exit_code = ec.value
        kernel32.CloseHandle(h)

    return exit_reason, exit_code


def launch_via_shellexecute(exe_path: str, work_dir: str | None = None) -> int | None:
    """
    Запуск через ShellExecuteW — имитация двойного клика пользователя.

    Почему это помогает при anti-sandbox проверках:
    - Родитель нового процесса — explorer.exe, а не python.exe/cmd.exe
    - Сессия и рабочий стол наследуются от Shell — гарантированно
      WinSta0\\Default, не виртуальный/неинтерактивный desktop
    - Токен создаётся стандартным Shell-путём, не через vmrun-цепочку

    ShellExecuteW не возвращает хэндл — PID ищем диффом enum_processes().
    Возвращает PID или None при ошибке.
    """
    import time as _t

    if _shell32_launch is None:
        log.error("launch_via_shellexecute: shell32 недоступен")
        return None

    before_pids = {p["pid"] for p in enum_processes()}
    cwd = work_dir or os.path.dirname(exe_path) or None

    log.info("ShellExecuteW: open %s (cwd=%s)", exe_path, cwd)
    ret = _shell32_launch.ShellExecuteW(
        None,       # hwnd — нет родительского окна
        "open",     # lpOperation
        exe_path,   # lpFile
        None,       # lpParameters
        cwd,        # lpDirectory
        1,          # SW_NORMAL
    )
    # ShellExecuteW возвращает > 32 при успехе, <= 32 — код ошибки
    if ret <= 32:
        log.error("ShellExecuteW failed, code=%d (32=ERROR_FILE_NOT_FOUND, "
                  "31=ERROR_DDE_FAIL, 0=OOM — см. MSDN ShellExecute)", ret)
        return None

    # Даём процессу время появиться в таблице
    _t.sleep(1.5)
    after_pids = {p["pid"] for p in enum_processes()}
    new_pids = sorted(after_pids - before_pids)
    if not new_pids:
        log.warning("ShellExecuteW: новых процессов не появилось (успел завершиться мгновенно?)")
        return None

    # Берём первый новый pid (если их несколько — ShellExecute мог породить
    # helper-процессы; самый новый == последний в sorted, что ненадёжно;
    # берём первый как наиболее вероятный основной)
    pid = new_pids[0]
    log.info("ShellExecuteW OK: new_pids=%s, target=%d", new_pids, pid)
    return pid


def launch_via_wmi(exe_path: str, work_dir: str | None = None) -> int | None:
    """
    Запуск через WMI Win32_Process.Create.

    Почему это помогает при anti-sandbox проверках:
    - Родитель процесса — wmiprvse.exe (WMI Provider Host), не python.exe
    - Принципиально другая цепочка создания процесса в ядре, часть
      anti-VM проверок смотрит именно на родителя

    WMI возвращает ProcessId напрямую — надёжнее диффа enum_processes().
    Возвращает PID или None при ошибке.
    """
    cwd = work_dir or os.path.dirname(exe_path) or "C:\\"

    # Экранируем кавычки для PowerShell-строки
    exe_escaped = exe_path.replace("'", "''")
    cwd_escaped = cwd.replace("'", "''")

    ps_cmd = (
        f"$wmi = [wmiclass]'Win32_Process'; "
        f"$r = $wmi.Create('\"{exe_escaped}\"', '{cwd_escaped}', $null); "
        f"Write-Output $r.ProcessId; "
        f"exit $r.ReturnValue"
    )
    log.info("WMI Win32_Process.Create: %s (cwd=%s)", exe_path, cwd)
    try:
        r = subprocess.run(
            ["powershell", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=20,
        )
    except Exception as e:
        log.error("WMI launch: powershell вызов упал: %s", e)
        return None

    # exit code powershell = ReturnValue от WMI (0=успех, 2=DENIED, 8=UNKNOWN, ...)
    if r.returncode not in (0,):
        log.error("WMI Win32_Process.Create вернул ReturnValue=%d: %s",
                  r.returncode, r.stderr.strip()[:200])
        return None

    pid_str = r.stdout.strip()
    try:
        pid = int(pid_str)
        log.info("WMI launch OK: pid=%d", pid)
        return pid
    except ValueError:
        log.error("WMI: не удалось распарсить PID из вывода %r", pid_str)
        return None


def launch_via_scheduled_task(exe_path: str,
                               task_name: str = "_diag_tmp_runner",
                               poll_timeout: float = 8.0,
                               poll_interval: float = 0.5) -> int | None:
    """
    Запуск через временную задачу Task Scheduler.

    Почему это помогает при anti-sandbox проверках:
    - Процесс стартует как child of svchost.exe/taskeng.exe, не python.exe
    - Максимальная дистанция от инструментирующей цепочки в дереве процессов
    - /rl HIGHEST даёт токен с высоким IL без UAC-промпта (т.к. мы уже admin)

    ВАЖНО про тайминг /it (Interactive): задача с этим флагом не создаёт
    процесс напрямую из schtasks.exe — Task Scheduler передаёт запуск
    explorer.exe в целевой (интерактивной) сессии, а тот уже сам открывает
    файл и стартует его. На практике это занимает существенно больше
    времени, чем прямой CreateProcessW: на прогоне 2026-08-13 explorer.exe
    тронул файл сэмпла только через ~3.5с после "schtasks /run" — фиксированный
    sleep(1.5) успевал истечь и объявить "процесс не появился" ДО того, как
    explorer вообще начал что-либо делать. Поэтому вместо одного sleep+diff
    используем поллинг с расширенным окном.

    Создаёт задачу, запускает, поллит появление PID до poll_timeout секунд,
    удаляет задачу. Возвращает PID или None, если за всё время опроса новый
    процесс так и не появился.
    """
    import time as _t

    # Создаём временную задачу (перезаписываем если уже есть /f)
    r = subprocess.run([
        "schtasks", "/create", "/f",
        "/tn",  task_name,
        "/tr",  f'"{exe_path}"',
        "/sc",  "once",
        "/st",  "00:00",     # время — не важно, запустим через /run вручную
        "/rl",  "highest",   # максимальные привилегии
        "/it",               # Interactive: запуск в Session 1 (интерактивная сессия
                             # залогиненного пользователя), а не Session 0 (vmrun).
                             # Это ключевой флаг для сэмплов которые проверяют
                             # сессию через CreateToolhelp32Snapshot и отказываются
                             # работать в неинтерактивном контексте.
    ], capture_output=True, text=True, timeout=20)

    if r.returncode != 0:
        log.error("schtask_launch /create failed (exit=%d): %s",
                  r.returncode, (r.stderr or r.stdout).strip()[:200])
        return None

    before_pids = {p["pid"] for p in enum_processes()}

    r = subprocess.run(
        ["schtasks", "/run", "/tn", task_name],
        capture_output=True, text=True, timeout=20,
    )
    if r.returncode != 0:
        log.error("schtask_launch /run failed (exit=%d): %s",
                  r.returncode, (r.stderr or r.stdout).strip()[:200])
        subprocess.run(["schtasks", "/delete", "/f", "/tn", task_name],
                       capture_output=True, timeout=10)
        return None

    # Поллинг вместо одного фиксированного sleep -- /it может стартовать
    # процесс через explorer.exe в целевой сессии с задержкой в несколько
    # секунд (см. докстринг). Проверяем чаще, чем ждать один раз подольше,
    # чтобы не терять время сверх необходимого, если процесс появится рано.
    deadline = _t.monotonic() + poll_timeout
    new_pids: list[int] = []
    elapsed_at_detect = None
    while _t.monotonic() < deadline:
        _t.sleep(poll_interval)
        after_pids = {p["pid"] for p in enum_processes()}
        diff = sorted(after_pids - before_pids)
        if diff:
            new_pids = diff
            elapsed_at_detect = poll_timeout - (deadline - _t.monotonic())
            break

    # Задачу удаляем после того, как окно детекции закрыто (не раньше --
    # удаление задачи не убивает уже запущенный процесс, но делать это
    # ДО завершения поллинга было бы преждевременно и не даёт причины
    # экономить время).
    subprocess.run(["schtasks", "/delete", "/f", "/tn", task_name],
                   capture_output=True, timeout=10)

    if not new_pids:
        log.warning(
            "schtask_launch: процесс не появился за %.1fs поллинга после /run. "
            "Если это /it-запуск: возможно, explorer.exe в целевой сессии так и "
            "не запустил файл (напр. SmartScreen/Mark-of-the-Web ждёт "
            "подтверждения, которое некому дать в headless-сессии) -- ETW-трасса "
            "SnCDD не логирует UI-диалоги напрямую, так что подтвердить это можно "
            "только вручную в VM с GUI. Если процесс появлялся позже poll_timeout "
            "-- увеличьте poll_timeout.", poll_timeout,
        )
        return None

    pid = new_pids[0]
    log.info("schtask_launch OK: new_pids=%s, target=%d (обнаружен через %.1fs после /run)",
              new_pids, pid, elapsed_at_detect or 0.0)
    return pid


def launch_via_explorer_lnk(exe_path: str) -> int | None:
    """
    Запуск через ярлык (.lnk) + explorer.exe.

    Почему это помогает при anti-sandbox проверках:
    - Родитель процесса — explorer.exe, максимально близко к двойному клику
    - Создаётся настоящий .lnk через WScript.Shell COM (не просто ShellExecute)
    - Некоторые сэмплы специально ищут explorer.exe в цепочке родителей,
      так как это паттерн «пользователь сам запустил», не автоматизация

    Алгоритм:
    1. PowerShell создаёт .lnk через WScript.Shell COM-объект
    2. ShellExecuteW "open" на .lnk → explorer.exe открывает ярлык
    3. PID ищем диффом enum_processes()
    4. .lnk удаляется после запуска

    Возвращает PID целевого процесса или None при ошибке.
    """
    import time as _t

    lnk_path = r"C:\Windows\Temp\_diag_runner_{}.lnk".format(int(_t.time()))

    # Создаём .lnk через PowerShell + WScript.Shell
    exe_escaped = exe_path.replace("'", "''")
    lnk_escaped = lnk_path.replace("'", "''")
    ps_cmd = (
        f"$sh = New-Object -ComObject WScript.Shell; "
        f"$sc = $sh.CreateShortcut('{lnk_escaped}'); "
        f"$sc.TargetPath = '{exe_escaped}'; "
        f"$sc.WorkingDirectory = '{os.path.dirname(exe_path).replace(chr(39), chr(39)*2)}'; "
        f"$sc.Save()"
    )
    r = subprocess.run(
        ["powershell", "-NonInteractive", "-Command", ps_cmd],
        capture_output=True, text=True, timeout=20,
    )
    if r.returncode != 0 or not os.path.exists(lnk_path):
        log.error("explorer_lnk: не удалось создать .lnk (exit=%d): %s",
                  r.returncode, r.stderr.strip()[:200])
        return None

    log.info("explorer_lnk: создан %s → %s", lnk_path, exe_path)

    before_pids = {p["pid"] for p in enum_processes()}

    if _shell32_launch is not None:
        ret = _shell32_launch.ShellExecuteW(None, "open", lnk_path, None, None, 1)
        ok = ret > 32
    else:
        # Fallback через explorer.exe напрямую
        r2 = subprocess.run(
            [r"C:\Windows\explorer.exe", lnk_path],
            capture_output=True, timeout=10,
        )
        ok = True  # explorer.exe всегда выходит сразу

    if not ok:
        log.error("explorer_lnk: ShellExecuteW на .lnk вернул ошибку")

    _t.sleep(2.0)  # explorer запускает цель асинхронно — нужна пауза

    # Удаляем ярлык
    try:
        os.unlink(lnk_path)
    except OSError:
        pass

    after_pids = {p["pid"] for p in enum_processes()}
    new_pids = sorted(after_pids - before_pids)
    if not new_pids:
        log.warning("explorer_lnk: новых процессов не появилось")
        return None

    pid = new_pids[0]
    log.info("explorer_lnk OK: new_pids=%s, target=%d", new_pids, pid)
    return pid


def _dispatch_launch(exe_path: str, config: dict) -> tuple[int | None, int | None]:
    """
    Диспетчер методов запуска. Возвращает (pid, hProcess).

    hProcess != None → используем WaitForSingleObject (методы на базе CreateProcessW)
    hProcess == None → используем polling через is_process_alive()

    Метод задаётся через config["launch_method"]:
      "createprocess" (default) — CreateProcessW + ResumeThread (python.exe → sample)
      "cmd"                     — CreateProcessW через cmd.exe /c (родитель cmd.exe)
      "powershell"              — CreateProcessW через powershell.exe (родитель powershell.exe)
      "shellexecute"            — ShellExecuteW (родитель explorer.exe / Shell)
      "wmi"                     — WMI Win32_Process.Create (родитель wmiprvse.exe)
      "schtask"                 — Task Scheduler /create /run (родитель svchost.exe)
      "explorer"                — .lnk + ShellExecuteW через explorer.exe
    """
    method = (config.get("launch_method") or "createprocess").lower().strip()

    if method == "shellexecute":
        pid = launch_via_shellexecute(
            exe_path, config.get("detonation_cwd")
        )
        return pid, None

    if method == "wmi":
        pid = launch_via_wmi(
            exe_path, config.get("detonation_cwd")
        )
        return pid, None

    if method == "schtask":
        pid = launch_via_scheduled_task(exe_path)
        return pid, None

    if method != "createprocess":
        log.warning("Неизвестный launch_method=%r — fallback → createprocess", method)

    # createprocess — возвращаем pid=None здесь, основной код run_sample_suspended
    # сам вызывает CreateProcessW и получит pid+handle напрямую
    return None, None


def _trigger_scheduled_task(task_name: str, config: dict, markers_path: str, budget_sec: int) -> dict | None:
    """Принудительно запускает найденную новую задачу (schtasks /run) и
    отслеживает появившийся в результате процесс -- аналог _launch_stage2(),
    но для персистентности через Task Scheduler. Процесс задачи не создаётся
    напрямую нашим CreateProcessW (им управляет taskeng/svchost), поэтому PID
    ищем диффом enum_processes() до/после запуска, а не через дескриптор."""
    import time as _time

    before_pids = {p["pid"] for p in enum_processes()}
    log.info("Принудительный запуск scheduled task: %s (бюджет=%dс)",
             task_name, budget_sec)
    start_ts = datetime.now(timezone.utc).isoformat()
    try:
        r = subprocess.run(
            ["schtasks", "/run", "/tn", task_name],
            capture_output=True, text=True, timeout=20,
        )
    except Exception as e:
        log.warning("schtasks /run error: %s", e)
        return None
    if r.returncode != 0:
        log.warning("schtasks /run завершился с ошибкой (exit=%d): %s",
                     r.returncode, (r.stderr or r.stdout or "").strip()[:200])
        return None

    # Task Scheduler запускает целевой процесс не мгновенно -- дать секунду
    # на появление нового pid в списке процессов.
    _time.sleep(1.0)
    after_pids = {p["pid"] for p in enum_processes()}
    new_pids = sorted(after_pids - before_pids)

    if not new_pids:
        log.warning(
            "schtasks /run отработал (exit=0), но новых процессов не "
            "появилось -- задача могла завершиться мгновенно (см. XML задачи "
            "вручную, если нужна точная причина)"
        )
        return {"task_name": task_name, "sample_pid": None, "start_ts": start_ts,
                "stop_ts": datetime.now(timezone.utc).isoformat(), "process_tree": []}

    target_pid = new_pids[0]
    log.info("Задача породила pid=%s", new_pids)
    marker_pid(markers_path, config, target_pid, os.getpid())

    deadline = _time.monotonic() + budget_sec
    while _time.monotonic() < deadline:
        if not is_process_alive(target_pid):
            break
        _time.sleep(1.0)
    else:
        log.info("Бюджет для триггернутой задачи истёк — убиваю дерево")
        terminate_process_tree(target_pid)

    tree = find_process_tree(target_pid)
    return {
        "task_name":    task_name,
        "sample_pid":   target_pid,
        "start_ts":     start_ts,
        "stop_ts":      datetime.now(timezone.utc).isoformat(),
        "process_tree": tree,
    }


def _launch_stage2(exe_path: str, config: dict, markers_path: str, budget_sec: int) -> dict | None:
    """
    Упрощённый запуск найденного dropped-payload как "stage 2" детонации.
    Без CREATE_SUSPENDED (в отличие от stage 1) — гонка на старте здесь
    менее критична, мы и так уже опаздываем относительно момента, когда
    файл появился на диске.
    """
    import time as _time

    work_dir_launch = os.path.dirname(exe_path) or None
    cmd_line = f'"{exe_path}"'

    log.info("stage2 CreateProcess: %s (бюджет=%dс)", cmd_line, budget_sec)
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    start_ts = datetime.now(timezone.utc).isoformat()

    ok = kernel32.CreateProcessW(
        None, cmd_line,
        None, None, False,
        CREATE_NEW_CONSOLE,
        None, work_dir_launch,
        ctypes.byref(si), ctypes.byref(pi),
    )
    if not ok:
        err = ctypes.get_last_error()
        log.error("stage2 CreateProcessW failed, WinError=%d", err)
        return None

    stage2_pid = pi.dwProcessId
    log.info("stage2 PID=%d", stage2_pid)
    marker_pid(markers_path, config, stage2_pid, os.getpid())
    kernel32.CloseHandle(pi.hThread)

    wait_res = kernel32.WaitForSingleObject(pi.hProcess, budget_sec * 1000)
    timed_out = (wait_res == WAIT_TIMEOUT)
    if timed_out:
        log.info("stage2 timeout — убиваю дерево")
        terminate_process_tree(stage2_pid)
        kernel32.WaitForSingleObject(pi.hProcess, 5000)

    ec = ctypes.wintypes.DWORD(0)
    kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec))
    exit_code = ec.value
    kernel32.CloseHandle(pi.hProcess)

    tree = find_process_tree(stage2_pid)

    return {
        "sample_pid":   stage2_pid,
        "exit_code":    exit_code,
        "exit_reason":  "timeout" if timed_out else "completed",
        "start_ts":     start_ts,
        "stop_ts":      datetime.now(timezone.utc).isoformat(),
        "process_tree": tree,
        "source_exe":   exe_path,
    }


def run_sample_suspended(sample_exe: str, config: dict, markers_path: str) -> dict:
    """
    Запускает образец под CREATE_SUSPENDED.
    После смерти главного процесса ждёт активности потомков ещё
    post_kill_wait_sec секунд (или пока все не умрут — что раньше).

    Конфиг:
      duration_sec           — общий таймаут для главного exe (default 60)
      post_kill_wait_sec     — сколько ждать потомков после смерти главного (default 30)
      kill_tree_on_stop      — убивать всё дерево при финальной остановке (default true)
    """
    import time as _time

    args               = config.get("sample_args", [])
    duration_sec       = config.get("duration_sec", 60)
    post_kill_wait_sec = config.get("post_kill_wait_sec", 30)
    kill_tree_on_stop  = config.get("kill_tree_on_stop", True)
    work_dir_launch    = config.get("detonation_cwd") or None

    if work_dir_launch and not os.path.isdir(work_dir_launch):
        # Несуществующий lpCurrentDirectory — поведение CreateProcessW тут
        # неконсистентно, а сам образец, наткнувшись на отсутствующую
        # рабочую директорию, может повиснуть навсегда (напр. в необработанном
        # WER-диалоге в неинтерактивной сессии). Лучше упасть здесь явно и
        # быстро, чем зависнуть на весь READY_TIMEOUT без единой подсказки.
        log.error(
            "detonation_cwd не существует в госте: %s — используем cwd по "
            "умолчанию вместо зависания. ПРОВЕРЬТЕ снапшот/подготовку VM!",
            work_dir_launch,
        )
        work_dir_launch = None

    cmd_line = f'"{sample_exe}"'
    if args:
        cmd_line += " " + " ".join(
            f'"{a}"' if " " in str(a) else str(a) for a in args
        )

    # ДИАГНОСТИЧЕСКИЙ флаг shell_wrap: guest_runner (python.exe, порождённый
    # через vmrun/PowerShell) -- прямой родитель процесса сэмпла. При ручном
    # запуске родитель обычно explorer.exe (двойной клик) или cmd.exe/
    # powershell.exe (запуск из консоли) -- НИКОГДА не python.exe. Часть
    # семей может проверять родителя/цепочку процессов (anti-sandbox) и вести
    # себя иначе под "чужим" родителем. shell_wrap оборачивает запуск в
    # cmd.exe /c "sample.exe" -- это не меняет самого запускающего процесса
    # (им остаётся guest_runner), но меняет НЕПОСРЕДСТВЕННОГО родителя сэмпла
    # с python.exe на cmd.exe, что ближе к типичному ручному запуску из
    # консоли. По умолчанию выключено -- поведение не меняется.
    shell_wrap = bool(config.get("shell_wrap", False))
    if shell_wrap:
        launch_target = r"C:\Windows\System32\cmd.exe"
        cmd_line = f'"{launch_target}" /c {cmd_line}'
    else:
        launch_target = None  # None => lpApplicationName берём из cmd_line (как раньше)

    # ДИАГНОСТИЧЕСКИЙ параметр desktop: по умолчанию lpDesktop=None -- новый
    # процесс наследует desktop/window station ТЕКУЩЕГО процесса (guest_runner,
    # который сам порождён через vmrun -> PowerShell -> python.exe). Если эта
    # цепочка в какой-то момент теряет привязку к видимому интерактивному
    # рабочему столу (напр. из-за того, как VMware Tools порождает гостевые
    # процессы) -- сэмпл может оказаться на невидимом/неинтерактивном
    # рабочем столе, даже если пользователь смотрит на консоль VM. Задаём
    # явно "WinSta0\\Default" (стандартный интерактивный рабочий стол) через
    # config["desktop"]=true, чтобы проверить эту гипотезу отдельно от
    # session id (см. log_launch_environment_diagnostics ниже -- тот
    # проверяет session ТЕКУЩЕГО процесса, а не то, на какой desktop реально
    # попадёт запускаемый сэмпл).
    force_interactive_desktop = bool(config.get("desktop", False))

    # Диагностика: в какой сессии реально работает guest_runner (== в какой
    # сессии пройдёт детонация). См. log_launch_environment_diagnostics() --
    # гипотеза для gunra ("шифрует вручную, но не через оркестратор"):
    # детонация идёт не в интерактивной сессии/на невидимом рабочем столе.
    launch_env_diag = log_launch_environment_diagnostics()
    launch_env_diag["shell_wrap_used"] = shell_wrap
    launch_env_diag["force_interactive_desktop_used"] = force_interactive_desktop

    # Снимок папки сэмпла ДО запуска -- нужен, чтобы после завершения
    # главного процесса отличить "новый/изменившийся PE-файл" (возможный
    # dropped payload двухстадийного дроппера) от того, что там и так лежало.
    before_snap = _snapshot_dir_files(os.path.dirname(sample_exe) or ".")
    before_tasks = _snapshot_scheduled_tasks()
    launch_monotonic = _time.monotonic()

    # ДИАГНОСТИЧЕСКИЙ флаг no_suspend: некоторые сэмплы могут детектировать
    # сам факт CREATE_SUSPENDED-запуска (пауза между CreateProcess и
    # ResumeThread -- частый признак инструментирования/отладки/песочницы) и
    # вести себя иначе, чем при обычном запуске. Если config["no_suspend"]
    # выставлен -- запускаем БЕЗ CREATE_SUSPENDED (marker_pid зовём сразу
    # после CreateProcessW, гонка на первые миллисекунды принимается ради
    # диагностики). По умолчанию выключено -- поведение не меняется.
    no_suspend = bool(config.get("no_suspend", False))
    create_flags = CREATE_NEW_CONSOLE if no_suspend else (CREATE_SUSPENDED | CREATE_NEW_CONSOLE)

    launch_method = (config.get("launch_method") or "createprocess").lower().strip()
    log.info("Метод запуска: %s", launch_method)

    # Методы cmd/powershell: используют CreateProcessW, но через обёртку-интерпретатор.
    # Переопределяем launch_target и cmd_line ДО si/CreateProcessW — shell_wrap в
    # этом случае игнорируется (он делает то же самое что cmd, только неявно).
    _CMD_EXE  = r"C:\Windows\System32\cmd.exe"
    _PS_EXE   = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

    if launch_method == "cmd":
        launch_target = _CMD_EXE
        # Убираем кавычки-обёртки из cmd_line и перекладываем в аргументы cmd
        cmd_line = f'"{_CMD_EXE}" /c "{sample_exe}"'
        log.info("cmd-метод: %s", cmd_line)
    elif launch_method == "powershell":
        launch_target = _PS_EXE
        ps_path = sample_exe.replace("'", "''")
        cmd_line = f'"{_PS_EXE}" -NoProfile -NonInteractive -Command "& \'{ps_path}\'"'
        log.info("powershell-метод: %s", cmd_line)

    log.info("CreateProcess(%s%s%s): %s%s",
             "БЕЗ suspend" if no_suspend else "SUSPENDED",
             ", shell_wrap" if shell_wrap else "",
             ", forced-desktop" if force_interactive_desktop else "",
             launch_target + " " if launch_target else "", cmd_line)
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    if force_interactive_desktop:
        # Явно указываем стандартный интерактивный рабочий стол вместо
        # наследования от guest_runner -- см. комментарий про
        # force_interactive_desktop выше.
        si.lpDesktop = "WinSta0\\Default"
    pi = PROCESS_INFORMATION()
    start_ts = datetime.now(timezone.utc).isoformat()

    # ---------------------------------------------------------------------------
    # Диспетчер запуска: handle-less или CreateProcessW-based
    # ---------------------------------------------------------------------------
    _HANDLELESS_METHODS = ("shellexecute", "wmi", "schtask", "explorer")
    _use_handleless = launch_method in _HANDLELESS_METHODS

    if _use_handleless:
        # Handle-less методы — не возвращают процессный хэндл,
        # поэтому WaitForSingleObject недоступен, используем polling.
        # no_suspend / shell_wrap / force_interactive_desktop для этих методов
        # не применяются (у них своя семантика запуска), но диагностика сессии
        # (log_launch_environment_diagnostics) уже выполнена выше.
        if launch_method == "shellexecute":
            sample_pid = launch_via_shellexecute(sample_exe, work_dir_launch)
        elif launch_method == "wmi":
            sample_pid = launch_via_wmi(sample_exe, work_dir_launch)
        elif launch_method == "schtask":
            sample_pid = launch_via_scheduled_task(sample_exe)
        elif launch_method == "explorer":
            sample_pid = launch_via_explorer_lnk(sample_exe)
        else:
            sample_pid = None  # не должно случиться

        if sample_pid is None:
            return {
                "sample_pid":   None, "exit_code": -1,
                "exit_reason":  f"launch_failed_{launch_method}",
                "start_ts":     start_ts,
                "stop_ts":      datetime.now(timezone.utc).isoformat(),
                "child_pids":   [],
                "process_tree": [],
                "detonation_cwd_used": work_dir_launch,
                "launch_env_diag": launch_env_diag,
                "launch_method_used": launch_method,
            }

        log.info("Sample PID=%d (launch_method=%s)", sample_pid, launch_method)
        marker_pid(markers_path, config, sample_pid, os.getpid())

        # 1) Poll-based wait — аналог WaitForSingleObject без хэндла
        log.info("Ждём главный процесс (duration=%ds, polling) ...", duration_sec)
        exit_reason, exit_code = _wait_pid_polling(sample_pid, duration_sec)
        main_timeout = (exit_reason == "timeout")
        log.info("main exit_code=%d, reason=%s", exit_code, exit_reason)

    else:
        # createprocess (default): CreateProcessW + suspend/resume + WaitForSingleObject
        ok = kernel32.CreateProcessW(
            launch_target, cmd_line,
            None, None, False,
            create_flags,
            None, work_dir_launch,
            ctypes.byref(si), ctypes.byref(pi),
        )

        if not ok:
            err = ctypes.get_last_error()
            log.error("CreateProcessW failed, WinError=%d", err)
            return {
                "sample_pid":   None, "exit_code": -1,
                "exit_reason":  f"create_process_error_{err}",
                "start_ts":     start_ts,
                "stop_ts":      datetime.now(timezone.utc).isoformat(),
                "child_pids":   [],
                "process_tree": [],
                "detonation_cwd_used": work_dir_launch,
                "launch_env_diag": launch_env_diag,
                "launch_method_used": launch_method,
            }

        sample_pid = pi.dwProcessId
        log.info("Sample PID=%d (suspended=%s)", sample_pid, not no_suspend)

        marker_pid(markers_path, config, sample_pid, os.getpid())

        if no_suspend:
            kernel32.CloseHandle(pi.hThread)
            log.info("no_suspend=true — поток уже бежит, ResumeThread не нужен")
        else:
            kernel32.ResumeThread(pi.hThread)
            kernel32.CloseHandle(pi.hThread)
            log.info("ResumeThread — sample запущен")

        # 1) Ждём главный exe
        log.info("Ждём главный процесс (duration=%ds) ...", duration_sec)
        wait_res = kernel32.WaitForSingleObject(pi.hProcess, duration_sec * 1000)

        main_timeout = (wait_res == WAIT_TIMEOUT)
        if main_timeout:
            log.info("Timeout главного — убиваю дерево процессов")
            killed = terminate_process_tree(sample_pid)
            log.info("Убито процессов: %d", killed)
            kernel32.WaitForSingleObject(pi.hProcess, 5000)
            exit_reason = "timeout"
        else:
            exit_reason = "completed"
            log.info("Главный exe завершён")

        ec = ctypes.wintypes.DWORD(0)
        kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec))
        exit_code = ec.value
        kernel32.CloseHandle(pi.hProcess)

        log.info("main exit_code=%d, reason=%s", exit_code, exit_reason)

    # 2) Post-kill wait: если главный завершился штатно, но остались потомки —
    #    даём им время до post_kill_wait_sec, но выходим досрочно если все умерли.
    all_child_pids: set[int] = set()
    final_tree: list[dict] = []

    if not main_timeout and post_kill_wait_sec > 0:
        log.info("Post-kill wait: до %ds, отслеживаю потомков ...",
                 post_kill_wait_sec)
        deadline    = _time.monotonic() + post_kill_wait_sec
        poll_period = 2.0

        while _time.monotonic() < deadline:
            # Свежий snapshot всех процессов
            all_procs = enum_processes()
            tree = find_process_tree(sample_pid, all_procs)
            # Отсекаем самого корневого — он уже мёртв
            alive_children = [
                p for p in tree
                if p["pid"] != sample_pid and is_process_alive(p["pid"])
            ]
            for p in tree:
                if p["pid"] != sample_pid:
                    all_child_pids.add(p["pid"])

            if not alive_children:
                elapsed = post_kill_wait_sec - max(0, deadline - _time.monotonic())
                log.info("Все потомки умерли через %.1fs — выхожу из wait", elapsed)
                break

            log.info("  Живых потомков: %d (pids=%s)",
                     len(alive_children),
                     [p["pid"] for p in alive_children[:10]])
            _time.sleep(poll_period)
        else:
            log.info("Post-kill wait истёк, %d потомков могут быть ещё живы",
                     sum(1 for pid in all_child_pids if is_process_alive(pid)))

    # 3) Финальный tree snapshot до убийства
    final_tree = find_process_tree(sample_pid)
    for p in final_tree:
        if p["pid"] != sample_pid:
            all_child_pids.add(p["pid"])

    # 3.5) Двухстадийный дроппер: если главный процесс завершился штатно
    #      (не по таймауту, т.е. сам решил, что закончил) и оставил в своей
    #      папке новый/изменившийся PE-файл, которого не было до запуска —
    #      это похоже на паттерн "стадия 1 просто распаковывает стадию 2 и
    #      выходит, ни разу её не запустив" (см. find_dropped_payload).
    #      Запускаем найденный файл как stage 2 в оставшийся бюджет времени,
    #      чтобы поймать реальную активность, если она есть, вместо того
    #      чтобы тратить весь прогон впустую на нераспакованный payload.
    #      Отключается через config["launch_dropped_payload"] = false,
    #      если для конкретного сэмпла это нежелательно.
    stage2_info = None
    if not main_timeout and config.get("launch_dropped_payload", True):
        dropped = find_dropped_payload(sample_exe, before_snap)
        if dropped:
            elapsed = _time.monotonic() - launch_monotonic
            remaining = max(15, int(duration_sec - elapsed))
            log.warning(
                "Похоже на двухстадийный дроппер: новый PE-файл %s "
                "(которого не было до запуска) — запускаю как stage 2, "
                "остаток бюджета %dс", dropped, remaining,
            )
            stage2_info = _launch_stage2(dropped, config, markers_path, remaining)
            if stage2_info and stage2_info.get("sample_pid"):
                all_child_pids.add(stage2_info["sample_pid"])
                for p in stage2_info.get("process_tree", []):
                    all_child_pids.add(p["pid"])
        else:
            log.info(
                "Двухстадийный дроппер не обнаружен "
                "(новых/изменившихся PE-файлов в папке сэмпла нет)."
            )

    # 3.6) Персистентность через Task Scheduler: тот же принцип, что и 3.5,
    #      но для паттерна "дроппер регистрирует scheduled task и выходит
    #      сам, ни разу не дав ей выстрелить в окне трассы" (BlackBasta
    #      f039ea: task 'explorha', копия себя в Temp, задача не срабатывает
    #      за ~50с наблюдения). Триггерим найденную новую задачу вручную,
    #      чтобы поймать реальную активность в оставшийся бюджет вместо
    #      потери всего прогона. Отключается через
    #      config["trigger_dropped_task"] = false.
    stage2_task_info = None
    if not main_timeout and config.get("trigger_dropped_task", True):
        dropped_task = find_dropped_scheduled_task(before_tasks)
        if dropped_task:
            elapsed = _time.monotonic() - launch_monotonic
            remaining = max(15, int(duration_sec - elapsed))
            log.warning(
                "Обнаружена новая scheduled task '%s' (которой не было до "
                "запуска) — принудительно запускаю, остаток бюджета %dс",
                dropped_task, remaining,
            )
            stage2_task_info = _trigger_scheduled_task(
                dropped_task, config, markers_path, remaining
            )
            if stage2_task_info and stage2_task_info.get("sample_pid"):
                all_child_pids.add(stage2_task_info["sample_pid"])
                for p in stage2_task_info.get("process_tree", []):
                    all_child_pids.add(p["pid"])
        else:
            log.info(
                "Новых scheduled tasks не обнаружено "
                "(персистентность через Task Scheduler не используется)."
            )

    # 4) Убить всё живое из дерева (и stage1, и stage2, если был)
    if kill_tree_on_stop:
        killed = terminate_process_tree(sample_pid)
        if killed:
            log.info("Финальный kill_tree: убито %d процессов (stage1)", killed)
        if stage2_info and stage2_info.get("sample_pid"):
            killed2 = terminate_process_tree(stage2_info["sample_pid"])
            if killed2:
                log.info("Финальный kill_tree: убито %d процессов (stage2 payload)", killed2)
        if stage2_task_info and stage2_task_info.get("sample_pid"):
            killed3 = terminate_process_tree(stage2_task_info["sample_pid"])
            if killed3:
                log.info("Финальный kill_tree: убито %d процессов (stage2 task)", killed3)

    return {
        "sample_pid":   sample_pid,
        "exit_code":    exit_code,
        "exit_reason":  exit_reason,
        "start_ts":     start_ts,
        "stop_ts":      datetime.now(timezone.utc).isoformat(),
        "child_pids":   sorted(all_child_pids),
        "process_tree": final_tree,   # [{pid, ppid, name}, ...]
        "detonation_cwd_used": work_dir_launch,  # реально применённый cwd (None, если запросили несуществующий и откатились на дефолт)
        "stage2": stage2_info,             # None, если PE-дроппер не обнаружен/запуск отключён
        "stage2_task": stage2_task_info,   # None, если scheduled-task дроппер не обнаружен/запуск отключён
        "launch_env_diag": launch_env_diag,  # session id / foreground-окно на момент детонации
        "no_suspend_used": no_suspend,
        "launch_method_used": launch_method,
    }


# ---------------------------------------------------------------------------
# ETL → XML: спрашиваем актуальный путь у logman, копируем, конвертируем,
# фильтруем по маркерам TestStart/TestStop с учётом целевого PID.
# ---------------------------------------------------------------------------
def reset_sntrace_session(timeout: int = 30) -> dict:
    """
    ПОЛНЫЙ РЕСЕТ ETW-сессии SnTrace.

    Причина: снапшот VM был сделан во время работы SnTrace. При revert
    получаем ETL с событиями МОМЕНТА СНАПШОТА, новые события не пишутся.
    Единственный способ починить — полностью пересоздать сессию.

    Шаги:
      1. Экспортировать параметры сессии (провайдеры, keywords)
      2. Остановить сессию (logman stop -ets)
      3. Удалить все SnTrace.etl* файлы
      4. Импортировать сессию обратно (logman import -ets)
    """
    result = {"ok": False, "prev_etl": None, "prev_size": 0,
              "action": None, "deleted_files": 0, "deleted_mb": 0}

    import time as _time

    # 1. Узнать текущий путь и размер
    prev = get_active_etl_path()
    if prev and prev.exists():
        result["prev_etl"] = str(prev)
        result["prev_size"] = prev.stat().st_size

    export_xml = r"C:\runner\sntrace_export.xml"

    # 2. Экспорт параметров
    try:
        r = subprocess.run(
            [LOGMAN_EXE, "export", SNS_SESSION, "-ets", "-xml", export_xml],
            capture_output=True, timeout=timeout,
        )
        if r.returncode != 0:
            log.warning("logman export exit=0x%X — параметры не сохранены%s",
                        r.returncode & 0xFFFFFFFF,
                        _access_denied_hint(r.returncode, r.stderr))
            result["action"] = "export_failed"
            return result
        log.info("SnTrace параметры экспортированы")
    except Exception as e:
        log.warning("logman export error: %s", e)
        result["action"] = "export_error"
        return result

    # 3. Стоп сессии
    try:
        r = subprocess.run(
            [LOGMAN_EXE, "stop", SNS_SESSION, "-ets"],
            capture_output=True, timeout=timeout,
        )
        log.info("SnTrace stop exit=%d", r.returncode)
    except Exception as e:
        log.warning("logman stop error: %s", e)

    # 4. Удаление старых ETL
    sntrace_dir = Path(SNTRACE_LOG_DIR)
    if sntrace_dir.exists():
        for f in sntrace_dir.glob("SnTrace.etl*"):
            try:
                sz = f.stat().st_size
                f.unlink()
                result["deleted_files"] += 1
                result["deleted_mb"] += sz // (1024 * 1024)
            except Exception as e:
                log.warning("Не удалось удалить %s: %s", f.name, e)
    log.info("Удалено ETL: %d файлов, %d MB",
             result["deleted_files"], result["deleted_mb"])

    # Пауза чтобы FS освободила handles
    _time.sleep(1)

    # 5. Импорт сессии обратно
    try:
        r = subprocess.run(
            [LOGMAN_EXE, "import", SNS_SESSION, "-ets", "-xml", export_xml],
            capture_output=True, timeout=timeout,
        )
        if r.returncode == 0:
            result["ok"] = True
            result["action"] = "full_reset"
            log.info("SnTrace ПОЛНЫЙ РЕСЕТ: OK")
            try:
                # ВАЖНО: было "-max 128" -- на длинных/высокообъёмных прогонах
                # (duration_sec>=300-600, активные polling-циклы вроде
                # HellCat_b8e71845) 128 МБ кольцевой буфер успевал
                # переполниться и перезаписаться ДО конвертации, что могло
                # обрезать хвост трассы. Подняли запас до 512 МБ; см. также
                # явный logman stop перед копированием ETL в run_sample()
                # (шаг 6.6) -- вместе это должно устранить обе причины
                # "пропавшего хвоста" трассы.
                _SNTRACE_MAX_MB = 512
                ru = subprocess.run(
                    [LOGMAN_EXE, "update", SNS_SESSION, "-ets",
                     "-max", str(_SNTRACE_MAX_MB), "-f", "bincirc"],
                    capture_output=True, timeout=timeout,
                )
                if ru.returncode == 0:
                    log.info("SnTrace буфер ужат: -max %d MB bincirc", _SNTRACE_MAX_MB)
                    result["buffer_capped_mb"] = _SNTRACE_MAX_MB
                else:
                    log.warning("logman update (буфер) exit=0x%X: %s",
                                ru.returncode & 0xFFFFFFFF,
                                (ru.stderr or b"").decode("cp866", errors="replace")[:200])
            except Exception as _eu:
                log.warning("logman update (буфер) error: %s", _eu)
        else:
            log.warning("logman import exit=0x%X, stderr=%s",
                        r.returncode & 0xFFFFFFFF,
                        (r.stderr or b"").decode("cp866", errors="replace")[:200])
            result["action"] = "import_failed"
    except Exception as e:
        log.warning("logman import error: %s", e)
        result["action"] = "import_error"

    return result


def _access_denied_hint(returncode: int, stderr) -> str:
    """Если ошибка logman-команды похожа на нехватку прав -- добавляет явную
    подсказку к сообщению в лог. logman start/stop/update/export/import -ets
    требуют административных прав процесса; при непривилегированном запуске
    (см. is_elevated в main()) они падают именно так, а из одного только
    exit-кода это не всегда очевидно."""
    text = ""
    try:
        text = (stderr or "").decode("cp866", errors="replace") if isinstance(stderr, bytes) else (stderr or "")
    except Exception:
        pass
    markers = ("access is denied", "отказано в доступе", "access denied", "0x5")
    if returncode in (5, 2147942405) or any(m in text.lower() for m in markers):
        return (" [ПОХОЖЕ НА ACCESS DENIED -- проверьте is_elevated в "
                "metadata.json: guest_runner нужно запускать с "
                "административными правами (UAC-элевация), иначе logman "
                "-ets тихо ничего не делает]")
    return ""


def get_active_etl_path() -> Path | None:
    """
    Спрашиваем у logman актуальный Output Location сессии SnTrace.
    Это надёжнее, чем угадывать «самый большой SnTrace.etl.*»,
    потому что при ротации имя меняется.
    """
    try:
        r = subprocess.run(
            [LOGMAN_EXE, "query", SNS_SESSION, "-ets"],
            capture_output=True, timeout=30,  # bytes, не text
        )
    except Exception as e:
        log.warning("logman query упал: %s", e)
        return None

    if r.returncode != 0:
        # 0x8004E002 = data collector not found (сессия ещё не создана SNS-ом)
        log.warning("logman query exit=0x%X%s", r.returncode & 0xFFFFFFFF,
                    _access_denied_hint(r.returncode, r.stderr))
        return None

    # Пробуем декодировать несколькими кодировками
    raw = r.stdout or b""
    text = None
    for enc in ("cp866", "cp1251", "utf-8", "utf-16-le"):
        try:
            text = raw.decode(enc)
            if "Output Location" in text or "Output" in text:
                break
        except Exception:
            continue
    if not text:
        text = raw.decode("cp866", errors="replace")

    for line in text.splitlines():
        line = line.strip()
        # Ищем строку "Output Location: ..." — она английская вне зависимости от локали
        if "Output Location" in line:
            _, _, path = line.partition(":")
            path = path.strip()
            if path and Path(path).exists():
                log.info("logman: %s", path)
                return Path(path)
    return None


def convert_etl_to_xml(etl_path: Path, xml_path: Path, timeout: int = 600) -> bool:
    """
    Запускает tracerpt.exe для декодирования ETL → XML.
    XML умеет показывать BinaryEventData с payload'ами SNS.
    """
    if not os.path.exists(TRACERPT_EXE):
        log.warning("tracerpt.exe не найден: %s", TRACERPT_EXE)
        return False

    log.info("tracerpt: %s (%d bytes) → %s",
             etl_path.name, etl_path.stat().st_size, xml_path.name)
    try:
        r = subprocess.run(
            [TRACERPT_EXE,
             str(etl_path),
             "-o", str(xml_path),
             "-of", "XML",
             "-y"],
            capture_output=True, text=True, timeout=timeout,
            encoding="cp866", errors="replace",
        )
        if r.returncode != 0 or not xml_path.exists() or xml_path.stat().st_size == 0:
            log.warning("tracerpt exit=%d, stderr=%s",
                        r.returncode, (r.stderr or "").strip()[:300])
            return False
        log.info("tracerpt OK: %s (%d bytes)", xml_path.name, xml_path.stat().st_size)
        return True
    except subprocess.TimeoutExpired:
        log.warning("tracerpt таймаут (%ds)", timeout)
        return False
    except Exception as e:
        log.warning("tracerpt error: %s", e)
        return False


def _parse_marker_bounds(markers_path: Path) -> tuple[str | None, str | None, int | None, list[int]]:
    """
    Читает markers.jsonl и возвращает (start_iso, stop_iso, pid, all_pids).

    Формат от sns_trace_marker (реальный):
      {"utc_time":"2026-07-07T12:16:36.878Z", "event":"TestStart", ...}
      {"utc_time":"...", "event":"TestPidAnnounce", "main_pid":5400, ...}
      {"utc_time":"...", "event":"TestStop", "main_pid":5400, ...}

    all_pids собирает ВСЕ объявленные TestPidAnnounce-пиды по порядку —
    начиная со стадии-1 двухстадийного дроппера может появиться и pid
    stage2 (см. find_dropped_payload/_launch_stage2 в run_sample_suspended);
    pid остаётся последним объявленным для обратной совместимости, но
    контаминация-проверка ниже теперь смотрит на all_pids целиком, чтобы
    не терять из виду stage1, если стадий было несколько.
    """
    start_iso = stop_iso = None
    pid = None
    all_pids: list[int] = []
    try:
        with open(markers_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue

                # Событие: TestStart / TestPidAnnounce / TestStop
                event = str(obj.get("event", "")).lower()
                # Время: sns_trace_marker пишет utc_time (ISO с Z-суффиксом)
                ts    = obj.get("utc_time") or obj.get("ts") or obj.get("timestamp")

                if event == "teststart" and ts:
                    start_iso = ts
                elif event == "teststop" and ts:
                    stop_iso = ts
                elif event == "testpidannounce":
                    p = obj.get("main_pid") or obj.get("pid")
                    if p:
                        try:
                            pid = int(p)
                            all_pids.append(pid)
                        except Exception:
                            pass
    except Exception as e:
        log.warning("Не удалось прочитать markers.jsonl: %s", e)
    return start_iso, stop_iso, pid, all_pids


def filter_xml_by_markers(
    xml_full: Path,
    xml_out: Path,
    markers_path: Path,
) -> dict:
    """
    Быстрый потоковый фильтр XML по времени (start<=evt_time<=stop) +
    проверка, что среди оставленных событий реально есть pid сэмпла.
    Стрим-парсинг, чтобы не жрать память на 100+ МБ.

    ВАЖНО про источник времени события (найдено при разборе gunra_6d59bb6a,
    2026-08-12 — см. gunra_diag_schtask_it):

      XML-атрибут <TimeCreated SystemTime="..."> — это время, которое
      tracerpt САМ реконструирует из ETW-заголовка события и локальной
      таймзоны хоста при конвертации ETL→XML. Оно НЕ является надёжным:
      на одном конкретном прогоне SystemTime содержал офсет "+02:59"
      вместо корректного "+03:00" (Москва), из-за чего КАЖДОЕ вычисленное
      UTC-время оказывалось ровно на 60.000 секунд позже реального
      (подтверждено сверкой 99 событий: разброс 60.0018–60.0153с).
      Прошлый комментарий здесь утверждал, что офсет парсится корректно
      и TZ-расхождения нет — это было проверено только на синтаксисе
      парсинга (Python действительно верно вычисляет 18:50:01+02:59 →
      15:51:01 UTC), но не на том, что сам офсет +02:59 ПРАВИЛЬНЫЙ.
      На практике tracerpt может записать чуть неверный офсет — и тогда
      синтаксически корректный парсинг всё равно даёт неверный результат.

      Настоящий источник истины — поле "ts" (unix-эпоха) ВНУТРИ самого
      JSON-пейлоада события (SnCDD/SnSDD пишут его в BinaryEventData как
      hex-encoded ASCII). Это время пишет сам драйвер в момент события,
      оно не проходит через локализацию/реконструкцию tracerpt и не
      подвержено описанному сдвигу. Поэтому используем его как основной
      источник времени, а SystemTime — только как фоллбэк для событий без
      декодируемого JSON-пейлоада (напр. события других ETW-провайдеров),
      с калиброванной поправкой (см. _calibrate_systime_correction).

    ВАЖНО про определение pid в отфильтрованных событиях:

      Раньше проверка "есть ли pid сэмпла среди оставленных событий"
      искала строку f'"pid":{target_pid}' ПОДSTROКОЙ в СЫРЫХ строках XML.
      Это никогда не могло сработать для SnCDD/SnSDD событий, потому что
      "pid" там существует только ВНУТРИ hex-encoded BinaryEventData —
      как читаемый ASCII-текст он в файле не встречается вообще. Проверка
      систематически объявляла "ЗАГРЯЗНЁННАЯ ТРАССА" даже когда трасса
      была совершенно корректной и содержала десятки/сотни тысяч событий
      искомого pid (обнаружено на gunra_6d59bb6a: 135918 событий pid=5908
      реально присутствовали в xml_out, проверка сообщила "не найдено").
      Теперь pid извлекается из ТОГО ЖЕ декодированного JSON-пейлоада,
      что и время — за один проход, без повторного открытия файла.
    """
    import re
    from datetime import datetime, timezone, timedelta

    start_iso, stop_iso, target_pid, all_pids = _parse_marker_bounds(markers_path)
    log.info("Filter bounds: start=%s stop=%s pid=%s all_pids=%s",
             start_iso, stop_iso, target_pid, all_pids)

    def _parse_iso_to_utc(s: str) -> "datetime | None":
        """Парсит любую ISO-8601 строку → UTC-aware datetime."""
        if not s:
            return None
        s = s.strip()
        # Обрезаем наносекунды до микросекунд (Python не понимает 7+ цифр)
        # Пример: 14:49:24.844876300 → 14:49:24.844876
        s = re.sub(r'(\.\d{6})\d+', r'\1', s)
        # 'Z' → '+00:00' для fromisoformat
        s = s.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(s)
        except Exception:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    start_dt = _parse_iso_to_utc(start_iso)
    stop_dt  = _parse_iso_to_utc(stop_iso)

    # ФИКС: ransomware часто умирает за миллисекунды, а его "хвост"
    # (дочерние процессы, файловые операции) продолжает работать.
    # Берём фиксированное окно от TestStart независимо от TestStop.
    WINDOW_AFTER_START_SEC = 60  # можно вынести в config при желании
    if start_dt:
        forced_stop = start_dt + timedelta(seconds=WINDOW_AFTER_START_SEC)
        # используем максимум из TestStop и (TestStart + N сек) — чтобы
        # не срезать окно если ransomware отработал дольше N сек
        if stop_dt is None or forced_stop > stop_dt:
            log.info("Расширяю окно: TestStop=%s → forced=%s (start+%ds)",
                     stop_dt, forced_stop, WINDOW_AFTER_START_SEC)
            stop_dt = forced_stop

    pad = timedelta(seconds=5)
    if start_dt: start_dt = start_dt - pad
    if stop_dt:  stop_dt  = stop_dt  + pad
    log.info("Filter UTC (final ±5s pad): %s .. %s", start_dt, stop_dt)

    RE_EVENT_START = re.compile(r"<Event\b", re.IGNORECASE)
    RE_EVENT_END   = re.compile(r"</Event>", re.IGNORECASE)
    RE_SYSTIME     = re.compile(r'SystemTime="([^"]+)"')
    RE_BINDATA     = re.compile(r'<BinaryEventData>([0-9a-fA-F]+)</BinaryEventData>')
    RE_JSON_TS     = re.compile(r'"ts"\s*:\s*([\d.]+)')
    RE_JSON_PID    = re.compile(r'"pid"\s*:\s*(\d+)')

    def _decode_payload(event_str: str) -> "str | None":
        """Декодирует BinaryEventData (hex ASCII) одного <Event> блока."""
        m = RE_BINDATA.search(event_str)
        if not m:
            return None
        try:
            return bytes.fromhex(m.group(1)).decode("utf-8", errors="replace")
        except Exception:
            return None

    def _calibrate_systime_correction(path: Path, max_samples: int = 500) -> timedelta:
        """
        Оценивает систематическое расхождение между XML SystemTime (как его
        парсит Python с учётом заявленного офсета) и авторитетным "ts" из
        JSON-пейлоада. Смотрит первые max_samples событий, у которых есть
        оба источника, берёт медиану разницы. correction = SystemTime_utc -
        ts_utc; при фильтрации фоллбэк-время = SystemTime_utc - correction.
        Если пар не нашлось (напр. совсем нет декодируемых payload'ов в
        начале файла) — возвращает timedelta(0), т.е. доверяем SystemTime
        как есть.
        """
        deltas: list[float] = []
        buf2: list[str] = []
        in_evt = False
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if RE_EVENT_START.search(line):
                        buf2 = [line]
                        in_evt = True
                        continue
                    if in_evt:
                        buf2.append(line)
                        if RE_EVENT_END.search(line):
                            ev = "".join(buf2)
                            in_evt = False
                            buf2 = []
                            m_sys = RE_SYSTIME.search(ev)
                            payload = _decode_payload(ev)
                            if m_sys and payload:
                                m_ts = RE_JSON_TS.search(payload)
                                if m_ts:
                                    sys_dt = _parse_iso_to_utc(m_sys.group(1))
                                    try:
                                        ts_dt = datetime.fromtimestamp(
                                            float(m_ts.group(1)), tz=timezone.utc)
                                    except Exception:
                                        ts_dt = None
                                    if sys_dt is not None and ts_dt is not None:
                                        deltas.append((sys_dt - ts_dt).total_seconds())
                            if len(deltas) >= max_samples:
                                break
        except Exception as e:
            log.warning("Калибровка SystemTime-поправки упала: %s", e)
            return timedelta(0)

        if not deltas:
            return timedelta(0)
        deltas.sort()
        median = deltas[len(deltas) // 2]
        if abs(median) > 0.5:
            log.warning(
                "Обнаружен систематический сдвиг SystemTime относительно "
                "авторитетного ts из payload: %.3fs (по %d образцам). "
                "Использую как поправку для событий без декодируемого "
                "payload (SnCDD/SnSDD события используют ts напрямую и "
                "поправка на них не влияет).",
                median, len(deltas),
            )
        return timedelta(seconds=median)

    systime_correction = _calibrate_systime_correction(xml_full)

    events_total = 0
    events_kept  = 0
    events_no_time = 0
    events_ts_from_payload = 0
    events_ts_from_systime = 0
    found_pids: set[int] = set()
    want_pids = set(all_pids)

    with open(xml_full, "r", encoding="utf-8", errors="replace") as fin, \
         open(xml_out, "w", encoding="utf-8") as fout:

        fout.write('<?xml version="1.0" encoding="utf-8"?>\n<Events>\n')

        buf: list[str] = []
        in_event = False

        for line in fin:
            if RE_EVENT_START.search(line):
                buf = [line]
                in_event = True
                continue

            if in_event:
                buf.append(line)
                if RE_EVENT_END.search(line):
                    events_total += 1
                    event_str = "".join(buf)
                    keep = True

                    payload = _decode_payload(event_str)
                    evt_dt: "datetime | None" = None
                    evt_pid: "int | None" = None

                    if payload:
                        m_ts = RE_JSON_TS.search(payload)
                        if m_ts:
                            try:
                                evt_dt = datetime.fromtimestamp(
                                    float(m_ts.group(1)), tz=timezone.utc)
                                events_ts_from_payload += 1
                            except Exception:
                                evt_dt = None
                        m_pid = RE_JSON_PID.search(payload)
                        if m_pid:
                            try:
                                evt_pid = int(m_pid.group(1))
                            except Exception:
                                evt_pid = None

                    if evt_dt is None:
                        # Фоллбэк: событие без декодируемого JSON-пейлоада
                        # (другой ETW-провайдер, битый payload и т.п.) —
                        # используем SystemTime + калиброванную поправку.
                        m = RE_SYSTIME.search(event_str)
                        if m:
                            raw_dt = _parse_iso_to_utc(m.group(1))
                            if raw_dt is not None:
                                evt_dt = raw_dt - systime_correction
                                events_ts_from_systime += 1

                    if start_dt or stop_dt:
                        if evt_dt is None:
                            events_no_time += 1
                        else:
                            if start_dt and evt_dt < start_dt:
                                keep = False
                            if keep and stop_dt and evt_dt > stop_dt:
                                keep = False

                    if keep:
                        fout.write(event_str)
                        events_kept += 1
                        if evt_pid is not None and evt_pid in want_pids:
                            found_pids.add(evt_pid)

                    in_event = False
                    buf = []

        fout.write("</Events>\n")

    # Проверяем, что target_pid реально встречается среди оставленных
    # событий (теперь — определено декодированием того же payload, откуда
    # берётся и время; см. пояснение в докстринге функции). Если нет —
    # либо маркер сбился (не тот временной срез), либо process_start
    # сэмпла вообще не попал в трассу.
    contamination_warning: str | None = None
    if want_pids:
        if not found_pids:
            contamination_warning = (
                f"ни один из объявленных pid ({sorted(want_pids)}) не "
                f"найден среди {events_kept} оставленных событий. Возможная "
                f"причина: некорректный временной срез (маркер не записался "
                f"или записал неверное время) — трасса может содержать "
                f"события ЧУЖИХ процессов вместо активности сэмпла. "
                f"Рекомендуется перезапустить прогон."
            )
            log.error("ЗАГРЯЗНЁННАЯ ТРАССА: %s", contamination_warning)
        elif len(found_pids) < len(want_pids):
            missing = sorted(want_pids - found_pids)
            log.warning(
                "Частично: pid %s объявлены маркером, но не встречены в "
                "оставленных событиях (найдены только %s) — не обязательно "
                "проблема (напр. stage2 мог не успеть ничего записать), но "
                "стоит перепроверить, если это неожиданно.",
                missing, sorted(found_pids),
            )
    elif events_kept < 100:
        # Нет target_pid (маркер не записал PID-announce) + почти нет событий —
        # дополнительный признак сбойного маркера
        contamination_warning = (
            f"target_pid неизвестен (маркер не записал TestPidAnnounce), "
            f"и events_kept={events_kept} подозрительно мало. "
            f"Рекомендуется перезапустить прогон."
        )
        log.warning("ПОДОЗРИТЕЛЬНАЯ ТРАССА: %s", contamination_warning)

    stats = {
        "events_total":           events_total,
        "events_kept":            events_kept,
        "events_no_time":         events_no_time,
        "events_ts_from_payload": events_ts_from_payload,
        "events_ts_from_systime": events_ts_from_systime,
        "systime_correction_sec": systime_correction.total_seconds(),
        "target_pid":             target_pid,
        "found_pids":             sorted(found_pids),
        "start_iso":              start_iso,
        "stop_iso":               stop_iso,
        "start_utc":              start_dt.isoformat() if start_dt else None,
        "stop_utc":               stop_dt.isoformat() if stop_dt else None,
        "contamination_warning":  contamination_warning,
    }
    log.info(
        "Filter: kept %d/%d events (no_time=%d, ts_from_payload=%d, "
        "ts_from_systime=%d, systime_correction=%.3fs)",
        events_kept, events_total, events_no_time,
        events_ts_from_payload, events_ts_from_systime,
        systime_correction.total_seconds(),
    )
    return stats


def collect_and_convert_trace(
    work_dir: Path,
    sample_id: str,
    markers_path: Path,
    tracerpt_timeout: int = 600,
) -> dict:
    """
    Полный конвейер: logman → copy ETL → tracerpt XML → filter XML.
    Возвращает dict с результатами:
      {
        "etl_source": str,        # откуда взяли
        "etl_copied": bool,
        "xml_full_ok": bool,
        "xml_trace_ok": bool,
        "xml_full_size": int,
        "xml_trace_size": int,
        "filter_stats": {...},
      }
    ETL после конвертации удаляется (по требованию: only XML).
    """
    result = {
        "etl_source": None,
        "etl_copied": False,
        "xml_full_ok": False,
        "xml_trace_ok": False,
        "xml_full_size": 0,
        "xml_trace_size": 0,
        "filter_stats": {},
    }

    # 1. Узнаём актуальный путь к ETL через logman
    src = get_active_etl_path()
    if not src:
        # Fallback: любой SnTrace.etl.* с максимальным размером
        sntrace_dir = Path(SNTRACE_LOG_DIR)
        if sntrace_dir.exists():
            files = list(sntrace_dir.glob("SnTrace.etl*"))
            if files:
                # ВАЖНО: берём самый СВЕЖИЙ по времени записи, НЕ самый большой.
                # SNS держит старую преаллоцированную болванку (напр. .001 на
                # сотни МБ), а события текущего прогона пишутся в новый файл
                # меньшего размера. max-по-размеру хватал болванку -> в трассу
                # попадали чужие/старые события.
                src = max(files, key=lambda p: p.stat().st_mtime)
                log.info("Fallback (свежайший по mtime): %s (%d MB)",
                         src, src.stat().st_size // (1024*1024))

    if not src or not src.exists():
        log.warning("ETL не найден ни через logman, ни в fallback")
        return result
    result["etl_source"] = str(src)

    # 1.5. СТОП сессии ПОСЛЕ резолва пути (важно: именно после -- см. большой
    #      комментарий в run_sample()). Раньше .etl копировался, пока SNS
    #      могла продолжать в него писать (сессия -- кольцевой буфер,
    #      "-max 512 -f bincirc"), что на длинных/высокообъёмных прогонах
    #      могло дать несогласованный/укороченный снимок при разборе
    #      tracerpt. Явный stop перед копированием фиксирует файл. ОБЯЗАТЕЛЬНО
    #      перезапускаем сессию сразу после копирования (см. ниже) -- иначе
    #      следующий reset_sntrace_session() (использует "logman export -ets",
    #      которому нужна ЖИВАЯ сессия) не сможет её пересоздать, и ETW
    #      перестанет писать вообще для всех последующих прогонов.
    _session_was_stopped = False
    try:
        _rs = subprocess.run(
            [LOGMAN_EXE, "stop", SNS_SESSION, "-ets"],
            capture_output=True, text=True, timeout=30,
        )
        if _rs.returncode == 0:
            _session_was_stopped = True
            log.info("SnTrace остановлена перед копированием ETL: OK")
        else:
            log.warning("SnTrace stop перед копированием exit=%d: %s%s",
                        _rs.returncode, (_rs.stderr or "").strip()[:200],
                        _access_denied_hint(_rs.returncode, _rs.stderr))
    except Exception as _e:
        log.warning("SnTrace stop перед копированием error: %s", _e)

    try:
        return _collect_and_convert_trace_body(
            src, work_dir, sample_id, markers_path, tracerpt_timeout, result,
        )
    finally:
        if _session_was_stopped:
            try:
                _ru = subprocess.run(
                    [LOGMAN_EXE, "start", SNS_SESSION, "-ets"],
                    capture_output=True, text=True, timeout=30,
                )
                if _ru.returncode == 0:
                    log.info("SnTrace перезапущена после копирования ETL: OK")
                else:
                    log.error(
                        "SnTrace НЕ перезапустилась после копирования (exit=%d: %s)%s "
                        "-- СЛЕДУЮЩИЙ прогон, скорее всего, останется без трассы! "
                        "Нужен ручной logman start SnTrace -ets в госте.",
                        _ru.returncode, (_ru.stderr or "").strip()[:200],
                        _access_denied_hint(_ru.returncode, _ru.stderr),
                    )
            except Exception as _e:
                log.error(
                    "SnTrace restart error: %s -- СЛЕДУЮЩИЙ прогон, скорее всего, "
                    "останется без трассы! Нужен ручной logman start SnTrace -ets.",
                    _e,
                )


def _collect_and_convert_trace_body(
    src: Path,
    work_dir: Path,
    sample_id: str,
    markers_path: Path,
    tracerpt_timeout: int,
    result: dict,
) -> dict:
    # 2. Копируем ETL локально (сессия уже остановлена вызывающим кодом —
    #    делаем консистентный снимок закрытого файла).
    #    ВАЖНО: shutil.copy2 ничем не ограничен по времени. Если файл в этот
    #    момент активно дозаписывается SNS или сканируется антивирусом,
    #    копирование может зависнуть насмерть и утащит за собой весь прогон
    #    (main() никогда не дойдёт до записи READY_FOR_PULL). Поэтому гоняем
    #    копирование в отдельном потоке с жёстким таймаутом.
    etl_local = work_dir / f"{sample_id}.etl"
    copy_timeout = 180  # сек; при желании вынести в config

    _copy_exc: list[Exception] = []

    def _do_copy():
        try:
            shutil.copy2(str(src), str(etl_local))
        except Exception as _e:
            _copy_exc.append(_e)

    _t = threading.Thread(target=_do_copy, daemon=True)
    _t.start()
    _t.join(copy_timeout)

    if _t.is_alive():
        log.warning(
            "Копирование ETL зависло дольше %ds (файл %s, %s MB) — "
            "похоже на гонку с SNS/антивирусом, пропускаю трассу для этого прогона",
            copy_timeout, src, src.stat().st_size // (1024 * 1024) if src.exists() else "?",
        )
        return result  # поток-зомби останется висеть в фоне, но процесс это переживёт

    if _copy_exc:
        log.warning("Не удалось скопировать ETL: %s", _copy_exc[0])
        return result

    result["etl_copied"] = True
    _etl_size = etl_local.stat().st_size
    result["etl_size_bytes"] = _etl_size
    log.info("ETL скопирован: %d bytes", _etl_size)

    # Санити-проверка на переполнение кольцевого буфера (-max в
    # reset_sntrace_session): если размер скопированного ETL близок к
    # лимиту, значит буфер вероятно успел перезаписаться -- в трассе может
    # не хватать начала. Раньше это было НИКАК не видно постфактум; теперь
    # хотя бы явно предупреждаем в логе/metadata.json, чтобы не тратить
    # часы на "почему трасса обрывается" без единой зацепки.
    _SNTRACE_MAX_MB_EXPECTED = 512
    _near_cap_ratio = _etl_size / (_SNTRACE_MAX_MB_EXPECTED * 1024 * 1024)
    result["etl_near_buffer_cap"] = _near_cap_ratio >= 0.9
    if _near_cap_ratio >= 0.9:
        log.warning(
            "ETL размер %d MB близок к лимиту кольцевого буфера (%d MB, "
            "%.0f%%) -- буфер мог переполниться и перезаписать начало "
            "трассы. Если для этого сэмпла нужна полная история -- "
            "увеличь -max в reset_sntrace_session() или сократи duration_sec.",
            _etl_size // (1024 * 1024), _SNTRACE_MAX_MB_EXPECTED,
            _near_cap_ratio * 100,
        )

    # 3. Полный XML через tracerpt
    xml_full = work_dir / f"{sample_id}_full.xml"
    if convert_etl_to_xml(etl_local, xml_full, timeout=tracerpt_timeout):
        result["xml_full_ok"] = True
        result["xml_full_size"] = xml_full.stat().st_size

        # 4. Обрезанный XML — фильтр по маркерам
        xml_trace = work_dir / f"{sample_id}_trace.xml"
        try:
            stats = filter_xml_by_markers(xml_full, xml_trace, markers_path)
            result["filter_stats"] = stats
            if xml_trace.exists() and xml_trace.stat().st_size > 0:
                result["xml_trace_ok"] = True
                result["xml_trace_size"] = xml_trace.stat().st_size
        except Exception as e:
            log.warning("Фильтрация XML упала: %s", e)

    # 5. Удаляем ETL и _full.xml — на хост только _trace.xml
    try:
        etl_local.unlink(missing_ok=True)
        xml_full_path = work_dir / f"{sample_id}_full.xml"
        xml_full_path.unlink(missing_ok=True)
        log.info("ETL и _full.xml удалены")
    except Exception as e:
        log.warning("Не удалось удалить: %s", e)

    return result


# ---------------------------------------------------------------------------
# Артефакты
# ---------------------------------------------------------------------------
def write_metadata(work_dir: Path, config: dict, run_info: dict,
                   sample_exe: str) -> None:
    (work_dir / "metadata.json").write_text(
        json.dumps({
            "run_id":       config["run_id"],
            "sample_id":    config["sample_id"],
            "sample_name":  config.get("sample_name", ""),
            "sample_exe":   sample_exe,
            "sample_args":  config.get("sample_args", []),
            "archive":      config.get("archive"),
            "label":        config.get("label", "unknown"),
            "family":       config.get("family"),
            "duration_sec": config.get("duration_sec", 60),
            "pe_machine_type": config.get("pe_machine_type"),
            "pe_machine_name": config.get("pe_machine_name"),
            "is_wow64":        config.get("is_wow64"),
            **run_info,
            "status": "completed",
        }, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    log.info("metadata.json записан")


def write_smoke_test(work_dir: Path, config: dict, run_info: dict,
                     markers_ok: bool, etl_copied: bool) -> None:
    exit_reason = run_info.get("exit_reason", "unknown")
    tr = run_info.get("trace_result", {}) or {}
    sample_id = config.get("sample_id", "")
    filter_stats = (tr.get("filter_stats") or {})
    contamination_warning = filter_stats.get("contamination_warning")
    checks = {
        "sample_ran":          exit_reason in ("completed", "timeout"),
        "sample_pid_obtained": run_info.get("sample_pid") is not None,
        "markers_jsonl_exists":(work_dir / "markers.jsonl").exists(),
        "marker_sns_ok":       markers_ok,
        "xml_full_ok":         tr.get("xml_full_ok", False),
        "xml_trace_ok":        tr.get("xml_trace_ok", False),
        "xml_full_exists":     (work_dir / f"{sample_id}_full.xml").exists(),
        "xml_trace_exists":    (work_dir / f"{sample_id}_trace.xml").exists(),
        "events_kept":         filter_stats.get("events_kept", 0),
        "exit_reason":         exit_reason,
        # ПАТЧ: явный флаг загрязнения трассы.
        # True  = всё чисто, target_pid найден среди kept-событий.
        # False = target_pid отсутствует — трасса, скорее всего, чужая
        #         (воспроизводит баг BlackBastaRansomware_fff35c2).
        "trace_not_contaminated": contamination_warning is None,
        "contamination_warning":  contamination_warning or "",
    }
    all_passed = all(v for k, v in checks.items()
                     if k not in ("exit_reason", "events_kept",
                                  "contamination_warning"))
    # events_kept > 0 добавим отдельно
    if checks["events_kept"] == 0:
        all_passed = False
    (work_dir / "smoke_test.json").write_text(
        json.dumps({
            "run_id":    config["run_id"],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "passed":    all_passed,
            "checks":    checks,
        }, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    log.info("smoke_test.json: %s", "PASSED" if all_passed else "PARTIAL")


def write_ready_for_pull(work_dir: Path, config: dict) -> None:
    (work_dir / "READY_FOR_PULL.json").write_text(
        json.dumps({
            "run_id":   config["run_id"],
            "ready_at": datetime.now(timezone.utc).isoformat(),
            "message":  "Ready for host pull.",
        }, indent=2),
        encoding="utf-8",
    )
    log.info("READY_FOR_PULL.json создан")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Guest Runner v6")
    parser.add_argument("--config", required=True)
    args_cli = parser.parse_args()

    with open(args_cli.config, encoding="utf-8") as f:
        config = json.load(f)

    run_id   = config["run_id"]
    work_dir = Path(config["local_work_dir"])
    work_dir.mkdir(parents=True, exist_ok=True)

    fh = logging.FileHandler(str(work_dir / "guest_runner.log"), encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"
    ))
    log.addHandler(fh)
    log.info("Guest runner v6. run_id=%s", run_id)

    # ВАЖНО: logman start/stop/update -ets (управление ETW real-time
    # сессиями, включая весь пайплайн SnTrace) требует АДМИНИСТРАТИВНЫХ прав
    # процесса. Аккаунт может формально быть в группе Administrators, но UAC
    # по умолчанию выдаёт непривилегированному запуску "отфильтрованный"
    # токен без элевации -- в этом случае logman -ets тихо возвращает Access
    # Denied, и весь сбор трасс отваливается без единой явной ошибки в
    # вышестоящей логике (маркеры при этом продолжают писаться -- они не
    # используют logman вообще). Проверяем и громко логируем это ПЕРВЫМ
    # делом, чтобы не искать причину "нет трасс, только маркеры" вслепую.
    is_elevated = None
    try:
        _shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        _shell32.IsUserAnAdmin.restype = ctypes.wintypes.BOOL
        is_elevated = bool(_shell32.IsUserAnAdmin())
    except Exception as _e:
        log.warning("Не удалось проверить elevation: %s", _e)
    if is_elevated is False:
        log.error(
            "guest_runner ЗАПУЩЕН БЕЗ АДМИНИСТРАТИВНЫХ ПРАВ (IsUserAnAdmin=False). "
            "logman start/stop/update -ets, скорее всего, будут молча падать с "
            "Access Denied -- ВЕСЬ сбор ETW-трассы (SnTrace) не будет работать, "
            "хотя маркеры (markers.jsonl) продолжат писаться как ни в чём не "
            "бывало. Нужно запускать процесс, который стартует guest_runner_poc.py "
            "(vmrun runProgramInGuest / Start-Process в госте), С ПОВЫШЕННЫМИ "
            "ПРАВАМИ (UAC-элевация), а не просто из-под аккаунта, который "
            "формально состоит в группе Administrators."
        )
    elif is_elevated is True:
        log.info("guest_runner запущен с административными правами: OK")
    else:
        log.warning("Elevation-статус guest_runner не определён (см. выше)")

    markers_path = str(work_dir / "markers.jsonl")
    sample_id    = config["sample_id"]
    sample_exe   = config.get("sample_exe", "")  # может быть пустым для боевых

    run_info   = {
        "sample_pid": None, "exit_code": -1,
        "exit_reason": "not_started",
        "start_ts": None, "stop_ts": None,
        "is_elevated": is_elevated,
    }
    markers_ok = False
    etl_copied = False
    trace_result: dict = {}

    try:
        # 1. Подготовка sample (распаковка если боевой)
        sample_exe = prepare_sample(config)
        log.info("Sample exe: %s", sample_exe)

        # 1.5. Сброс SnTrace сессии — чтобы в трассу попал ТОЛЬКО период
        #      работы образца, а не 200-500 МБ мусора от загрузки ОС
        if config.get("reset_sntrace_before_test", True):
            reset_info = reset_sntrace_session()
            run_info["sntrace_reset"] = reset_info

        # 2. marker START
        markers_ok = marker_start(markers_path, config, sample_exe)

        # 3-5. suspended → marker PID → resume → wait
        # ВАЖНО: run_sample_suspended() возвращает НОВЫЙ dict -- merge, а не
        # replace, иначе теряем "is_elevated"/"sntrace_reset", записанные выше.
        run_info = {**run_info, **run_sample_suspended(sample_exe, config, markers_path)}

        # 6. marker STOP
        ran = run_info["exit_reason"] in ("completed", "timeout")
        marker_stop(
            markers_path, config,
            pid       = run_info.get("sample_pid") or 0,
            status    = "completed" if ran else "failed",
            reason    = run_info["exit_reason"],
            exit_code = run_info.get("exit_code") or -1,
        )

        # 6.5. Даём SNS дописать хвост в буферы + форсируем flush.
        #      Без этого свежие события ransomware сидят в памяти ETW
        #      и не попадают в файл до момента конвертации.
        import time as _t
        _post_wait = int(config.get("post_stop_wait_sec", 5))
        if _post_wait > 0:
            log.info("Жду %ds чтобы SNS дописала буферы...", _post_wait)
            _t.sleep(_post_wait)
        try:
            # используем прямой logman flush (не полный reset — иначе потеряем предыдущие события)
            _r = subprocess.run(
                [LOGMAN_EXE, "update", SNS_SESSION, "-ets", "-fd"],
                capture_output=True, text=True, timeout=30,
            )
            if _r.returncode == 0:
                log.info("SnTrace flush перед конвертацией: OK")
            else:
                log.warning("SnTrace flush перед конвертацией exit=%d: %s",
                            _r.returncode, (_r.stderr or "").strip()[:200])
        except Exception as _e:
            log.warning("SnTrace flush перед конвертацией error: %s", _e)

        # (Раньше здесь был отдельный logman stop ДО collect_and_convert_trace() --
        # это СЛОМАЛО сбор трасс для ВСЕХ последующих прогонов: get_active_etl_path()
        # внутри collect_and_convert_trace() резолвит путь через "logman query
        # SnTrace -ets", а этот флаг -ets требует ЖИВУЮ сессию -- на уже
        # остановленной query возвращает "not found". Хуже того, следующий
        # reset_sntrace_session() тоже начинается с "logman export -ets",
        # которому тоже нужна живая сессия -- в итоге сессия ни разу не
        # пересоздавалась заново, ETW переставал писать вообще, и в трассах
        # оставались только маркеры (markers.jsonl не зависит от ETW).
        # Правильное место для stop -- ВНУТРИ collect_and_convert_trace(),
        # ПОСЛЕ резолва пути через query, с обязательным restart сразу после
        # копирования. См. comментарий там же.)

        # 7. ETL → XML → фильтр по маркерам
        trace_result = collect_and_convert_trace(
            work_dir, sample_id, Path(markers_path),
            tracerpt_timeout=config.get("tracerpt_timeout", 600),
        )
        etl_copied = trace_result.get("xml_full_ok", False)
        run_info["trace_result"] = trace_result

    except Exception as exc:
        log.error("КРИТИЧЕСКАЯ ОШИБКА: %s", exc, exc_info=True)
        run_info["exit_reason"] = f"runner_error: {exc}"
        try:
            marker_stop(
                markers_path, config,
                pid=run_info.get("sample_pid") or 0,
                status="failed", reason=str(exc), exit_code=-1,
            )
        except Exception:
            pass

    # Артефакты — ВСЕГДА
    for fn, func, fa in [
        ("metadata.json",       write_metadata,       [work_dir, config, run_info, sample_exe]),
        ("smoke_test.json",     write_smoke_test,      [work_dir, config, run_info, markers_ok, etl_copied]),
        ("READY_FOR_PULL.json", write_ready_for_pull,  [work_dir, config]),
    ]:
        try:
            func(*fa)
        except Exception as e:
            log.error("%s: %s", fn, e)
            if fn == "READY_FOR_PULL.json":
                try:
                    (work_dir / fn).write_text(
                        json.dumps({"run_id": run_id, "error": str(e)}),
                        encoding="utf-8",
                    )
                except Exception:
                    pass

    log.info("Guest runner v6 завершил работу. run_id=%s", run_id)


if __name__ == "__main__":
    main()
