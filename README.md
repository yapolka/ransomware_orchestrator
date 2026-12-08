# Оркестратор телеметрии SNS

## Что за чем происходит

1. Один прогон связывает объект `sample_id` с конкретным наблюдением `run_id`. В Windows-VM раннер собирает события SnTrace, маркеры старта и стопа и метаданные.
2. Раннер преобразует ETL в XML и выделяет временной срез по маркерам. Linux-хост забирает артефакты и через `xml_to_txt.py` превращает обрезанный `*_trace.xml` в читаемый `*_events.txt`.
3. Из TXT и служебных файлов строятся два CSV. `extract_features_5_.py` даёт строку на прогон. `extract_features_windowed.py` даёт строки на временные окна. Оба добавляют диагностические колонки.

Дальше два сценария. [Первый прогон](#первый-прогон-на-новом-компьютере) проверяет весь путь от передачи безопасной программы в Windows-VM до CSV. [Обработка готовых лабораторных трасс](#обработка-новой-выгрузки-из-лаборатории) начинается с полученных из лаборатории файлов.

## Первый прогон на новом компьютере

### 1. Получить код на Linux-хосте

Нужны Git и Python 3.10+. Офлайн-скрипты используют стандартную библиотеку. На Ubuntu и Debian пакеты можно установить командой `sudo apt install git python3`.

```bash
git clone --branch telemetry-validation https://github.com/yapolka/ransomware_orchestrator.git
cd ransomware_orchestrator
git branch --show-current
python3 --version
```

Команды для хоста ниже выполняются из этой папки. Если репозиторий уже скачан, обновите его командами `git fetch origin`, `git switch telemetry-validation` и `git pull --ff-only`.

Для проверки передачи файлов нужна отдельная чистая Windows-VM в VMware Workstation с VMware Tools и Python 3.10+. В этом примере программа записывает и читает 64 байта во временной папке, а затем формирует синтетическую SNS-трассу этих операций. Такой прогон проверяет передачу и постобработку. Реальную запись ETW проверяют отдельно на утверждённом стенде.

### 2. Создать безопасную программу на хосте

Скопируйте блок целиком в терминал Linux. Папка `exchange` будет использоваться для передачи программы в чистую VM и получения ZIP с результатами.

```bash
work="$HOME/sns-telemetry-demo"
mkdir -p "$work/exchange"

cat > "$work/exchange/demo_sample.py" <<'PY'
import json
import os
import shutil
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

work = Path(sys.argv[1])
run = work / "runs" / "vm_demo" / "demo_sample" / "run_001"
trace = run / "trace"
trace.mkdir(parents=True)
pid = os.getpid()
events = ET.Element("Events")

def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()

def event(kind, ts, **fields):
    node = ET.SubElement(events, "Event")
    system = ET.SubElement(node, "System")
    ET.SubElement(system, "Level").text = "4"
    ET.SubElement(system, "EventID").text = "1"
    ET.SubElement(system, "TimeCreated", SystemTime=utc(ts))
    ET.SubElement(system, "Execution", ProcessID=str(pid), ThreadID="1")
    payload = dict(v=1, ts=ts, type=kind, pid=pid, **fields)
    data = ET.SubElement(node, "EventData")
    ET.SubElement(data, "BinaryEventData").text = json.dumps(
        payload, separators=(",", ":")
    ).encode().hex()

start = time.time()
event("process_start", start, image_path=Path(sys.executable).as_posix())
file = work / "demo-data.txt"
size = file.write_bytes(b"A" * 64)
event("file_write", time.time(), file_path=file.as_posix(), offset=0, size=size, entropy=0.0)
time.sleep(1.1)
content = file.read_bytes()
event("file_read", time.time(), file_path=file.as_posix(), size=len(content))
stop = time.time()
event("process_end", stop)

markers = [
    dict(event="TestStart", utc_time=utc(start), sample_id="demo_sample", label="benign"),
    dict(event="TestPidAnnounce", main_pid=pid),
    dict(event="TestStop", utc_time=utc(stop), main_pid=pid),
]
(trace / "markers.jsonl").write_text(
    "\n".join(map(json.dumps, markers)) + "\n", encoding="utf-8"
)
(run / "metadata.json").write_text(
    json.dumps(dict(start_ts=utc(start), stop_ts=utc(stop), sample_pid=pid, synthetic=True)),
    encoding="utf-8",
)
(run / "READY_FOR_PULL.json").write_text("{}", encoding="utf-8")
(run / "guest_runner.log").write_text("Synthetic demo completed\n", encoding="utf-8")
ET.ElementTree(events).write(trace / "demo_sample_trace.xml", encoding="utf-8", xml_declaration=True)
print(shutil.make_archive(str(work / "demo-run"), "zip", root_dir=work / "runs"))
PY
```

### 3. Передать программу в VM, выполнить её и забрать результаты

В настройках **чистой тестовой VM** откройте **Options → Shared Folders**. Добавьте папку хоста `sns-telemetry-demo/exchange` из вашего домашнего каталога с именем `sns_demo`. Разрешите запись, чтобы вернуть ZIP. Эта общая папка предназначена только для теста с безопасной программой.

Откройте **PowerShell внутри Windows-VM**. Скопируйте программу в локальную временную папку, проверьте версию Python, выполните программу и верните архив на хост:

```powershell
$exchange = '\\vmware-host\Shared Folders\sns_demo'
$guest = Join-Path $env:TEMP ("sns-demo-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $guest | Out-Null
Copy-Item (Join-Path $exchange 'demo_sample.py') $guest -ErrorAction Stop
py -3 --version
py -3 (Join-Path $guest 'demo_sample.py') $guest
if ($LASTEXITCODE -ne 0) { throw 'Demo failed' }
Copy-Item (Join-Path $guest 'demo-run.zip') $exchange -Force -ErrorAction Stop
```

Если команда `py` недоступна, проверьте `python --version` и используйте `python` вместо `py -3`. Если PowerShell не видит `$exchange`, проверьте, что гостевые VMware Tools работают и имя общей папки совпадает с `sns_demo`. После копирования на хосте должен появиться файл `$HOME/sns-telemetry-demo/exchange/demo-run.zip`.

### 4. Сформировать датасеты на Linux-хосте

Вернитесь в терминал хоста, в корень репозитория. Блок создаст отдельный каталог для этой обработки и напечатает путь к результатам.

```bash
work="$HOME/sns-telemetry-demo"
batch="$(mktemp -d "$work/demo-analysis.XXXXXX")"
mkdir -p "$batch/runs" "$batch/out"
python3 -m zipfile -e "$work/exchange/demo-run.zip" "$batch/runs"

python3 src/xml_to_txt.py --root "$batch/runs" --only vm_demo
python3 src/check_run_quality.py "$batch/runs/vm_demo" --json "$batch/out/quality.json"
python3 src/extract_features_5_.py --root "$batch/runs" --csv "$batch/out/features.csv"
python3 src/extract_features_windowed.py "$batch/runs/vm_demo" --csv "$batch/out/windows.csv"
printf 'Результаты в %s\n' "$batch/out"
```

У проверки артефактов должен быть результат `OK`. В `features.csv` ожидается одна строка `VALID` с `read_bytes_total=64` и `write_bytes_total=64`, а в `windows.csv` — несколько окон `VALID`. XML после проверки удаляется из рабочей копии внутри `$batch/runs`. Исходный ZIP остаётся в `exchange`.

## Обработка новой выгрузки из лаборатории

Для исследовательского прогона лаборатория предоставляет утверждённый образ VM со снапшотом, VMware Tools, Python, Secret Net Studio, SnTrace и внешней утилитой маркеров. Получение телеметрии с реальных образцов выполняется по регламенту стенда. Для постобработки от лаборатории нужна **папка артефактов**, начиная с уровня VM. Передайте вместе с ней идентификатор снапшота и версию окружения, чтобы повторные наблюдения можно было сравнить.

```text
vm_lab/
└── sample_001/
    └── run_001/
        ├── metadata.json
        ├── READY_FOR_PULL.json
        ├── guest_runner.log
        ├── smoke_test.json
        └── trace/
            ├── markers.jsonl
            └── sample_001_trace.xml        или sample_001_events.txt
```

В старых выгрузках `trace/` и служебные файлы могут лежать прямо в каталоге сэмпла. Скопируйте выгрузку целиком, чтобы сохранить связь событий, маркеров и метаданных.

**Скопировать и проверить входы.** Замените значение `source_dir` своим путём к каталогу VM. Если каталог называется иначе, остальным командам менять путь не нужно.

```bash
source_dir="/полный/путь/к/выгрузке/vm_lab"
batch="$(mktemp -d "$HOME/sns-analysis.XXXXXX")"
mkdir -p "$batch/runs" "$batch/out"
cp -a "$source_dir" "$batch/runs/"
vm="$(basename "$source_dir")"
find "$batch/runs/$vm" -type f
```

**Конвертировать XML**, если в выгрузке они есть. Если выгрузка уже содержит `*_events.txt`, переходите к следующему блоку.

```bash
python3 src/xml_to_txt.py --root "$batch/runs" --only "$vm"
```

При `FAIL` проблемный XML сохраняется. Если уже есть TXT, скрипт сверяет его с новой конвертацией. При несовпадении оба файла сохраняются. После проверки принадлежности XML к прогону можно передать путь к конкретному XML и добавить `--overwrite` для явной замены TXT. Чтобы при успешной проверке оставить XML на месте, используйте `--keep-xml`.

**Получить отчёт и два датасета.** `--root` агрегированного скрипта указывает на каталог над VM. Оконный скрипт и проверка качества принимают каталог самой VM. По умолчанию размер окна составляет 1 с, шаг — 0,5 с.

```bash
python3 src/check_run_quality.py "$batch/runs/$vm" --json "$batch/out/quality.json" --verbose
python3 src/extract_features_5_.py --root "$batch/runs" --csv "$batch/out/features.csv"
python3 src/extract_features_windowed.py "$batch/runs/$vm" --csv "$batch/out/windows.csv"
printf 'Результаты в %s\n' "$batch/out"
```

## Как проверить результат

| Что видно | Что проверить |
|---|---|
| `VALID` | Обязательные технические проверки прошли. |
| `SUSPICIOUS` | Откройте `validity_reasons`. Например, при переименовании мог отсутствовать один из путей. |
| `INVALID` | Сопоставьте причины с `metadata.json`, маркерами и TXT. Например, `total_events=0` означает, что парсер не нашёл событий дерева процесса. |
| `Runs without rows` | Проверьте сообщения о конкретном прогоне. Если входов недостаточно для расчёта, строки могут отсутствовать. У совсем тихого прогона может быть агрегированная строка без окон. |

Статус сам по себе не подтверждает шифрование. Пустое окно или нулевое расстояние расширений могут быть штатными. Окна наследуют статус прогона. Для ручного отбора пригодных строк используйте `is_valid=1`. При подготовке матрицы для обучения исключите `trace_validity`, `is_valid` и `validity_reasons`.

### Если прогон завис или файл не выгружается

В `configs/vmware_config_a.json` действуют три отдельных срока.

| Параметр | Срок | Что ограничивает |
|---|---:|---|
| `tracerpt_timeout` | 300 с | Преобразование ETL в XML в гостевой системе. Этот лимит входит в срок ожидания `READY_FOR_PULL.json`. |
| `ready_timeout` | 800 с | Ожидание `READY_FOR_PULL.json` после запуска раннера. В этот срок входят работа образца, завершение и подготовка трассы. |
| `artifact_pull_timeout` | 300 с | Всю выгрузку через VMware Tools, включая проверки наличия файлов и повторные попытки. |

Длительность работы образца по-прежнему задаёт `duration_sec` из плана или его существующее переопределение. Пока VMware Tools отвечают, отсутствие маркера готовности считается обычным ожиданием. При трёх ошибках проверки подряд или истечении срока хост сразу переходит к принудительной остановке VM. Загрузка и остановка VM имеют собственные сроки.

Ищите `status: "failed"` и `timeout_stage: "ready_wait"` или `"artifact_pull"` в `batch_manifest.json`. Файлы, которые уже успели выгрузиться, остаются в папке прогона. При таком таймауте хост пропускает дополнительные попытки чтения гостевых файлов и восстановления с диска.

### Пароль учётной записи Windows-VM

Создайте `.env` рядом с используемым JSON-конфигом. Для `configs/vmware_config_a.json` выполните из корня проекта:

```bash
if [ ! -e configs/.env ]; then
    (umask 077; cp configs/.env.example configs/.env)
fi
chmod 600 configs/.env
nano configs/.env
```

Впишите пароль после `VMWARE_GUEST_PASSWORD=`. Если пароль начинается или заканчивается пробелами, обрамите значение кавычками. Символы `$`, `#` и обратная косая черта читаются буквально. Экспортированная переменная `VMWARE_GUEST_PASSWORD` имеет приоритет над файлом. Git игнорирует локальный `.env`. Если вы используете свой JSON, удалите из него прежнее поле `guest_password`.

Схема стенда и описание артефактов есть в [исходном техническом руководстве](README_orchestrator-research.md). Полная таблица диагностических правил и статистика 15 исторических CSV доступны в [техническом приложении к версии 492489c](https://github.com/yapolka/ransomware_orchestrator/blob/492489c4bde9def784aa74522100adfb233f4953/README.md#11-проверка-валидности-телеметрии).
