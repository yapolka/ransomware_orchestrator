"""Read the VMware guest password from the host environment or a local file."""

import os
from pathlib import Path


PASSWORD_VARIABLE = "VMWARE_GUEST_PASSWORD"


def load_guest_password(config_path: str, *, required: bool = True) -> str:
    env_path = Path(config_path).with_name(".env")
    password = os.environ.get(PASSWORD_VARIABLE)
    if password is None:
        password = _read_password_file(env_path)
    if required and not password:
        raise ValueError(f"Укажите {PASSWORD_VARIABLE} в {env_path} или в переменной окружения.")
    return password


def _read_password_file(path: Path) -> str:
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except FileNotFoundError:
        return ""
    except UnicodeError:
        raise ValueError(f"{path}: ожидается файл в кодировке UTF-8.") from None

    password = ""
    for line_number, line in enumerate(lines, 1):
        key, separator, value = line.partition("=")
        if not separator or key.split() not in ([PASSWORD_VARIABLE], ["export", PASSWORD_VARIABLE]):
            continue
        value = value.strip()
        if value.startswith(("'", '"')):
            if len(value) < 2 or value[-1] != value[0]:
                raise ValueError(f"{path}:{line_number}: строка {PASSWORD_VARIABLE} содержит незакрытые кавычки.")
            value = value[1:-1]
        password = value
    return password


def redact_guest_password(message: str, password: str) -> str:
    return message.replace(password, "[REDACTED]") if password else message
