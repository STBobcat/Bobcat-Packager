#!/usr/bin/env python3
"""Bobcat: пакетный менеджер Linux с локальным кешем реестра."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import requests
from packaging.version import InvalidVersion, Version
from rich.console import Console
from rich.table import Table

REPO_URL = "https://raw.githubusercontent.com/STBobcat/bobcat-packager-list/refs/heads/main/"
REGISTRY_URL = f"{REPO_URL.rstrip('/')}/packages.list"

DATA_DIR = Path("/var/lib/bobcat")
CACHE_DIR = Path("/var/cache/bobcat")
BIN_DIR = Path("/usr/local/bin")
REGISTRY_FILE = DATA_DIR / "packages.list"
STATE_FILE = DATA_DIR / "installed.json"

REQUEST_TIMEOUT = (10, 120)
MAX_REGISTRY_BYTES = 10 * 1024 * 1024
MAX_PACKAGE_BYTES = 2 * 1024 * 1024 * 1024
MAX_ARCHIVE_FILES = 100_000
MAX_ARCHIVE_UNPACKED_BYTES = 4 * 1024 * 1024 * 1024

REQUIRED_FIELDS = {"ver", "type", "arch", "license", "sha256", "link"}
SUPPORTED_TYPES = {"deb", "rpm", "binary", "tar.gz"}
SUPPORTED_ARCHES = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "i386": "i386",
    "i686": "i386",
    "riscv64": "riscv64",
}

console = Console()
error_console = Console(stderr=True)


class BobcatError(Exception):
    """Понятная пользователю ошибка."""


def require_root() -> None:
    if os.geteuid() != 0:
        raise BobcatError("Эта команда требует прав root. Запустите bobcat через sudo.")


def current_arch() -> str:
    machine = platform.machine().lower()
    return SUPPORTED_ARCHES.get(machine, machine)


def native_type() -> str | None:
    os_release = Path("/etc/os-release")
    values = {}
    try:
        for line in os_release.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip().strip('"').lower()
    except OSError:
        pass

    distro_ids = set(values.get("ID", "").split())
    distro_ids.update(values.get("ID_LIKE", "").split())

    if distro_ids.intersection({"debian", "ubuntu", "linuxmint", "raspbian"}):
        return "deb"
    if distro_ids.intersection({"rhel", "fedora", "centos", "rocky", "almalinux", "ol"}):
        return "rpm"
    return None


def safe_name(value: str) -> bool:
    return bool(value) and value not in {".", ".."} and all(
        char.isalnum() or char in "._+-" for char in value
    )


def validate_https_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.netloc)


def parse_registry(text: str) -> list[dict[str, str]]:
    packages = []
    seen = set()

    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        parsed = urlparse(line)
        if parsed.scheme != "pkg" or not safe_name(parsed.netloc):
            raise BobcatError(f"Некорректная запись реестра в строке {line_number}")

        try:
            values = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
        except ValueError as exc:
            raise BobcatError(f"Некорректный запрос URI в строке {line_number}") from exc

        if set(values) != REQUIRED_FIELDS or any(len(value) != 1 for value in values.values()):
            raise BobcatError(f"Некорректные поля в строке {line_number}")

        item = {key: values[key][0] for key in REQUIRED_FIELDS}
        item["name"] = parsed.netloc

        try:
            Version(item["ver"])
        except InvalidVersion as exc:
            raise BobcatError(f"Некорректная версия в строке {line_number}") from exc

        if item["type"] not in SUPPORTED_TYPES:
            raise BobcatError(f"Неподдерживаемый тип в строке {line_number}")
        if not safe_name(item["arch"]) or not item["license"]:
            raise BobcatError(f"Некорректные архитектура или лицензия в строке {line_number}")
        if len(item["sha256"]) != 64 or any(
            char not in "0123456789abcdefABCDEF" for char in item["sha256"]
        ):
            raise BobcatError(f"Некорректная SHA-256 сумма в строке {line_number}")
        if not validate_https_url(item["link"]):
            raise BobcatError(f"Ссылка в строке {line_number} должна использовать HTTPS")

        identity = (item["name"], item["ver"], item["type"], item["arch"])
        if identity in seen:
            raise BobcatError(f"Дублирующаяся запись в строке {line_number}")
        seen.add(identity)
        packages.append(item)

    return packages


def read_cached_registry() -> list[dict[str, str]]:
    if not REGISTRY_FILE.is_file():
        raise BobcatError(
            f"Локальный реестр не найден: {REGISTRY_FILE}. "
            "Сначала выполните `bobcat update`."
        )
    try:
        content = REGISTRY_FILE.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BobcatError(f"Не удалось прочитать локальный реестр: {exc}") from exc
    return parse_registry(content)


def update_registry() -> None:
    require_root()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    temporary = REGISTRY_FILE.with_suffix(".list.tmp")
    total = 0

    try:
        with requests.get(REGISTRY_URL, timeout=REQUEST_TIMEOUT, stream=True) as response:
            response.raise_for_status()
            with temporary.open("wb") as handle:
                for chunk in response.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_REGISTRY_BYTES:
                        raise BobcatError("Файл реестра превышает допустимый размер")
                    handle.write(chunk)

        text = temporary.read_text(encoding="utf-8")
        parse_registry(text)
        os.replace(temporary, REGISTRY_FILE)
        console.print(f"[green]Реестр обновлён:[/green] {REGISTRY_FILE}")
    except requests.RequestException as exc:
        raise BobcatError(f"Не удалось загрузить реестр: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise BobcatError("Реестр не является корректным UTF-8 текстом") from exc
    except OSError as exc:
        raise BobcatError(f"Не удалось сохранить локальный реестр: {exc}") from exc
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def load_state() -> dict:
    if not STATE_FILE.exists():
        return {}
    try:
        with STATE_FILE.open("r", encoding="utf-8") as handle:
            state = json.load(handle)
        if not isinstance(state, dict):
            raise ValueError("ожидался JSON-объект")
        return state
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise BobcatError(f"Не удалось прочитать базу установленных пакетов: {exc}") from exc


def save_state(state: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    temporary = STATE_FILE.with_suffix(".json.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, STATE_FILE)
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise BobcatError(f"Не удалось сохранить базу установленных пакетов: {exc}") from exc


def select_package(
    packages: list[dict[str, str]],
    name: str,
    requested_type: str | None = None,
) -> dict[str, str]:
    available = [
        package for package in packages
        if package["name"] == name
        and package["arch"] in {current_arch(), "all", "any"}
    ]

    if requested_type:
        available = [package for package in available if package["type"] == requested_type]
    else:
        preferred = native_type()
        priority = []
        if preferred:
            priority.append(preferred)
        priority.extend(["binary", "tar.gz"])

        for package_type in priority:
            candidates = [package for package in available if package["type"] == package_type]
            if candidates:
                available = candidates
                break
        else:
            available = []

    if not available:
        raise BobcatError(f"Подходящий пакет «{name}» для архитектуры {current_arch()} не найден")
    return max(available, key=lambda package: Version(package["ver"]))


def download_package(package: dict[str, str]) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    suffix = {
        "deb": ".deb",
        "rpm": ".rpm",
        "binary": ".bin",
        "tar.gz": ".tar.gz",
    }[package["type"]]
    destination = CACHE_DIR / (
        f"{package['name']}-{package['ver']}-{package['arch']}{suffix}"
    )
    temporary = destination.with_name(destination.name + ".part")
    digest = hashlib.sha256()
    total = 0

    try:
        with requests.get(package["link"], timeout=REQUEST_TIMEOUT, stream=True) as response:
            response.raise_for_status()
            with temporary.open("wb") as handle:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_PACKAGE_BYTES:
                        raise BobcatError("Размер пакета превышает допустимый предел")
                    digest.update(chunk)
                    handle.write(chunk)

        if digest.hexdigest().lower() != package["sha256"].lower():
            raise BobcatError("SHA-256 загруженного файла не совпадает с реестром")
        os.replace(temporary, destination)
        return destination
    except requests.RequestException as exc:
        raise BobcatError(f"Не удалось загрузить пакет: {exc}") from exc
    except OSError as exc:
        raise BobcatError(f"Ошибка сохранения пакета: {exc}") from exc
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def run_command(command: list[str]) -> None:
    try:
        result = subprocess.run(command, check=False)
    except OSError as exc:
        raise BobcatError(f"Не удалось запустить {command[0]}: {exc}") from exc
    if result.returncode != 0:
        raise BobcatError(f"Команда завершилась с кодом {result.returncode}: {command[0]}")


def install_deb(package_file: Path) -> None:
    apt_get = shutil.which("apt-get")
    if apt_get is None:
        raise BobcatError("Для установки .deb требуется apt-get")
    run_command([apt_get, "install", "-y", str(package_file)])


def install_rpm(package_file: Path) -> None:
    dnf = shutil.which("dnf")
    if dnf:
        run_command([dnf, "install", "-y", str(package_file)])
        return
    rpm = shutil.which("rpm")
    if rpm:
        run_command([rpm, "-Uvh", str(package_file)])
        return
    raise BobcatError("Для установки .rpm требуется dnf или rpm")


def set_bin_file(source: Path, name: str) -> Path:
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    target = BIN_DIR / name
    temporary = BIN_DIR / f".{name}.bobcat-tmp"
    try:
        shutil.copyfile(source, temporary)
        os.chmod(temporary, 0o755)
        os.replace(temporary, target)
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise BobcatError(f"Не удалось установить исполняемый файл в {target}: {exc}") from exc
    return target


def install_binary(package: dict[str, str], package_file: Path) -> dict:
    target = set_bin_file(package_file, package["name"])
    return {"kind": "binary", "version": package["ver"], "paths": [str(target)]}


def install_tarball(package: dict[str, str], package_file: Path) -> dict:
    install_root = DATA_DIR / "packages" / package["name"] / package["ver"]
    if install_root.exists():
        raise BobcatError(f"Каталог установки уже существует: {install_root}")

    try:
        install_root.mkdir(parents=True, exist_ok=False)
        with tarfile.open(package_file, mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) > MAX_ARCHIVE_FILES:
                raise BobcatError("В архиве слишком много файлов")

            root = install_root.resolve()
            total_size = 0
            planned = []

            for member in members:
                relative = Path(member.name)
                if relative.is_absolute() or any(
                    part in {"", ".", ".."} for part in relative.parts
                ):
                    raise BobcatError("Архив содержит небезопасный путь")
                if member.isdir():
                    continue
                if not member.isfile():
                    raise BobcatError("Архив содержит неподдерживаемые типы файлов")

                target = (install_root / relative).resolve()
                if target != root and root not in target.parents:
                    raise BobcatError("Путь файла выходит за пределы каталога установки")

                total_size += member.size
                if total_size > MAX_ARCHIVE_UNPACKED_BYTES:
                    raise BobcatError("Распакованный архив превышает допустимый размер")
                planned.append((member, target))

            extracted_files = []
            for member, target in planned:
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise BobcatError("Не удалось прочитать файл из архива")
                with source, target.open("xb") as output:
                    shutil.copyfileobj(source, output)
                executable = bool(member.mode & 0o111)
                os.chmod(target, 0o755 if executable else 0o644)
                extracted_files.append((target, executable))

        named_candidates = [
            path for path, executable in extracted_files
            if path.name == package["name"] and executable
        ]
        executable_candidates = [
            path for path, executable in extracted_files if executable
        ]
        candidates = named_candidates or executable_candidates

        if not candidates:
            raise BobcatError("В архиве не найден исполняемый файл")

        candidates.sort(key=lambda path: (len(path.parts), str(path)))
        executable_path = set_bin_file(candidates[0], package["name"])
        return {
            "kind": "tar.gz",
            "version": package["ver"],
            "paths": [str(install_root), str(executable_path)],
        }
    except (OSError, tarfile.TarError) as exc:
        shutil.rmtree(install_root, ignore_errors=True)
        raise BobcatError(f"Не удалось распаковать архив: {exc}") from exc
    except BobcatError:
        shutil.rmtree(install_root, ignore_errors=True)
        raise


def install_one(package: dict[str, str], state: dict) -> None:
    package_file = download_package(package)
    console.print(f"Установка [bold]{package['name']}[/bold] {package['ver']}…")

    if package["type"] == "deb":
        install_deb(package_file)
        record = {"kind": "deb", "version": package["ver"], "paths": []}
    elif package["type"] == "rpm":
        install_rpm(package_file)
        record = {"kind": "rpm", "version": package["ver"], "paths": []}
    elif package["type"] == "binary":
        record = install_binary(package, package_file)
    else:
        record = install_tarball(package, package_file)

    state[package["name"]] = record
    save_state(state)
    console.print(f"[green]Установлен[/green] {package['name']} {package['ver']}")


def remove_one(name: str, state: dict) -> None:
    record = state.get(name)
    if not isinstance(record, dict):
        raise BobcatError(f"Пакет «{name}» не зарегистрирован как установленный")

    kind = record.get("kind")
    if kind == "deb":
        apt_get = shutil.which("apt-get")
        if apt_get is None:
            raise BobcatError("Для удаления .deb требуется apt-get")
        run_command([apt_get, "remove", "-y", name])
    elif kind == "rpm":
        dnf = shutil.which("dnf")
        if dnf is None:
            raise BobcatError("Для удаления .rpm требуется dnf")
        run_command([dnf, "remove", "-y", name])
    elif kind in {"binary", "tar.gz"}:
        paths = record.get("paths", [])
        if not isinstance(paths, list):
            raise BobcatError("Некорректная запись путей в базе пакетов")
        for value in paths:
            path = Path(value)
            if kind == "binary":
                if path.parent != BIN_DIR or path.name != name:
                    raise BobcatError("В базе найден небезопасный путь бинарного файла")
                path.unlink(missing_ok=True)
            elif path.parent == BIN_DIR and path.name == name:
                path.unlink(missing_ok=True)
            else:
                expected_parent = DATA_DIR / "packages" / name
                if path.parent != expected_parent or not path.name:
                    raise BobcatError("В базе найден небезопасный путь каталога пакета")
                shutil.rmtree(path, ignore_errors=False)
        if kind == "tar.gz":
            try:
                (DATA_DIR / "packages" / name).rmdir()
            except OSError:
                pass
    else:
        raise BobcatError("В базе указан неизвестный тип установленного пакета")

    del state[name]
    save_state(state)
    console.print(f"[green]Удалён[/green] {name}")


def command_update(_: argparse.Namespace) -> None:
    update_registry()


def command_list(args: argparse.Namespace) -> None:
    packages = read_cached_registry()
    state = load_state()
    table = Table("Пакет", "Версия", "Тип", "Архитектура", "Лицензия", "Установлен")

    for package in sorted(
        packages,
        key=lambda item: (item["name"], Version(item["ver"]), item["type"]),
    ):
        if args.name and args.name.lower() not in package["name"].lower():
            continue
        installed = state.get(package["name"], {}).get("version", "—")
        table.add_row(
            package["name"],
            package["ver"],
            package["type"],
            package["arch"],
            package["license"],
            str(installed),
        )
    console.print(table)


def command_installed(_: argparse.Namespace) -> None:
    state = load_state()
    table = Table("Пакет", "Версия", "Тип")
    for name, record in sorted(state.items()):
        table.add_row(name, str(record.get("version", "—")), str(record.get("kind", "—")))
    console.print(table)


def command_install(args: argparse.Namespace) -> None:
    require_root()
    packages = read_cached_registry()
    state = load_state()

    for name in args.names:
        if not safe_name(name):
            raise BobcatError(f"Недопустимое имя пакета: {name}")
        package = select_package(packages, name, args.type)
        install_one(package, state)


def command_remove(args: argparse.Namespace) -> None:
    require_root()
    state = load_state()

    for name in args.names:
        if not safe_name(name):
            raise BobcatError(f"Недопустимое имя пакета: {name}")
        remove_one(name, state)


def command_info(args: argparse.Namespace) -> None:
    packages = read_cached_registry()
    matches = [package for package in packages if package["name"] == args.name]
    if not matches:
        raise BobcatError(f"Пакет «{args.name}» не найден в локальном реестре")

    for package in sorted(
        matches,
        key=lambda item: (item["arch"], item["type"], Version(item["ver"])),
    ):
        console.print(
            f"[bold]{package['name']}[/bold] {package['ver']}  "
            f"type={package['type']}  arch={package['arch']}  "
            f"license={package['license']}\n"
            f"  SHA-256: {package['sha256']}\n"
            f"  URL: {package['link']}"
        )


def command_upgrade(_: argparse.Namespace) -> None:
    require_root()
    packages = read_cached_registry()
    state = load_state()
    upgraded = 0

    for name, record in list(state.items()):
        if not isinstance(record, dict) or not record.get("version"):
            continue
        try:
            installed_version = Version(str(record["version"]))
        except InvalidVersion:
            console.print(f"[yellow]Пропуск {name}: некорректная установленная версия[/yellow]")
            continue

        try:
            package = select_package(packages, name)
        except BobcatError:
            console.print(f"[yellow]Пропуск {name}: подходящей версии в кеше нет[/yellow]")
            continue

        if Version(package["ver"]) > installed_version:
            install_one(package, state)
            upgraded += 1

    if upgraded == 0:
        console.print("Обновлений нет.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bobcat",
        description="Консольный пакетный менеджер Linux",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    update = commands.add_parser("update", help="скачать и сохранить локальный реестр")
    update.set_defaults(func=command_update)

    listing = commands.add_parser("list", help="показать пакеты из локального реестра")
    listing.add_argument("name", nargs="?", help="фильтр по имени")
    listing.set_defaults(func=command_list)

    installed = commands.add_parser("installed", help="показать установленные пакеты")
    installed.set_defaults(func=command_installed)

    install = commands.add_parser("install", help="установить пакет или пакеты")
    install.add_argument("names", nargs="+")
    install.add_argument("--type", choices=sorted(SUPPORTED_TYPES))
    install.set_defaults(func=command_install)

    remove = commands.add_parser("remove", help="удалить пакет или пакеты")
    remove.add_argument("names", nargs="+")
    remove.set_defaults(func=command_remove)

    upgrade = commands.add_parser("upgrade", help="обновить установленные пакеты")
    upgrade.set_defaults(func=command_upgrade)

    info = commands.add_parser("info", help="показать записи пакета из локального реестра")
    info.add_argument("name")
    info.set_defaults(func=command_info)

    return parser


def main() -> int:
    if platform.system() != "Linux":
        error_console.print("[red]Bobcat предназначен только для Linux.[/red]")
        return 2

    args = build_parser().parse_args()
    try:
        args.func(args)
        return 0
    except BobcatError as exc:
        error_console.print(f"[red]Ошибка:[/red] {exc}")
        return 1
    except KeyboardInterrupt:
        error_console.print("\n[red]Операция прервана.[/red]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
