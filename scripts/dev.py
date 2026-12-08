#!/usr/bin/env python3
"""Реализация обязательных команд разработки (TZ §4).

`Makefile` и `make.ps1` — тонкие обёртки над этим файлом, чтобы набор команд был одним и тем
же на dev-машине Windows, на Linux и в CI.

Принцип: команда, которая ещё не реализована по вехе, существует и исполняется, но завершается
кодом 2 с явным указанием задачи и вехи, которые её закроют. Успешного «пустого» результата ни
одна из команд имитировать не может (см. `GATED`).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 — обёрпка dev-команд: argv строятся в этом файле, shell не используется
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import BinaryIO

import update_window

ROOT = Path(__file__).resolve().parent.parent
MIN_PYTHON = (3, 12)

# Команды, закрытие которых привязано к задаче и вехе: (задача, веха, что нужно сделать).
GATED: dict[str, tuple[str, str, str]] = {
    "seed-dev": ("T-121", "M1", "фикстуры появятся вместе с web-консолью и first-run-сценарием"),
    "history-load": ("T-201", "M2", "загрузчик истории с бюджетом запросов"),
    "backtest": ("T-401", "M4", "движок бэктеста и формат конфигов бэктестов"),
    "e2e": ("T-501", "M5", "сценарии Playwright против развёрнутого dev-стенда"),
}

# Команды резервного контура: обёртка dev-CLI поверх скриптов хозяйского доступа
# (`ADR-029` пп. 9, 16, 29, 36, задача `T-702`, срез `R2c`). Гейты `backup` и `restore-verify`
# были закрыты ровно до тех пор, пока на площадке не появилось то, без чего команда не может
# исполниться: каталога `/var/backups/tbot`, файла `backup_key` и WAL-архива (`ADR-029` пп. 9, 16,
# 21). Срез `R2c` их принёс, поэтому обёртка запускает скрипт по-настоящему: на dev-машине без
# Docker он честно откажет на предпосылках (коды `3`/`4`), а не изобразит успешную проверку.
# Фактический прогон — на площадке: `sudo bash deploy/backup/<скрипт>.sh …` (`ADR-002` п. 1,
# `ADR-029` п. 1: дамп и копия-основа снимаются хозяйским прогоном, а не процессом состава).
BACKUP_SCRIPTS: dict[str, str] = {
    "backup": "deploy/backup/backup.sh",
    "restore-verify": "deploy/backup/restore-verify.sh",
    "base-backup": "deploy/backup/base-backup.sh",
    "pitr-rehearse": "deploy/backup/pitr-rehearse.sh",
}


Handler = Callable[[Sequence[str]], int]


def run(
    argv: Sequence[str], *, env: dict[str, str] | None = None, stdout: BinaryIO | None = None
) -> int:
    """Запустить команду в корне репозитория; вернуть её код (127 — если инструмента нет).

    `stdout` — файл для вывода команды: он нужен сборщику фактов окна (`_git_out`). Параметр
    добавлен к уже существующему вызову, а не новым `subprocess.run`: одно подавление bandit в
    этом файле уже обосновано (argv строятся здесь, shell не используется), а новое означало бы
    рост числа подавлений — `AGENTS.md` этого не допускает.
    """
    """Запустить команду в корне репозитория; вернуть её код (127 — если инструмента нет)."""
    printable = " ".join(argv)
    print(f"$ {printable}", flush=True)
    try:
        completed = subprocess.run(  # nosec B603 — список аргументов из реестра команд, shell=False
            list(argv), cwd=ROOT, env={**os.environ, **(env or {})}, check=False, stdout=stdout
        )
    except FileNotFoundError:
        print(f"не найдена программа: {argv[0]}", file=sys.stderr)
        return 127
    return int(completed.returncode)


def _python_tool(name: str, args: Sequence[str]) -> list[str]:
    """Инструмент запускается модулем данного интерпретатора: путь к venv не нужен."""
    return [sys.executable, "-m", name, *args]


def cmd_lint(_args: Sequence[str]) -> int:
    steps = [
        _python_tool("ruff", ["format", "--check", "."]),
        _python_tool("ruff", ["check", "."]),
        _python_tool("mypy", ["."]),
    ]
    for step in steps:
        code = run(step)
        if code != 0:
            return code
    return 0


def cmd_fmt(_args: Sequence[str]) -> int:
    for step in (
        _python_tool("ruff", ["format", "."]),
        _python_tool("ruff", ["check", "--fix", "."]),
    ):
        code = run(step)
        if code != 0:
            return code
    return 0


def cmd_typecheck(_args: Sequence[str]) -> int:
    return run(_python_tool("mypy", ["."]))


def cmd_test(_args: Sequence[str]) -> int:
    return run(
        _python_tool(
            "pytest",
            ["-m", "not live_api and not e2e", "--cov", "--cov-report=term-missing"],
        )
    )


def cmd_test_live(args: Sequence[str]) -> int:
    if not os.environ.get("TBOT_SANDBOX_TOKEN"):
        print(
            "TBOT_SANDBOX_TOKEN не задан. Команда обращается к песочнице брокера; боевой "
            "токен ею использоваться не может (TZ §6.4).",
            file=sys.stderr,
        )
        return 2
    return run(_python_tool("pytest", ["-m", "live_api", *args]))


def _compose_base() -> list[str]:
    return [
        "docker",
        "compose",
        "-f",
        str(ROOT / "deploy" / "compose.yaml"),
        "-f",
        str(ROOT / "deploy" / "compose.override.yaml"),
    ]


def cmd_dev(args: Sequence[str]) -> int:
    if shutil.which("docker") is None:
        print(
            "docker не найден на этой машине. Полный состав стенда поднимается в CI "
            "(job `dev-стенд: сборка, готовность, изоляция базы`) или на рабочей ВМ "
            "45.81.255.153 (T-010, docs/adr/ADR-001; адрес по ADR-083).",
            file=sys.stderr,
        )
        return 2
    return run([*_compose_base(), "up", "--build", "--wait", "--wait-timeout", "120", *args])


def cmd_migrate(_args: Sequence[str]) -> int:
    return run(_python_tool("alembic", ["upgrade", "head"]))


def cmd_revision(args: Sequence[str]) -> int:
    return run(_python_tool("alembic", ["revision", "--autogenerate", *args]))


def cmd_deploy_check(_args: Sequence[str]) -> int:
    return run([sys.executable, str(ROOT / "scripts" / "deploy_check.py")])


def cmd_suppressions(_args: Sequence[str]) -> int:
    return run([sys.executable, str(ROOT / "scripts" / "count_suppressions.py"), "--list"])


def cmd_audit_verify(args: Sequence[str]) -> int:
    """Разбор цепочки хэшей журнала (TZ §8.7, `AC-identity-04`, `ADR-025` п. 7, `T-109`).

    Код возврата скрипта передаётся без изменений: `0` — находок нет, `1` — цепочка нарушена,
    `2`/`3` — неверная выборка или недоступная база. Единица занята находками намеренно,
    поэтому «проверка не исполнилась» обязана иметь другой код — иначе ежедневная
    `integrity-check` молчала бы при сломанном чекере.
    """
    return run([sys.executable, str(ROOT / "scripts" / "audit_verify.py"), *args])


def cmd_deploy(_args: Sequence[str]) -> int:
    """План окна обновления и его предпосылки; разворачивания по-прежнему нет (`TZ` §12.7, `ADR-003`).

    Граница сохранена намеренно: ручной деплой — решение заказчика, планировщик деплоя в
    репозитории не заводится. Команда печатает порядок окна и вызывает
    `scripts/update_window.py` (пара «прогон → коммит», совместимость миграций, набор отката) —
    то, что раньше держалось только в памяти оператора и в ранбуке. Факты истории собирает этот
    файл: инструмент окна — политика, и процессов он не поднимает (`ADR-040`).
    """
    print(
        "Боевой деплой исполняется вручную по docs/runbook/deploy.md (TZ §12.7): образы только "
        "по digest из зелёного прогона Image, сухая прогонка миграций до переключения, "
        "pre-deploy-копия, точка отката — предыдущий пин дайджестов, перезапуск engine в "
        "торговое окно — только с разрешения оператора. Автоматического разворачивания из этой "
        "команды нет; ниже — план окна и предпосылки по истории репозитория.",
        file=sys.stderr,
    )
    code = run(_window_tool("--plan"))
    if code != 0:
        return code
    with tempfile.TemporaryDirectory(prefix="tbot-window-") as raw:
        facts_path = Path(raw) / "facts.json"
        facts_path.write_text(json.dumps(window_facts(), ensure_ascii=True), encoding="utf-8")
        for mode in ("--check", "--migrations", "--rollback-plan"):
            code = run(_window_tool(mode, "--facts", str(facts_path)))
            if code != 0:
                return code
    return 0


def _window_tool(*args: str) -> list[str]:
    return [sys.executable, str(ROOT / "scripts" / "update_window.py"), *args]


def _git_out(*args: str) -> tuple[int, str]:
    """git → (код, вывод): факты истории для плана окна (`ADR-040`).

    Процессы собирает только dev-обёртка: `scripts/update_window.py` — политика, а новый
    `subprocess` в `scripts/` означал бы новое подавление bandit, рост числа подавлений запрещён
    `AGENTS.md`. Вывод перенаправляется в файл, а не в канал: git пишет в него свои байты, и
    UTF-8 сохраняется при любой кодовой странице консоли (иначе заголовки коммитов с кириллицей
    превращаются в кракозябры — тот же артефакт запуска, что уже разбирался для `backup.sh`).
    """
    with tempfile.TemporaryDirectory(prefix="tbot-window-git-") as raw:
        path = Path(raw) / "stdout.txt"
        with path.open("wb") as handle:
            code = run(["git", "-C", str(ROOT), *args], stdout=handle)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
    return code, text


def _migration_names(ref: str) -> list[str]:
    """Имена файлов ревизий в указанном коммите (`ADR-022`: слоты не пересобираются).

    Путь пишется со слэшем на конце: `git ls-tree --name-only <ref> -- migrations/versions`
    возвращает строку самого подкаталога (измерено 2026-12-02), и тогда список имён вышел бы
    пустым — а пустой список означает для политики «ревизий не добавлялось», то есть
    пустое «схема совпадает». Пустоту ловит и сам инструмент (страховка в
    `scripts/update_window.py`), но собирать её молча сборщик не имеет права.
    """
    code, text = _git_out("ls-tree", "--name-only", ref, "migrations/versions/")
    if code != 0:
        return []
    return [Path(line.strip()).name for line in text.splitlines() if line.strip().endswith(".py")]


def _is_ancestor(older: str, newer: str) -> bool | None:
    """Ответ про родословную: `None` — замера не было (git отказал), а не «не предок»."""
    code, _ = _git_out("merge-base", "--is-ancestor", older, newer)
    if code == 0:
        return True
    if code == 1:
        return False
    return None


def window_facts() -> dict[str, object]:
    """Собрать документ фактов окна: голова, её ревизии и пины дайджестов с родословной.

    Формат задаёт политика: регулярка заголовка пина живёт в `scripts/update_window.py`, и
    сборщик не решает сам, какой коммит считать сборкой, а спрашивает у политики. Мелкий клон
    здесь не прячут: пинов окажется меньше двух, и инструмент честно вернёт код `4` вместо
    «предпосылки собраны».
    """
    head_code, head_text = _git_out("rev-parse", "HEAD")
    head = head_text.strip() if head_code == 0 else ""
    pins: list[dict[str, object]] = []
    log_code, log_text = _git_out("log", "--format=%H%x09%s", "--", update_window.ENV_FILE)
    if log_code == 0:
        for line in log_text.splitlines():
            sha, _, subject = line.partition("	")
            sha = sha.strip()
            if len(sha) != 40:
                continue
            subject = subject.strip()
            show_code, changed_text = _git_out(
                "show", "--pretty=format:", "--name-only", "--no-renames", sha
            )
            env_code, env_text = _git_out("show", f"{sha}:{update_window.ENV_FILE}")
            build = update_window.build_of_subject(subject)
            pins.append(
                {
                    "sha": sha,
                    "subject": subject,
                    "env_text": env_text if env_code == 0 else "",
                    "changed_files": (
                        [line.strip() for line in changed_text.splitlines() if line.strip()]
                        if show_code == 0
                        else []
                    ),
                    "migration_names": _migration_names(sha),
                    "build_is_ancestor": None if build is None else _is_ancestor(build, sha),
                    "is_ancestor_of_head": bool(_is_ancestor(sha, "HEAD")),
                }
            )
    return {
        "head": head,
        "head_migration_names": _migration_names(head) if head else [],
        "pins": pins,
    }


def cmd_ci_local(_args: Sequence[str]) -> int:
    for handler in (cmd_lint, cmd_test, cmd_deploy_check):
        code = handler(())
        if code != 0:
            return code
    return 0


def cmd_clean(_args: Sequence[str]) -> int:
    targets = [
        ROOT / ".pytest_cache",
        ROOT / ".mypy_cache",
        ROOT / ".ruff_cache",
        ROOT / "htmlcov",
        ROOT / "coverage.xml",
        ROOT / ".coverage",
    ]
    removed = 0
    for target in targets:
        if target.is_dir():
            shutil.rmtree(target, ignore_errors=True)
            removed += 1
        elif target.is_file():
            target.unlink(missing_ok=True)
            removed += 1
    for cache in ROOT.rglob("__pycache__"):
        if cache.is_dir():
            shutil.rmtree(cache, ignore_errors=True)
            removed += 1
    print(f"удалено объектов: {removed}")
    return 0


def _backup_tool(verb: str) -> Handler:
    """Обёртка команды хозяйского доступа поверх скрипта из `BACKUP_SCRIPTS`.

    Ничего не имитирует: аргументы передаются скрипту как есть, его код возврата — код команды
    (наборы замкнуты и описаны в шапках скриптов: `0` — готово, `2` — неверные аргументы, `3` —
    вердикт политики или непредпосылки, `4` — сбой инструмента; `1` занят `audit_verify.py`).
    Отдельная строка-напоминание нужна, чтобы «команда есть» не читалась как «прогон здесь и
    сейчас": реальные прогоны — на площадке под `sudo` и в job`е `compose-smoke`.
    """

    def handler(args: Sequence[str]) -> int:
        script = ROOT / BACKUP_SCRIPTS[verb]
        if not script.is_file():
            print(
                f"нет скрипта {script}: команда {verb} нечего запускать — состав репозитория неполон.",
                file=sys.stderr,
            )
            return 2
        bash = shutil.which("bash")
        if bash is None:
            print(
                f"bash не найден: команда `{verb}` исполняет {script} оболочкой bash "
                f"(на dev-машине — Git Bash, на площадке — `sudo bash {BACKUP_SCRIPTS[verb]}`). "
                "Код 2: команду нельзя исполнить здесь, а не «проверка прошла».",
                file=sys.stderr,
            )
            return 2
        print(
            f"{verb}: запускается {script}; фактический прогон резервного контура — на площадке "
            "(sudo bash …) и в job`е compose-smoke, здесь предпосылки площадки отсутствуют",
            flush=True,
        )
        return run([bash, str(script), *args])

    return handler


def _gated(verb: str) -> Handler:
    def handler(_args: Sequence[str]) -> int:
        task, milestone, why = GATED[verb]
        if verb in OUT_OF_CLI:
            print(
                f"команда `{verb}` закрыта в dev-CLI: инструмент есть и исполняется вне dev-CLI "
                f"(задача {task}, веха {milestone}) — {why}.",
                file=sys.stderr,
            )
        else:
            print(
                f"команда `{verb}` ещё не реализована: закроет задача {task} (веха {milestone}) "
                f"— {why}.",
                file=sys.stderr,
            )
        return 2

    return handler


# Множество пустеет осознанно: раньше в нём были `backup` и `restore-verify`, когда инструмент
# уже существовал, но запустить его было негде (`ADR-029` пп. 9, 16). Срез `R2c` завёл на
# площадке каталог, ключ и архив, поэтому обе команды перестали быть «вне dev-CLI» и стали
# настоящими обработчиками. Механизм сохранён: команда, которую негде исполнить, обязана
# называть это прямо, а не молча возвращать код отказа.
OUT_OF_CLI: frozenset[str] = frozenset()

COMMANDS: dict[str, tuple[Handler, str]] = {
    "dev": (cmd_dev, "compose up dev-стенда (sandbox/paper)"),
    "lint": (cmd_lint, "ruff format --check, ruff check, mypy"),
    "fmt": (cmd_fmt, "отформатировать код"),
    "typecheck": (cmd_typecheck, "только mypy"),
    "test": (cmd_test, 'pytest -m "not live_api and not e2e" с покрытием'),
    "test-live": (cmd_test_live, "pytest -m live_api (только песочница)"),
    "e2e": (_gated("e2e"), "Playwright против dev-стенда"),
    "migrate": (cmd_migrate, "alembic upgrade head"),
    "revision": (cmd_revision, "alembic revision --autogenerate"),
    "seed-dev": (_gated("seed-dev"), "фикстуры dev-стенда"),
    "history-load": (_gated("history-load"), "загрузчик истории с бюджетом"),
    "backtest": (_gated("backtest"), "прогон бэктеста по конфигу"),
    "deploy-check": (cmd_deploy_check, "проверка площадки перед боевым контуром"),
    "audit-verify": (
        cmd_audit_verify,
        "разбор цепочки хэшей журнала (код 1 — находки, AC-identity-04)",
    ),
    "suppressions": (cmd_suppressions, "посчитать подавления проверок (noqa/nosec/pragma)"),
    "backup": (_backup_tool("backup"), "дамп + шифрование до записи + манифест (TZ §14.10)"),
    "restore-verify": (
        _backup_tool("restore-verify"),
        "копия поднимается во временном кластере и сверяется с манифестом",
    ),
    "base-backup": (
        _backup_tool("base-backup"),
        "копия-основа pg_basebackup + архив WAL + ретенция (TZ §4.13 RPO, ADR-029 пп. 24–28)",
    ),
    "pitr-rehearse": (
        _backup_tool("pitr-rehearse"),
        "репетиция восстановления до целевого времени во временном кластере",
    ),
    "deploy": (cmd_deploy, "ручной боевой деплой (не автоматизируется здесь)"),
    "ci-local": (cmd_ci_local, "lint + test + deploy-check"),
    "clean": (cmd_clean, "удалить кэши и артефакты"),
}


def _list_commands() -> int:
    print("обязательные команды (TZ §4):")
    for verb, (_handler, description) in COMMANDS.items():
        gate = ""
        if verb in GATED:
            task, milestone, _why = GATED[verb]
            mark = "вне dev-CLI" if verb in OUT_OF_CLI else "ожидает"
            gate = f"  [{mark}: {task}, {milestone}]"
        print(f"  {verb:<15} {description}{gate}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    if sys.version_info < MIN_PYTHON:
        print(
            f"нужен Python {'.'.join(map(str, MIN_PYTHON))}+, найден "
            f"{'.'.join(map(str, sys.version_info[:3]))}",
            file=sys.stderr,
        )
        return 2
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in {"-h", "--help", "--list"}:
        return _list_commands()
    verb, *rest = args
    entry = COMMANDS.get(verb)
    if entry is None:
        print(f"неизвестная команда: {verb}", file=sys.stderr)
        _list_commands()
        return 2
    handler, _description = entry
    return handler(rest)


if __name__ == "__main__":
    raise SystemExit(main())
