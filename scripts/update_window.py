"""Окно обновления и откат по digest (`TZ` §12.7, задача `T-704`).

Инструмент **ничего не деплоит**: он проверяет предпосылки окна обновления и печатает план —
что уже готово, чего не хватает и где граница полномочий. Ручной запуск на площадке остаётся
порядком `docs/runbook/stand-deploy.md`, а команды — там же; этот модуль отвечает за три вещи,
которые раньше делались «по памяти оператора»:

1. **Правило пары «прогон → коммит».** Дайджесты в `deploy/tbot.prod.env` обязан переснимать
   отдельный коммит, который не меняет ничего кроме этого файла, а собраны они из коммита,
   названного в заголовке пересъёмки. Нарушение пары означает, что на площадке крутится набор,
   который нельзя соотнести с исходным кодом, — и приёмка превращается в описание на словах.
2. **Набор отката.** Предыдущий пин дайджестов берётся из истории файла, а не из памяти:
   `docs/runbook/ghcr-pull.md §5` и `docs/runbook/stand-deploy.md §7` требуют откат именно по
   digest, и отказ здесь честен, когда старого набора на диске нет (проверка — на площадке).
3. **Правило совместимости миграций.** `TZ` §12.7: миграции M-й версии не должны ломать чтение
   предыдущей версии один релиз, расширяющие и сужающие ревизии — отдельно. Откат по образам
   безопасен ровно тогда, когда все ревизии, добавившиеся после сборки целевого набора,
   расширяющие. Если среди них сужающая — прежнему коду нечего читать, и откат возможен только
   через восстановление базы (`docs/runbook/restore-db.md`), а не через `up -d` со старымdigest.

Классификация ревизий замкнута: неизвестная операция или неизвестная форма SQL — это отказ, а не
«сочтём расширяющей». Перечень расширяющих и сужающих операций правится только осознанно, и
контракт `tests/contract/test_update_window_contract.py` краснеет, если ревизия принесла операцию
вне перечня: молчаливая «мягкая» классификация как раз и ломает правило совместимости.

Коды возврата замкнуты: `0` — предпосылки окна собраны, `2` — неверные аргументы,
`3` — правило `TZ` §12.7 нарушено (откат по digest недопустим), `4` — предпосылки не измерены
(нет истории, нет файла, классификация не замкнута). `1` не используется: он занят находками
`scripts/audit_verify.py`.
"""

from __future__ import annotations

import argparse
import ast
import re
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Final

ROOT: Final = Path(__file__).resolve().parents[1]
ENV_FILE: Final = "deploy/tbot.prod.env"
MIGRATIONS_DIR: Final = "migrations/versions"
RUNBOOK: Final = "docs/runbook/deploy.md"

CODE_OK: Final = 0
CODE_ARGS: Final = 2
CODE_INCOMPATIBLE: Final = 3
CODE_PRECONDITIONS: Final = 4

#: Прикладные образы: они и откатываются по digest. `postgres` и `caddy` — нет: их тома
#: (`tbot_pgdata`, `tbot_caddy_data`) переживают смену образа, а разворот версии базы — это
#: уже восстановление из копии, а не окно обновления (`ADR-002`).
APP_SERVICES: Final = ("web", "engine", "jobs", "tgbot")
DIGEST_VARS: Final = {
    "web": "TBOT_WEB_DIGEST",
    "engine": "TBOT_ENGINE_DIGEST",
    "jobs": "TBOT_JOBS_DIGEST",
    "tgbot": "TBOT_TGBOT_DIGEST",
    "postgres": "TBOT_POSTGRES_DIGEST",
    "caddy": "CADDY_DIGEST",
}
DIGEST_RE: Final = re.compile(r"^sha256:[0-9a-f]{64}$")

#: Заголовок коммита-пинa, как его заводит порядок пересъёмки дайджестов
#: (`docs/runbook/ghcr-pull.md §2`): дайджесты собраны с такого-то коммита таким-то прогоном.
PIN_SUBJECT_RE: Final = re.compile(
    r"пересняты с (?P<build>[0-9a-f]{7,40}) \(run (?:Image )?(?P<run>\d+)\)"
)

#: Операции Alembic, которые только добавляют структуру: предыдущая версия кода их читает.
EXPANDING_OPS: Final = frozenset(
    {
        "add_column",
        "create_check_constraint",
        "create_foreign_key",
        "create_index",
        "create_primary_key",
        "create_table",
        "create_unique_constraint",
        "create_unique_index",
    }
)
#: Операции, которые структуру убирают или сужают: предыдущая версия кода их уже не читает.
NARROWING_OPS: Final = frozenset(
    {
        "alter_column",
        "drop_check_constraint",
        "drop_column",
        "drop_constraint",
        "drop_foreign_key",
        "drop_index",
        "drop_primary_key",
        "drop_table",
        "drop_unique_constraint",
        "rename_column",
        "rename_table",
    }
)
#: Имя помощника именов — не операция изменения схемы.
NON_OPS: Final = frozenset({"f"})

NARROWING_SQL_RE: Final = re.compile(
    r"\b(drop\s+(table|column|index|constraint|extension|type)|truncate|alter\s+column\b.*\b("
    r"type|set\s+not\s+null)|set\s+not\s+null|rename\s+(to|column)\b)\b",
    re.IGNORECASE,
)
EXPANDING_SQL_RE: Final = re.compile(
    r"\bcreate\s+(table|index|unique|extension|type)\b", re.IGNORECASE
)
DATA_SQL_RE: Final = re.compile(r"\b(insert|update|delete|select|copy)\b", re.IGNORECASE)

#: Классы одной операции. `unknown` — вне перечня: это отказ, а не допущение.
CLASS_EXPANDING: Final = "расширяющая"
CLASS_NARROWING: Final = "сужающая"
CLASS_DATA: Final = "данные"
CLASS_UNKNOWN: Final = "вне перечня"


def _git(*args: str) -> str:
    """git в каталоге репозитория; вывод — текст, ошибка — исключение вызывающего."""
    completed = subprocess.run(
        ["git", "-C", str(ROOT), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return completed.stdout


def parse_digests(env_text: str) -> dict[str, str]:
    """Переменные дайджестов из боевого env-файла (комментарии и пустые строки игнорируются)."""
    found: dict[str, str] = {}
    for line in env_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, value = stripped.partition("=")
        if name.strip() in set(DIGEST_VARS.values()):
            found[name.strip()] = value.strip()
    return found


def env_digests_at(ref: str) -> dict[str, str]:
    return parse_digests(_git("show", f"{ref}:{ENV_FILE}"))


def pin_commits() -> list[tuple[str, str]]:
    """Коммиты, менявшие `deploy/tbot.prod.env`, от нового к старому: (sha, заголовок)."""
    raw = _git("log", "--format=%H%x09%s", "--", ENV_FILE)
    out: list[tuple[str, str]] = []
    for line in raw.splitlines():
        sha, _, subject = line.partition("\t")
        if sha:
            out.append((sha.strip(), subject.strip()))
    return out


def changed_files(ref: str) -> list[str]:
    raw = _git("show", "--pretty=format:", "--name-only", "--no-renames", ref)
    return [line.strip() for line in raw.splitlines() if line.strip()]


def is_ancestor(older: str, newer: str) -> bool:
    done = subprocess.run(
        ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", older, newer],
        capture_output=True,
        text=True,
    )
    return done.returncode == 0


def _functions(tree: ast.Module) -> dict[str, ast.FunctionDef]:
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def _upgrade_calls(tree: ast.Module) -> list[ast.Call]:
    """Вызовы `op.<имя>` из `upgrade()` вместе с телами локальных помощников этого файла.

    Помощники нужны, потому что ревизии зовут `_users()` / `_invitations()`: обход только тела
    `upgrade()` не увидел бы `op.create_table` ни в одной из них и объявил бы ревизию пустой.
    """
    funcs = _functions(tree)
    entry = funcs.get("upgrade")
    if entry is None:
        return []
    found: list[ast.Call] = []
    seen: set[str] = set()
    stack: list[ast.AST] = [entry]
    while stack:
        node = stack.pop()
        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            func = child.func
            if isinstance(func, ast.Name) and func.id in funcs and func.id not in seen:
                seen.add(func.id)
                stack.append(funcs[func.id])
            elif (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "op"
            ):
                found.append(child)
    return found


def _classify_execute(sql: str) -> str:
    if NARROWING_SQL_RE.search(sql):
        return CLASS_NARROWING
    if EXPANDING_SQL_RE.search(sql):
        return CLASS_EXPANDING
    if DATA_SQL_RE.search(sql):
        return CLASS_DATA
    return CLASS_UNKNOWN


def classify_upgrade(source: str) -> dict[str, list[str]]:
    """Классы операций `upgrade()` ревизии: {класс: описание операций}.

    `downgrade()` не классифицируется вовсе: правило `TZ` §12.7 говорит о том, что делает
    применённая ревизия, а обратный ход — отдельная процедура (`docs/runbook/restore-db.md`).
    """
    tree = ast.parse(source)
    buckets: dict[str, list[str]] = {
        CLASS_EXPANDING: [],
        CLASS_NARROWING: [],
        CLASS_DATA: [],
        CLASS_UNKNOWN: [],
    }
    for call in _upgrade_calls(tree):
        name = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        if name in NON_OPS:
            continue
        if name in EXPANDING_OPS:
            buckets[CLASS_EXPANDING].append(f"op.{name}")
        elif name in NARROWING_OPS:
            buckets[CLASS_NARROWING].append(f"op.{name}")
        elif name == "execute":
            sql = _call_sql(call)
            buckets[_classify_execute(sql)].append(f"op.execute: {_one_line(sql)}")
        else:
            buckets[CLASS_UNKNOWN].append(f"op.{name}")
    return {kind: items for kind, items in buckets.items() if items}


def _call_sql(call: ast.Call) -> str:
    """Текст аргумента `op.execute(...)`: смежные строковые литералы ast склеивает сам."""
    return " ".join(
        node.value
        for node in call.args
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    )


def _one_line(text: str) -> str:
    return " ".join(text.split())[:120]


def revisions_added(from_ref: str, to_ref: str) -> list[tuple[str, str]]:
    """Пары (путь, исходник) файлов ревизий, добавленных между двумя коммитами."""
    raw = _git("diff", "--name-status", "--no-renames", from_ref, to_ref, "--", MIGRATIONS_DIR)
    added: list[tuple[str, str]] = []
    for line in raw.splitlines():
        status, _, path = line.partition("\t")
        path = path.strip()
        if status.strip().startswith("A") and path.endswith(".py"):
            added.append((path, _git("show", f"{to_ref}:{path}")))
    return added


def migration_verdict(revisions: Iterable[tuple[str, str]]) -> tuple[list[str], list[str]]:
    """(нарушения, предупреждения) для набора добавленных ревизий относительно правила §12.7."""
    violations: list[str] = []
    warnings: list[str] = []
    for path, source in revisions:
        classes = classify_upgrade(source)
        name = Path(path).name
        expanding = classes.get(CLASS_EXPANDING, [])
        narrowing = classes.get(CLASS_NARROWING, [])
        unknown = classes.get(CLASS_UNKNOWN, [])
        if unknown:
            violations.append(
                f"{name}: операции вне перечня классификации — {', '.join(unknown)}; "
                "перечень расширяющих и сужающих операций расширяется только осознанно"
            )
        if narrowing and expanding:
            violations.append(
                f"{name}: в одной ревизии и расширяющие, и сужающие операции "
                f"({', '.join(narrowing)}) — `TZ` §12.7 требует их раздельно"
            )
        elif narrowing:
            violations.append(
                f"{name}: сужающая ревизия ({', '.join(narrowing)}) — предыдущая версия кода "
                "перестанет читать схему, откат по digest недопустим"
            )
        for note in classes.get(CLASS_DATA, []):
            warnings.append(f"{name}: переписывает данные ({note}) — статически не проверяется")
    return violations, warnings


def check_pin() -> int:
    """Проверяет пару «прогон → коммит», грамматику дайджестов и отличие от предыдущего пина."""
    pins = pin_commits()
    if len(pins) < 2:
        print(
            f"предпосылка не измерена: коммитов-пинов в истории {len(pins)}, нужно не меньше двух"
        )
        return CODE_PRECONDITIONS
    pin_sha, pin_subject = pins[0]
    prev_sha, prev_subject = pins[1]
    code = CODE_OK

    files = changed_files(pin_sha)
    if files != [ENV_FILE]:
        print(
            f"нарушение пары: пин {pin_sha[:7]} меняет не только {ENV_FILE} — "
            f"{', '.join(files) or 'файлов нет'}"
        )
        code = CODE_INCOMPATIBLE

    match = PIN_SUBJECT_RE.search(pin_subject)
    if match is None:
        print(f"заголовок пина {pin_sha[:7]} не сообщает пару «сборка → прогон»: {pin_subject!r}")
        return CODE_PRECONDITIONS
    build = match.group("build")
    print(
        f"пин {pin_sha[:7]} (прогон Image {match.group('run')}) собран из {build}; "
        f"предыдущий пин {prev_sha[:7]}"
    )
    if not is_ancestor(build, pin_sha):
        print(f"нарушение пары: {build} не является предком пина {pin_sha[:7]}")
        code = CODE_INCOMPATIBLE
    if not is_ancestor(pin_sha, "HEAD"):
        print(
            f"предпосылка не измерена: пин {pin_sha[:7]} не является предком HEAD — окно сверяется по другой ветке"
        )
        return CODE_PRECONDITIONS

    current = env_digests_at(pin_sha)
    previous = env_digests_at(prev_sha)
    missing = [var for var in DIGEST_VARS.values() if var not in current]
    if missing:
        print(f"в файле {ENV_FILE} нет переменных дайджестов: {', '.join(missing)}")
        return CODE_PRECONDITIONS
    bad = [
        f"{name}={current[name]}" for name, value in current.items() if not DIGEST_RE.match(value)
    ]
    if bad:
        print(f"грамматика дайджеста нарушена: {'; '.join(bad)}")
        code = CODE_INCOMPATIBLE

    changed = [
        service
        for service in APP_SERVICES
        if current.get(DIGEST_VARS[service]) != previous.get(DIGEST_VARS[service])
    ]
    kept = [service for service in APP_SERVICES if service not in changed]
    print(f"образов меняется: {len(changed)} ({', '.join(changed) or 'ни одного'})")
    if kept:
        print(f"образы без изменений против предыдущего пина: {', '.join(kept)}")
    if not changed:
        print(
            "предпосылка не подтверждена: пин переснят, но ни один прикладной образ не изменился — "
            "либо дайджесты взяты из того же прогона, либо сборка не принесла изменений"
        )
        code = CODE_PRECONDITIONS
    if code == CODE_OK:
        print("пара «прогон → коммит» подтверждена, набор отката читаем из истории")
    return code


def check_migrations(target: str | None) -> int:
    """Совместимость схемы между сборкой целевого набора образов и текущим пин-коммитом."""
    pins = pin_commits()
    if not pins:
        print("коммитов-пинов в истории нет — окно не измерено")
        return CODE_PRECONDITIONS
    # По умолчанию — тот же набор, на который откатываются: предыдущий пин дайджестов.
    target_ref = target or (pins[1][0] if len(pins) > 1 else pins[0][0])
    try:
        target_sha = _git("rev-parse", "--verify", f"{target_ref}^{{commit}}").strip()
    except subprocess.CalledProcessError:
        print(f"целевой коммит {target_ref!r} не найден")
        return CODE_ARGS
    current_sha = pins[0][0]
    added = revisions_added(target_sha, current_sha)
    if not added:
        print(
            f"между {target_sha[:7]} и {current_sha[:7]} ревизий Alembic не добавлено — схема совпадает"
        )
        return CODE_OK
    violations, warnings = migration_verdict(added)
    print(f"ревизий добавлено: {len(added)} ({', '.join(Path(path).name for path, _ in added)})")
    for note in warnings:
        print(f"предупреждение: {note}")
    for note in violations:
        print(f"нарушение `TZ` §12.7: {note}")
    if violations:
        print(
            "откат по digest недопустим: возврата схемы этот инструмент не исполняет; "
            f"порядок — {RUNBOOK} и docs/runbook/restore-db.md"
        )
        return CODE_INCOMPATIBLE
    print("ревизии расширяющие: предыдущая версия кода читает схему — откат по образам допустим")
    return CODE_OK


def rollback_plan(target: str | None) -> int:
    """Набор отката: предыдущий пин дайджестов, совместимость схемы и формы команд."""
    pins = pin_commits()
    if len(pins) < 2:
        print("предпосылка не измерена: нужен предыдущий пин дайджестов")
        return CODE_PRECONDITIONS
    if target is None:
        target_sha, target_subject = pins[1]
    else:
        try:
            target_sha = _git("rev-parse", "--verify", f"{target}^{{commit}}").strip()
            target_subject = _git("log", "-1", "--format=%s", target_sha).strip()
        except subprocess.CalledProcessError:
            print(f"целевой коммит {target!r} не найден")
            return CODE_ARGS
    digests = env_digests_at(target_sha)
    if len(digests) < len(DIGEST_VARS):
        print(f"в пине {target_sha[:7]} не хватает переменных дайджестов")
        return CODE_PRECONDITIONS
    print(f"набор отката: пин {target_sha[:7]} — {target_subject}")
    for service in APP_SERVICES:
        print(f"  {service}: {digests[DIGEST_VARS[service]]}")
    compat = check_migrations(target_sha)
    if compat == CODE_INCOMPATIBLE:
        print("откат по образам запрещён из-за совместимости миграций — см. предыдущий разбор")
        return CODE_INCOMPATIBLE
    print(
        "формы команд (исполняются на площадке, `docs/runbook/stand-deploy.md §7`):\n"
        "  sudo git -C /opt/tbot fetch --tags\n"
        "  sudo git -C /opt/tbot checkout <пин отката>\n"
        "  sudo sh -c 'cd /opt/tbot && docker compose -f deploy/compose.yaml "
        "-f deploy/compose.prod.yaml --env-file deploy/tbot.prod.env up -d postgres web caddy jobs'\n"
        "  предпосылка: образы целевого набора обязаны быть на диске — их не удалять "
        "(`docker system prune` запрещён `AGENTS.md`); проверка — `docker image inspect` "
        "по digest (`docs/runbook/ghcr-pull.md §5`)"
    )
    print(
        "том базы при откате не трогается; если схема несовместима — только восстановление "
        "из копии (`docs/runbook/restore-db.md`)"
    )
    return compat


def print_plan() -> int:
    """Порядок окна обновления `TZ` §12.7 с границами: что здесь, что на площадке, чей допуск."""
    print(
        f"окно обновления по `TZ` §12.7 (план; команды — {RUNBOOK} и docs/runbook/stand-deploy.md)"
    )
    steps: tuple[str, ...] = (
        "1. До первого шага — зелёный гейт готовности: `make deploy-check` (полный вход) и "
        "хозяйский вход `scripts/deploy_check_host.py` на площадке; версии, сертификаты, NTP "
        "offset, свободный диск, доступность обоих контуров, срок токенов, целостность аудита",
        "2. До переключения — обязательная сухая прогонка миграций (`TZ` §12.7): прогон "
        "`alembic upgrade --sql` на наборе ревизий, которых нет в базе площадки; apply — только "
        "после неё, порядок «миграции → права ролей → приложение»",
        "3. Копия перед деплоем: `deploy/backup/backup.sh --check`, затем pre-deploy-копия "
        "(`ADR-029`); без неё окно не начинается",
        "4. Образы — только по digest из зелёного прогона `Image`; пара «прогон → коммит» "
        "подтверждается этим инструментом (`--check`)",
        "5. Blue/green: поднимается новая версия `web` на прежней базе, прежний контейнер "
        "снимается после пробы готовности; том базы не пересоздаётся",
        "6. `engine` перезапускается в торговое окно только с разрешения оператора; вне окна — "
        "перезапуск откладывается, и это не «забыли», а граница `TZ` §12.7",
        "7. Точка отката обязана быть названа до переключения: предыдущий пин дайджестов "
        "(`--rollback-plan`), оба набора образов на диске, проверка совместимости миграций "
        "(`--migrations`)",
        "8. Приёмка после: гейт, пробы периметра и готовности, живые строки хозяйского входа, "
        "протокол в `docs/acceptance/`",
    )
    for step in steps:
        print(f"  {step}")
    print(
        "границы: действия на площадке — только с допуском заказчика (`ADR-001`, `ADR-003`); "
        "перезапуск `engine` в торговое окно — с разрешения оператора; учебный откат версии "
        "на стенде (`T-704`) и кросс-версионный откат на площадке (`T-717`) без этих допусков "
        "не исполняются и не изображаются исполненными"
    )
    return CODE_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="update_window.py",
        description="Проверка предпосылок окна обновления и плана отката (`TZ` §12.7).",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="пара «прогон → коммит» и набор образов")
    mode.add_argument(
        "--migrations", action="store_true", help="совместимость схемы с версией отката"
    )
    mode.add_argument("--rollback-plan", action="store_true", help="набор отката и формы команд")
    mode.add_argument("--plan", action="store_true", help="порядок окна обновления `TZ` §12.7")
    parser.add_argument(
        "--to",
        dest="target",
        default=None,
        help="коммит, к которому откатываются (по умолчанию — предыдущий пин дайджестов)",
    )
    parser.add_argument(
        "--from",
        dest="source",
        default=None,
        help="коммит сборки, от которого считаются ревизии (для --migrations)",
    )
    args = parser.parse_args(argv)
    if args.target is not None and not (args.rollback_plan or args.migrations):
        print("--to имеет смысл только с --rollback-plan или --migrations")
        return CODE_ARGS
    if args.check:
        return check_pin()
    if args.migrations:
        return check_migrations(args.source or args.target)
    if args.rollback_plan:
        return rollback_plan(args.target)
    return print_plan()


if __name__ == "__main__":
    sys.exit(main())
