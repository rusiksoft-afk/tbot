"""Окно обновления и откат по digest (`TZ` §12.7, задача `T-704`).

Инструмент **ничего не деплоит и не поднимает процессов**: он проверяет предпосылки окна
обновления и печатает план — что уже готово, чего не хватает и где граница полномочий. Ручной
запуск на площадке остаётся порядком `docs/runbook/stand-deploy.md`, а команды — там же; этот
модуль отвечает за три вещи, которые раньше делались «по памяти оператора»:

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
   через восстановление базы (`docs/runbook/restore-db.md`), а не через `up -d` со старым
   digest.

Граница слоя. Модуль — политика: он читает только рабочий каталог (`migrations/versions/`) и
переданный ему документ фактов. git вызывает вызывающий слой — `scripts/dev.py` (глагол
`deploy`), шаг CI и контрактные тесты: так работа с процессами остаётся в одном месте с уже
разобранным обоснованием, а правило совместимости можно проверить без docker и без права что
либо менять (тот же приём, что у `scripts/deploy_policy.py` поверх `scripts/deploy_check.py` и
у `scripts/backup_catalog.py` поверх хозяйских shell-скриптов).

Факты окна (`--facts <файл|->`, JSON):

    {
      "head": "<sha головы>",
      "head_migration_names": ["0002_identity_access.py", …],
      "pins": [
        {"sha": "<40 hex>", "subject": "<заголовок коммита-пина>",
         "env_text": "<содержимое deploy/tbot.prod.env в этом коммите>",
         "changed_files": ["deploy/tbot.prod.env"],
         "migration_names": ["….py", …],
         "build_is_ancestor": true | false | null,
         "is_ancestor_of_head": true | false}
      ]
    }

Пин — коммит, менявший `deploy/tbot.prod.env`, от нового к старому. `build_is_ancestor` — ответ
на вопрос «является ли коммит сборки из заголовка предком этого пина»; `null` означает «ответа
нет», и тогда предпосылка считается не измеренной, а не выполненной. Кто собирает факты, обязан
собирать их полным клоном (`fetch-depth`): при мелком клоне пинов будет меньше двух, и
инструмент честно откажет кодом `4`.

Классификация ревизий замкнута: неизвестная операция или неизвестная форма SQL — это отказ, а не
«сочтём расширяющей». Перечень расширяющих и сужающих операций правится только осознанно, и
контракт `tests/contract/test_update_window_contract.py` краснеет, если ревизия принесла
операцию вне перечня: молчаливая «мягкая» классификация как раз и ломает правило совместимости.

Коды возврата замкнуты: `0` — предпосылки окна собраны, `2` — неверные аргументы (в том числе
режим, требующий фактов, без `--facts`), `3` — правило `TZ` §12.7 нарушено (откат по digest
недопустим), `4` — предпосылки не измерены (история не собрана или не покрывает запрошенную
цель, факты нечитаемы, классификация не замкнута). `1` не используется: он занят находками
`scripts/audit_verify.py`.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

ROOT: Final = Path(__file__).resolve().parents[1]
ENV_FILE: Final = "deploy/tbot.prod.env"
MIGRATIONS_DIR: Final = "migrations/versions"
RUNBOOK: Final = "docs/runbook/deploy.md"

#: Порядок репетиции учебного отката версии, закрытый решением заказчика 2026-12-02 (выбор
#: `both`): сначала job CI с составом из двух наборов образов без доступа к ВМ, затем разворот
#: на площадке — отдельным допуском. План окна печатает эту строку текстом: решение, записанное
#: только в переписке и `docs/HANDOFF.md`, теряется при первой правке плана, а следующий читатель
#: восстанавливает прежнюю границу «нужны допуски» и открывает не репетированное окно
#: (`ADR-040` поправка 1).
REHEARSAL_DECISION_MARK: Final = "ask db79b4f5-5aaa-44cb-9415-cfd2dc1e14f0, выбор both"

#: Порядок отката по digest, когда репер схемы живёт впереди набора ревизий образа: решение
#: заказчика от 2026-12-12 (выбор `no_migrate_sql_reper`). Равенство «ревизия базы равна голове
#: ревизий прежнего образа» физически недостижимо на паре «схема впереди кода» (`ADR-051` п. 12):
#: `alembic current` прежнего образа отказывает текстом «Can't locate revision identified by
#: '0008'» (замер 2026-12-10, прогон CI `48516533561`). Принято: `migrate` прежнего набора при
#: откате не запускается, репер базы читается SQL-ом по `alembic_version`, а отношение наборов
#: ревизий — направление (`поправка 4`), не равенство; понижение репера базы — не окно обновления,
#: а восстановление из копии (`docs/runbook/restore-db.md`).
ROLLBACK_REPER_DECISION_MARK: Final = (
    "ask 5f8879d2-9549-4469-92ed-557da0be8f05, выбор no_migrate_sql_reper"
)

#: Job CI, который эту репетицию исполняет (`ADR-040` поправка 1, строка приёмки `T-704`).
#: Имя держится здесь, а не только в workflow: контракт сверяет его с идентификатором job'а в
#: `.github/workflows/ci.yml`, иначе план окна ссылался бы на процедуру, которой больше нет (тот
#: же приём, что у `RUNBOOK` — ссылка инструмента на процедуру проверяется машинно).
REHEARSAL_CI_JOB: Final = "rollback-rehearsal"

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
SHA_RE: Final = re.compile(r"^[0-9a-f]{7,40}$")

#: Заголовок коммита-пина, как его заводит порядок пересъёмки дайджестов
#: (`docs/runbook/ghcr-pull.md §2`): дайджесты собраны с такого-то коммита таким-то прогоном.
#: Регулярка живёт здесь, а не в сборщике фактов: правило пары — часть политики окна, и сборщик
#: спрашивает у политики, какой коммит считать сборкой, а не решает это сам.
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
#: Имя помощника имён ревизий — не операция изменения схемы.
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


# ──────────────────────────────── факты окна ────────────────────────────────
class FactsError(ValueError):
    """Документ фактов нечитаем: предпосылки окна не измерены, а не выполнены."""


@dataclass(frozen=True)
class PinFact:
    """Коммит, менявший боевой env-файл, вместе с ответами сборщика о родословной."""

    sha: str
    subject: str
    env_text: str
    changed_files: tuple[str, ...]
    migration_names: tuple[str, ...]
    build_is_ancestor: bool | None
    is_ancestor_of_head: bool


@dataclass(frozen=True)
class Facts:
    """Снимок истории, собранный вызывающим слоем: голова, её ревизии и пины дайджестов."""

    head: str
    head_migration_names: tuple[str, ...]
    pins: tuple[PinFact, ...]


def build_of_subject(subject: str) -> str | None:
    """Коммит сборки из заголовка пина; `None` — заголовок пары не сообщает."""
    match = PIN_SUBJECT_RE.search(subject)
    return match.group("build") if match else None


def run_of_subject(subject: str) -> str | None:
    """Номер прогона `Image`, из которого взяты дайджесты; `None` — заголовок его не называет."""
    match = PIN_SUBJECT_RE.search(subject)
    return match.group("run") if match else None


def _as_str(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise FactsError(f"{label}: ожидалась строка, получено {type(value).__name__}")
    return value


def _as_names(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise FactsError(f"{label}: ожидался список имён")
    return tuple(value)


def _as_tri_state(value: object, label: str) -> bool | None:
    if value is None or isinstance(value, bool):
        return value
    raise FactsError(f"{label}: ожидался ответ true/false/null")


def _as_bool(value: object, label: str) -> bool:
    if isinstance(value, bool):
        return value
    raise FactsError(f"{label}: ожидался true/false")


def _pin_from(data: object, position: int) -> PinFact:
    if not isinstance(data, dict):
        raise FactsError(f"пин {position}: ожидалось отображение")
    sha = _as_str(data.get("sha"), f"пин {position}.sha")
    if not SHA_RE.match(sha):
        raise FactsError(f"пин {position}.sha: грамматики коммита нарушена — {sha!r}")
    return PinFact(
        sha=sha,
        subject=_as_str(data.get("subject"), f"пин {position}.subject"),
        env_text=_as_str(data.get("env_text"), f"пин {position}.env_text"),
        changed_files=_as_names(data.get("changed_files", []), f"пин {position}.changed_files"),
        migration_names=_as_names(
            data.get("migration_names", []), f"пин {position}.migration_names"
        ),
        build_is_ancestor=_as_tri_state(
            data.get("build_is_ancestor"), f"пин {position}.build_is_ancestor"
        ),
        is_ancestor_of_head=_as_bool(
            data.get("is_ancestor_of_head"), f"пин {position}.is_ancestor_of_head"
        ),
    )


def load_facts(raw: str) -> Facts:
    """Разобрать документ фактов; любая нечитаемость — `FactsError`, а не «предпосылка пройдена»."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise FactsError(f"JSON не разбирается: {exc.msg} (строка {exc.lineno})") from exc
    if not isinstance(data, dict):
        raise FactsError("ожидался документ верхнего уровня-отображение")
    pins_raw = data.get("pins")
    if not isinstance(pins_raw, list):
        raise FactsError("`pins`: ожидался список коммитов-пинов")
    pins = tuple(_pin_from(item, index) for index, item in enumerate(pins_raw))
    return Facts(
        head=_as_str(data.get("head"), "head"),
        head_migration_names=_as_names(
            data.get("head_migration_names", []), "head_migration_names"
        ),
        pins=pins,
    )


def read_facts_arg(path: str) -> str:
    """Прочитать факты из файла или из stdin (`-`)."""
    if path == "-":
        return sys.stdin.read()
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise FactsError(f"файл фактов {path!r} не читается: {exc.strerror or exc}") from exc


# ─────────────────────────── дайджесты и правила пина ───────────────────────────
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


def check_pin(facts: Facts) -> int:
    """Проверяет пару «прогон → коммит», грамматику дайджестов и отличие от предыдущего пина."""
    if len(facts.pins) < 2:
        print(
            f"предпосылка не измерена: коммитов-пинов в истории {len(facts.pins)}, нужно не "
            "меньше двух; сборщик фактов обязан читать полную историю (мелкий клон с "
            "fetch-depth: 1 делает окно неизмеримым)"
        )
        return CODE_PRECONDITIONS
    pin, prev = facts.pins[0], facts.pins[1]
    code = CODE_OK

    if pin.changed_files != (ENV_FILE,):
        print(
            f"нарушение пары: пин {pin.sha[:7]} меняет не только {ENV_FILE} — "
            f"{', '.join(pin.changed_files) or 'ни одного файла'}"
        )
        code = CODE_INCOMPATIBLE

    build = build_of_subject(pin.subject)
    if build is None:
        print(f"заголовок пина {pin.sha[:7]} не сообщает пару «сборка → прогон»: {pin.subject!r}")
        return CODE_PRECONDITIONS
    run = run_of_subject(pin.subject)
    print(
        f"пин {pin.sha[:7]} (прогон Image {run}) собран из {build}; предыдущий пин {prev.sha[:7]}"
    )
    if pin.build_is_ancestor is None:
        print(f"предпосылка не измерена: сборщик не ответил, предок ли {build} пина {pin.sha[:7]}")
        return CODE_PRECONDITIONS
    if not pin.build_is_ancestor:
        print(f"нарушение пары: {build} не является предком пина {pin.sha[:7]}")
        code = CODE_INCOMPATIBLE
    if not pin.is_ancestor_of_head:
        print(
            f"предпосылка не измерена: пин {pin.sha[:7]} не является предком HEAD — окно "
            "сверяется по другой ветке"
        )
        return CODE_PRECONDITIONS

    current = parse_digests(pin.env_text)
    previous = parse_digests(prev.env_text)
    missing = [var for var in DIGEST_VARS.values() if var not in current]
    if missing:
        print(f"в файле {ENV_FILE} нет переменных дайджестов: {', '.join(missing)}")
        return CODE_PRECONDITIONS
    bad = [f"{name}={value}" for name, value in current.items() if not DIGEST_RE.match(value)]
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
            "предпосылка не подтверждена: пин переснят, но ни один прикладной образ не "
            "изменился — либо дайджесты взяты из того же прогона, либо сборка не изменилась"
        )
        code = CODE_PRECONDITIONS
    if code == CODE_OK:
        print("пара «прогон → коммит» подтверждена, набор отката читаем из истории")
    return code


# ────────────────────────── классификация операций ревизий ──────────────────────────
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


def _call_sql(call: ast.Call) -> str:
    """Текст аргумента `op.execute(...)`: смежные строковые литералы ast склеивает сам."""
    return " ".join(
        node.value
        for node in call.args
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    )


def _one_line(text: str) -> str:
    return " ".join(text.split())[:120]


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


#: Разбор привязок ревизий — здесь, а не в том, кто их спрашивает. `ADR-022` держит состав
#: цепочки и пары «ревизия → родитель» контрактом, и второе место, где цепочка разбирается
#: заново своим шаблоном, дало бы расхождение вида «у инструмента одна голова, у гейта другая».
#: Разбор — AST верхнего уровня файла, а не строковый шаблон: файл ревизии определяет
#: `revision` и `down_revision` присваиваниями модуля, и аннотация вида
#: `down_revision: str | Sequence[str] | None = "0007"` содержит `|`, которую регистр по
#: подстроке прочитал бы как часть значения.
@dataclass(frozen=True)
class RevisionChain:
    """Цепочка ревизий по исходникам клона: голова, набор идентификаторов и родители.

    `problems` — то, что разбор увидел, но разрешить не вправе: развилок, повторяющийся
    идентификатор, ссылка на отсутствующего родителя. Голова при этом `None`: выдумывать её из
    порядка имён файлов значит дать вызывающему слою зелёное значение, которого в наборе нет.
    """

    head: str | None
    revisions: tuple[str, ...]
    parents: Mapping[str, str]
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return self.head is not None and not self.problems


def _revision_binds(tree: ast.Module) -> tuple[str | None, str | None, list[str]]:
    """(идентификатор ревизии, её родитель, отказы) по присваиваниям верхнего уровня."""

    def value_of(node: ast.expr | None) -> tuple[str | None, bool]:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value, True
        return None, False

    found: dict[str, tuple[str | None, bool]] = {}
    problems: list[str] = []
    for statement in tree.body:
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
            target, value = statement.target, statement.value
        elif isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target, value = statement.targets[0], statement.value
        if not isinstance(target, ast.Name) or target.id not in ("revision", "down_revision"):
            continue
        if value is None:
            problems.append(f"{target.id}: присваивание без значения")
            continue
        read, is_string = value_of(value)
        if is_string:
            found[target.id] = (read, True)
        elif isinstance(value, ast.Constant) and value.value is None:
            # `down_revision = None` — это корень цепочки, а не отсутствие значения.
            found[target.id] = (None, False)
        else:
            problems.append(f"{target.id}: значение не читается (не строка и не None)")
    if "revision" not in found:
        problems.append("файл не объявляет `revision`")
    return (
        found.get("revision", (None, False))[0],
        found.get("down_revision", (None, None))[0],
        problems,
    )


def revision_chain(sources: Iterable[tuple[str, str]]) -> RevisionChain:
    """Голова цепочки по парам (имя файла, исходник): ровно один конец без собственных детей.

    Правило линейности здесь повторяет правило контракта (`test_identity_schema.py`,
    `test_цепочка_ревизий_линейна_и_без_развилок`), но не подменяет его: инструмент обязан
    отказаться отвечать, если набор не линеен, а не выбрать голову по максимуму имени. Пустой
    набор — отдельный отказ: у пустого каталога ревизий «головы нет» неотлично от «голову не
    смотрели» (`ADR-040` п. 3).
    """
    ids: dict[str, str] = {}
    parents: dict[str, str] = {}
    roots: list[str] = []
    problems: list[str] = []
    total = 0
    for path, source in sources:
        total += 1
        try:
            tree = ast.parse(source, filename=path)
        except SyntaxError as error:
            problems.append(f"{Path(path).name}: файл не разбирается ({error.msg})")
            continue
        identifier, parent, file_problems = _revision_binds(tree)
        problems.extend(f"{Path(path).name}: {problem}" for problem in file_problems)
        if identifier is None:
            continue
        if identifier in ids:
            problems.append(
                f"{Path(path).name}: идентификатор {identifier!r} уже объявлен в "
                f"{ids[identifier]!r} — слоты Alembic не пересобираются (`ADR-022`)"
            )
            continue
        ids[identifier] = Path(path).name
        if parent is None:
            roots.append(identifier)
        else:
            parents[identifier] = parent
    if total == 0:
        problems.append("каталог ревизий пуст — головы цепочки не существует")
    for identifier, parent in parents.items():
        if parent not in ids:
            problems.append(
                f"{ids[identifier]!r}: родитель {parent!r} нет среди файлов клона — "
                "родословная клона неполная (`ADR-022`)"
            )
    children: dict[str, int] = {}
    for parent in parents.values():
        children[parent] = children.get(parent, 0) + 1
    forks = sorted(child for child, count in children.items() if count > 1)
    if forks:
        problems.append(
            "развилка цепочки: "
            + ", ".join(repr(item) for item in forks)
            + " — голова не единственна"
        )
    if len(roots) != 1 and ids:
        problems.append(f"корней цепочки {len(roots)}, ожидался один")
    referenced = set(parents.values())
    heads = sorted(item for item in ids if item not in referenced)
    if len(heads) != 1:
        problems.append(f"концов цепочки {len(heads)}, ожидался один")
        return RevisionChain(
            head=None,
            revisions=tuple(sorted(ids)),
            parents=dict(parents),
            problems=tuple(problems),
        )
    return RevisionChain(
        head=heads[0],
        revisions=tuple(sorted(ids)),
        parents=dict(parents),
        problems=tuple(problems),
    )


def read_revision_chain(directory: Path) -> tuple[RevisionChain, tuple[str, ...]]:
    """Цепочка по файлам каталога ревизий: (разбор, отказы чтения).

    Каталог читается целиком, потому что голова — свойство всего набора, а не одного файла.
    Файл, который не читается, — отдельный отказ: молча исключить его значит посчитать голову
    по неполному набору.
    """
    pairs: list[tuple[str, str]] = []
    unreadable: list[str] = []
    if not directory.is_dir():
        return (
            RevisionChain(head=None, revisions=(), parents={}, problems=()),
            (f"каталог ревизий {directory} не найден",),
        )
    for path in sorted(directory.glob("*.py")):
        try:
            pairs.append((path.name, path.read_text(encoding="utf-8")))
        except OSError as error:
            unreadable.append(
                f"{path.name}: не читается ({error.strerror or type(error).__name__})"
            )
    chain = revision_chain(pairs)
    return chain, tuple(unreadable)


def added_revisions(facts: Facts, target: PinFact) -> tuple[list[tuple[str, str]], list[str]]:
    """(пары (путь, исходник) добавленных ревизий, имена исчезнувших файлов ревизий).

    Добавленные — имена ревизий головы, которых нет в целевом наборе. Исчезнувшие файлы
    ревизий — отдельное нарушение: слоты Alembic не пересобираются (`ADR-022`), и молча
    проглотить исчезновение нельзя: набор ревизий целевого образа при этом перестаёт быть
    подмножеством нынешнего, и «совместима ли схема» становится вопросом без ответа.
    """
    target_names = set(target.migration_names)
    head_names = set(facts.head_migration_names)
    added: list[tuple[str, str]] = []
    for name in sorted(head_names - target_names):
        path = ROOT / MIGRATIONS_DIR / name
        if not path.is_file():
            raise FactsError(f"исходник ревизии {MIGRATIONS_DIR}/{name} не найден в рабочем дереве")
        added.append((f"{MIGRATIONS_DIR}/{name}", path.read_text(encoding="utf-8")))
    return added, sorted(target_names - head_names)


def resolve_target(facts: Facts, target: str | None) -> tuple[PinFact | None, int]:
    """Цель отката: предыдущий пин по умолчанию или пин/голова по запрошенному коммиту."""
    if target is None:
        if len(facts.pins) < 2:
            print("предпосылка не измерена: нужен предыдущий пин дайджестов")
            return None, CODE_PRECONDITIONS
        return facts.pins[1], CODE_OK
    if not SHA_RE.match(target):
        print(f"целевой коммит {target!r} не похож на хэш (нужно 7–40 шестнадцатеричных знаков)")
        return None, CODE_ARGS
    if facts.head.startswith(target):
        return (
            PinFact(
                sha=facts.head,
                subject="голова ветки (не пин дайджестов)",
                env_text="",
                changed_files=(),
                migration_names=facts.head_migration_names,
                build_is_ancestor=None,
                is_ancestor_of_head=True,
            ),
            CODE_OK,
        )
    matches = [pin for pin in facts.pins if pin.sha.startswith(target)]
    if matches:
        return matches[0], CODE_OK
    print(
        f"предпосылка не измерена: факты окна не покрывают цель {target[:7]} — сборщик фактов "
        "обязан читать полную историю файла дайджестов"
    )
    return None, CODE_PRECONDITIONS


def check_migrations(facts: Facts, target: str | None) -> int:
    """Совместимость схемы между сборкой целевого набора образов и текущим пином."""
    pin, code = resolve_target(facts, target)
    if pin is None:
        return code
    if not facts.head_migration_names:
        on_disk = sorted((ROOT / MIGRATIONS_DIR).glob("*.py"))
        if on_disk:
            print(
                f"предпосылка не измерена: в фактах у головы нет ни одного имени ревизии, а в "
                f"рабочем дереве их {len(on_disk)} — пустой список сделал бы вердикт «схема "
                "совпадает» пустым"
            )
            return CODE_PRECONDITIONS
    try:
        added, removed = added_revisions(facts, pin)
    except FactsError as exc:
        print(f"предпосылка не измерена: {exc}")
        return CODE_PRECONDITIONS
    violations, warnings = migration_verdict(added)
    for name in removed:
        violations.append(
            f"{name}: файл ревизии исчез из истории — слоты Alembic не пересобираются "
            "(`ADR-022`), совместимость схемы не проверяема"
        )
    if not added and not removed:
        print(f"между {pin.sha[:7]} и головой ревизий Alembic не добавлено — схема совпадает")
        return CODE_OK
    if added:
        print(f"ревизий добавлено: {len(added)} ({', '.join(Path(p).name for p, _ in added)})")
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


def rollback_plan(facts: Facts, target: str | None) -> int:
    """Набор отката: предыдущий пин дайджестов, совместимость схемы и формы команд."""
    pin, code = resolve_target(facts, target)
    if pin is None:
        return code
    digests = parse_digests(pin.env_text)
    if len(digests) < len(DIGEST_VARS):
        print(
            f"предпосылка не измерена: в {pin.sha[:7]} не хватает переменных дайджестов "
            f"(есть {len(digests)} из {len(DIGEST_VARS)})"
        )
        return CODE_PRECONDITIONS
    print(f"набор отката: пин {pin.sha[:7]} — {pin.subject}")
    for service in APP_SERVICES:
        print(f"  {service}: {digests[DIGEST_VARS[service]]}")
    compat = check_migrations(facts, pin.sha)
    if compat == CODE_INCOMPATIBLE:
        print("откат по образам запрещён из-за совместимости миграций — см. предыдущий разбор")
        return CODE_INCOMPATIBLE
    print(
        "формы команд (исполняются на площадке, `docs/runbook/stand-deploy.md §7`):\n"
        "  sudo git -C /opt/tbot fetch --tags\n"
        "  sudo sh -c 'git -C /opt/tbot show <пин отката>:deploy/tbot.prod.env > "
        "/var/tmp/tbot-rollback.env'\n"
        "  sudo sh -c 'cd /opt/tbot && docker compose -f deploy/compose.yaml "
        "-f deploy/compose.prod.yaml --env-file /var/tmp/tbot-rollback.env "
        "up -d --wait --wait-timeout 240 web jobs'\n"
        "  предпосылка: образы целевого набора обязаны быть на диске — их не удалять "
        "(`docker system prune` запрещён `AGENTS.md`); проверка — `docker image inspect` "
        "по digest (`docs/runbook/ghcr-pull.md §5`)\n"
        "  `checkout` клона на пин отката посреди окна оставляет клон отстающим от задеплоенного "
        "набора: значения читаются из истории (`git show`) без движения клона"
    )
    print(
        "том базы при откате не трогается; если схема несовместима — только восстановление "
        "из копии (`docs/runbook/restore-db.md`)"
    )
    print(
        f"порядок отката по ревизиям (`ADR-040` поправка 5, {ROLLBACK_REPER_DECISION_MARK}):\n"
        "  migrate прежнего набора при откате не запускается: у образа отката в цепи нет ревизии,\n"
        "  на которой стоит база («схема впереди кода», `ADR-051` п. 12), и `alembic current`\n"
        "  такого образа отказывает текстом «Can't locate revision identified by …» (идентификатор\n"
        "  ревизии в текст плана не вписывается — его печатает сам `alembic`);\n"
        "  репер базы читается SQL-ом по таблице alembic_version, а отношение наборов ревизий —\n"
        "  направление (поправка 4), не равенство: голова прежнего образа обязана лежать в цепи\n"
        "  нынешней головы ветки и не быть впереди репера базы; понижение репера базы — это\n"
        "  восстановление из копии (`docs/runbook/restore-db.md`), а не окно обновления"
    )
    print(
        f"репетиция этого переключения живёт в job'е CI `{REHEARSAL_CI_JOB}`: он получает оба "
        "набора образов по digest и поднимает прежнее приложение на нынешней схеме; разворот "
        "на площадке исполнен 2026-12-03 (`T-717`: переключение — 8 с туда и обратно при "
        f"границе из политики RTO (`ADR-002`), наружу видно ≈6.5 с и ≈5.8 с; протокол "
        "`docs/acceptance/t-717-rollback-rto-and-deploy.md`); повторный разворот — отдельным "
        "допуском заказчика"
    )
    return compat


def print_plan() -> int:
    """Порядок окна обновления `TZ` §12.7 с границами: что здесь, что на площадке, чей допуск."""
    print(
        "ПОРЯДОК ОКНА ОБНОВЛЕНИЯ (`TZ` §12.7, `docs/runbook/deploy.md`)\n"
        "  0. допуск: действия на боевой ВМ — только решением заказчика (`ADR-001`, `ADR-003`);\n"
        "     перезапуск `engine` в торговое окно — с разрешения оператора (`TZ` §12.7).\n"
        "     Планировщика деплоя в репозитории нет и не будет без отдельного решения.\n"
        "  1. До первого шага — зелёный гейт готовности: `make deploy-check` (полный вход) и\n"
        "     хозяйский вход `scripts/deploy_check_host.py` на площадке; версии, сертификаты,\n"
        "     NTP offset, свободный диск, доступность обоих контуров, срок токенов, целостность\n"
        "     аудита, состав копий.\n"
        "  2. Сухая прогонка миграций до переключения (`TZ` §12.7): набор ревизий, которых нет в\n"
        "     базе, прогоняется `alembic upgrade --sql` до apply; apply — только после. Порядок\n"
        "     «миграции → `roles.sql` ролью-владельцем схемы → приложение» не переставляется\n"
        "     (`ADR-018`).\n"
        "  3. Копия перед деплоем: `deploy/backup/backup.sh --check` (код `0`), затем\n"
        "     pre-deploy-копия (`ADR-029`). Без копии окно не начинается: откат по образам не\n"
        "     восстанавливает схему.\n"
        "  4. Образы — только по digest зелёного прогона `Image`; дайджесты переснимаются\n"
        "     отдельным коммитом-пином, который меняет только `deploy/tbot.prod.env` (`--check`).\n"
        "  5. Переключение: blue/green для `web` на прежней базе и прежнем томе; `up -d` со\n"
        "     списком сервисов; `engine`/`tgbot` вне торгов не поднимаются без разрешения.\n"
        "  6. Приёмка: пробы периметра и готовности снаружи (`docs/runbook/stand-deploy.md §6`),\n"
        "     живые строки хозяйского входа, запись в `docs/acceptance/`.\n"
        "  7. Откат: предыдущий пин дайджестов (`--rollback-plan`), том базы не трогается, схемы\n"
        "     совместимы (`--migrations`). Учебный откат версии (`T-704`) исполняет job CI\n"
        f"     `{REHEARSAL_CI_JOB}`: он получает оба набора образов по digest, переключает `web`\n"
        "     и `jobs` на набор отката и проверяет, что прежнее приложение поднялось на нынешней\n"
        "     схеме и прочло её; том базы и ревизия при этом не трогаются. Разворот на живой ВМ\n"
        "     (`T-717`) исполнен 2026-12-03: переключение — 8 с туда и обратно при границе из\n"
        "     политики RTO (`ADR-002`), простой, видимый наружу, — ≈6.5 с и ≈5.8 с; протокол\n"
        "     `docs/acceptance/t-717-rollback-rto-and-deploy.md`. RTO площадки CI-репетиция не\n"
        "     измеряла (её 7 с — замер раннёра), и повторный разворот на площадке — отдельным\n"
        "     допуском заказчика. Разворот версии базы — это восстановление из копии\n"
        "     (`docs/runbook/restore-db.md`), а не окно обновления. Порядок отката по ревизиям\n"
        f"     закрыт решением заказчика от 2026-12-12 ({ROLLBACK_REPER_DECISION_MARK}):\n"
        "     `migrate` прежнего набора при откате не запускается, репер базы читается SQL-ом,\n"
        "     а набор ревизий сверяется направлением, а не равенством (`ADR-040` поправка 5).\n"
        "     Порядок репетиции закрыт решением\n"
        f"     заказчика от 2026-12-02 ({REHEARSAL_DECISION_MARK}): сначала job CI с составом из\n"
        "     двух наборов образов без доступа к ВМ, затем разворот на площадке — отдельным допуском\n"
        "     (`ADR-040` поправка 1, `docs/HANDOFF.md §4`).\n"
        "  8. Инструмент предпосылок окон не разворачивает: git вызывает вызывающий слой\n"
        "     (`scripts/dev.py`, шаг CI, тесты), а проверка наличия образов и сами команды — на\n"
        "     площадке."
    )
    return CODE_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="update_window.py",
        description=(
            "Предпосылки окна обновления и план (`TZ` §12.7). Разворачивания нет: инструмент "
            "читает рабочий каталог и документ фактов, который собирает вызывающий слой."
        ),
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true", help="порядок окна и границы допусков")
    mode.add_argument("--check", action="store_true", help="пара «прогон → коммит» и набор отката")
    mode.add_argument("--migrations", action="store_true", help="совместимость схемы по ревизиям")
    mode.add_argument("--rollback-plan", action="store_true", help="набор отката и формы команд")
    parser.add_argument(
        "--facts",
        metavar="ФАЙЛ|-",
        help="документ фактов истории (JSON); обязателен для --check/--migrations/--rollback-plan",
    )
    parser.add_argument(
        "--to",
        metavar="КОММИТ",
        dest="target",
        help="целевой коммит отката (только с --migrations или --rollback-plan)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.target is not None and not (args.migrations or args.rollback_plan):
        # `parser.error` не возвращается: он печатает разбор в stderr и завершает процесс кодом 2.
        parser.error("--to исполняется только вместе с --migrations или --rollback-plan")
    if args.plan:
        return print_plan()
    if args.facts is None:
        print(
            "предпосылки окна не измерены: этому режиму нужен документ фактов (--facts "
            "ФАЙЛ|-); его собирает вызывающий слой (`scripts/dev.py deploy`, шаг CI, тесты) — "
            "сам инструмент git не вызывает"
        )
        return CODE_ARGS
    try:
        facts = load_facts(read_facts_arg(args.facts))
    except FactsError as exc:
        print(f"предпосылки окна не измерены: {exc}")
        return CODE_PRECONDITIONS
    if args.check:
        return check_pin(facts)
    if args.migrations:
        return check_migrations(facts, args.target)
    return rollback_plan(facts, args.target)


if __name__ == "__main__":
    sys.exit(main())
