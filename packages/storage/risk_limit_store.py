"""Носитель строк разрешений риск-гейта: тройка `scope`/`ref_id`/`key` держится базой, а коридор — слоем.

Задача `T-303`, срез `R3`. Основание —
`docs/adr/ADR-105-risk-gate-limit-rows-and-event-journal-carrier-gate.md`:
`TZ` §4.8 — `risk_limits (scope, ref_id, key, value, unit, min_ok, max_ok, updated_by,
updated_at)` с `UNIQUE (scope, ref_id, key)`; `§6.5` — таблица системных значений и коридоров;
`ADR-101` — «`UNIQUE`-тройка `scope`/`ref_id`/`key` текстом `§4.8` держится словом
`RISK_ROW_LIMIT_DUPLICATE`», «ряд вне коридора называется **двумя** словами», «`float`
отвергается до записи». У слова о повторной тройке появился носитель в схеме
(`uq_risk_limits_scope_ref_id_key`, ревизия `0014`) — этот модуль держит носитель строки.

Что здесь закрыто и чем именно:

1. **Запись не минует слой.** Перед любым обращением к базе ряды прогоняются через
   `resolve_limits` того же слоя `packages/risk_gate.limits`: повтор тройки называется
   словом `RISK_ROW_LIMIT_DUPLICATE`, ряд вне коридора — двумя словами
   `LIMIT_ROW_OUT_OF_RANGE`/`LIMIT_ROW_ABOVE_CEILING` (перечень `RISK_LIMIT_LAYER_REFUSALS`).
   Второго детектора дублей и второго перечня коридоров в носителе нет — находка
   `ADR-101` п. 12 закрыта тем, что вызов переиспользован, а не переписан.
2. **Pairing уровня и идентификатора.** Слой отказывает половину «пустой `ref_id` при
   непустом уровне» (`RISK_ROW_TEXT_BLANK`), а половину «непустой `ref_id` при `global`»
   слой не знает вовсе — это находка съёмки этого среза, названная словом
   `RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL` и держимая дополнительно охраной
   `ck_risk_limits_ref_id_pairing` (два независимых счёта одного утверждения).
3. **Автор и момент ряда обязательны в носитель.** `§4.8` не помечает `updated_by`
   `not null`, но `ADR-101` требует автора у каждого снятого разрешения: отказ
   `RISK_LIMIT_ROW_MISSING_ACTOR`/`RISK_LIMIT_ROW_MISSING_MOMENT` называется до обращения
   к базе, а не подменяется `now()` сервера (названное отступление схемы — `ADR-105` п. 5).
4. **Повтор доставки того же ряда не плодит второй строки и не меняет ничего
   наблюдаемого.** `INSERT … ON CONFLICT (scope, ref_id, key) DO UPDATE SET` (оператор
   собирает `build_upsert_statement`, оффлайн и исполнитель видят один текст), а исход
   различим: `RISK_LIMIT_ROW_INSERTED` (строки не было), `RISK_LIMIT_ROW_REPLACED`
   (значение заменено), `RISK_LIMIT_ROW_KEPT_EQUAL` (все семь колонок тела совпали —
   повтор доставки; правка физически та же, наблюдаемое состояние не меняется).
5. **Дисциплина счёта.** Правка сверяется тремя наблюдениями: строка до записи (существование
   и тело), `rowcount` оператора и строка после записи (по тройке, с `populate_existing`).
   Расхождение называется словами `RISK_LIMIT_TRIPLE_VANISHED`,
   `RISK_LIMIT_BODY_DIVERGED`, `RISK_LIMIT_WRITE_COUNT_DIVERGED`, а не печатается молча.
6. **Отказ базы называется по имени ограничения.** Диагноз читается по `sqlstate` и `diagnostics`
   (приём `ADR-098` п. 7, `ADR-099` п. 4): знакомая охрана —
   `RISK_LIMIT_CONSTRAINT_VIOLATION` с именем, незнакомая —
   `RISK_LIMIT_CONSTRAINT_UNRECOGNIZED`, прочий отказ базы — `RISK_LIMIT_WRITE_FAILED`;
   третьего способа сказать «база не пустила» нет.

Дисциплина чтения: EffectiveLimits собирает **тот же** `resolve_limits`, что и оффлайн-путь
решения (`ADR-101`), а строки обязано быть прочитано двумя счётами — списком и `count(*)`
(`RISK_LIMIT_READ_COUNT_DIVERGED`). Прочитанный из базы ряд собирается слоем `LimitRow`
(его конструктор — единственная точка валидности ряда: кривая единица или `float` в
`value` не доезжают до вызывающего слоя).

Чего этот срез **не** делает (и не изображает сделанным):

- **коридоров `§6.5` и приоритета `strategy` → `user` → `global` в схеме нет** — границы
  держит реестр `RISK_LIMIT_SPECS` слоя, второй перечень чисел в DDL разошёлся бы с ним
  (`ADR-105` п. 5);
- **страницы `§9.3` п. 8 и церемонии повышения над потолком нет** — носитель только
  принимает/снимает ряд; церемонию (`PR + ADR + тест` либо `expert` с двойным TOTP)
  исполняет слой решений, а не этот модуль (`ADR-101` п. 8);
- **журналирования правки нет**: строка `risk_events` о снятии разрешения — отдельная
  запись, которую заводит вызывающий слой через `risk_event_store` (здесь нет ни вызова
  журнала, ни обещания его написать);
- **внешних ключей нет**: `ref_id` не ссылается на `users`/`strategies` — `§4.8` их не
  объявляет (прецедент `ADR-098` п. 9);
- **строк `kill_switch_state` здесь нет** — рубильник `§6.3` (одна строка `id = 1`)
  остаётся названным остатком носителя (`ADR-105` п. 10), потому что его писатель —
  контур исполнения заявок, а не этот срез.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import Select, delete, func, select
from sqlalchemy.dialects.postgresql import Insert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from packages.risk_gate.limits import (
    LIMIT_ROW_ABOVE_CEILING,
    LIMIT_ROW_OUT_OF_RANGE,
    EffectiveLimits,
    LimitRow,
    resolve_limits,
)
from packages.risk_gate.model import (
    LIMIT_SCOPES,
    RISK_ROW_EVENT_SCOPE_UNKNOWN,
    RISK_ROW_LIMIT_DUPLICATE,
)
from packages.storage.models import (
    RISK_LIMIT_KEY_CHECK_NAME,
    RISK_LIMIT_PAIRING_CHECK_NAME,
    RISK_LIMIT_SCOPE_CHECK_NAME,
    RISK_LIMIT_UNIQUE_KEY_NAME,
    RiskLimitRecord,
)

# --- колонки и имена держателей: одно место --------------------------------------------------

#: Колонки уникальной тройки `§4.8`. Одно место: модель, ревизия `0014`, `ON CONFLICT`,
#: удаление и живая проба каталога сверяются с этим кортежем.
RISK_LIMIT_KEY_COLUMNS: Final[tuple[str, ...]] = ("scope", "ref_id", "key")

#: Колонки тела ряда — всё, что не входит в тройку. `DO UPDATE SET` перечисляет их,
#: повтор доставки сверяется по ним же; второго перечня нет намеренно.
RISK_LIMIT_BODY_COLUMNS: Final[tuple[str, ...]] = (
    "value",
    "unit",
    "min_ok",
    "max_ok",
    "updated_by",
    "updated_at",
)

#: Охранные имена ряда, знакомые носителю при разборе отказа базы. Любая другая охрана
#: называется `RISK_LIMIT_CONSTRAINT_UNRECOGNIZED`, а не подставляется под знакомую.
RISK_LIMIT_GUARD_NAMES: Final[frozenset[str]] = frozenset(
    {
        RISK_LIMIT_UNIQUE_KEY_NAME,
        RISK_LIMIT_SCOPE_CHECK_NAME,
        RISK_LIMIT_PAIRING_CHECK_NAME,
        RISK_LIMIT_KEY_CHECK_NAME,
    }
)

#: Коды PostgreSQL, которыми база отвечает на нарушение ограничения. Имена различает
#: диагностика, а не код (`ADR-098` п. 7, `ADR-099` п. 4).
SQLSTATE_UNIQUE_VIOLATION: Final = "23505"
SQLSTATE_CHECK_VIOLATION: Final = "23514"
SQLSTATE_NOT_NULL_VIOLATION: Final = "23502"
SQLSTATE_REFERRAL_VIOLATION: Final = "23503"
CONSTRAINT_SQLSTATES: Final[frozenset[str]] = frozenset(
    {
        SQLSTATE_UNIQUE_VIOLATION,
        SQLSTATE_CHECK_VIOLATION,
        SQLSTATE_NOT_NULL_VIOLATION,
        SQLSTATE_REFERRAL_VIOLATION,
    }
)

# --- слова отказов: значение обязано равняться имени ------------------------------------------

RISK_LIMIT_BATCH_EMPTY: Final = "RISK_LIMIT_BATCH_EMPTY"
RISK_LIMIT_TRIPLE_BLANK: Final = "RISK_LIMIT_TRIPLE_BLANK"
RISK_LIMIT_ROW_MISSING_ACTOR: Final = "RISK_LIMIT_ROW_MISSING_ACTOR"
RISK_LIMIT_ROW_MISSING_MOMENT: Final = "RISK_LIMIT_ROW_MISSING_MOMENT"
RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL: Final = "RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL"
RISK_LIMIT_TRIPLE_VANISHED: Final = "RISK_LIMIT_TRIPLE_VANISHED"
RISK_LIMIT_BODY_DIVERGED: Final = "RISK_LIMIT_BODY_DIVERGED"
RISK_LIMIT_WRITE_COUNT_DIVERGED: Final = "RISK_LIMIT_WRITE_COUNT_DIVERGED"
RISK_LIMIT_READ_COUNT_DIVERGED: Final = "RISK_LIMIT_READ_COUNT_DIVERGED"
RISK_LIMIT_ROW_DUPLICATE_RACE: Final = "RISK_LIMIT_ROW_DUPLICATE_RACE"
RISK_LIMIT_CONSTRAINT_VIOLATION: Final = "RISK_LIMIT_CONSTRAINT_VIOLATION"
RISK_LIMIT_CONSTRAINT_UNRECOGNIZED: Final = "RISK_LIMIT_CONSTRAINT_UNRECOGNIZED"
RISK_LIMIT_WRITE_FAILED: Final = "RISK_LIMIT_WRITE_FAILED"
RISK_LIMIT_READ_FAILED: Final = "RISK_LIMIT_READ_FAILED"
#: Собственное слово отчёта: вердикт или причина вне закрытого перечня — дефект сборки
#: отчёта носителем, а не отказ базы и не дефект ряда (слова базы в отчёте не работают).
RISK_LIMIT_REPORT_VERDICT_UNKNOWN: Final = "RISK_LIMIT_REPORT_VERDICT_UNKNOWN"
RISK_LIMIT_REPORT_CAUSE_UNKNOWN: Final = "RISK_LIMIT_REPORT_CAUSE_UNKNOWN"


#: Отказов этого носителя ровно два рода (`ADR-100`/`ADR-101`): дефект ряда или дефект
#: обращения. Третьего способа сказать «это не тот случай» нет.
class RiskLimitStoreError(Exception):
    """Общий предок отказов носителя рядов разрешений."""


class RiskLimitDataError(RiskLimitStoreError):
    """Дефект данных: ряд не проходит слой, охрану базы или сверку счётцев."""


class RiskLimitSetupError(RiskLimitStoreError):
    """Ошибочное обращение к носителю: пустая пачка, пустая тройка, чужой уровень."""


#: Слова, которыми носитель **переиспользует** слой: повтор тройки и обе половины коридора
#: называются теми же именами, что названы `ADR-101`, — второго детектора нет.
RISK_LIMIT_LAYER_REFUSALS: Final[tuple[str, ...]] = (
    RISK_ROW_LIMIT_DUPLICATE,
    LIMIT_ROW_OUT_OF_RANGE,
    LIMIT_ROW_ABOVE_CEILING,
    RISK_ROW_EVENT_SCOPE_UNKNOWN,
)

#: Закрытый перечень собственных слов отказа записи (без перечисленных выше слов слоя).
RISK_LIMIT_WRITE_REFUSALS: Final[tuple[str, ...]] = (
    RISK_LIMIT_BATCH_EMPTY,
    RISK_LIMIT_TRIPLE_BLANK,
    RISK_LIMIT_ROW_MISSING_ACTOR,
    RISK_LIMIT_ROW_MISSING_MOMENT,
    RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL,
    RISK_LIMIT_TRIPLE_VANISHED,
    RISK_LIMIT_BODY_DIVERGED,
    RISK_LIMIT_WRITE_COUNT_DIVERGED,
    RISK_LIMIT_ROW_DUPLICATE_RACE,
    RISK_LIMIT_CONSTRAINT_VIOLATION,
    RISK_LIMIT_CONSTRAINT_UNRECOGNIZED,
    RISK_LIMIT_WRITE_FAILED,
    RISK_LIMIT_READ_FAILED,
    RISK_LIMIT_READ_COUNT_DIVERGED,
    RISK_LIMIT_REPORT_VERDICT_UNKNOWN,
    RISK_LIMIT_REPORT_CAUSE_UNKNOWN,
)

#: Все слова отказа носителя: свои плюс переиспользованные слоем. Состав перечней сверяет
#: контракт, пересечение запрещено (находка `ADR-098` п. 15: подмена не должна прятаться
#: за чужим словом).
RISK_LIMIT_REFUSALS: Final[tuple[str, ...]] = RISK_LIMIT_WRITE_REFUSALS + RISK_LIMIT_LAYER_REFUSALS

# --- исходы операций ---------------------------------------------------------------------------

RISK_LIMIT_ROW_INSERTED: Final = "RISK_LIMIT_ROW_INSERTED"
RISK_LIMIT_ROW_REPLACED: Final = "RISK_LIMIT_ROW_REPLACED"
RISK_LIMIT_ROW_KEPT_EQUAL: Final = "RISK_LIMIT_ROW_KEPT_EQUAL"
RISK_LIMIT_ROW_REMOVED: Final = "RISK_LIMIT_ROW_REMOVED"
RISK_LIMIT_ROW_ABSENT: Final = "RISK_LIMIT_ROW_ABSENT"

RISK_LIMIT_WRITE_VERDICTS: Final[tuple[str, ...]] = (
    RISK_LIMIT_ROW_INSERTED,
    RISK_LIMIT_ROW_REPLACED,
    RISK_LIMIT_ROW_KEPT_EQUAL,
)
RISK_LIMIT_DELETE_VERDICTS: Final[tuple[str, ...]] = (
    RISK_LIMIT_ROW_REMOVED,
    RISK_LIMIT_ROW_ABSENT,
)

#: Какая причина законна у какого вердикта (приём `ADR-099` п. 5): пара «вердикт одной
#: операции + причина другой» красна, а не печатается.
RISK_LIMIT_INSERTED_CAUSE: Final = "RISK_LIMIT_ROW_NEW_TRIPLE"
RISK_LIMIT_REPLACED_CAUSE: Final = "RISK_LIMIT_ROW_BODY_CHANGED"
RISK_LIMIT_KEPT_CAUSE: Final = "RISK_LIMIT_ROW_BODY_IDENTICAL"
RISK_LIMIT_REMOVED_CAUSE: Final = "RISK_LIMIT_ROW_DELETION_ONE_ROW"
RISK_LIMIT_ABSENT_CAUSE: Final = "RISK_LIMIT_ROW_DELETION_NO_ROWS"

RISK_LIMIT_VERDICT_CAUSES: Final[dict[str, tuple[str, ...]]] = {
    RISK_LIMIT_ROW_INSERTED: (RISK_LIMIT_INSERTED_CAUSE,),
    RISK_LIMIT_ROW_REPLACED: (RISK_LIMIT_REPLACED_CAUSE,),
    RISK_LIMIT_ROW_KEPT_EQUAL: (RISK_LIMIT_KEPT_CAUSE,),
    RISK_LIMIT_ROW_REMOVED: (RISK_LIMIT_REMOVED_CAUSE,),
    RISK_LIMIT_ROW_ABSENT: (RISK_LIMIT_ABSENT_CAUSE,),
}


# --- разбор отказа базы -------------------------------------------------------------------------


def _db_error_words(error: DBAPIError) -> tuple[str, str, str]:
    """`(слово, имя_охраны, текст)` из отказа базы; третьего способа ответить нет."""
    sqlstate = str(getattr(error.orig, "sqlstate", "") or "")
    diag = getattr(error.orig, "diag", None)
    constraint = str(getattr(diag, "constraint_name", "") or "")
    message = str(getattr(diag, "message_default", "") or getattr(error.orig, "args", ""))
    if constraint in RISK_LIMIT_GUARD_NAMES and sqlstate in CONSTRAINT_SQLSTATES:
        if constraint == RISK_LIMIT_UNIQUE_KEY_NAME:
            # гонка двух писателей одной тройки: наш предпроверочный счёт прошёл, а база
            # не пустила — это отдельное слово, а не «охрана сработала»
            return RISK_LIMIT_ROW_DUPLICATE_RACE, constraint, message.strip()
        return RISK_LIMIT_CONSTRAINT_VIOLATION, constraint, message.strip()
    if sqlstate in CONSTRAINT_SQLSTATES:
        return (
            RISK_LIMIT_CONSTRAINT_UNRECOGNIZED,
            constraint or "без имени",
            f"код {sqlstate}: {message.strip()}",
        )
    return (
        RISK_LIMIT_WRITE_FAILED,
        constraint or "без имени",
        f"код {sqlstate or 'неизвестен'}: {message.strip()}",
    )


# --- предпроверки ряда --------------------------------------------------------------------------


def _require_triple(scope: object, ref_id: object, key: object) -> tuple[str, str | None, str]:
    """Тройка обязана быть названа: пустая строка уровня — отказ, а не условие «ничего»."""
    if not isinstance(scope, str) or scope not in LIMIT_SCOPES:
        raise RiskLimitSetupError(
            f"{RISK_ROW_EVENT_SCOPE_UNKNOWN}: {scope!r} (уровень вне `LIMIT_SCOPES` §4.8)"
        )
    if not isinstance(key, str) or not key.strip():
        raise RiskLimitSetupError(f"{RISK_LIMIT_TRIPLE_BLANK}: пустой ключ ряда")
    if ref_id is not None and (not isinstance(ref_id, str) or not ref_id.strip()):
        raise RiskLimitSetupError(f"{RISK_LIMIT_TRIPLE_BLANK}: пустая строка ref_id (нужен None)")
    if scope != "global" and ref_id is None:
        raise RiskLimitSetupError(
            f"{RISK_LIMIT_TRIPLE_BLANK}: уровень {scope} обязан назвать ref_id (§4.8)"
        )
    if scope == "global" and ref_id is not None:
        raise RiskLimitDataError(
            f"{RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL}: global не называет ref_id (§4.8 — "
            "охрана ck_risk_limits_ref_id_pairing держит то же)"
        )
    return scope, ref_id, key.strip()


def _row_guard_problems(row: LimitRow) -> list[str]:
    """Свои предпроверки ряда до `resolve_limits`: автор, момент, pairing."""
    problems: list[str] = []
    if row.updated_by is None or not str(row.updated_by).strip():
        problems.append(
            f"{RISK_LIMIT_ROW_MISSING_ACTOR}: ряд {row.key} без автора (§6.5 — у разрешения "
            "обязан быть тот, кто его снял)"
        )
    if row.updated_at is None:
        problems.append(
            f"{RISK_LIMIT_ROW_MISSING_MOMENT}: ряд {row.key} без момента решения гейта "
            "(серверный `now()` не измеряет свежесть разрешения)"
        )
    if row.scope == "global" and row.ref_id is not None:
        problems.append(
            f"{RISK_LIMIT_REF_ID_FORBIDDEN_ON_GLOBAL}: ряд {row.key} — global с ref_id "
            f"(охрана {RISK_LIMIT_PAIRING_CHECK_NAME} держит то же)"
        )
    return problems


def _require_rows_acceptable(rows: Sequence[LimitRow]) -> None:
    """Пачка обязана пройти слой целиком или не пройти вовсе: частичной записи нет."""
    if not rows:
        raise RiskLimitSetupError(f"{RISK_LIMIT_BATCH_EMPTY}: пустая пачка рядов разрешения")
    problems: list[str] = []
    for row in rows:
        problems.extend(_row_guard_problems(row))
    resolved = resolve_limits(tuple(rows))
    delivered = {item.key for item in rows}
    for note in resolved.notes:
        # `RISK_LIMIT_ROW_VALUE_UNDECLARED` про ключ, которого в пачке нет, — не дефект
        # доставки: пачка не обязана быть полным набором разрешений решения (полный набор
        # читается с базы целиком в `read_effective_limits`). Отказ за чужой отсутствующий
        # ключ превратил бы частичную доставку в невозможную.
        if note.key in delivered:
            problems.append(f"{note.verdict}: {note.key} — {note.detail}")
    if problems:
        raise RiskLimitDataError("; ".join(problems))


# --- тексты операторов: оффлайн и исполнитель видят одно и то же --------------------------------


def build_upsert_statement(row: LimitRow) -> Insert:
    """Оператор идемпотентной доставки ряда: `ON CONFLICT (scope, ref_id, key) DO UPDATE SET`.

    Текст собирает этот единственный оператор — контракт сверяет его целиком, включая
    перечень колонок `SET` и запрет `DO NOTHING` (повтор доставки обязан обновить тело,
    иначе «сняли разрешение» осело бы в строке раньше, чем дошла очередь записи).
    """
    values = {
        "scope": row.scope,
        "ref_id": row.ref_id,
        "key": row.key,
        "value": row.value,
        "unit": row.unit,
        "min_ok": row.min_ok,
        "max_ok": row.max_ok,
        "updated_by": row.updated_by,
        "updated_at": row.updated_at,
    }
    set_columns = {column: values[column] for column in RISK_LIMIT_BODY_COLUMNS}
    return (
        pg_insert(RiskLimitRecord)
        .values(**values)
        .on_conflict_do_update(
            index_elements=list(RISK_LIMIT_KEY_COLUMNS),
            set_=set_columns,
        )
    )


# --- отчёты --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RiskLimitWriteReport:
    """Исход доставки одного ряда: вердикт, причина, три счёта."""

    verdict: str
    cause: str
    scope: str
    ref_id: str | None
    key: str
    rowcount: int
    pre_existing: bool
    body_equal: bool

    def __post_init__(self) -> None:
        if self.verdict not in RISK_LIMIT_WRITE_VERDICTS:
            raise RiskLimitDataError(
                f"{RISK_LIMIT_REPORT_VERDICT_UNKNOWN}: вердикт {self.verdict} вне "
                f"{RISK_LIMIT_WRITE_VERDICTS}"
            )
        allowed = RISK_LIMIT_VERDICT_CAUSES[self.verdict]
        if self.cause not in allowed:
            raise RiskLimitDataError(
                f"{RISK_LIMIT_REPORT_CAUSE_UNKNOWN}: причина {self.cause} у вердикта "
                f"{self.verdict} (законны только {allowed})"
            )


@dataclass(frozen=True, slots=True)
class RiskLimitDeleteReport:
    """Исход снятия ряда: вердикт, причина и счётчик удалённых строк."""

    verdict: str
    cause: str
    scope: str
    ref_id: str | None
    key: str
    rowcount: int

    def __post_init__(self) -> None:
        if self.verdict not in RISK_LIMIT_DELETE_VERDICTS:
            raise RiskLimitDataError(
                f"{RISK_LIMIT_REPORT_VERDICT_UNKNOWN}: вердикт {self.verdict} вне "
                f"{RISK_LIMIT_DELETE_VERDICTS}"
            )
        allowed = RISK_LIMIT_VERDICT_CAUSES[self.verdict]
        if self.cause not in allowed:
            raise RiskLimitDataError(
                f"{RISK_LIMIT_REPORT_CAUSE_UNKNOWN}: причина {self.cause} у вердикта "
                f"{self.verdict} (законны только {allowed})"
            )


@dataclass(frozen=True, slots=True)
class RiskLimitReadReport:
    """Чтение разрешений: два независимых счёта строк и результат слоя."""

    effective: EffectiveLimits  # собирать значениям ему — второго разрешения значений нет
    row_count: int
    total_count: int


# --- носитель ------------------------------------------------------------------------------------


def _triple_conditions(scope: str, ref_id: str | None, key: str) -> tuple[Any, ...]:
    """Предикат тройки — **одна** точка на три оператора и на чтение (`ADR-099` п. 6).

    Два предикта разошлись бы молча: конфликт разрешался бы по одному ключу, а правился ряд
    по другому, и «снятие ряда по той же тройке» стало бы другим запросом.
    """
    return (
        RiskLimitRecord.scope == scope,
        RiskLimitRecord.ref_id == ref_id,
        RiskLimitRecord.key == key,
    )


def _select_triple(scope: str, ref_id: str | None, key: str) -> Select[tuple[RiskLimitRecord]]:
    return select(RiskLimitRecord).where(*_triple_conditions(scope, ref_id, key))


def _body_tuple(record: RiskLimitRecord) -> tuple[Any, ...]:
    return tuple(getattr(record, column) for column in RISK_LIMIT_BODY_COLUMNS)


def _expected_body(row: LimitRow) -> tuple[Any, ...]:
    return tuple(getattr(row, column) for column in RISK_LIMIT_BODY_COLUMNS)


def _read_triple(
    session: Session, scope: str, ref_id: str | None, key: str
) -> RiskLimitRecord | None:
    try:
        return (
            session.execute(
                _select_triple(scope, ref_id, key).execution_options(populate_existing=True)
            )
            .unique()
            .scalar_one_or_none()
        )
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error)
        raise RiskLimitDataError(
            f"{word}: чтение ряда {key} до/после записи не удалось ({constraint}): {message}"
        ) from error


def write_limit_rows(
    session: Session, rows: Sequence[LimitRow]
) -> tuple[RiskLimitWriteReport, ...]:
    """Доставить пачку рядов разрешения: либо приняты все, либо не принято ничего.

    Порядок: предпроверка рядом и пачкой целиком (слой + свои охраны) → на каждый ряд
    (счёт до: существование тройки и тело — **значениями**, а не объектом записи, `ADR-105`
    п. 5.1) → один оператор `upsert` → счётчик строк → (счёт после: перечитывание тройки с
    `populate_existing` и сверка семи колонок тела). Транзакцию держит вызывающий слой:
    носитель не выполняет `commit`.
    """
    _require_rows_acceptable(rows)
    reports: list[RiskLimitWriteReport] = []
    for row in rows:
        scope, ref_id, key = _require_triple(row.scope, row.ref_id, row.key)
        before = _read_triple(session, scope, ref_id, key)
        # «Счёт до» обязан быть снят **значениями** до оператора: `populate_existing` при
        # перечитке после `upsert` обновляет тот же объект записи из identity map
        # (`ADR-105` п. 5.1, находка живого прогона `T-303` `R4`), поэтому сохранённая сюда
        # запись после оператора — это уже счёт после, и замена выглядела бы «тело совпало».
        pre_existing = before is not None
        before_body = _body_tuple(before) if before is not None else None
        statement = build_upsert_statement(row).returning(RiskLimitRecord.id)
        try:
            result = session.execute(statement)
        except DBAPIError as error:
            word, constraint, message = _db_error_words(error)
            raise RiskLimitDataError(
                f"{word}: запись ряда {scope}/{ref_id}/{key} не удалась ({constraint}): {message}"
            ) from error
        delivered_ids = list(result.scalars().all())
        rowcount = len(delivered_ids)
        if rowcount != 1:
            raise RiskLimitDataError(
                f"{RISK_LIMIT_WRITE_COUNT_DIVERGED}: оператор upsert вернул {rowcount} "
                f"(ожидалась одна строка) для {scope}/{ref_id}/{key}"
            )
        after = _read_triple(session, scope, ref_id, key)
        if after is None:
            raise RiskLimitDataError(
                f"{RISK_LIMIT_TRIPLE_VANISHED}: ряд {scope}/{ref_id}/{key} не найден после записи"
            )
        expected = _expected_body(row)
        observed = _body_tuple(after)
        if observed != expected:
            raise RiskLimitDataError(
                f"{RISK_LIMIT_BODY_DIVERGED}: тело ряда {scope}/{ref_id}/{key} разошлось "
                f"с доставленным (ожидалось {expected}, получено {observed}) — оба счёта: "
                "доставленный ряд и перечитка с populate_existing"
            )
        if not pre_existing:
            verdict, cause = RISK_LIMIT_ROW_INSERTED, RISK_LIMIT_INSERTED_CAUSE
        elif before_body == expected:
            verdict, cause = RISK_LIMIT_ROW_KEPT_EQUAL, RISK_LIMIT_KEPT_CAUSE
        else:
            verdict, cause = RISK_LIMIT_ROW_REPLACED, RISK_LIMIT_REPLACED_CAUSE
        reports.append(
            RiskLimitWriteReport(
                verdict=verdict,
                cause=cause,
                scope=scope,
                ref_id=ref_id,
                key=key,
                rowcount=rowcount,
                pre_existing=pre_existing,
                body_equal=before_body is not None and before_body == expected,
            )
        )
    return tuple(reports)


def write_limit_row(session: Session, row: LimitRow) -> RiskLimitWriteReport:
    """Доставить один ряд разрешения: точечная надстройка над пачкой из одного ряда."""
    return write_limit_rows(session, (row,))[0]


def delete_limit_row(
    session: Session, *, scope: str, ref_id: str | None, key: str
) -> RiskLimitDeleteReport:
    """Снять ряд по тройке. Исход различим: строка снята — её не было.

    Вторым счётом служит перечитывание тройки после `DELETE`: `rowcount` без перечитки
    неотличим от «строку удалил сосед», и отчёт обязан отвечать на текущее состояние базы.
    """
    checked_scope, checked_ref, checked_key = _require_triple(scope, ref_id, key)
    try:
        result = session.execute(
            delete(RiskLimitRecord)
            .where(*_triple_conditions(checked_scope, checked_ref, checked_key))
            .returning(RiskLimitRecord.id)
        )
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error)
        raise RiskLimitDataError(
            f"{word}: снятие ряда {checked_scope}/{checked_ref}/{checked_key} не удалось "
            f"({constraint}): {message}"
        ) from error
    removed_ids = list(result.scalars().all())
    rowcount = len(removed_ids)
    after = _read_triple(session, checked_scope, checked_ref, checked_key)
    # инвариант после `DELETE` по предикату тройки: строки больше нет, а оператор снял не
    # больше одной. «ряд вернулся» (после `DELETE` тот же предикат находит строку) и
    # «снят не один ряд» — расхождение счётцев, а не вердикт «снято»/«не было»: тот же
    # предикат, что в `_select_triple`, обязан находить ровно то, что снял оператор.
    if after is not None or rowcount > 1:
        raise RiskLimitDataError(
            f"{RISK_LIMIT_WRITE_COUNT_DIVERGED}: счётчик удаления ({rowcount}) и перечитка "
            f"тройки {checked_scope}/{checked_ref}/{checked_key} разошлись"
        )
    if rowcount == 1:
        return RiskLimitDeleteReport(
            verdict=RISK_LIMIT_ROW_REMOVED,
            cause=RISK_LIMIT_REMOVED_CAUSE,
            scope=checked_scope,
            ref_id=checked_ref,
            key=checked_key,
            rowcount=rowcount,
        )
    return RiskLimitDeleteReport(
        verdict=RISK_LIMIT_ROW_ABSENT,
        cause=RISK_LIMIT_ABSENT_CAUSE,
        scope=checked_scope,
        ref_id=checked_ref,
        key=checked_key,
        rowcount=0,
    )


def read_limit_rows(session: Session) -> tuple[LimitRow, ...]:
    """Прочитать все строки разрешений **рядами слоя**: кривой ряд в вывод не едет.

    Каждый ряд собирается конструктором `LimitRow` — единственной точкой валидности
    (домен уровня, пара «ключ ↔ единица», `Decimal` в `value`), поэтому испорченная или
    чужая строка называется словом слоя, а не уезжает в решение гейта (`ADR-105` п. 4).
    """
    try:
        records = (
            session.execute(select(RiskLimitRecord).execution_options(populate_existing=True))
            .unique()
            .scalars()
            .all()
        )
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error)
        raise RiskLimitDataError(
            f"{RISK_LIMIT_READ_FAILED}: чтение строк разрешений не удалось ({constraint}): "
            f"{message}"
        ) from error
    return tuple(
        LimitRow(
            key=record.key,
            value=record.value,
            scope=record.scope,
            ref_id=record.ref_id,
            unit=record.unit,
            min_ok=record.min_ok,
            max_ok=record.max_ok,
            updated_by=record.updated_by,
            updated_at=record.updated_at,
        )
        for record in records
    )


def read_effective_limits(session: Session) -> RiskLimitReadReport:
    """Разрешённые значения гейта: строки считаются **двумя** независимыми счётами.

    Список и `count(*)` обязаны сойтись: усечённый перечень выглядел бы как «разрешений
    меньше», и решение гейта принялось бы по неполному набору (`ADR-105` п. 4). Значения
    собирает `resolve_limits` слоя — второй грамматики приоритета и коридоров нет.
    """
    rows = read_limit_rows(session)
    try:
        total = int(session.execute(select(func.count()).select_from(RiskLimitRecord)).scalar_one())
    except DBAPIError as error:
        word, constraint, message = _db_error_words(error)
        raise RiskLimitDataError(
            f"{RISK_LIMIT_READ_FAILED}: счётчик строк разрешений не удалось ({constraint}): "
            f"{message}"
        ) from error
    if total != len(rows):
        raise RiskLimitDataError(
            f"{RISK_LIMIT_READ_COUNT_DIVERGED}: список даёт {len(rows)} строк, счётчик — "
            f"{total}: разрешение прочитано неполностью"
        )
    return RiskLimitReadReport(
        effective=resolve_limits(rows), row_count=len(rows), total_count=total
    )
