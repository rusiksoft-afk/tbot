"""Носитель строк истории карточки: строка снимка — доказательство, и правке она не поддаётся.

Задача `T-203`, срез `R2`. Основание —
`docs/adr/ADR-107-instrument-catalog-row-carrier-and-append-only-card-history-gate.md`:
`TZ` §4.3 (отношение `instrument_snapshots`), `REQ-instrument-catalog-03` («история изменений
карточки… чтобы расчёты бэктеста и разбора прошлых сделок были воспроизводимы (сплиты,
изменение лотности)»), `REQ-storage-02` (денежные значения — не вещественный тип).

Отношение (`packages/storage/models.py`, ревизия `0015`) держит `id` первичным ключом, охрану
непустого `uid` и индекс `(uid, captured_at)`. Правку строки запрещает не слой, а **база**:
отношение — пятое имя в `packages/storage/base.py:APPEND_ONLY_TABLES`, а
`deploy/postgres/roles.sql` п. 4.4 выдаёт приложению `SELECT` и `INSERT` и явно отзывает
`UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER` (приём `ADR-025` п. 6, `ADR-095` п. 6,
`ADR-105` п. 8). Здесь живут правила, которых в схеме быть не может:

1. **Форма содержимого — закрытый конверт, а не «любой JSON».** `jsonb` принимает любой JSON,
   поэтому форма замкнута носителем: ровно два ключа верхнего уровня (`kind` и `card`),
   значение `kind` — `instrument-snapshot/1`, ключи `card` — ровно поля
   `packages.instrument_catalog.card.CARD_FIELDS`. Моменты пишутся ISO-текстом со знающим
   поясом, денежные значения — строкой `Decimal`, целые — целым.
2. **Политика значений — общая, не своя.** Документ проверяется
   `packages.identity.audit.validate_details` (тот же предикат, что у `audit_log` и
   `web_audit_outbox`, `ADR-028` п. 2): нецелые числа отклоняются, ключи, похожие на секрет,
   отклоняются. Второго перечня запрещённых ключей в этом носителе нет намеренно — копия
   неизбежно разошлась бы с первой (`ADR-048` п. 4, где дыру нашла оффлайновая проба).
3. **Дублей нет не потому, что их запретили.** У `(uid, captured_at)` нет ограничения
   уникальности, и повторный снимок того же часа — законная строка: история отвечает на вопрос
   «что источник приносил в этот час», а не «сколько часов у инструмента было». Слой не
   вставляет «аккуратно» и не заменяет прежний снимок: он дописывает. Число снимков этого часа
   называется отдельным обращением (`count_instrument_snapshots_at`), чтобы живая проба могла
   показать: второй снимок — вторая строка, а не отказ и не замена.
4. **Половина чтения обязана называть слова отказа.** Строку могла вставить роль-владелец
   схемы в обход приложения («база приняла» неотлично от «строка применима»), поэтому разбор
   документа проходит тот же закрытый путь и отказывает теми же словами (прецедент `ADR-105`
   п. 10, `ADR-099` п. 4).

Чего этот срез **не** делает:

- **не поднимает и не хранит цепочку хэшей**: у истории нет `hash`/`hash_prev` — `§4.3` их не
  объявляет, а защита от правки держится правами базы, а не самовычислением (приём `ADR-095`
  п. 6: для ленты `strategy_events` разбор — отдельный срез, и здесь тот же отказ);
- **не удаляет и не архивирует строки**: планировщика ретенции в проекте нет (`ADR-003`),
  и носитель не имеет права стирать доказательство, по которому сверяют бэктест;
- **не поднимает снимок сам**: писатель — загрузчик каталога (`R3` этой же задачи), клиента
  брокера нет (`ADR-054`);
- **не заводит имени события `§8.7`**: писателей снимков в контуре нет, а реестр `ADR-039`
  требует названный источник (прецедент `ADR-098`, `ADR-099` — имени не заводилось);
- **не строит страницу раздела `§9.3`**: история карточки как страница — отдельная задача
  (`ADR-107` п. 11).

Дисциплина счёта: один снимок — один `INSERT … RETURNING` плюс перечитка по `id`. «Строки нет
после записи», «оператор тронул не одну строку» и «перечитанный ряд отличается от
записанного» — три разных отказа, и все три называются словами.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Final, cast
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from packages.identity.audit import AuditRecordError, validate_details
from packages.instrument_catalog.card import CARD_FIELDS as CARD_FIELDS
from packages.instrument_catalog.card import InstrumentCard
from packages.instrument_catalog.guards import CatalogDataError, CatalogSetupError
from packages.storage.models import (
    INSTRUMENT_SNAPSHOTS_RELATION_NAME,
    InstrumentSnapshotRecord,
)

#: Код PostgreSQL «нарушение ограничения проверки» — им отвечает
#: `ck_instrument_snapshots_uid_not_blank`.
SQLSTATE_CHECK_VIOLATION: Final = "23514"

#: Код PostgreSQL «нарушение ограничения уникальности» — им отвечает `pk_instrument_snapshots`
#: (повтор того же `id`, что означает испорченный генератор значений).
SQLSTATE_UNIQUE_VIOLATION: Final = "23505"

#: Имя закрытого конверта содержимого. Третьего написания носитель не принимает и не выдаёт;
#: прежняя форма не «допускается молча» — прецедент `ADR-092` (`run-record/1`).
SNAPSHOT_ENVELOPE_NAME: Final = "instrument-snapshot/1"
SNAPSHOT_ENVELOPE_KIND_KEY: Final = "kind"
SNAPSHOT_ENVELOPE_CARD_KEY: Final = "card"
SNAPSHOT_ENVELOPE_KEYS: Final[tuple[str, ...]] = (
    SNAPSHOT_ENVELOPE_KIND_KEY,
    SNAPSHOT_ENVELOPE_CARD_KEY,
)

#: Поля карточки, которым нужен знающий пояс, и поля с денежной и целочисленной формой.
#: Закрытые перечни: контракт сверяет их состав с `CARD_FIELDS`, иначе новое поле слоя
#: осталось бы без правила кодирования и читалось бы «как получится».
SNAPSHOT_MOMENT_FIELDS: Final[tuple[str, ...]] = (
    "first_one_min_trading",
    "deleted_at",
    "confirmed_at",
)
SNAPSHOT_DECIMAL_FIELDS: Final[tuple[str, ...]] = ("min_price_increment", "price")
SNAPSHOT_INTEGER_FIELDS: Final[tuple[str, ...]] = ("lot",)
SNAPSHOT_FLAG_FIELDS: Final[tuple[str, ...]] = (
    "tradable",
    "is_in_default_portfolio",
)
SNAPSHOT_TEXT_FIELDS: Final[tuple[str, ...]] = tuple(
    field
    for field in CARD_FIELDS
    if field
    not in (
        SNAPSHOT_MOMENT_FIELDS
        + SNAPSHOT_DECIMAL_FIELDS
        + SNAPSHOT_INTEGER_FIELDS
        + SNAPSHOT_FLAG_FIELDS
    )
)

#: Потолок снимков окна. Число — границы окна чтения, а не ретенции: ретенции у отношения нет
#: (планировщика нет, `ADR-003`), и removal-политики носитель не имеет.
SNAPSHOT_WINDOW_ROWS_MAX: Final = 500

#: Потолок длины `uid`: та же граница, что у носителя карточки, — второй смысл, а не второе
#: число: `uid` обязан помещаться в ряд `instruments` (`ADR-107` п. 5).
NAME_MAX_CHARS: Final = 200

# --- слова отказа ---------------------------------------------------------------------------

SNAPSHOT_UID_BLANK: Final = "SNAPSHOT_UID_BLANK"
SNAPSHOT_UID_TOO_LONG: Final = "SNAPSHOT_UID_TOO_LONG"
SNAPSHOT_CAPTURED_AT_MISSING: Final = "SNAPSHOT_CAPTURED_AT_MISSING"
SNAPSHOT_MOMENT_NOT_AWARE: Final = "SNAPSHOT_MOMENT_NOT_AWARE"
SNAPSHOT_MOMENT_FORM: Final = "SNAPSHOT_MOMENT_FORM"
SNAPSHOT_VALUE_TYPE_UNKNOWN: Final = "SNAPSHOT_VALUE_TYPE_UNKNOWN"
SNAPSHOT_VALUE_NOT_DECIMAL: Final = "SNAPSHOT_VALUE_NOT_DECIMAL"
SNAPSHOT_FLAG_EXPECTED: Final = "SNAPSHOT_FLAG_EXPECTED"
SNAPSHOT_CARD_KEYS_DIVERGED: Final = "SNAPSHOT_CARD_KEYS_DIVERGED"
SNAPSHOT_ENVELOPE_SHAPE: Final = "SNAPSHOT_ENVELOPE_SHAPE"
SNAPSHOT_ENVELOPE_KIND_UNKNOWN: Final = "SNAPSHOT_ENVELOPE_KIND_UNKNOWN"
SNAPSHOT_DOCUMENT_POLICY: Final = "SNAPSHOT_DOCUMENT_POLICY"
SNAPSHOT_CARD_REFUSAL: Final = "SNAPSHOT_CARD_REFUSAL"
SNAPSHOT_ID_EXPECTED: Final = "SNAPSHOT_ID_EXPECTED"
SNAPSHOT_ROW_VANISHED: Final = "SNAPSHOT_ROW_VANISHED"
SNAPSHOT_ROW_DIVERGED: Final = "SNAPSHOT_ROW_DIVERGED"
SNAPSHOT_WRITE_COUNT_DIVERGED: Final = "SNAPSHOT_WRITE_COUNT_DIVERGED"
SNAPSHOT_READ_COUNT_DIVERGED: Final = "SNAPSHOT_READ_COUNT_DIVERGED"
SNAPSHOT_CONSTRAINT_UNRECOGNIZED: Final = "SNAPSHOT_CONSTRAINT_UNRECOGNIZED"
SNAPSHOT_WRITE_FAILED: Final = "SNAPSHOT_WRITE_FAILED"

SNAPSHOT_WRITE_REFUSALS: Final[tuple[str, ...]] = (
    SNAPSHOT_UID_BLANK,
    SNAPSHOT_UID_TOO_LONG,
    SNAPSHOT_CAPTURED_AT_MISSING,
    SNAPSHOT_MOMENT_NOT_AWARE,
    SNAPSHOT_MOMENT_FORM,
    SNAPSHOT_VALUE_TYPE_UNKNOWN,
    SNAPSHOT_VALUE_NOT_DECIMAL,
    SNAPSHOT_FLAG_EXPECTED,
    SNAPSHOT_CARD_KEYS_DIVERGED,
    SNAPSHOT_ENVELOPE_SHAPE,
    SNAPSHOT_ENVELOPE_KIND_UNKNOWN,
    SNAPSHOT_DOCUMENT_POLICY,
    SNAPSHOT_ID_EXPECTED,
    SNAPSHOT_ROW_VANISHED,
    SNAPSHOT_ROW_DIVERGED,
    SNAPSHOT_WRITE_COUNT_DIVERGED,
    SNAPSHOT_CONSTRAINT_UNRECOGNIZED,
    SNAPSHOT_WRITE_FAILED,
)

SNAPSHOT_ARG_UID_BLANK: Final = "SNAPSHOT_ARG_UID_BLANK"
SNAPSHOT_WINDOW_REVERSED: Final = "SNAPSHOT_WINDOW_REVERSED"
SNAPSHOT_LIMIT_OUT_OF_RANGE: Final = "SNAPSHOT_LIMIT_OUT_OF_RANGE"
SNAPSHOT_ROW_UNREADABLE: Final = "SNAPSHOT_ROW_UNREADABLE"

SNAPSHOT_READ_REFUSALS: Final[tuple[str, ...]] = (
    SNAPSHOT_ARG_UID_BLANK,
    SNAPSHOT_WINDOW_REVERSED,
    SNAPSHOT_LIMIT_OUT_OF_RANGE,
    SNAPSHOT_MOMENT_NOT_AWARE,
    SNAPSHOT_MOMENT_FORM,
    SNAPSHOT_VALUE_TYPE_UNKNOWN,
    SNAPSHOT_VALUE_NOT_DECIMAL,
    SNAPSHOT_FLAG_EXPECTED,
    SNAPSHOT_CARD_KEYS_DIVERGED,
    SNAPSHOT_ENVELOPE_SHAPE,
    SNAPSHOT_ENVELOPE_KIND_UNKNOWN,
    SNAPSHOT_DOCUMENT_POLICY,
    SNAPSHOT_CARD_REFUSAL,
    SNAPSHOT_ROW_UNREADABLE,
    SNAPSHOT_READ_COUNT_DIVERGED,
)

#: Все слова носителя — объединение без дублей: половина чтения называет ту же природу, что и
#: половина записи, и второго словаря о том же свойстве слой не заводит (`ADR-071` п. 4).
SNAPSHOT_ALL_REFUSALS: Final[tuple[str, ...]] = tuple(
    dict.fromkeys(SNAPSHOT_WRITE_REFUSALS + SNAPSHOT_READ_REFUSALS)
)

#: Охраны отношения, различаемые словами отказа. Имя из ревизии `0015` → слово.
SNAPSHOT_CONSTRAINT_WORDS: Final[dict[str, str]] = {
    "pk_instrument_snapshots": SNAPSHOT_ID_EXPECTED,
    "ck_instrument_snapshots_uid_not_blank": SNAPSHOT_UID_BLANK,
}

# --- вердикт и отчёт ------------------------------------------------------------------------

SNAPSHOT_APPENDED: Final = "SNAPSHOT_APPENDED"
SNAPSHOT_WRITE_VERDICTS: Final[tuple[str, ...]] = (SNAPSHOT_APPENDED,)


class InstrumentSnapshotCarrierError(Exception):
    """Общий предок отказа носителя строк истории карточки."""


class InstrumentSnapshotDataError(InstrumentSnapshotCarrierError):
    """Отказ строки: документ или ряд неприменим, либо база не пустила."""


class InstrumentSnapshotSetupError(InstrumentSnapshotCarrierError):
    """Ошибочное обращение к носителю: вызов или окно собраны неверно."""


# --- разбор отказа базы ----------------------------------------------------------------------


def _db_error_words(error: DBAPIError) -> tuple[str, str, str]:
    orig = getattr(error, "orig", None)
    diag = getattr(orig, "diag", None)
    sqlstate = str(getattr(orig, "sqlstate", "") or getattr(diag, "sqlstate", "") or "")
    constraint = str(getattr(diag, "constraint_name", "") or "")
    text = str(orig) if orig is not None else str(error)
    if not constraint:
        for token in SNAPSHOT_CONSTRAINT_WORDS:
            if token in text:
                constraint = token
                break
    return sqlstate, constraint, text


def _write_refusal(error: DBAPIError) -> InstrumentSnapshotDataError:
    """Отказ базы называется словами: знакомая охрана — своим словом из отображения,
    незнакомая охрана и прочий отказ — двумя другими.

    Общего слова «нарушение охраны» здесь нет намеренно: у каждого знакомого ограничения
    (`pk_instrument_snapshots`, `ck_instrument_snapshots_uid_not_blank`) есть своё слово, а
    общее стёрло бы различие между «пустой `uid`» и «дубликат идентификатора» (приём
    `ADR-107` п. 6 — тот же, что у носителя ряда каталога).
    """
    sqlstate, constraint, text = _db_error_words(error)
    if constraint in SNAPSHOT_CONSTRAINT_WORDS:
        return InstrumentSnapshotDataError(
            f"{SNAPSHOT_CONSTRAINT_WORDS[constraint]}: нарушение охраны {constraint} "
            f"(sqlstate {sqlstate}): {text}"
        )
    if sqlstate in (SQLSTATE_CHECK_VIOLATION, SQLSTATE_UNIQUE_VIOLATION):
        return InstrumentSnapshotDataError(
            f"{SNAPSHOT_CONSTRAINT_UNRECOGNIZED}: sqlstate {sqlstate}, "
            f"охрана {constraint or 'не названа'}: {text}"
        )
    return InstrumentSnapshotDataError(f"{SNAPSHOT_WRITE_FAILED}: {text}")


# --- кодирование документа карточки ---------------------------------------------------------


def _moment_text(value: datetime, *, field: str) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise InstrumentSnapshotDataError(f"{SNAPSHOT_MOMENT_NOT_AWARE}: {field}")
    return value.astimezone(UTC).isoformat()


def _moment_from_text(value: object, *, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_MOMENT_FORM}: {field} обязан быть ISO-текстом момента, "
            f"получено {type(value).__name__}"
        )
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise InstrumentSnapshotDataError(f"{SNAPSHOT_MOMENT_FORM}: {field} ({value!r})") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise InstrumentSnapshotDataError(f"{SNAPSHOT_MOMENT_NOT_AWARE}: {field} ({value!r})")
    return parsed


def snapshot_document(card: InstrumentCard, *, captured_at: datetime) -> dict[str, Any]:
    """Карточка + час снимка → закрытый документ `payload`.

    Один производитель у формы: и запись, и живая проба формы, и половина чтения идут через
    этот сборщик, поэтому «форма в слое» неотлично от «форма задумана» (приём `ADR-098` п. 5:
    оператор и оффлайн-сверка видят один текст).
    """
    if not isinstance(captured_at, datetime):
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_VALUE_TYPE_UNKNOWN}: captured_at обязан быть моментом, получено "
            f"{type(captured_at).__name__}"
        )
    card_body: dict[str, Any] = {}
    for field in CARD_FIELDS:
        value = getattr(card, field)
        if field in SNAPSHOT_MOMENT_FIELDS:
            card_body[field] = None if value is None else _moment_text(value, field=field)
        elif field in SNAPSHOT_DECIMAL_FIELDS:
            card_body[field] = None if value is None else str(value)
        else:
            card_body[field] = value
    document = {
        SNAPSHOT_ENVELOPE_KIND_KEY: SNAPSHOT_ENVELOPE_NAME,
        SNAPSHOT_ENVELOPE_CARD_KEY: card_body,
        "captured_at": _moment_text(captured_at, field="captured_at"),
    }
    check_document(document)
    return document


def check_document(document: Mapping[str, Any]) -> None:
    """Проверить документ **до** обращения к базе: конверт, ключи карточки, политика значений.

    `validate_details` — общий предикат значений (`packages/identity/audit.py`): нецелые числа
    и ключи, похожие на секрет, отклоняются им же, чем защищён `audit_log`. Своего перечня
    запрещённых ключей здесь нет намеренно (`ADR-028` п. 2, `ADR-048` п. 4).
    """
    if not isinstance(document, Mapping):
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ENVELOPE_SHAPE}: документ обязан быть словаром, получено "
            f"{type(document).__name__}"
        )
    keys = set(document.keys())
    if keys != set(SNAPSHOT_ENVELOPE_KEYS) | {"captured_at"}:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ENVELOPE_SHAPE}: ключи верхнего уровня обязаны быть "
            f"{sorted(SNAPSHOT_ENVELOPE_KEYS)} и 'captured_at', получено {sorted(keys)}"
        )
    if document[SNAPSHOT_ENVELOPE_KIND_KEY] != SNAPSHOT_ENVELOPE_NAME:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ENVELOPE_KIND_UNKNOWN}: {document[SNAPSHOT_ENVELOPE_KIND_KEY]!r} "
            f"ожидался {SNAPSHOT_ENVELOPE_NAME!r}"
        )
    if document["captured_at"] is None:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_CAPTURED_AT_MISSING}: документ снимка не называет часа — «строка есть» "
            "неотлично от «строка отвечает на вопрос когда»"
        )
    _moment_from_text(document["captured_at"], field="captured_at")
    body = document[SNAPSHOT_ENVELOPE_CARD_KEY]
    if not isinstance(body, Mapping) or set(body.keys()) != set(CARD_FIELDS):
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_CARD_KEYS_DIVERGED}: ключи карточки обязаны совпасть с CARD_FIELDS "
            f"({sorted(CARD_FIELDS)})"
        )
    for field in SNAPSHOT_MOMENT_FIELDS:
        value = body[field]
        if value is not None:
            _moment_from_text(value, field=field)
    for field in SNAPSHOT_DECIMAL_FIELDS:
        value = body[field]
        if value is None:
            continue
        if not isinstance(value, str):
            raise InstrumentSnapshotDataError(
                f"{SNAPSHOT_VALUE_NOT_DECIMAL}: {field} обязан быть строкой Decimal, получено "
                f"{type(value).__name__} (`REQ-storage-02`)"
            )
        try:
            Decimal(value)
        except InvalidOperation as error:
            raise InstrumentSnapshotDataError(
                f"{SNAPSHOT_VALUE_NOT_DECIMAL}: {field} ({value!r})"
            ) from error
    for field in SNAPSHOT_INTEGER_FIELDS:
        value = body[field]
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise InstrumentSnapshotDataError(
                f"{SNAPSHOT_VALUE_TYPE_UNKNOWN}: {field} обязан быть целым, получено "
                f"{type(value).__name__}"
            )
    for field in SNAPSHOT_FLAG_FIELDS:
        if not isinstance(body[field], bool):
            raise InstrumentSnapshotDataError(
                f"{SNAPSHOT_FLAG_EXPECTED}: {field} обязан быть флагом"
            )
    try:
        validate_details(document)
    except AuditRecordError as error:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_DOCUMENT_POLICY}: общий предикат значений отказал документ снимка: {error}"
        ) from error


def parse_snapshot_document(document: Mapping[str, Any]) -> InstrumentCard:
    """Документ строки базы → карточка слоя. Карточку строит **конструктор слоя**.

    Половина чтения обязана называть слова отказа при разборе строк, которые база приняла
    законными (прецедент `ADR-105` п. 10): ряд могла вставить роль-владелец схемы, и «ряд
    есть» неотлично от «ряд применим».
    """
    check_document(document)
    body = document[SNAPSHOT_ENVELOPE_CARD_KEY]
    values: dict[str, Any] = {}
    for field in CARD_FIELDS:
        value = body[field]
        if field in SNAPSHOT_MOMENT_FIELDS:
            values[field] = None if value is None else _moment_from_text(value, field=field)
        elif field in SNAPSHOT_DECIMAL_FIELDS:
            values[field] = None if value is None else Decimal(value)
        else:
            values[field] = value
    try:
        return InstrumentCard(**values)
    except (CatalogDataError, CatalogSetupError, TypeError, ValueError) as error:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_CARD_REFUSAL}: строка снимка неприменима как карточка: {error}"
        ) from error


# --- запись -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InstrumentSnapshotReport:
    """Исход снимка: вердикт, выданный `id`, число затронутых строк.

    Вердикт ровно один — дописали. «Заменено» и «оставлено» у append-only отношения нет:
    третьих исходов не существует, и попытка их изобрести означала бы, что носитель умеет
    править прошлое (`ADR-107` п. 6).
    """

    uid: str
    snapshot_id: UUID
    verdict: str
    touched: int

    def __post_init__(self) -> None:
        if self.verdict not in SNAPSHOT_WRITE_VERDICTS:
            raise InstrumentSnapshotDataError(
                f"{SNAPSHOT_ROW_DIVERGED}: вердикт {self.verdict!r} вне " "SNAPSHOT_WRITE_VERDICTS"
            )
        if not isinstance(self.snapshot_id, UUID):
            raise InstrumentSnapshotDataError(
                f"{SNAPSHOT_ID_EXPECTED}: идентификатор строки обязан быть uuid, получено "
                f"{type(self.snapshot_id).__name__}"
            )


def _require_uid(
    uid: object,
    *,
    word: str,
    error: type[InstrumentSnapshotCarrierError] = InstrumentSnapshotDataError,
) -> str:
    """Непустой `uid`: род отказа выбирает вызывающий (`ADR-107` п. 6).

    На записи пустой `uid` — дефект данных (`InstrumentSnapshotDataError`); на чтении —
    ошибочное обращение к слою (`InstrumentSnapshotSetupError`, приём `RISK_LIMIT_TRIPLE_BLANK`
    из `ADR-105` п. 5).
    """
    if not isinstance(uid, str) or not uid.strip():
        raise error(f"{word}: uid каталога обязан быть непустой строкой")
    if len(uid) > NAME_MAX_CHARS:
        raise error(f"{SNAPSHOT_UID_TOO_LONG}: uid ({len(uid)} знаков)")
    return uid


def append_instrument_snapshot(
    session: Session,
    card: InstrumentCard,
    *,
    captured_at: datetime,
) -> InstrumentSnapshotReport:
    """Дописать строку истории: карточка + час, к которому она относится.

    Один `INSERT … RETURNING id` и одна перечитка по выданному `id`. Три наблюдения обязаны
    сойтись: оператор тронул ровно одну строку, перечитка нашла строку, и перечитанный ряд
    называет те же `uid`, `captured_at` и `payload`, что записывались (прецедент `ADR-105`
    п. 5.1: перечитка обновляет тот же объект сессии, поэтому сравнение ведётся **значениями**,
    снятыми до оператора).

    Транзакт носитель не открывает и не коммитит: решение за вызывающим слоем (тот же порядок,
    что `append_tape_row`, `publish_risk_event`).
    """
    uid = _require_uid(card.uid, word=SNAPSHOT_UID_BLANK)
    document = snapshot_document(card, captured_at=captured_at)
    payload = _json_copy(document)

    statement = (
        pg_insert(InstrumentSnapshotRecord)
        .values(uid=uid, captured_at=captured_at, payload=payload)
        .returning(
            InstrumentSnapshotRecord.id,
            InstrumentSnapshotRecord.uid,
            InstrumentSnapshotRecord.captured_at,
            InstrumentSnapshotRecord.payload,
        )
    )
    try:
        result = session.execute(statement)
    except DBAPIError as error:
        raise _write_refusal(error) from error

    returned = result.fetchall()
    # Счёт оператора — число возвращённых строк, а не `rowcount` (прецедент `ADR-098` п. 9).
    touched = len(returned)
    if touched != 1:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_WRITE_COUNT_DIVERGED}: снимок {uid!r} дал rowcount={touched}"
        )
    snapshot_id = returned[0][0]
    if not isinstance(snapshot_id, UUID):
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ID_EXPECTED}: база вернула идентификатор типа "
            f"{type(snapshot_id).__name__}"
        )
    if returned[0][1] != uid or returned[0][2] != captured_at or returned[0][3] != payload:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ROW_DIVERGED}: перечитанный снимок {uid!r} отличается от записанного"
        )

    stored = session.get(InstrumentSnapshotRecord, snapshot_id)
    if stored is None:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ROW_VANISHED}: снимок {snapshot_id} не найден перечиткой по id"
        )
    if (
        stored.uid != uid
        or stored.captured_at != captured_at
        or dict(_as_mapping(stored.payload)) != payload
    ):
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ROW_DIVERGED}: снимок {snapshot_id} при перечитке отличается от "
            "докладанного оператором"
        )
    return InstrumentSnapshotReport(
        uid=uid, snapshot_id=snapshot_id, verdict=SNAPSHOT_APPENDED, touched=touched
    )


def _json_copy(document: Mapping[str, Any]) -> dict[str, Any]:
    """Глубокая копия JSON-значения: чужая правка после записи не меняла бы строку базы.

    Тот же приём, что `_details_copy` у политики журнала (`ADR-025`): словарь уходит в `jsonb`
    и остаётся в руках вызывающего.
    """
    return cast("dict[str, Any]", json.loads(json.dumps(document, ensure_ascii=False)))


def _as_mapping(payload: object) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ROW_UNREADABLE}: payload строки базы — не словарь, получено "
            f"{type(payload).__name__}"
        )
    return payload


# --- читающая половина ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InstrumentSnapshotRow:
    """Прочитанная строка истории: документ так, как его хранит база, и карточка слоя."""

    snapshot_id: UUID
    uid: str
    captured_at: datetime
    document: dict[str, Any]
    card: InstrumentCard


@dataclass(frozen=True, slots=True)
class InstrumentSnapshotReadReport:
    """Строки окна и независимый счётчик: список и `count(*)` обязаны сойтись."""

    rows: tuple[InstrumentSnapshotRow, ...]
    counted: int

    def __post_init__(self) -> None:
        if len(self.rows) != self.counted:
            raise InstrumentSnapshotDataError(
                f"{SNAPSHOT_READ_COUNT_DIVERGED}: строк {len(self.rows)}, счётчик {self.counted}"
            )


def read_instrument_snapshot_rows(
    session: Session,
    uid: object,
    *,
    since: datetime,
    until: datetime,
    limit: int = SNAPSHOT_WINDOW_ROWS_MAX,
) -> InstrumentSnapshotReadReport:
    """Окно истории одного инструмента: полуоткрытый интервал `[since, until)`.

    Интервал полуоткрыт по той же причине, что период раздела журнала (`ADR-048` п. 3):
    строка на границе обязана входить ровно в одно окно, иначе «сплит был в марте» и «сплит
    был в апреле» отвечают на один вопрос дважды. Порядок — `captured_at`, затем `id`:
    `captured_at` не уникален (повторный снимок того же часа законен), и без разрешающей
    колонки две выборки одного набора могли бы разойтись (прецедент `ADR-049` п. 3).

    Стоимость — два обращения (строки и `count(*)` по тому же предикату). Окно обязано быть
    непустым по длительности и не перевёрнутым, иначе «история есть» стало бы пустым ответом.
    """
    wanted = _require_uid(uid, word=SNAPSHOT_ARG_UID_BLANK, error=InstrumentSnapshotSetupError)
    for name, moment in (("since", since), ("until", until)):
        if not isinstance(moment, datetime):
            raise InstrumentSnapshotSetupError(
                f"{SNAPSHOT_VALUE_TYPE_UNKNOWN}: {name} обязан быть моментом, получено "
                f"{type(moment).__name__}"
            )
        if moment.tzinfo is None or moment.utcoffset() is None:
            raise InstrumentSnapshotSetupError(f"{SNAPSHOT_MOMENT_NOT_AWARE}: {name}")
    if not since < until:
        raise InstrumentSnapshotSetupError(
            f"{SNAPSHOT_WINDOW_REVERSED}: since {since.isoformat()} не раньше until "
            f"{until.isoformat()}"
        )
    if not 0 < limit <= SNAPSHOT_WINDOW_ROWS_MAX:
        raise InstrumentSnapshotSetupError(
            f"{SNAPSHOT_LIMIT_OUT_OF_RANGE}: limit={limit} вне коридора "
            f"1…{SNAPSHOT_WINDOW_ROWS_MAX}"
        )

    condition = (
        InstrumentSnapshotRecord.uid == wanted,
        InstrumentSnapshotRecord.captured_at >= since,
        InstrumentSnapshotRecord.captured_at < until,
    )
    records = session.scalars(
        select(InstrumentSnapshotRecord)
        .where(*condition)
        .order_by(InstrumentSnapshotRecord.captured_at, InstrumentSnapshotRecord.id)
        .limit(limit)
    ).all()
    counted = int(
        session.scalar(select(func.count()).select_from(InstrumentSnapshotRecord).where(*condition))
        or 0
    )
    if counted > limit:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_LIMIT_OUT_OF_RANGE}: строк под окно {counted} больше потолка окна "
            f"{limit} — окно обязано быть сужено вызывающим слоем, а не усечено молча"
        )
    rows = tuple(_snapshot_row(record) for record in records)
    report = InstrumentSnapshotReadReport(rows=rows, counted=counted)
    if any(row.uid != wanted for row in report.rows):
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ROW_DIVERGED}: прочитана строка истории чужого инструмента"
        )
    return report


def _snapshot_row(record: InstrumentSnapshotRecord) -> InstrumentSnapshotRow:
    """Строка базы → ряд истории. Разбор документа называет слова отказа половины чтения."""
    document = dict(_as_mapping(record.payload))
    card = parse_snapshot_document(document)
    if card.uid != record.uid:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ROW_DIVERGED}: снимок {record.id} называет uid {card.uid!r}, а строка "
            f"базы — {record.uid!r}"
        )
    captured = record.captured_at
    if captured.tzinfo is None or captured.utcoffset() is None:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_MOMENT_NOT_AWARE}: captured_at снимка {record.id}"
        )
    if _moment_from_text(document["captured_at"], field="captured_at") != captured:
        raise InstrumentSnapshotDataError(
            f"{SNAPSHOT_ROW_DIVERGED}: снимок {record.id} называет два разных часа — колонка "
            "`captured_at` и тот же час внутри документа разошлись"
        )
    return InstrumentSnapshotRow(
        snapshot_id=record.id,
        uid=record.uid,
        captured_at=captured,
        document=document,
        card=card,
    )


def count_instrument_snapshots(session: Session) -> int:
    """Число строк истории — одним `count(*)` (нужно живой пробе числа строк)."""
    return int(session.scalar(select(func.count()).select_from(InstrumentSnapshotRecord)) or 0)


def count_instrument_snapshots_at(session: Session, uid: object, captured_at: datetime) -> int:
    """Сколько снимков этого часа у инструмента — тем же `count(*)` по паре.

    Нужен живой пробе: `(uid, captured_at)` не имеет ограничения уникальности, и повторный
    снимок того же часа обязан дать **вторую строку**, а не отказ и не замену (правило
    «история — поток снимков», `ADR-107` п. 6).
    """
    wanted = _require_uid(uid, word=SNAPSHOT_ARG_UID_BLANK, error=InstrumentSnapshotSetupError)
    if captured_at is None:
        raise InstrumentSnapshotSetupError(
            f"{SNAPSHOT_CAPTURED_AT_MISSING}: час снимка обязан быть задан"
        )
    if not isinstance(captured_at, datetime):
        raise InstrumentSnapshotSetupError(
            f"{SNAPSHOT_VALUE_TYPE_UNKNOWN}: captured_at обязан быть моментом, получено "
            f"{type(captured_at).__name__}"
        )
    if captured_at.tzinfo is None or captured_at.utcoffset() is None:
        raise InstrumentSnapshotSetupError(
            f"{SNAPSHOT_MOMENT_NOT_AWARE}: captured_at ({captured_at!r})"
        )
    return int(
        session.scalar(
            select(func.count())
            .select_from(InstrumentSnapshotRecord)
            .where(
                InstrumentSnapshotRecord.uid == wanted,
                InstrumentSnapshotRecord.captured_at == captured_at,
            )
        )
        or 0
    )


def read_newest_instrument_snapshot(session: Session, uid: object) -> InstrumentSnapshotRow | None:
    """Свежайший снимок инструмента — `ORDER BY captured_at DESC, id DESC LIMIT 1`.

    «Свежайший» определён тем же порядком, что и окно: `captured_at` не уникален, и без
    разрешающей колонки ответ зависел бы от плана (прецедент `ADR-049` п. 3).
    """
    wanted = _require_uid(uid, word=SNAPSHOT_ARG_UID_BLANK, error=InstrumentSnapshotSetupError)
    record = session.scalars(
        select(InstrumentSnapshotRecord)
        .where(InstrumentSnapshotRecord.uid == wanted)
        .order_by(InstrumentSnapshotRecord.captured_at.desc(), InstrumentSnapshotRecord.id.desc())
        .limit(1)
    ).one_or_none()
    return None if record is None else _snapshot_row(record)


__all__ = [
    "INSTRUMENT_SNAPSHOTS_RELATION_NAME",
    "SNAPSHOT_ALL_REFUSALS",
    "SNAPSHOT_APPENDED",
    "SNAPSHOT_CONSTRAINT_WORDS",
    "SNAPSHOT_DECIMAL_FIELDS",
    "SNAPSHOT_ENVELOPE_CARD_KEY",
    "SNAPSHOT_ENVELOPE_KEYS",
    "SNAPSHOT_ENVELOPE_KIND_KEY",
    "SNAPSHOT_ENVELOPE_NAME",
    "SNAPSHOT_FLAG_FIELDS",
    "SNAPSHOT_INTEGER_FIELDS",
    "SNAPSHOT_MOMENT_FIELDS",
    "SNAPSHOT_READ_REFUSALS",
    "SNAPSHOT_TEXT_FIELDS",
    "SNAPSHOT_WINDOW_ROWS_MAX",
    "SNAPSHOT_WRITE_REFUSALS",
    "SNAPSHOT_WRITE_VERDICTS",
    "InstrumentSnapshotCarrierError",
    "InstrumentSnapshotDataError",
    "InstrumentSnapshotReadReport",
    "InstrumentSnapshotReport",
    "InstrumentSnapshotRow",
    "InstrumentSnapshotSetupError",
    "append_instrument_snapshot",
    "check_document",
    "count_instrument_snapshots",
    "count_instrument_snapshots_at",
    "parse_snapshot_document",
    "read_instrument_snapshot_rows",
    "read_newest_instrument_snapshot",
    "snapshot_document",
]
