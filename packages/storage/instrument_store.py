"""Носитель строк каталога инструментов: ряд карточки правится повторной доставкой, а не вторым рядом.

Задача `T-203`, срез `R2`. Основание —
`docs/adr/ADR-107-instrument-catalog-row-carrier-and-append-only-card-history-gate.md`:
`TZ` §4.3 (отношение `instruments`), `REQ-instrument-catalog-01` («раз в 6 ч» и состав
карточки), `REQ-instrument-catalog-02` (обновлять каталог раз в 6 ч, а `lot` и
`min_price_increment` старше 24 ч не использовать для расчёта заявок), `REQ-storage-02`
(цены — `NUMERIC`, без вещественных типов).

Отношение (`packages/storage/models.py`, ревизия `0015`) держит первичный ключ `uid`, шесть
охран непустой строки и два `CHECK` лотности и шага цены. Здесь живут правила, которых в
схеме быть не может:

1. **Типом ряда карточки является слой, а не второй класс.** Ряд пишет и читает
   `packages.instrument_catalog.card.InstrumentCard` — тот же тип, который строит допуск
   (`ADR-100`). Соответствие «колонка ↔ поле» выводится из закрытого перевода `§4.3`
   (`CARD_TZ43_TO_FIELD`) и дополняется ровно одной парой `liquidation` (отступление
   `ADR-107` п. 4). Второго перечня полей карточки в носителе нет: он неизбежно разошёлся бы
   со слоем (приём `ADR-105` п. 3, `ADR-099` п. 4).
2. **Порядок замены строки.** `ON CONFLICT (uid) DO UPDATE … WHERE` допускает правку только
   когда хранимый ряд ещё не подтверждён источником, или когда прибывший ряд подтверждён не
   раньше хранимого; при этом хранимое подтверждение **не стирается** рядом без момента
   подтверждения, а равное тело не порождает правку вовсе (`ADR-098` п. 5, `ADR-105` п. 5).
   У схемы такого правила нет и быть не должно: `updated_at` — обычная колонка, и `UPDATE`
   роли-владельца её не касается.
3. **Домен статуса замкнут слоем, а не вторым перечнем.** `status` проверяется по
   `STATUS_TOKENS` (14 токенов `§3.4`) **на обеих половинах** — при записи и при чтении ряда,
   который могла вставить роль-владелец в обход приложения. В DDL перечня нет намеренно
   (`ADR-100` п. 4, приём `ADR-095` п. 3): второй перечень разошёлся бы с текстом `§3.4`.
4. **Границы длин и момента держит слой.** `text` в схеме потолком не ограничен, и второй
   границы в базе нет — поэтому `INSTRUMENT_TEXT_TOO_LONG` называется до обращения к базе
   (прецедент `ADR-098` п. 4), а наивный момент отвергается слоем: `TIMESTAMPTZ` вернёт
   знающий пояс, и расхождение называет `INSTRUMENT_MOMENT_NOT_AWARE` (приём `ADR-105` п. 5).

Чего этот срез **не** делает (и не изображает сделанным):

- **расписаний и торговых статусов не касается**: `trading_schedules` и
  `instrument_trading_status` из `§4.3` относятся к следующему срезу этой же задачи (`R2b`,
  `ADR-107` п. 10) — отношение без носителя строк означало бы второй, не сверяемый ничем
  способ записи;
- **загрузчика каталога нет**: здесь нет ни вызова брокера, ни `GetInstruments`, ни плана
  обновления — клиента брокера нет (`ADR-054`), а цикл «раз в 6 ч» (`REQ-instrument-catalog-02`)
  относится к `R3` этой же задачи (`ADR-107` п. 11);
- **истории карточки здесь нет**: `instrument_snapshots` — отдельный носитель
  `packages/storage/instrument_snapshot_store.py` (`ADR-107` п. 6, `REQ-instrument-catalog-03`);
- **батча и `COPY` нет**: один ряд — два обращения (чтение до записи и запись с перечиткой),
  третий — когда запись не состоялась. Стоимость названа, а не оптимизирована (`ADR-098` п. 9);
- **ряда метрик и имени события `§8.7` не заводилось**: писателей карточек в контуре нет
  (загрузчик — `R3`), а реестр `ADR-039` требует названный источник;
- **числа `§6.1` п. 9 и срока `CATALOG_METADATA_MAX_AGE_HOURS` здесь нет**: возраст
  подтверждения мерит слой (`metadata_freshness`), и второй носитель того же числа в
  носителе строк неизбежно разошёлся бы с ним (`ADR-100` п. 5).

Дисциплина счёта: запись сверяется **тремя** наблюдениями — рядом до записи (существование и
тело), `rowcount` оператора и рядом после записи (перечитка по `uid` с `populate_existing`,
прецедент находки `ADR-105` п. 5.1: счёт «до» обязан быть снят **до** оператора, потому что
перечитка обновляет тот же объект). Если оператор сказал «строку не трогали», а до записи
строки не было, или наоборот — это расхождение счётчиков (`INSTRUMENT_WRITE_COUNT_DIVERGED`),
а не «повезло».
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from typing import Any, Final

from sqlalchemy import Tuple, and_, func, or_, select
from sqlalchemy.dialects.postgresql import Insert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Row
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from packages.instrument_catalog.card import (
    CARD_FIELDS as CARD_FIELDS,
)
from packages.instrument_catalog.card import (
    CARD_TZ43_TO_FIELD,
    InstrumentCard,
)
from packages.instrument_catalog.trading_status import STATUS_TOKENS as STATUS_TOKENS
from packages.storage.models import (
    INSTRUMENT_NOT_BLANK_COLUMNS,
    InstrumentRecord,
)

#: Код PostgreSQL «нарушение ограничения проверки» — им база отвечает и на `CHECK`, и на
#: охрану непустой строки (`ck_instruments_*_not_blank`). Различает их имя ограничения
#: (приём `ADR-098` п. 6, `ADR-099` п. 4).
SQLSTATE_CHECK_VIOLATION: Final = "23514"

#: Код PostgreSQL «нарушение ограничения уникальности» — им же отвечает первичный ключ
#: `pk_instruments` при попытке второго ряда на тот же `uid`.
SQLSTATE_UNIQUE_VIOLATION: Final = "23505"

#: Колонка ключа ряда — `uid text pk` строки `§4.3`. Одно место: модель, ревизия `0015`,
#: `conflict_target` оператора и разбор отказа здесь.
INSTRUMENT_KEY_COLUMNS: Final[tuple[str, ...]] = ("uid",)

#: Всё тело ряда — порядок колонок для сравнения «тело различается» и для `SET`. Выведено из
#: колонок модели, кроме ключа: второго перечня колонок в слое быть не может, иначе он
#: разошёлся бы с моделью и ревизией (приём `ADR-098` п. 5, где оператор собирает одна
#: функция, а оффлайн и исполнитель видят один текст).
INSTRUMENT_BODY_COLUMNS: Final[tuple[str, ...]] = tuple(
    column.name
    for column in InstrumentRecord.__table__.columns
    if column.name not in INSTRUMENT_KEY_COLUMNS
)

#: Колонка схемы ↔ поле слоя. Собрано из закрытого перевода `§4.3` (`CARD_TZ43_TO_FIELD`) и
#: одной пары `liquidation` — единственного поля слоя, колонки которого в `§4.3` нет
#: (`ADR-107` п. 4). Порядок не значим: значим состав, и его сверяет контракт.
INSTRUMENT_CARD_TO_COLUMN: Final[dict[str, str]] = {
    **{field: column for column, field in CARD_TZ43_TO_FIELD.items()},
    "liquidation": "liquidation",
}

#: Потолок длины текстовых колонок. `text` в схеме потолком не ограничен, и второй границы в
#: базе нет — держит её только слой (прецедент `ADR-098` п. 4).
NAME_MAX_CHARS: Final = 200

# --- слова отказа ряда каталога -------------------------------------------------------------

INSTRUMENT_UID_BLANK: Final = "INSTRUMENT_UID_BLANK"
INSTRUMENT_UID_TOO_LONG: Final = "INSTRUMENT_UID_TOO_LONG"
INSTRUMENT_TEXT_BLANK: Final = "INSTRUMENT_TEXT_BLANK"
INSTRUMENT_TEXT_TOO_LONG: Final = "INSTRUMENT_TEXT_TOO_LONG"
INSTRUMENT_STATUS_UNKNOWN: Final = "INSTRUMENT_STATUS_UNKNOWN"
INSTRUMENT_MOMENT_NOT_AWARE: Final = "INSTRUMENT_MOMENT_NOT_AWARE"
INSTRUMENT_VALUE_TYPE_UNKNOWN: Final = "INSTRUMENT_VALUE_TYPE_UNKNOWN"
INSTRUMENT_KEY_MISMATCH: Final = "INSTRUMENT_KEY_MISMATCH"
INSTRUMENT_CARD_REFUSAL: Final = "INSTRUMENT_CARD_REFUSAL"
INSTRUMENT_REPORT_SHAPE: Final = "INSTRUMENT_REPORT_SHAPE"
INSTRUMENT_WRITE_COUNT_DIVERGED: Final = "INSTRUMENT_WRITE_COUNT_DIVERGED"
INSTRUMENT_READ_COUNT_DIVERGED: Final = "INSTRUMENT_READ_COUNT_DIVERGED"
INSTRUMENT_CONSTRAINT_UNRECOGNIZED: Final = "INSTRUMENT_CONSTRAINT_UNRECOGNIZED"
INSTRUMENT_WRITE_FAILED: Final = "INSTRUMENT_WRITE_FAILED"

INSTRUMENT_WRITE_REFUSALS: Final[tuple[str, ...]] = (
    INSTRUMENT_UID_BLANK,
    INSTRUMENT_UID_TOO_LONG,
    INSTRUMENT_TEXT_BLANK,
    INSTRUMENT_TEXT_TOO_LONG,
    INSTRUMENT_STATUS_UNKNOWN,
    INSTRUMENT_MOMENT_NOT_AWARE,
    INSTRUMENT_VALUE_TYPE_UNKNOWN,
    INSTRUMENT_KEY_MISMATCH,
    INSTRUMENT_CARD_REFUSAL,
    INSTRUMENT_WRITE_COUNT_DIVERGED,
    INSTRUMENT_CONSTRAINT_UNRECOGNIZED,
    INSTRUMENT_WRITE_FAILED,
)

#: Слова отказа читающей половины: они обязаны называть **ту же** природу, что и отказ
#: записи, и не подставлять «значения нет» там, где ряд есть, но неприменим.
INSTRUMENT_ARG_UID_BLANK: Final = "INSTRUMENT_ARG_UID_BLANK"
INSTRUMENT_ARG_UIDS_EMPTY: Final = "INSTRUMENT_ARG_UIDS_EMPTY"

INSTRUMENT_READ_REFUSALS: Final[tuple[str, ...]] = (
    INSTRUMENT_ARG_UID_BLANK,
    INSTRUMENT_STATUS_UNKNOWN,
    INSTRUMENT_MOMENT_NOT_AWARE,
    INSTRUMENT_VALUE_TYPE_UNKNOWN,
    INSTRUMENT_KEY_MISMATCH,
    INSTRUMENT_CARD_REFUSAL,
    INSTRUMENT_READ_COUNT_DIVERGED,
)

#: Отказ ошибочного обращения: сам вызов или отчёт собраны неверно, и ряд при этом мог быть
#: законным. Эти слова не должны смешиваться с отказом ряда (приём `ADR-100` п. 6,
#: `ADR-101`: «ошибочное обращение» и «дефект данных» — два рода).
INSTRUMENT_SETUP_REFUSALS: Final[tuple[str, ...]] = (
    INSTRUMENT_ARG_UIDS_EMPTY,
    INSTRUMENT_REPORT_SHAPE,
)

#: Все слова носителя — объединение трёх перечней **без дублей**: половина чтения называет
#: ту же природу отказа, что и половина записи (`INSTRUMENT_STATUS_UNKNOWN`,
#: `INSTRUMENT_MOMENT_NOT_AWARE`, `INSTRUMENT_VALUE_TYPE_UNKNOWN`, `INSTRUMENT_KEY_MISMATCH`,
#: `INSTRUMENT_CARD_REFUSAL`), и второго словаря о том же свойстве слой не заводит
#: (приём `ADR-071` п. 4: второй словарь одного свойства запрещён проверкой).
INSTRUMENT_ALL_REFUSALS: Final[tuple[str, ...]] = tuple(
    dict.fromkeys(INSTRUMENT_WRITE_REFUSALS + INSTRUMENT_READ_REFUSALS + INSTRUMENT_SETUP_REFUSALS)
)

# --- вердикты ряда и причины «строку не трогали» --------------------------------------------

INSTRUMENT_INSERTED: Final = "INSTRUMENT_INSERTED"
INSTRUMENT_REPLACED: Final = "INSTRUMENT_REPLACED"
INSTRUMENT_KEPT: Final = "INSTRUMENT_KEPT"

INSTRUMENT_WRITE_VERDICTS: Final[tuple[str, ...]] = (
    INSTRUMENT_INSERTED,
    INSTRUMENT_REPLACED,
    INSTRUMENT_KEPT,
)

INSTRUMENT_KEPT_EQUAL_BODY: Final = "INSTRUMENT_KEPT_EQUAL_BODY"
INSTRUMENT_KEPT_STALE_CONFIRMATION: Final = "INSTRUMENT_KEPT_STALE_CONFIRMATION"
INSTRUMENT_KEPT_CONFIRMATION_ERASE: Final = "INSTRUMENT_KEPT_CONFIRMATION_ERASE"

INSTRUMENT_KEPT_REASONS: Final[tuple[str, ...]] = (
    INSTRUMENT_KEPT_EQUAL_BODY,
    INSTRUMENT_KEPT_STALE_CONFIRMATION,
    INSTRUMENT_KEPT_CONFIRMATION_ERASE,
)

#: Природа, которую называет **разбор отказа базы**: незнакомая охрана и прочий отказ — два
#: слова, а знакомая охрана называется словом из `INSTRUMENT_CONSTRAINT_WORDS` (имя из ревизии
#: `0015` → слово). Отдельного слова «нарушение охраны вообще» здесь нет намеренно: у каждого
#: знакомого ограничения есть своё слово, а выдуманное общее слово только стирало бы различие
#: (находка оффлайновой половины: перечни обязаны описывать исполнителя, а не желание автора).
INSTRUMENT_DB_REFUSALS: Final[tuple[str, ...]] = (
    INSTRUMENT_CONSTRAINT_UNRECOGNIZED,
    INSTRUMENT_WRITE_FAILED,
)

#: Охраны, которые носит отношение и которые обязаны различаться словами отказа: имя из
#: ревизии `0015` → слово. Пустого отображения «имя неизвестно» нет: незнакомое имя
#: называется `INSTRUMENT_CONSTRAINT_UNRECOGNIZED` с текстом базы.
INSTRUMENT_CONSTRAINT_WORDS: Final[dict[str, str]] = {
    "pk_instruments": INSTRUMENT_KEY_MISMATCH,
    "ck_instruments_uid_not_blank": INSTRUMENT_UID_BLANK,
    "ck_instruments_lot_positive": INSTRUMENT_VALUE_TYPE_UNKNOWN,
    "ck_instruments_min_price_increment_positive": INSTRUMENT_VALUE_TYPE_UNKNOWN,
    # Колонка ключа из перечня непустых строк исключена намеренно: без этого подстановка
    # молча перетёрла бы `INSTRUMENT_UID_BLANK` словом `INSTRUMENT_TEXT_BLANK`, и пустой
    # `uid` назывался бы «пустой текстовой колонкой» (`ADR-107` п. 6 — находка оффлайновой
    # половины: два разных смысла у одного отказа, второй перечень перекрывает первый).
    **{
        f"ck_instruments_{column}_not_blank": INSTRUMENT_TEXT_BLANK
        for column in INSTRUMENT_NOT_BLANK_COLUMNS
        if column not in INSTRUMENT_KEY_COLUMNS
    },
}


class InstrumentCarrierError(Exception):
    """Общий предок отказа носителя строк каталога."""


class InstrumentDataError(InstrumentCarrierError):
    """Отказ ряда: ряд источника неприменим или база его не пустила."""


class InstrumentSetupError(InstrumentCarrierError):
    """Ошибочное обращение к носителю: вызов собран неверно."""


def _db_error_words(error: DBAPIError) -> tuple[str, str, str]:
    """Разобрать отказ базы: код состояния, имя ограничения и текст.

    Диагноз снимается с `error.orig`: `DBAPIError` сам полей диагностики не выставляет, их
    выставляет драйвер — тот же порядок, что у свечей, чекпойнтов и рядов разрешения
    (`ADR-098` п. 6, `ADR-099` п. 4, `ADR-105` п. 5). Имя ограничения читается и из
    `diag.constraint_name`, и из текста — по той же причине,
    что у свечей и чекпойнтов (`ADR-098` п. 6, `ADR-099` п. 4): «нет партиции», «нарушен
    `CHECK`» и «нарушен первичный ключ» приходят одним кодом, и различает их имя.
    """
    orig = getattr(error, "orig", None)
    diag = getattr(orig, "diag", None)
    sqlstate = str(getattr(orig, "sqlstate", "") or getattr(diag, "sqlstate", "") or "")
    constraint = str(getattr(diag, "constraint_name", "") or "")
    text = str(orig) if orig is not None else str(error)
    if not constraint:
        for token in INSTRUMENT_CONSTRAINT_WORDS:
            if token in text:
                constraint = token
                break
    return sqlstate, constraint, text


def _write_refusal(error: DBAPIError) -> InstrumentDataError:
    """Отказ базы называется тремя словами, а не одним «база не пустила»."""
    sqlstate, constraint, text = _db_error_words(error)
    if constraint in INSTRUMENT_CONSTRAINT_WORDS:
        return InstrumentDataError(
            f"{INSTRUMENT_CONSTRAINT_WORDS[constraint]}: нарушение охраны {constraint} "
            f"(sqlstate {sqlstate}): {text}"
        )
    if sqlstate in (SQLSTATE_CHECK_VIOLATION, SQLSTATE_UNIQUE_VIOLATION):
        return InstrumentDataError(
            f"{INSTRUMENT_CONSTRAINT_UNRECOGNIZED}: sqlstate {sqlstate}, "
            f"охрана {constraint or 'не названа'}: {text}"
        )
    return InstrumentDataError(f"{INSTRUMENT_WRITE_FAILED}: {text}")


# --- проверка ряда до обращения к базе ------------------------------------------------------


def _require_uid(
    uid: object,
    *,
    word: str,
    error: type[InstrumentCarrierError] = InstrumentDataError,
) -> str:
    """Непустой `uid`.

    Род отказа выбирает вызывающий: `INSTRUMENT_UID_BLANK` на записи — дефект данных
    (`InstrumentDataError`), `INSTRUMENT_ARG_UID_BLANK` на чтении — ошибочное обращение к слою
    (`InstrumentSetupError`, тот же приём, что `RISK_LIMIT_TRIPLE_BLANK` у `ADR-105` п. 5).
    """
    if not isinstance(uid, str) or not uid.strip():
        raise error(f"{word}: uid каталога обязан быть непустой строкой")
    if len(uid) > NAME_MAX_CHARS:
        raise error(f"{INSTRUMENT_UID_TOO_LONG}: uid ({len(uid)} знаков)")
    return uid


def _require_status_known(status: object) -> str | None:
    """Домен статуса — `STATUS_TOKENS` слоя; пустое значение законно (`§4.3` его не помечает)."""
    if status is None:
        return None
    if status not in STATUS_TOKENS:
        raise InstrumentDataError(
            f"{INSTRUMENT_STATUS_UNKNOWN}: {status!r} вне STATUS_TOKENS слоя "
            "packages/instrument_catalog/trading_status.py"
        )
    return str(status)


def _require_moment(value: object, *, field: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, datetime):
        raise InstrumentDataError(
            f"{INSTRUMENT_VALUE_TYPE_UNKNOWN}: {field} обязан быть моментом, "
            f"получено {type(value).__name__}"
        )
    if value.tzinfo is None or value.utcoffset() is None:
        raise InstrumentDataError(f"{INSTRUMENT_MOMENT_NOT_AWARE}: {field}")
    return value


def _require_length(card: InstrumentCard) -> None:
    """Граница длины текстовых полей: `text` в базе её не держит, поэтому держит слой."""
    for field in CARD_FIELDS:
        value = getattr(card, field)
        if isinstance(value, str) and len(value) > NAME_MAX_CHARS:
            raise InstrumentDataError(
                f"{INSTRUMENT_TEXT_TOO_LONG}: {field} ({len(value)} знаков при потолке "
                f"{NAME_MAX_CHARS})"
            )


def check_card(card: InstrumentCard) -> None:
    """Проверить карточку до всякого обращения к базе.

    Проверяются только те вещи, которых нет в схеме и в конструкторе слоя: домен статуса,
    границы длин, знающий пояс у моментов и **обязательность момента подтверждения** для
    записи. Конструктор `InstrumentCard` уже отвергает пустую строку у полей формы `text`,
    неположительную лотность и не-флаг у флага — второго детектора здесь нет намеренно
    (`ADR-100` п. 3).
    """
    _require_uid(card.uid, word=INSTRUMENT_UID_BLANK)
    _require_length(card)
    _require_status_known(card.status)
    for field in ("confirmed_at", "deleted_at", "first_one_min_trading"):
        _require_moment(getattr(card, field), field=field)
    # Момент подтверждения здесь **не** требуется: `§4.3` оставляет `updated_at` без `not
    # null`, а слой умеет назвать «подтверждения нет» отдельно
    # (`CATALOG_METADATA_CONFIRMATION_UNMEASURED`, `ADR-100` п. 5). Запрет другой стороны:
    # прибывший ряд без подтверждения не имеет права стереть уже хранимое — его держит
    # охрана оператора (`build_guard`, `ADR-107` п. 5), а не отказ записи.
    for field in ("lot", "min_price_increment", "price"):
        value = getattr(card, field)
        if isinstance(value, float | bool):
            raise InstrumentDataError(
                f"{INSTRUMENT_VALUE_TYPE_UNKNOWN}: {field} обязан быть целым или Decimal, "
                f"получено {type(value).__name__} (`REQ-storage-02`)"
            )
        if isinstance(value, Decimal) and not value.is_finite():
            raise InstrumentDataError(
                f"{INSTRUMENT_VALUE_TYPE_UNKNOWN}: {field} обязан быть конечным числом"
            )


def card_to_values(card: InstrumentCard) -> dict[str, Any]:
    """Карточка → значения колонок. Один носитель соответствия: `INSTRUMENT_CARD_TO_COLUMN`."""
    return {column: getattr(card, field) for field, column in INSTRUMENT_CARD_TO_COLUMN.items()}


def row_to_card(record: InstrumentRecord) -> InstrumentCard:
    """Строка базы → карточка слоя. Значение строит **конструктор слоя**, а не второй класс.

    Проверка домена статуса здесь обязана: ряд могла вставить роль-владелец схемы в обход
    приложения, и «ряд есть» неотлично от «ряд применим» (прецедент `ADR-105` п. 10 —
    половина чтения называет слова отказа).
    """
    _require_status_known(record.status)
    values = {field: getattr(record, column) for field, column in INSTRUMENT_CARD_TO_COLUMN.items()}
    try:
        return InstrumentCard(**values)
    except Exception as error:
        raise InstrumentDataError(
            f"{INSTRUMENT_CARD_REFUSAL}: ряд {record.uid!r} неприменим как карточка: {error}"
        ) from error


# --- оператор записи ------------------------------------------------------------------------


def build_upsert_statement(card: InstrumentCard) -> Insert:
    """Собрать один оператор `INSERT … ON CONFLICT (uid) DO UPDATE SET … WHERE …`.

    Охрана `WHERE` (её разбор — в тексте этого сборщика, а не в отдельной функции с
    параметром-«любым объектом»):

    1. `instruments.updated_at IS NULL` **или** `excluded.updated_at IS NOT NULL AND
       instruments.updated_at <= excluded.updated_at` — правкой подтверждается ряд, который
       либо ещё не подтверждён источником, либо подтверждён не раньше хранимого. Хранимое
       подтверждение **не стирается** доставкой без момента: вторая половина `AND` обязана
       быть в тексте, иначе ряд без `updated_at` перекрыл бы подтверждённый, и
       `REQ-instrument-catalog-02` начал бы считать возраст подтверждения по часу последней
       правки (`ADR-107` п. 5).
    2. `(...) IS DISTINCT FROM (...)` по колонкам тела — правкой считается только различие
       значений, иначе повтор равного ряда выглядел бы изменённой строкой (тот же разбор, что
       `ADR-098` п. 5).

    Начертание предиката фиксирует оффлайновая проверка текстом скомпилированного оператора
    (`tests/contract/test_instrument_catalog_stores_contract.py`): инвертированные и неполные
    варианты живая база принимает молча и называет правку исполненной.

    Публично, но не для вызова из чужих слоёв: исполнитель — `write_instrument_card`, а этот
    сборщик нужен оффлайновой сверке текста **целиком** (приём `ADR-098` п. 5: предикат
    сверяется текстом скомпилированного оператора, а не перечнем «есть `WHERE`», «упомянуты
    обе колонки», «есть ` OR `» — такая перечневая проба была зелёной при двух живых
    расхождениях).
    """
    inserted = pg_insert(InstrumentRecord).values(**card_to_values(card))
    # `excluded` — именованная ссылка на строку, которую оператор пытался бы вставить. Охрана
    # склеена здесь же, где `SET`: и `SET`, и `WHERE` читают один перечень
    # `INSTRUMENT_BODY_COLUMNS`, поэтому «правило в слое» неотлично от «правило применяется»
    # (прецедент `ADR-098` п. 5).
    excluded = inserted.excluded
    guard: ColumnElement[bool] = and_(
        or_(
            InstrumentRecord.updated_at.is_(None),
            and_(
                excluded.updated_at.isnot(None),
                InstrumentRecord.updated_at <= excluded.updated_at,
            ),
        ),
        Tuple(
            *[getattr(InstrumentRecord, name) for name in INSTRUMENT_BODY_COLUMNS]
        ).is_distinct_from(Tuple(*[getattr(excluded, name) for name in INSTRUMENT_BODY_COLUMNS])),
    )
    return inserted.on_conflict_do_update(
        index_elements=list(INSTRUMENT_KEY_COLUMNS),
        set_={name: getattr(excluded, name) for name in INSTRUMENT_BODY_COLUMNS},
        where=guard,
    )


@dataclass(frozen=True, slots=True)
class InstrumentWriteReport:
    """Исход записи ряда каталога: вердикт, причина, число затронутых строк.

    Число затронутых строк — **независимый** счёт: его даёт оператор, а вердикт — сравнение
    трёх наблюдений. Ряд «не тронут» и ряд «не тронут, потому что тело совпало» — одно число
    `0` и разные причины, поэтому причина называется отдельно (`ADR-105` п. 5).
    """

    uid: str
    verdict: str
    reason: str
    touched: int

    def __post_init__(self) -> None:
        if self.verdict not in INSTRUMENT_WRITE_VERDICTS:
            raise InstrumentSetupError(
                f"{INSTRUMENT_REPORT_SHAPE}: вердикт {self.verdict!r} вне "
                "INSTRUMENT_WRITE_VERDICTS"
            )
        if self.verdict == INSTRUMENT_KEPT and self.reason not in INSTRUMENT_KEPT_REASONS:
            raise InstrumentSetupError(
                f"{INSTRUMENT_REPORT_SHAPE}: причина {self.reason!r} вне " "INSTRUMENT_KEPT_REASONS"
            )
        if self.verdict != INSTRUMENT_KEPT and self.reason:
            raise InstrumentSetupError(
                f"{INSTRUMENT_REPORT_SHAPE}: вердикт {self.verdict} не бывает причины"
            )


def _read_card(session: Session, uid: str) -> InstrumentRecord | None:
    """Один выбор по ключу: и до оператора, и в читающей половине."""
    return session.scalars(
        select(InstrumentRecord).where(InstrumentRecord.uid == uid)
    ).one_or_none()


def _body_tuple(record: InstrumentRecord) -> tuple[Any, ...]:
    return tuple(getattr(record, name) for name in INSTRUMENT_BODY_COLUMNS)


def _returned_body(row: Row[Any]) -> tuple[Any, ...]:
    """Тело из строки, которую вернул сам оператор (`RETURNING`).

    Значения снимаются **до** оператора в кортеж, а не объектом отношения: перечитка после
    оператора обновляет тот же объект сессии, и «замена тела» доложилась бы равным повтором
    (находка живого прогона `ADR-105` п. 5.1 — ровно этот дефект переживал оффлайн).
    """
    return tuple(getattr(row, name) for name in INSTRUMENT_BODY_COLUMNS)


def write_instrument_card(session: Session, card: InstrumentCard) -> InstrumentWriteReport:
    """Записать или обновить ряд карточки: повтор доставки того же ряда не создаёт второго ряда.

    Один ряд — один оператор `INSERT … ON CONFLICT (uid) DO UPDATE SET … WHERE` и одно чтение
    до него. До оператора снимается существование ряда, кортеж тела и час подтверждения; после
    — оператор сам возвращает итог (`RETURNING`). Три наблюдения обязаны сойтись: «ряда не
    было» + «оператор ничего не вернул» — отказ; «ряд был» + «оператор вернул строку» при
    равном теле — тоже отказ (`INSTRUMENT_WRITE_COUNT_DIVERGED`), а не «повезло».

    Транзакт носитель не открывает и не коммитит: решение за вызывающим слоем (тот же
    порядок, что `upsert_candle`, `append_tape_row`). После отказа базы транзакт прерван, и
    повторять попытку в нём бессмысленно — это обязанность вызывающего слоя.
    """
    check_card(card)
    uid = _require_uid(card.uid, word=INSTRUMENT_UID_BLANK)

    stored = _read_card(session, uid)
    existed = stored is not None
    body_before = _body_tuple(stored) if stored is not None else None
    stored_confirmation = stored.updated_at if stored is not None else None

    statement = build_upsert_statement(card).returning(
        *[getattr(InstrumentRecord, name) for name in INSTRUMENT_BODY_COLUMNS]
    )
    try:
        result = session.execute(statement)
    except DBAPIError as error:
        raise _write_refusal(error) from error

    returned = result.fetchall()
    # Счёт оператора — число **возвращённых** строк, а не `rowcount`: второй счёт того же
    # факта без опоры на драйвер (прецедент `ADR-098` п. 9, `ADR-105` п. 5).
    touched = len(returned)

    if not existed:
        if touched == 0:
            raise InstrumentDataError(
                f"{INSTRUMENT_WRITE_COUNT_DIVERGED}: вставка {uid!r} не вернула строку"
            )
        if touched != 1:
            raise InstrumentDataError(
                f"{INSTRUMENT_WRITE_COUNT_DIVERGED}: вставка {uid!r} дала rowcount={touched}"
            )
        return InstrumentWriteReport(
            uid=uid, verdict=INSTRUMENT_INSERTED, reason="", touched=touched
        )

    if touched == 0:
        # Охрана не пустила правку. Вердикт «не трогали» обязан называть причину одной из трёх
        # причин, иначе «охрана сработала» неотлично от «охраны нет» (`ADR-107` п. 5).
        return InstrumentWriteReport(
            uid=uid,
            verdict=INSTRUMENT_KEPT,
            reason=_kept_reason(card, stored_confirmation),
            touched=touched,
        )

    if touched != 1:
        raise InstrumentDataError(
            f"{INSTRUMENT_WRITE_COUNT_DIVERGED}: ряд {uid!r} вернут оператором в количестве "
            f"{touched} строк"
        )
    if _returned_body(returned[0]) == body_before:
        raise InstrumentDataError(
            f"{INSTRUMENT_WRITE_COUNT_DIVERGED}: ряд {uid!r} вернут оператором при равном теле "
            "— правки не было, а оператор её доложил"
        )
    return InstrumentWriteReport(uid=uid, verdict=INSTRUMENT_REPLACED, reason="", touched=touched)


def _kept_reason(card: InstrumentCard, stored_confirmation: datetime | None) -> str:
    """Причина «строку не трогали» — одна из трёх, и каждая достижима отдельно (`ADR-107` п. 5).

    Порядок проверок значим: сначала «стирается подтверждение», затем «подтверждение старее»,
    и только потом «тело совпало». Ряд мог быть одновременно равным по телу и старым по
    подтверждению — и вторая причина сильнее, потому что объясняет, почему правку не стоит
    делать и в следующий раз.
    """
    delivered = card.confirmed_at
    if delivered is None and stored_confirmation is not None:
        return INSTRUMENT_KEPT_CONFIRMATION_ERASE
    if (
        stored_confirmation is not None
        and delivered is not None
        and stored_confirmation > delivered
    ):
        return INSTRUMENT_KEPT_STALE_CONFIRMATION
    return INSTRUMENT_KEPT_EQUAL_BODY


# --- читающая половина ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InstrumentReadReport:
    """Прочитанные карточки и независимый счёт строк: список и `count(*)` обязаны сойтись."""

    cards: tuple[InstrumentCard, ...]
    counted: int

    def __post_init__(self) -> None:
        if len(self.cards) != self.counted:
            raise InstrumentDataError(
                f"{INSTRUMENT_READ_COUNT_DIVERGED}: карточек {len(self.cards)}, "
                f"счётчик {self.counted}"
            )


def read_instrument_card(session: Session, uid: object) -> InstrumentCard | None:
    """Карточка по `uid`; пустой `uid` — отказ вызова, а не «ряда нет».

    «Ряда нет» и «ряд есть, но он неприменим» — разные находки: вторая называется словом
    `INSTRUMENT_CARD_REFUSAL` внутри `row_to_card`, и допуск не вправе превращать её в
    «инструмент не допущен» (`ADR-100` п. 6).
    """
    wanted = _require_uid(uid, word=INSTRUMENT_ARG_UID_BLANK, error=InstrumentSetupError)
    record = _read_card(session, wanted)
    if record is None:
        return None
    card = row_to_card(record)
    if card.uid != wanted:
        raise InstrumentDataError(
            f"{INSTRUMENT_KEY_MISMATCH}: прочитан ряд {card.uid!r} на запрос {wanted!r}"
        )
    return card


def read_instrument_cards(session: Session, uids: Sequence[str]) -> InstrumentReadReport:
    """Карточки по перечню `uid` **одним** обращением; пустой перечень — отказ вызова.

    Чтение сверяется двумя счётами: списком и `count(*)` по тому же предикату
    (`INSTRUMENT_READ_COUNT_DIVERGED`). Построчных обращений слой не делает — по той же
    причине, что и агрегат `ADR-050` п. 3.
    """
    wanted = tuple(
        _require_uid(uid, word=INSTRUMENT_ARG_UID_BLANK, error=InstrumentSetupError) for uid in uids
    )
    if not wanted:
        raise InstrumentSetupError(f"{INSTRUMENT_ARG_UIDS_EMPTY}: перечень uid пуст")
    records = session.scalars(
        select(InstrumentRecord)
        .where(InstrumentRecord.uid.in_(wanted))
        .order_by(InstrumentRecord.uid)
    ).all()
    counted = int(
        session.scalar(
            select(func.count())
            .select_from(InstrumentRecord)
            .where(InstrumentRecord.uid.in_(wanted))
        )
        or 0
    )
    cards = tuple(row_to_card(record) for record in records)
    report = InstrumentReadReport(cards=cards, counted=counted)
    if any(card.uid not in wanted for card in report.cards):
        raise InstrumentDataError(
            f"{INSTRUMENT_KEY_MISMATCH}: прочитан ряд вне запрошенного перечня"
        )
    return report


def count_instrument_cards(session: Session) -> int:
    """Число рядов каталога — одним `count(*)` (нужно живой пробе числа строк)."""
    return int(session.scalar(select(func.count()).select_from(InstrumentRecord)) or 0)


__all__ = [
    "INSTRUMENT_ALL_REFUSALS",
    "INSTRUMENT_BODY_COLUMNS",
    "INSTRUMENT_CARD_TO_COLUMN",
    "INSTRUMENT_CONSTRAINT_WORDS",
    "INSTRUMENT_DB_REFUSALS",
    "INSTRUMENT_INSERTED",
    "INSTRUMENT_KEPT",
    "INSTRUMENT_KEPT_REASONS",
    "INSTRUMENT_KEY_COLUMNS",
    "INSTRUMENT_READ_REFUSALS",
    "INSTRUMENT_REPLACED",
    "INSTRUMENT_WRITE_REFUSALS",
    "INSTRUMENT_WRITE_VERDICTS",
    "NAME_MAX_CHARS",
    "InstrumentCard",
    "InstrumentCarrierError",
    "InstrumentDataError",
    "InstrumentReadReport",
    "InstrumentSetupError",
    "InstrumentWriteReport",
    "build_upsert_statement",
    "card_to_values",
    "check_card",
    "count_instrument_cards",
    "read_instrument_card",
    "read_instrument_cards",
    "row_to_card",
    "write_instrument_card",
]
