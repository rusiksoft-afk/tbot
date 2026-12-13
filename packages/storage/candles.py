"""Носитель строк рыночных данных: повторная доставка той же свечи не создаёт дублей.

Задача `T-204`, срез `R1`. Основание —
`docs/adr/ADR-098-candles-partitioned-rows-upsert-and-monthly-partition-carrier-gate.md`:
`TZ` §4.4 (отношение `candles`, разложенное по месяцам; «повторная доставка той же свечи не
создаёт дублей — `INSERT … ON CONFLICT (instrument_uid, interval, ts) DO UPDATE`»),
`REQ-market-data-03` («строки с одинаковым `instrument_uid + interval + ts` не создают дублей»),
`AC-market-data-03` (дубль ряда и ряд вне закрытой свечи отклонены), `REQ-storage-02` (цены —
`NUMERIC`, без вещественных типов).

Отношение (`packages/storage/models.py`, ревизия `0013`) держит три вещи: первичный ключ
`(uid, interval, ts)`, что партиционирование возможно вообще, и четыре CHECKа формы ряда.
Здесь живут правила, которых в схеме быть не может:

1. **Порядок замены строки.** `ON CONFLICT DO UPDATE … WHERE` допускает правку только в двух
   случаях: хранимая строка ещё не подтверждена источником, или подтверждена новая. Иначе
   закрытая свеча не может быть понижена до незакрытой и не может «улучшить» себя задним числом
   (§4.4, `REQ-market-data-03`, `ADR-098` п. 5). У схемы такого правила нет и быть не должно:
   `is_complete` — обычная колонка, и `UPDATE` роли-владельца её не касается.
2. **Границы значений числа, а не только их имена.** `numeric(20,8)` при вставке с десятью
   знаками после запятой **округлит** цену молча: хранимое значение перестанет совпадать с
   переданным, и сверка «строка не менялась» станет ложью. Поэтому слой отказывает раньше базы
   (`CANDLE_PRICE_SCALE_EXCEEDS_COLUMN`, `CANDLE_PRICE_DIGITS_EXCEED_COLUMN`) и отдельно
   отказывает `NaN`/`Inf` — `numeric` хранит `NaN`, а сравнение `low <= high` на `NaN` истинно
   не становится и `CHECK` его не ловит (`ADR-098` п. 4).
3. **Слово о причине, а не код.** Отказ базы читается по `sqlstate` и diagnostics: отсутствие
   партиции для момента — это `23514` без имени ограничения, и называть его «нарушением CHECK»
   нельзя: читателю нужно слово `CANDLE_WRITE_NO_PARTITION` и указание на
   `packages/storage/partitions.py` (`ADR-085` п. 12 — нераспознанный род называется отдельно).

Чего этот срез **не** делает (и не изображает сделанным):

- **партиций не создаёт**: здесь нет ни `CREATE TABLE`, ни `CREATE INDEX`. Момент вне покрытого
  месяца — отказ с словом, а не тихая попытка создать партицию: у роли приложения `CREATE` на
  схему `public` отозван (`ADR-018`, замер `42501` на площадке 2026-11-22), и писатель рядов не
  может быть тем, кто меняет форму отношения. Партиции — `packages/storage/partitions.py`
  (`ensure_partitions`), роль-владелица схемы, `ADR-098` п. 6;
- **батча и `COPY` нет**: один ряд — два обращения (чтение до записи и запись с `RETURNING`),
  третий — когда запись не состоялась. Загрузчик истории (`T-206`) вправе собрать свой путь
  пачкой; здесь названа стоимость, а не оптимизация (`ADR-098` п. 9);
- **каталога инструментов нет**: колонка `uid` не ссылается на отношение `instruments` — его в
  схеме нет (`T-203`), и выдумывать его состав этим срезом нельзя (`ADR-098` п. 9);
- **ряда метрик и имени события `§8.7` не заводилось**: писателей строк нет (`T-205`, `T-206`),
  а реестр `ADR-039` требует названный источник (`ADR-098` п. 9);
- **числа закрытых перечней `interval` и `source` здесь нет**: их держит слой источника данных
  (§3.7 для интервалов) и будущие писатели; второй перечень в носителе строк обязательно
  разошёлся бы с первым (тот же приём, что `ADR-095` п. 3).

Дисциплина счёта: запись сверяется **двумя** независимыми наблюдениями — строкой, прочитанной до
записи, и строкой, которую вернул сам оператор записи (`RETURNING`). Если оператор сказал «строку
не трогали», а до записи строки не было, или наоборот — это расхождение счётчиков
(`CANDLE_WRITE_COUNT_DIVERGED`), а не «повезло».
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from datetime import datetime
from decimal import Decimal
from typing import Any, Final

from sqlalchemy import Tuple, and_, func, select
from sqlalchemy.dialects.postgresql import Insert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from packages.storage.models import CandleRecord
from packages.storage.partitions import MIN_PARTITION_MOMENT

#: Код PostgreSQL «нарушение ограничения проверки» — тем же кодом база отвечает и на `CHECK`,
#: и на «нет партиции для строки» (`ADR-098` п. 6). Различает их только текст диагностики, и
#: разбор по подстроке назван явно: молча сваливать два разных отказа в одно слово нельзя.
SQLSTATE_CHECK_VIOLATION: Final = "23514"

#: Колонки ключа ряда — ровно тот `conflict_target`, который требует §4.4 и который держит
#: первичный ключ `pk_candles`. Одно место: модель, ревизия `0013` и разбор отказа здесь.
CANDLE_KEY_COLUMNS: Final[tuple[str, ...]] = ("uid", "interval", "ts")

#: Всё тело ряда — порядок колонок `RETURNING`. Выведено из полей `CandleRow` после его
#: объявления (`CANDLE_ROW_FIELDS` ниже): второго перечня колонок в слое быть не может.

#: Колонки, которые оператор записи правит при законной замене. Ключ в набор не входит:
#: правка ключа перенесла бы строку в другую партицию и сделала бы повтор невидимым.
CANDLE_PAYLOAD_COLUMNS: Final[tuple[str, ...]] = (
    "open",
    "high",
    "low",
    "close",
    "volume",
    "is_complete",
    "source",
)

# Границы колонки цены: `numeric(20,8)` из §4.4. Числа живут здесь, а не в базе, потому что
# база на превышение разряда округляет молча (`ADR-098` п. 4).
PRICE_PRECISION_DIGITS: Final = 20
PRICE_SCALE_DIGITS: Final = 8

#: Потолок `bigint` (§4.4: `volume bigint`). Отрицательный объём отсекает CHECK схемы, а
#: превышение потолокa — только слой: база ответила бы `22003`, а не именем правила.
BIGINT_MAX: Final = 9_223_372_036_854_775_807

#: Максимальная длина `uid`, `interval` и `source`. `text` в схеме потолком не ограничен, и
#  второй границы в базе нет: держит её только слой (названо `ADR-098` п. 4).
NAME_MAX_CHARS: Final = 200

# --- слова отказа ряда ---------------------------------------------------------------------

CANDLE_UID_BLANK: Final = "CANDLE_UID_BLANK"
CANDLE_INTERVAL_BLANK: Final = "CANDLE_INTERVAL_BLANK"
CANDLE_SOURCE_BLANK: Final = "CANDLE_SOURCE_BLANK"
CANDLE_NAME_TOO_LONG: Final = "CANDLE_NAME_TOO_LONG"
CANDLE_MOMENT_NOT_AWARE: Final = "CANDLE_MOMENT_NOT_AWARE"
CANDLE_MOMENT_BEFORE_FLOOR: Final = "CANDLE_MOMENT_BEFORE_FLOOR"
CANDLE_PRICE_NOT_DECIMAL: Final = "CANDLE_PRICE_NOT_DECIMAL"
CANDLE_PRICE_NOT_FINITE: Final = "CANDLE_PRICE_NOT_FINITE"
CANDLE_PRICE_SCALE_EXCEEDS_COLUMN: Final = "CANDLE_PRICE_SCALE_EXCEEDS_COLUMN"
CANDLE_PRICE_DIGITS_EXCEED_COLUMN: Final = "CANDLE_PRICE_DIGITS_EXCEED_COLUMN"
CANDLE_PRICE_NEGATIVE: Final = "CANDLE_PRICE_NEGATIVE"
CANDLE_RANGE_REVERSED: Final = "CANDLE_RANGE_REVERSED"
CANDLE_VOLUME_NOT_INTEGER: Final = "CANDLE_VOLUME_NOT_INTEGER"
CANDLE_VOLUME_NEGATIVE: Final = "CANDLE_VOLUME_NEGATIVE"
CANDLE_VOLUME_OUT_OF_BIGINT: Final = "CANDLE_VOLUME_OUT_OF_BIGINT"
CANDLE_FLAG_NOT_BOOLEAN: Final = "CANDLE_FLAG_NOT_BOOLEAN"

CANDLE_ROW_REFUSALS: Final[tuple[str, ...]] = (
    CANDLE_UID_BLANK,
    CANDLE_INTERVAL_BLANK,
    CANDLE_SOURCE_BLANK,
    CANDLE_NAME_TOO_LONG,
    CANDLE_MOMENT_NOT_AWARE,
    CANDLE_MOMENT_BEFORE_FLOOR,
    CANDLE_PRICE_NOT_DECIMAL,
    CANDLE_PRICE_NOT_FINITE,
    CANDLE_PRICE_SCALE_EXCEEDS_COLUMN,
    CANDLE_PRICE_DIGITS_EXCEED_COLUMN,
    CANDLE_PRICE_NEGATIVE,
    CANDLE_RANGE_REVERSED,
    CANDLE_VOLUME_NOT_INTEGER,
    CANDLE_VOLUME_NEGATIVE,
    CANDLE_VOLUME_OUT_OF_BIGINT,
    CANDLE_FLAG_NOT_BOOLEAN,
)

# --- слова исхода и причины записи ---------------------------------------------------------

CANDLE_WRITTEN: Final = "CANDLE_WRITTEN"
CANDLE_REPLACED: Final = "CANDLE_REPLACED"
CANDLE_KEPT: Final = "CANDLE_KEPT"

CANDLE_WRITE_VERDICTS: Final[tuple[str, ...]] = (CANDLE_WRITTEN, CANDLE_REPLACED, CANDLE_KEPT)

CANDLE_WRITTEN_NEW_ROW: Final = "CANDLE_WRITTEN_NEW_ROW"
CANDLE_REPLACED_BY_SOURCE: Final = "CANDLE_REPLACED_BY_SOURCE"
CANDLE_KEPT_EQUAL_REDELIVERY: Final = "CANDLE_KEPT_EQUAL_REDELIVERY"
CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED: Final = "CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED"
CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN: Final = "CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN"

CANDLE_WRITE_REASONS: Final[tuple[str, ...]] = (
    CANDLE_WRITTEN_NEW_ROW,
    CANDLE_REPLACED_BY_SOURCE,
    CANDLE_KEPT_EQUAL_REDELIVERY,
    CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED,
    CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN,
)

# --- слова отказа записи -------------------------------------------------------------------

CANDLE_WRITE_NO_PARTITION: Final = "CANDLE_WRITE_NO_PARTITION"
CANDLE_WRITE_CONSTRAINT_UNRECOGNIZED: Final = "CANDLE_WRITE_CONSTRAINT_UNRECOGNIZED"
CANDLE_WRITE_ROW_VANISHED: Final = "CANDLE_WRITE_ROW_VANISHED"
CANDLE_WRITE_COUNT_DIVERGED: Final = "CANDLE_WRITE_COUNT_DIVERGED"

CANDLE_WRITE_REFUSALS: Final[tuple[str, ...]] = (
    CANDLE_WRITE_NO_PARTITION,
    CANDLE_WRITE_CONSTRAINT_UNRECOGNIZED,
    CANDLE_WRITE_ROW_VANISHED,
    CANDLE_WRITE_COUNT_DIVERGED,
)

# --- слова отказа чтения -------------------------------------------------------------------

CANDLE_WINDOW_REVERSED: Final = "CANDLE_WINDOW_REVERSED"
CANDLE_READ_COUNT_UNMEASURED: Final = "CANDLE_READ_COUNT_UNMEASURED"

CANDLE_READ_REFUSALS: Final[tuple[str, ...]] = (
    CANDLE_WINDOW_REVERSED,
    CANDLE_READ_COUNT_UNMEASURED,
)

#: Фраза, которой PostgreSQL отвечает на «нет партиции для строки» (текст ошибки базы:
#: `no partition of relation "candles" found for row`, код `23514`). Одно написание у двух мест:
#: разбор здесь и проверка контракта, что второе написание в слое не появилось.
NO_PARTITION_PHRASE: Final = "no partition of relation"


class CandleRowError(Exception):
    """Отказ носителя строк рыночных данных.

    Причина — всегда слово из закрытого перечня (`CANDLE_ROW_REFUSALS`,
    `CANDLE_WRITE_REFUSALS`, `CANDLE_READ_REFUSALS`); оно читается машиной, и ветвь отказа
    обязана называть своё слово, иначе снятая проверка остаётся зелёной (`ADR-089` приём
    `DATASET_GUARD_MARKS`).
    """

    def __init__(self, reason: str, detail: str) -> None:
        if reason not in (CANDLE_ROW_REFUSALS + CANDLE_WRITE_REFUSALS + CANDLE_READ_REFUSALS):
            # Отказ без слова из перечня — дефект слоя: перечни закрыты, и «новое слово на месте»
            # ровно то, из- чего второй набор причин расходится с первым.
            raise ValueError(f"причина отказа вне закрытого перечня: {reason!r}")
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class CandleRow:
    """Ряд рыночных данных в терминах слоя: `(uid, interval, ts)` плюс тело свечи.

    Проверка проходит конструктор, а не «перед записью»: рядом нельзя выразить состояние,
    которое схема отвергла бы молча (цена не `Decimal`, момент без пояса, перевёрнутый
    диапазон). Типы аннотированы, но проверяются и значениями: вызывающий слой приходит из
    брокера и из JSON, где `float` и наивная дата — законные находки чужого слоя.
    """

    uid: str
    interval: str
    ts: datetime
    open: Decimal
    high: Decimal
    low: Decimal
    close: Decimal
    volume: int | None = None
    is_complete: bool = True
    source: str | None = None

    def __post_init__(self) -> None:
        _require_name(self.uid, "uid")
        _require_name(self.interval, "interval")
        if self.source is not None:
            _require_name(self.source, "source")
        _require_moment(self.ts, "ts")
        for name in ("open", "high", "low", "close"):
            _require_price(getattr(self, name), name)
        if self.low > self.high:
            raise CandleRowError(
                CANDLE_RANGE_REVERSED,
                f"low={self.low} выше high={self.high}: схема отвергает это ограничением "
                "`ck_candles_range_ordered`, а индикаторный слой и модель исполнения "
                "(ADR-059) считают эти две цены границами",
            )
        if self.volume is not None:
            _require_volume(self.volume)
        if not isinstance(self.is_complete, bool):
            raise CandleRowError(
                CANDLE_FLAG_NOT_BOOLEAN,
                f"is_complete = {self.is_complete!r}: признак закрытости — `boolean`, а не "
                "ноль и не строка; отбор закрытых свечей живёт одной точкой "
                "`packages/indicators/series.py` (ADR-056 п. 5)",
            )

    def as_values(self) -> dict[str, Any]:
        """Колонки отношения для оператора записи — ключ и тело, без `id` (его нет у ряда)."""
        return {name: getattr(self, name) for name in CANDLE_KEY_COLUMNS + CANDLE_PAYLOAD_COLUMNS}

    def __repr__(self) -> str:
        """`repr()` называет ключ ряда, закрытие и признак закрытости — не весь набор цен.

        Рядов рыночных данных тысячи, и они попадают в журналы отладки и в исключения
        SQLAlchemy. Полный набор цен секретом не является, но в публичном артефакте прогонов
        он ничего не объясняет, а опознаёт ряд ровно его ключ (`ADR-019`).
        """
        return (
            f"CandleRow(uid={self.uid!r}, interval={self.interval!r}, "
            f"ts={self.ts.isoformat()!r}, close={self.close!r}, "
            f"is_complete={self.is_complete!r})"
        )


#: Порядок колонок `RETURNING` — тот же перечень, что поля ряда: второго перечня колонок в слое
#: нет, и именно поэтому `open`/`high`/`low`/`close` не могут разойтись с `as_values()`.
CANDLE_ROW_FIELDS: Final[tuple[str, ...]] = tuple(item.name for item in fields(CandleRow))


def _require_name(value: object, column: str) -> str:
    """Непустое имя ряда без пробелов по краям — то же, что проверяет CHECK схемы.

    Слово отказа поднимается именованной константой той же клетки: пустой `uid`, пустой
    `interval` и пустой `source` — разные находки, и у читателя отказа должен быть шанс их
    различить. Ветви заперты проверкой закрытых перечней (`ADR-098` п. 5): слово, которое не
    выставляет ни одна ветвь, — мёртвая запись в перечне.
    """
    if not isinstance(value, str) or not value.strip():
        if column == "uid":
            raise CandleRowError(CANDLE_UID_BLANK, _blank_name_text(column, value))
        if column == "interval":
            raise CandleRowError(CANDLE_INTERVAL_BLANK, _blank_name_text(column, value))
        raise CandleRowError(CANDLE_SOURCE_BLANK, _blank_name_text(column, value))
    if len(value) > NAME_MAX_CHARS:
        raise CandleRowError(
            CANDLE_NAME_TOO_LONG,
            f"{column} содержит {len(value)} знаков при потолке {NAME_MAX_CHARS}: колонка `text`"
            " потолка не имеет, и держит границу только слой",
        )
    return value.strip()


def _blank_name_text(column: str, value: object) -> str:
    """Общая формулировка отказа для трёх имён ряда — одно место, а не три копии текста."""
    return (
        f"{column} = {value!r}: пустое имя ряда нельзя ни отличить от другого ряда, ни "
        "исправить выборкой; схема удерживает это ограничением `ck_candles_*_not_blank`"
    )


def _require_moment(value: object, column: str) -> None:
    """Момент ряда обязан быть с поясом и не раньше_policyного пола партиций."""
    if not isinstance(value, datetime):
        raise CandleRowError(
            CANDLE_MOMENT_NOT_AWARE,
            f"{column} = {value!r}: момент ряда обязан быть `datetime`",
        )
    if value.tzinfo is None or value.utcoffset() is None:
        raise CandleRowError(
            CANDLE_MOMENT_NOT_AWARE,
            f"{column} = {value!r}: момент без пояса. Колонка — `timestamptz`, и база приняла "
            "бы такое значение, выставив часовой пояс сессии: один и тот же ряд лёг бы в разные "
            "партиции в зависимости от настройки соединения (TZ §2.7, §4 «общие правила»)",
        )
    if value < MIN_PARTITION_MOMENT:
        raise CandleRowError(
            CANDLE_MOMENT_BEFORE_FLOOR,
            f"{column} = {value.isoformat()} раньше пола ряда {MIN_PARTITION_MOMENT.isoformat()}:"
            " моменты до него — почти всегда ошибка разрядности (секунды вместо микросекунд),"
            " и такая строка заняла бы партицию 1970-го года, которую никто не просил",
        )


def _require_price(value: object, column: str) -> None:
    """Цена — положительный `Decimal` внутри `numeric(20,8)`; `float` отвергается сразу."""
    if isinstance(value, bool) or not isinstance(value, Decimal):
        raise CandleRowError(
            CANDLE_PRICE_NOT_DECIMAL,
            f"{column} = {value!r} ({type(value).__name__}): §4.4 и `REQ-storage-02` требуют"
            " `numeric`; `float` не просто «другой тип» — он не передаёт десятичную дробь точно"
            " и в базу попал бы уже округлённым значением",
        )
    if not value.is_finite():
        raise CandleRowError(
            CANDLE_PRICE_NOT_FINITE,
            f"{column} = {value}: `numeric` хранит `NaN` и знаковую бесконечность, а сравнение "
            "с ними не истинно и не ложно — `CHECK` схемы их не отсекает, и перевёрнутый "
            "диапазон цен прошёл бы как «ограничение не сработало»",
        )
    if value < 0:
        raise CandleRowError(
            CANDLE_PRICE_NEGATIVE,
            f"{column} = {value}: отрицательная цена ряда невозможна; нулевая законна "
            "(часть инструментов отвечает нулём), а отрицательная — дефект источника",
        )
    exponent = value.as_tuple().exponent
    if isinstance(exponent, int) and -exponent > PRICE_SCALE_DIGITS:
        raise CandleRowError(
            CANDLE_PRICE_SCALE_EXCEEDS_COLUMN,
            f"{column} = {value}: после запятой {-exponent} знаков при колонке "
            f"`numeric(20,{PRICE_SCALE_DIGITS})`. База не отказала бы — она **округлила** бы"
            " цену молча, и хранимое значение перестало бы совпадать с переданным "
            "(`ADR-098` п. 4); правку границ держит отдельная проверка",
        )
    digits = len(value.to_integral_value().as_tuple().digits)
    if digits > PRICE_PRECISION_DIGITS - PRICE_SCALE_DIGITS:
        raise CandleRowError(
            CANDLE_PRICE_DIGITS_EXCEED_COLUMN,
            f"{column} = {value}: целая часть из {digits} знаков помещается в разряд"
            f" {PRICE_PRECISION_DIGITS - PRICE_SCALE_DIGITS} колонки"
            f" `numeric({PRICE_PRECISION_DIGITS},{PRICE_SCALE_DIGITS})`",
        )


def _require_volume(value: object) -> None:
    """Объём — целое `bigint` без знака «меньше нуля» и без `bool`."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise CandleRowError(
            CANDLE_VOLUME_NOT_INTEGER,
            f"volume = {value!r} ({type(value).__name__}): §4.4 — `volume bigint`; дробный"
            " объём округлён был бы базой, а `bool` — не число рядов лотов",
        )
    if value < 0:
        raise CandleRowError(
            CANDLE_VOLUME_NEGATIVE,
            f"volume = {value}: отрицательный объём схема отвергает ограничением"
            " `ck_candles_volume_non_negative`; слой отказывает раньше, чтобы не прерывать"
            " транзакт вызывающего слоя",
        )
    if value > BIGINT_MAX:
        raise CandleRowError(
            CANDLE_VOLUME_OUT_OF_BIGINT,
            f"volume = {value} выше потолка `bigint` ({BIGINT_MAX}): база ответила бы `22003`"
            " без имени правила",
        )


@dataclass(frozen=True)
class CandleWriteOutcome:
    """Что сталося с рядом после законной попытки записи — вердиктом, причиной и строкой.

    `stored` — строка отношения **после** оператора записи: при `CANDLE_KEPT` это прежняя
    хранимая строка (её не тронули), при двух других — переданная. Пустым вердикт не бывает:
    «не знаем, что произошло» здесь — отказ (`CANDLE_WRITE_ROW_VANISHED`,
    `CANDLE_WRITE_COUNT_DIVERGED`), а не вердикт.
    """

    verdict: str
    reason: str
    stored: CandleRow
    changed: bool

    def __post_init__(self) -> None:
        if self.verdict not in CANDLE_WRITE_VERDICTS:
            raise ValueError(f"вердикт записи вне закрытого перечня: {self.verdict!r}")
        if self.reason not in CANDLE_WRITE_REASONS:
            raise ValueError(f"причина записи вне закрытого перечня: {self.reason!r}")


def _read_candle(session: Session, uid: str, interval: str, ts: datetime) -> CandleRow | None:
    """Прочитать строку по полному ключу — ровно одно обращение, партиция отсекается по `ts`."""
    record = session.execute(
        select(CandleRecord).where(
            CandleRecord.uid == uid,
            CandleRecord.interval == interval,
            CandleRecord.ts == ts,
        )
    ).scalar_one_or_none()
    return None if record is None else _row_from_record(record)


def _row_from_record(record: CandleRecord) -> CandleRow:
    """Строка отношения в терминах слоя. Проверка конструктора проходит и на чтении."""
    return CandleRow(
        uid=record.uid,
        interval=record.interval,
        ts=record.ts,
        open=record.open,
        high=record.high,
        low=record.low,
        close=record.close,
        volume=record.volume,
        is_complete=record.is_complete,
        source=record.source,
    )


def build_upsert_statement(row: CandleRow) -> Insert:
    """Собрать один оператор `INSERT … ON CONFLICT … DO UPDATE SET … WHERE … RETURNING`.

    Предикат `WHERE` решает, можно ли править хранимую строку (`ADR-098` п. 5). Он склеен из
    двух условий, и оба обязаны быть в операторе:

    1. `candles.is_complete IS NOT true` — правит только **неподтверждённую** хранимую строку.
       Подтверждённая (закрытая) свеча не правится ничем: ни незакрытой доставкой (это понижение,
       §4.4: незакрытая свеча не участвует в сигналах и в бэктесте), ни «уточнёнными» ценами —
       иначе значения уже отданного ряда перестали бы быть детерминированными (`AC-market-data-03`)
       и прогон `ADR-056` перестал бы воспроизводиться.
    2. `(...) IS DISTINCT FROM (...)` по всем семи колонкам тела — правкой считается только
       различие значений. Без этого условия повтор равного ряда выглядит как изменённая строка:
       оператор вернул строку, база записала новый виток тех же значений — и слой назвал бы замену
       там, где замены не было, либо отказался бы (`CANDLE_WRITE_COUNT_DIVERGED`) на законной
       повторной доставке. Кортежи сравнения строятся из того же перечня `CANDLE_PAYLOAD_COLUMNS`,
       что и `SET`: второй список колонок тела разошёлся бы с ним молча.

    Начертание предиката фиксирует оффлайновая проверка текстом скомпилированного оператора:
    инвертированные и неполные варианты живая база принимает молча и называет правку исполненной —
    это измерено прогонами `CI 49175819044` (понесло понижение) и `CI 49178445267` (понесло правку
    подтверждённого ряда другим значением цены) на шаге «ряды свечей и партиции по месяцам на
    живой базе».

    Публично, но не для вызова из других слоёв: исполнитель — `upsert_candle`, а этот сборщик
    нужен оффлайновой сверке. Оператор собран отдельно от исполнения (`.returning()`
    навешивает исполнитель), а оффлайновая
    половинка сверяет его **текст**, не
    подходя к базе: два счёта одного правила (текстовый и живой). Иначе «правило в слое»
    неотлично от «правило задумано»: инвертированный предикат
    (`excluded.is_complete IS NOT true`) живая база принимает молча и называет правку исполненной
    — это измерено первым живым прогоном `CI 49175819044` на шаге «ряды свечей и партиции по
    месяцам на живой базе», где закрытая свеча понизилась до незакрытой, а вердикт слоя назвал
    правку заменой.
    """
    inserted = pg_insert(CandleRecord).values(**row.as_values())
    # `excluded` — именованная ссылка на строку, которую оператор пытался бы вставить.
    excluded = inserted.excluded
    return inserted.on_conflict_do_update(
        index_elements=list(CANDLE_KEY_COLUMNS),
        set_={name: getattr(excluded, name) for name in CANDLE_PAYLOAD_COLUMNS},
        where=and_(
            CandleRecord.is_complete.isnot(True),
            # Кортежи строятся из одного перечня `CANDLE_PAYLOAD_COLUMNS`: сравнение обязано
            # читать ровно те же колонки, что `SET`, — второй список колонок тела разошёлся бы
            # с ним молча.
            Tuple(
                *[getattr(CandleRecord, name) for name in CANDLE_PAYLOAD_COLUMNS]
            ).is_distinct_from(
                Tuple(*[getattr(excluded, name) for name in CANDLE_PAYLOAD_COLUMNS])
            ),
        ),
    )


def upsert_candle(session: Session, row: CandleRow) -> CandleWriteOutcome:
    """Доставить ряд: вставить, заменить или оставить — вердиктом и строкой отношения.

    Один ряд — один оператор `INSERT … ON CONFLICT (uid, interval, ts) DO UPDATE SET … WHERE`
    (§4.4). `WHERE` допускает правку, только если хранимая строка не подтверждена источником
    или подтверждена новая: закрытая свеча не понижается до незакрытой, и правка «уточнёнными»
    значениями по закрытой свече невозможна (`ADR-098` п. 5).

    До оператора читается хранимая строка, после — оператор сам возвращает итог (`RETURNING`).
    Два наблюдения обязаны сойтись: «строки не было» + «оператор ничего не вернул» — отказ,
    «строка была» + «оператор вернул изменённую строку» при правиле `WHERE`, которое запрещало
    правку, — тоже отказ.

    Транзакт носитель не открывает и не коммитит: решение за вызывающим слоем (тот же порядок,
    что `append_tape_row`). После отказа базы транзакт прерван, и повторять попытку в нём
    бессмысленно — это обязанность вызывающего слоя, а не здесь.
    """
    stored_before = _read_candle(session, row.uid, row.interval, row.ts)
    statement = build_upsert_statement(row).returning(
        *[getattr(CandleRecord, name) for name in CANDLE_ROW_FIELDS]
    )

    try:
        result = session.execute(statement)
    except DBAPIError as error:
        raise _write_refusal(row, stored_before, error) from error

    returned = result.fetchall()
    if len(returned) > 1:
        raise CandleRowError(
            CANDLE_WRITE_COUNT_DIVERGED,
            f"оператор записи ряда {row.uid}/{row.interval}/{row.ts.isoformat()} вернул "
            f"{len(returned)} строк вместо одной или нуля: полный ключ не может указывать на "
            "несколько строк отношения",
        )

    if not returned:
        # Оператор сказал «не трогали». Причина одна: `WHERE` не пропустил правку закрытой
        # строки — либо значения совпали. Строку обязан найти повторный выбор по ключу.
        stored_after = _read_candle(session, row.uid, row.interval, row.ts)
        if stored_after is None:
            raise CandleRowError(
                CANDLE_WRITE_ROW_VANISHED,
                f"оператор записи не изменил ряд {row.uid}/{row.interval}/"
                f"{row.ts.isoformat()}, и повторная выборка по полному ключу строки не нашла: "
                "ряд исчез между наблюдениями, а не «его никогда не было»",
            )
        reason = _kept_reason(row, stored_after)
        return CandleWriteOutcome(
            verdict=CANDLE_KEPT, reason=reason, stored=stored_after, changed=False
        )

    record = returned[0]
    stored_after = CandleRow(
        uid=record.uid,
        interval=record.interval,
        ts=record.ts,
        open=record.open,
        high=record.high,
        low=record.low,
        close=record.close,
        volume=record.volume,
        is_complete=record.is_complete,
        source=record.source,
    )
    if stored_before is None:
        return CandleWriteOutcome(
            verdict=CANDLE_WRITTEN,
            reason=CANDLE_WRITTEN_NEW_ROW,
            stored=stored_after,
            changed=True,
        )
    if stored_after == stored_before:
        # Оператор сказал «строка изменена», а до и после значения совпали: значит правило
        # записи работало не так, как задумано (например, `WHERE` не отсекает понижение).
        raise CandleRowError(
            CANDLE_WRITE_COUNT_DIVERGED,
            f"оператор записи сообщил об изменении ряда {row.uid}/{row.interval}/"
            f"{row.ts.isoformat()}, но хранимая строка до и после совпадает: правило "
            "`WHERE` не пропустило правку, а оператор назвал её исполненной",
        )
    return CandleWriteOutcome(
        verdict=CANDLE_REPLACED,
        reason=CANDLE_REPLACED_BY_SOURCE,
        stored=stored_after,
        changed=True,
    )


def _kept_reason(delivered: CandleRow, stored: CandleRow) -> str:
    """Почему ряд оставлен: три состояния различаются словом, а не одним общим текстом.

    Оператор сказал «не трогали», значит хранимая строка закрыта (правило `WHERE` пропустило бы
    любую незакрытую). Дальше возможно ровно три состояния, и у каждого своё слово:

    * доставлена ровно та же строка — повтор доставки (`CANDLE_KEPT_EQUAL_REDELIVERY`);
    * доставлена **незакрытая** — попытка понить закрытую свечу, и отказ называет именно её
      (`CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED`);
    * доставлена закрытая, но с другими значениями — «уточнение» закрытого ряда, которое §4.4 не
      принимает (`CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN`).

    Одно общее слово на последние два состояния называло бы «понижением» доставку уточнённых цен:
    читатель отказа увидел бы причину, которой не было (`ADR-098` п. 5).
    """
    if delivered == stored:
        return CANDLE_KEPT_EQUAL_REDELIVERY
    if delivered.is_complete is False:
        return CANDLE_KEPT_CLOSED_ROW_DOWNGRADE_REFUSED
    return CANDLE_KEPT_CLOSED_ROW_NOT_REWRITTEN


def _write_refusal(
    row: CandleRow, stored_before: CandleRow | None, error: DBAPIError
) -> CandleRowError:
    """Разбор отказа базы — словом из закрытого перечня, а не текстом драйвера.

    Порядок ветвей заперт проверкой: сначала «нет партиции» (её опознаёт фраза диагностики),
    потом прочие нарушения. Обратный порядок дал бы на отсутствующей партиции слово
    `…_CONSTRAINT_UNRECOGNIZED` — читатель искал бы нарушение ограничения, которого нет.
    """
    sqlstate = str(getattr(error.orig, "sqlstate", "") or "")
    diag = getattr(error.orig, "diag", None)
    constraint = str(getattr(diag, "constraint_name", "") or "")
    message = str(getattr(diag, "message_default", "") or getattr(error.orig, "args", ""))
    key = f"{row.uid}/{row.interval}/{row.ts.isoformat()}"

    if sqlstate == SQLSTATE_CHECK_VIOLATION and NO_PARTITION_PHRASE in message:
        hint = (
            "строку некуда положить: у отношения нет партиции на этот месяц — её заводит "
            "`packages/storage/partitions.py::ensure_partitions` ролью-владельцем схемы "
            "(у роли приложения `CREATE` на схему отозван, ADR-018)"
            if stored_before is None
            else "строку некуда положить при замене: новую версию ряда теряет та же партиция"
        )
        return CandleRowError(
            CANDLE_WRITE_NO_PARTITION,
            f"ряд {key} отклонён: {message.strip()} ({SQLSTATE_CHECK_VIOLATION}); {hint}",
        )
    return CandleRowError(
        CANDLE_WRITE_CONSTRAINT_UNRECOGNIZED,
        f"отношение `candles` отклонило ряд {key} по нарушению "
        f"{constraint or 'без имени'} (код {sqlstate or 'неизвестен'}): ожидались только "
        f"`pk_candles` и четыре CHECK формы ряда; подставлять под чужое нарушение слово "
        "«нет партиции» нельзя (`ADR-085` п. 12)",
    )


def _require_read_moment(value: datetime, column: str) -> datetime:
    """Момент границы окна — те же два требования, что у момента ряда."""
    _require_moment(value, column)
    return value


def _window_conditions(
    uid: str, interval: str, since: datetime, until: datetime
) -> tuple[Any, ...]:
    """Один предикат окна на два места — выборку и счёт (`ADR-089` приём одной формулировки)."""
    return (
        CandleRecord.uid == uid,
        CandleRecord.interval == interval,
        CandleRecord.ts >= since,
        CandleRecord.ts < until,
    )


def read_candle(session: Session, *, uid: str, interval: str, ts: datetime) -> CandleRow | None:
    """Одна свеча по полному ключу; партиция отсекается ограничением на `ts` (обзор §4.4)."""
    return _read_candle(session, uid, interval, _require_read_moment(ts, "ts"))


def read_candle_rows(
    session: Session,
    *,
    uid: str,
    interval: str,
    since: datetime,
    until: datetime,
) -> tuple[CandleRow, ...]:
    """Ряды инструмента за полуюинтервалом `[since, until)` в порядке момента.

    Границы — оба обязательны: выборка без верхней границы читает все партиции подряд, а
    «сколько партиций прочитано» при этом не измеряется ничем (`ADR-098` п. 7). Порядок задаёт
    `ts`: у индикаторного слоя ряд обязан идти по времени, а порядок вставки в партицию о
    времени ничего не говорит.
    """
    since_moment = _require_read_moment(since, "since")
    until_moment = _require_read_moment(until, "until")
    if until_moment <= since_moment:
        raise CandleRowError(
            CANDLE_WINDOW_REVERSED,
            f"окно [{since.isoformat()}, {until.isoformat()}) пусто или перевёрнуто: верхняя "
            "граница обязана быть позже нижней, иначе «рядов нет» неотлично от «окно ошибочно»",
        )
    records = (
        session.execute(
            select(CandleRecord)
            .where(and_(*_window_conditions(uid, interval, since_moment, until_moment)))
            .order_by(CandleRecord.ts)
        )
        .scalars()
        .all()
    )
    return tuple(_row_from_record(item) for item in records)


def count_candle_rows(
    session: Session,
    *,
    uid: str,
    interval: str,
    since: datetime,
    until: datetime,
) -> int:
    """Число рядов того же окна отдельным запросом — второй счёт против `read_candle_rows`.

    Тот же фильтр, что у выборки: расхождение числа и длины набора называется вызывающим
    слоем, а не прячется (тот же приём, что `count_tape_rows` у ленты `ADR-095`).
    """
    since_moment = _require_read_moment(since, "since")
    until_moment = _require_read_moment(until, "until")
    if until_moment <= since_moment:
        raise CandleRowError(
            CANDLE_WINDOW_REVERSED,
            f"окно [{since.isoformat()}, {until.isoformat()}) пусто или перевёрнуто — счёт "
            "не состоялся, и ноль здесь означал бы «рядов нет», а не «окно ошибочно»",
        )
    value = session.execute(
        select(func.count())
        .select_from(CandleRecord)
        .where(*_window_conditions(uid, interval, since_moment, until_moment))
    ).scalar_one_or_none()
    if value is None:
        raise CandleRowError(
            CANDLE_READ_COUNT_UNMEASURED,
            f"запрос числа рядов {uid}/{interval} за окно {since_moment.isoformat()}…"
            f"{until_moment.isoformat()} не вернул значения: счёт не состоялся, а не «ноль»",
        )
    return int(value)
