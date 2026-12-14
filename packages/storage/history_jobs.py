"""Носитель строк чекпойнта range-загрузки истории: повторный вызов продолжает с названной позиции.

Задача `T-206`, срез `R1`. Основание —
`docs/adr/ADR-099-history-job-checkpoint-rows-upsert-and-guarded-progress-gate.md`:
`TZ` §4.4 — строка эскиза `history_jobs(id, uid, interval, from_ts, to_ts, checkpoint_ts,`
`state, error, updated_at)`; `REQ-market-data-02` — «итеративные окна с `from/to` и `limit` …
чекпойнты в БД (`history_jobs`), устойчивость к перезапуску, дедупликация по
`(instrument_uid, interval, ts)»; `AC-market-data-02` — «повторный запуск прерванной загрузки
не создаёт дублей (уникальный индекс) и продолжает с последнего чекпойнта». Уникальный ключ
из четырёх колонок (`uid`, `interval`, `from_ts`, `to_ts`) — чтение эскиза §4.4, а требование
«уникальный индекс» названо `AC-market-data-02`. Слова «зависшая задача»
в тексте ТЗ нет: `REQ-market-data-02` требует «устойчивость к перезапуску»,
и этим срезом то читается как «у задания есть названное состояние, и из
`in_progress` есть законный выход».

Отношение (`packages/storage/models.py`, ревизия `0011`) держит уникальный ключ
`(uid, interval, from_ts, to_ts)`, положения чекпойнта внутри диапазона, связь «`failed` —
названная причина» и «`finished` — чекпойнт дошёл до `to_ts`». Здесь живут правила, которых в
схеме быть не может:

1. **Чекпойнт не понижается и не пишется впустую.** `UPDATE … WHERE` пропускает правку только
   когда новая позиция строго впереди хранимой (`HISTORY_JOB_PROGRESS_MOVED_FORWARD`). Иначе
   загрузчик, дошедший до `2024-05-10` и перезапущенный с `2024-03-01`, откатил бы прогресс и
   вторично загрузил диапазон. Повтор того же значения — не запись, а исход
   `HISTORY_JOB_PROGRESS_KEPT_EQUAL`: правки строки нет, `updated_at` не двигается.
2. **Состояние меняется только по замкнутой таблице переходов** (`HISTORY_JOB_TRANSITIONS`).
   «Готово» не может снова стать «в процессе», «встало» не может стать «готово»: иначе строка,
   остановленная отказом источника, выглядела бы закрытой загрузкой.
   `REQ-market-data-02` требует «устойчивость к перезапуску». Переход, которого
   в таблице нет, называется отдельным словом, а не отбрасывается молча.
3. **«Готово» обязано быть доказанным позицией.** `finish_history_job` требует
   `checkpoint_ts == to_ts` (`HISTORY_JOB_FINISH_WITHOUT_PROGRESS`), и ту же границу держит
   `ck_history_jobs_finished_has_progress` — два независимых счёта одного утверждения
   (`ADR-099` п. 5).
4. **Слово о причине, а не код.** Отказ базы читается по `sqlstate` и diagnostics: имя
   ограничения из диагностики называется обязательно, а неизвестное нарушение получает своё
   слово, а не слово перехода (`ADR-085` п. 12, `ADR-098` п. 7).

Дисциплина счёта: правка сверяется **двумя** независимыми наблюдениями — строкой, прочитанной до
`UPDATE`, и строкой, прочитанной после. В отличие от свечей (`ADR-098`, где вторым счётом служит
`RETURNING`), здесь охрана в `WHERE`, и «строк не затронуто» — законный исход, который обязан
быть различим: перечитывание читается с `populate_existing`, чтобы второй счёт не был значением
из карты идентичности того же процесса.

Чего этот срез **не** делает (и не изображает сделанным):

- **рядов свечей не пишет, `candles` не читает и пропусков не считает**: диапазон здесь
  объявленный (`from_ts`/`to_ts`), а сверка «диапазон покрыт рядами» — `R2` этого разреза
  (`ADR-099` п. 9);
- **конкуренции двух загрузчиков не разрешает**: база не знает, кто держит строку. Переход
  оптимистичный (`WHERE state = <то, откуда выходим>`), и если нас обошли, это называется словом
  `HISTORY_JOB_STATE_CONCURRENT_CHANGE`, а не тихой перезаписью. Выбор единственного держателя
  (замок, `pg_advisory_lock`, очередь) — контур `engine` (`T-402` `R7`); выдуманная здесь
  блокировка была бы вторым, не проверяемым ничем носителем (`ADR-099` п. 6);
- **каталога инструментов нет**: колонка `uid` не ссылается на `instruments` — отношения в схеме
  нет (`T-203`), как у `candles.uid` (`ADR-098` п. 9);
- **рядов метрик, имени события `§8.7` и планировщика не заводилось**: контура-писателя нет, а
  `REQ-market-data-02` (ретраи с экспоненциальной задержкой и максимумом) относится к слою
  источника данных (`ADR-099` п. 9);
- **перечня интервалов здесь нет**: закрытый перечень `§3.7` держит слой источника, второй
  перечень обязан разойтись с ним (приём `ADR-095` п. 3, `ADR-098` п. 3).
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from datetime import datetime
from typing import Any, Final

from sqlalchemy import ColumnElement, Update, and_, func, or_, select, update
from sqlalchemy.dialects.postgresql import Insert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from packages.storage.models import (
    HISTORY_JOB_FAILED_STATE,
    HISTORY_JOB_FINISHED_STATE,
    HISTORY_JOB_IN_PROGRESS_STATE,
    HISTORY_JOB_PENDING_STATE,
    HISTORY_JOB_UNIQUE_KEY_NAME,
    HistoryJobRecord,
)
from packages.storage.partitions import MIN_PARTITION_MOMENT

#: Код PostgreSQL «нарушение ограничения проверки» — им же база отвечает и на `CHECK` формы
#: строки, и на `ck_history_jobs_state`. Различает их имя ограничения из диагностики, и молча
#: сваливать два отказа в одно слово нельзя (`ADR-085` п. 12, `ADR-098` п. 7).
SQLSTATE_CHECK_VIOLATION: Final = "23514"

#: Четыре колонки натурального ключа §4.4 («уникальный индекс» (`AC-market-data-02`), а четыре колонки — `uid`, `interval`, `from_ts`, `to_ts` — названы эскизом §4.4). Одно
#: место: модель, ревизия `0011`, `ON CONFLICT`, охранный `WHERE` и живая проба каталога.
HISTORY_JOB_KEY_COLUMNS: Final[tuple[str, ...]] = ("uid", "interval", "from_ts", "to_ts")

#: Колонки, которые натуральному ключу не принадлежат: в них и живёт «значение» строки.
#: Переход состояния меняет только их, и второй копии перечня в модели нет намеренно.
HISTORY_JOB_PAYLOAD_COLUMNS: Final[tuple[str, ...]] = ("checkpoint_ts", "state", "error")

#: Граница длины опознавателя — та же, что у свечей (`ADR-098` п. 4: имена приносит внешний
#: слой, и неограниченная строка осела бы в выводе).
NAME_MAX_CHARS: Final = 200

#: Граница длины причины остановки: в колонку помещается код и короткая фраза нашего слоя, но не
#: дамп отказа источника. Текст отказа брокера в значения и вывод не переносится (`ADR-054` п. 6,
#: канал утечки — `ADR-043` п. 10), поэтому потолок назван и держится пробой на самой границе.
REASON_MAX_CHARS: Final = 500

# --- слова отказов: значение обязано равняться имени -------------------------------------------

HISTORY_JOB_UID_BLANK: Final = "HISTORY_JOB_UID_BLANK"
HISTORY_JOB_INTERVAL_BLANK: Final = "HISTORY_JOB_INTERVAL_BLANK"
HISTORY_JOB_NAME_TOO_LONG: Final = "HISTORY_JOB_NAME_TOO_LONG"
HISTORY_JOB_MOMENT_NOT_AWARE: Final = "HISTORY_JOB_MOMENT_NOT_AWARE"
HISTORY_JOB_MOMENT_BEFORE_FLOOR: Final = "HISTORY_JOB_MOMENT_BEFORE_FLOOR"
HISTORY_JOB_RANGE_REVERSED: Final = "HISTORY_JOB_RANGE_REVERSED"
HISTORY_JOB_PROGRESS_BEFORE_RANGE: Final = "HISTORY_JOB_PROGRESS_BEFORE_RANGE"
HISTORY_JOB_PROGRESS_AFTER_RANGE: Final = "HISTORY_JOB_PROGRESS_AFTER_RANGE"
HISTORY_JOB_STATE_UNKNOWN: Final = "HISTORY_JOB_STATE_UNKNOWN"
HISTORY_JOB_REASON_BLANK: Final = "HISTORY_JOB_REASON_BLANK"
HISTORY_JOB_REASON_TOO_LONG: Final = "HISTORY_JOB_REASON_TOO_LONG"

HISTORY_JOB_PROGRESS_NOT_ALLOWED: Final = "HISTORY_JOB_PROGRESS_NOT_ALLOWED"
HISTORY_JOB_STATE_TRANSITION_REFUSED: Final = "HISTORY_JOB_STATE_TRANSITION_REFUSED"
HISTORY_JOB_STATE_FINISHED_IS_FINAL: Final = "HISTORY_JOB_STATE_FINISHED_IS_FINAL"
HISTORY_JOB_FAILED_WITHOUT_REASON: Final = "HISTORY_JOB_FAILED_WITHOUT_REASON"
HISTORY_JOB_FINISH_WITHOUT_PROGRESS: Final = "HISTORY_JOB_FINISH_WITHOUT_PROGRESS"
HISTORY_JOB_STATE_CONCURRENT_CHANGE: Final = "HISTORY_JOB_STATE_CONCURRENT_CHANGE"
HISTORY_JOB_WRITE_ROW_VANISHED: Final = "HISTORY_JOB_WRITE_ROW_VANISHED"
HISTORY_JOB_WRITE_COUNT_DIVERGED: Final = "HISTORY_JOB_WRITE_COUNT_DIVERGED"
HISTORY_JOB_OPEN_ROW_VANISHED: Final = "HISTORY_JOB_OPEN_ROW_VANISHED"
HISTORY_JOB_OPEN_COUNT_DIVERGED: Final = "HISTORY_JOB_OPEN_COUNT_DIVERGED"
HISTORY_JOB_CONSTRAINT_VIOLATED: Final = "HISTORY_JOB_CONSTRAINT_VIOLATED"
HISTORY_JOB_CONSTRAINT_UNRECOGNIZED: Final = "HISTORY_JOB_CONSTRAINT_UNRECOGNIZED"

HISTORY_JOB_READ_COUNT_UNMEASURED: Final = "HISTORY_JOB_READ_COUNT_UNMEASURED"

# --- вердикты и причины: пары замкнуты ---------------------------------------------------------

HISTORY_JOB_OPENED: Final = "HISTORY_JOB_OPENED"
HISTORY_JOB_KEPT_EXISTING: Final = "HISTORY_JOB_KEPT_EXISTING"
HISTORY_JOB_PROGRESS_MOVED: Final = "HISTORY_JOB_PROGRESS_MOVED"
HISTORY_JOB_PROGRESS_KEPT: Final = "HISTORY_JOB_PROGRESS_KEPT"
HISTORY_JOB_STATE_CHANGED: Final = "HISTORY_JOB_STATE_CHANGED"
HISTORY_JOB_STATE_KEPT: Final = "HISTORY_JOB_STATE_KEPT"

HISTORY_JOB_OPENED_NEW_ROW: Final = "HISTORY_JOB_OPENED_NEW_ROW"
HISTORY_JOB_KEPT_EXISTING_ROW: Final = "HISTORY_JOB_KEPT_EXISTING_ROW"
HISTORY_JOB_PROGRESS_MOVED_FORWARD: Final = "HISTORY_JOB_PROGRESS_MOVED_FORWARD"
HISTORY_JOB_PROGRESS_KEPT_EQUAL: Final = "HISTORY_JOB_PROGRESS_KEPT_EQUAL"
HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD: Final = "HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD"
HISTORY_JOB_STATE_CHANGED_BY_TRANSITION: Final = "HISTORY_JOB_STATE_CHANGED_BY_TRANSITION"
HISTORY_JOB_STATE_KEPT_ALREADY_IN_STATE: Final = "HISTORY_JOB_STATE_KEPT_ALREADY_IN_STATE"

# --- закрытые перечни состояний и переходов -----------------------------------------------------

#: Домен состояния — одна константа в `packages/storage/models.py` (`HISTORY_JOB_STATES`): из неё
#: же собран текст `CHECK` в модели и в ревизии `0011`. Здесь она читается импортом, второго
#: написания состояний нет (`ADR-099` п. 4).
HISTORY_JOB_STATES: Final[tuple[str, ...]] = (
    HISTORY_JOB_PENDING_STATE,
    HISTORY_JOB_IN_PROGRESS_STATE,
    HISTORY_JOB_FINISHED_STATE,
    HISTORY_JOB_FAILED_STATE,
)

#: Замкнутая таблица переходов (`ADR-099` п. 5): пары «откуда → куда». Всё, чего здесь нет,
#: называется `HISTORY_JOB_STATE_TRANSITION_REFUSED`. Смысл каждой пары:
#:
#: * `pending → in_progress` — загрузчик взял объявленный диапазон (`AC-market-data-02`);
#: * `in_progress → finished` — чекпойнт дошёл до `to_ts` (позиция проверяется отдельно);
#: * `pending → failed`, `in_progress → failed` — остановка с названной причиной
#:   (`REQ-market-data-02`: «устойчивость к перезапуску»; «зависшая задача» — чтение среза,
#:   а не текст ТЗ: его слова перечислены в начале файла);
#: * `failed → in_progress` — повторный заход: чекпойнт остаётся, причина снимается.
HISTORY_JOB_TRANSITIONS: Final[tuple[tuple[str, str], ...]] = (
    (HISTORY_JOB_PENDING_STATE, HISTORY_JOB_IN_PROGRESS_STATE),
    (HISTORY_JOB_IN_PROGRESS_STATE, HISTORY_JOB_FINISHED_STATE),
    (HISTORY_JOB_PENDING_STATE, HISTORY_JOB_FAILED_STATE),
    (HISTORY_JOB_IN_PROGRESS_STATE, HISTORY_JOB_FAILED_STATE),
    (HISTORY_JOB_FAILED_STATE, HISTORY_JOB_IN_PROGRESS_STATE),
)

#: Состояния, которым разрешён шаг чекпойнта: прогресс измеряется только у взятого в работу
#: диапазона. У `pending` чекпойнта быть не может
#: (`ck_history_jobs_pending_has_no_progress`), у `finished` и `failed` править позицию
#: бессмысленно — загрузка либо закрыта, либо стоит.
HISTORY_JOB_ADVANCE_STATES: Final[tuple[str, ...]] = (HISTORY_JOB_IN_PROGRESS_STATE,)

#: Терминальные состояния: в них нельзя войти повторно и из них нельзя выйти.
HISTORY_JOB_FINAL_STATES: Final[tuple[str, ...]] = (HISTORY_JOB_FINISHED_STATE,)

#: Состояния «загрузка не доведена» — предикат единственной массовой выборки носителя
#: (`open_history_job_rows`, индекс `ix_history_jobs_uid_interval_state`). Выводится из домена
#: вычитанием терминальных: второго перечня, который мог бы разойтись, здесь нет.
HISTORY_JOB_UNFINISHED_STATES: Final[tuple[str, ...]] = (
    HISTORY_JOB_PENDING_STATE,
    HISTORY_JOB_IN_PROGRESS_STATE,
    HISTORY_JOB_FAILED_STATE,
)

#: Вторым счётом тот же набор обязан быть разностью домена и терминальных состояний: проверку
#: держит контракт (`ADR-099` п. 5), и молча «забыть» в перечне `failed` он не даст.

#: Ограничения отношения, нарушение которых носитель умеет назвать своим словом с именем
#: ограничения. Состав заперт контрактом по обе стороны: список сверяется с текстом ревизии
#: `0011` и с каталогом живой базы (`ADR-099` п. 7).
HISTORY_JOB_KNOWN_CONSTRAINTS: Final[tuple[str, ...]] = (
    "pk_history_jobs",
    HISTORY_JOB_UNIQUE_KEY_NAME,
    "ck_history_jobs_uid_not_blank",
    "ck_history_jobs_interval_not_blank",
    "ck_history_jobs_range_ordered",
    "ck_history_jobs_checkpoint_inside_range",
    "ck_history_jobs_error_not_blank",
    "ck_history_jobs_failed_names_error",
    "ck_history_jobs_finished_has_progress",
    "ck_history_jobs_pending_has_no_progress",
    "ck_history_jobs_state",
)

# --- перечни исходов, причин и отказов ----------------------------------------------------------

HISTORY_JOB_OPEN_VERDICTS: Final[tuple[str, ...]] = (
    HISTORY_JOB_OPENED,
    HISTORY_JOB_KEPT_EXISTING,
)
HISTORY_JOB_ADVANCE_VERDICTS: Final[tuple[str, ...]] = (
    HISTORY_JOB_PROGRESS_MOVED,
    HISTORY_JOB_PROGRESS_KEPT,
)
HISTORY_JOB_STATE_VERDICTS: Final[tuple[str, ...]] = (
    HISTORY_JOB_STATE_CHANGED,
    HISTORY_JOB_STATE_KEPT,
)

#: Какая причина законна у какого вердикта: пара «вердикт одного операция + причина другого»
#: красна, а не печатается (`ADR-099` п. 5).
HISTORY_JOB_VERDICT_REASONS: Final[dict[str, tuple[str, ...]]] = {
    HISTORY_JOB_OPENED: (HISTORY_JOB_OPENED_NEW_ROW,),
    HISTORY_JOB_KEPT_EXISTING: (HISTORY_JOB_KEPT_EXISTING_ROW,),
    HISTORY_JOB_PROGRESS_MOVED: (HISTORY_JOB_PROGRESS_MOVED_FORWARD,),
    HISTORY_JOB_PROGRESS_KEPT: (
        HISTORY_JOB_PROGRESS_KEPT_EQUAL,
        HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD,
    ),
    HISTORY_JOB_STATE_CHANGED: (HISTORY_JOB_STATE_CHANGED_BY_TRANSITION,),
    HISTORY_JOB_STATE_KEPT: (HISTORY_JOB_STATE_KEPT_ALREADY_IN_STATE,),
}

HISTORY_JOB_ROW_REFUSALS: Final[tuple[str, ...]] = (
    HISTORY_JOB_UID_BLANK,
    HISTORY_JOB_INTERVAL_BLANK,
    HISTORY_JOB_NAME_TOO_LONG,
    HISTORY_JOB_MOMENT_NOT_AWARE,
    HISTORY_JOB_MOMENT_BEFORE_FLOOR,
    HISTORY_JOB_RANGE_REVERSED,
    HISTORY_JOB_PROGRESS_BEFORE_RANGE,
    HISTORY_JOB_PROGRESS_AFTER_RANGE,
    HISTORY_JOB_STATE_UNKNOWN,
    HISTORY_JOB_REASON_BLANK,
    HISTORY_JOB_REASON_TOO_LONG,
)
HISTORY_JOB_WRITE_REFUSALS: Final[tuple[str, ...]] = (
    HISTORY_JOB_PROGRESS_NOT_ALLOWED,
    HISTORY_JOB_STATE_TRANSITION_REFUSED,
    HISTORY_JOB_STATE_FINISHED_IS_FINAL,
    HISTORY_JOB_FAILED_WITHOUT_REASON,
    HISTORY_JOB_FINISH_WITHOUT_PROGRESS,
    HISTORY_JOB_STATE_CONCURRENT_CHANGE,
    HISTORY_JOB_WRITE_ROW_VANISHED,
    HISTORY_JOB_WRITE_COUNT_DIVERGED,
    HISTORY_JOB_OPEN_ROW_VANISHED,
    HISTORY_JOB_OPEN_COUNT_DIVERGED,
    HISTORY_JOB_CONSTRAINT_VIOLATED,
    HISTORY_JOB_CONSTRAINT_UNRECOGNIZED,
)
HISTORY_JOB_READ_REFUSALS: Final[tuple[str, ...]] = (HISTORY_JOB_READ_COUNT_UNMEASURED,)

#: Все отказы носителя одним перечнем — держится пробой «чужое слово красит охрану».
HISTORY_JOB_ALL_REFUSALS: Final[tuple[str, ...]] = (
    HISTORY_JOB_ROW_REFUSALS + HISTORY_JOB_WRITE_REFUSALS + HISTORY_JOB_READ_REFUSALS
)

#: Все вердикты и все причины одним перечнем — то же.
HISTORY_JOB_ALL_VERDICTS: Final[tuple[str, ...]] = (
    HISTORY_JOB_OPEN_VERDICTS + HISTORY_JOB_ADVANCE_VERDICTS + HISTORY_JOB_STATE_VERDICTS
)
HISTORY_JOB_ALL_REASONS: Final[tuple[str, ...]] = tuple(
    item for pair in HISTORY_JOB_VERDICT_REASONS.values() for item in pair
)


class HistoryJobError(Exception):
    """Отказ носителя: слово из закрытого перечня и объяснение без значения строки целиком."""

    def __init__(self, reason: str, message: str) -> None:
        if reason not in HISTORY_JOB_ALL_REFUSALS:
            raise ValueError(f"причина отказа вне закрытого перечня: {reason!r}")
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class HistoryJobKey:
    """Натуральный ключ задания: инструмент, интервал и **объявленный** диапазон.

    Именно этой четвёркой загрузчик приходит повторно: `AC-market-data-02` («повторный запуск прерванной загрузки не создаёт дублей (уникальный индекс) и продолжает с последнего чекпойнта») говорит о периоде, а не о чужом идентификаторе. Значения
    проверяются при создании ключа: «ключ пустой» неотлично от «ключа нет» только тогда, когда
    проверка стоит на границе, а не в операторе записи.
    """

    uid: str
    interval: str
    from_ts: datetime
    to_ts: datetime

    def as_values(self) -> dict[str, Any]:
        return {
            "uid": self.uid,
            "interval": self.interval,
            "from_ts": self.from_ts,
            "to_ts": self.to_ts,
        }

    def label(self) -> str:
        return (
            f"{self.uid}/{self.interval}/[{self.from_ts.isoformat()}, " f"{self.to_ts.isoformat()})"
        )

    def __post_init__(self) -> None:
        _require_name(self.uid, "uid", HISTORY_JOB_UID_BLANK)
        _require_name(self.interval, "interval", HISTORY_JOB_INTERVAL_BLANK)
        _require_moment(self.from_ts, "from_ts")
        _require_moment(self.to_ts, "to_ts")
        _require_range(self.from_ts, self.to_ts)


@dataclass(frozen=True)
class HistoryJobRow:
    """Прочитанная строка задания: ключ, позиция, состояние, причина и момент последней правки.

    `updated_at` здесь не для красоты: `AC-market-data-02` требует измеримости продолжения, а
    «строка жива, но не двигается» отличается от «строка двигается» только моментом правки.
    """

    uid: str
    interval: str
    from_ts: datetime
    to_ts: datetime
    checkpoint_ts: datetime | None
    state: str
    error: str | None
    updated_at: datetime

    def key(self) -> HistoryJobKey:
        return HistoryJobKey(
            uid=self.uid, interval=self.interval, from_ts=self.from_ts, to_ts=self.to_ts
        )

    def __post_init__(self) -> None:
        if self.state not in HISTORY_JOB_STATES:
            raise ValueError(f"состояние вне закрытого домена: {self.state!r}")
        if self.error is not None and not self.error.strip():
            raise ValueError(
                "причина остановки прочитана пустой строкой: база этого не допускает "
                "(`ck_history_jobs_error_not_blank`), а здесь это значит, что значение "
                "теряется между базой и читателем"
            )
        if self.checkpoint_ts is not None and not (
            self.from_ts <= self.checkpoint_ts <= self.to_ts
        ):
            raise ValueError(
                f"чекпойнт {self.checkpoint_ts.isoformat()} вне объявленного диапазона "
                f"[{self.from_ts.isoformat()}, {self.to_ts.isoformat()}): база держит это "
                "ограничением `ck_history_jobs_checkpoint_inside_range`, а здесь это "
                "означает, что прочитано значение, которого быть не могло"
            )


@dataclass(frozen=True)
class HistoryJobResult:
    """Исход операции: вердикт, причина и **прочитанная** строка после операции.

    Строка возвращается всегда: «что там теперь лежит» — единственное, чем вызывающий слой может
    продолжить загрузку, и прятать её за вердиктом нельзя.
    """

    verdict: str
    reason: str
    row: HistoryJobRow

    def __post_init__(self) -> None:
        if self.verdict not in HISTORY_JOB_ALL_VERDICTS:
            raise ValueError(f"вердикт вне закрытого перечня: {self.verdict!r}")
        if self.reason not in HISTORY_JOB_VERDICT_REASONS[self.verdict]:
            raise ValueError(
                f"причина {self.reason!r} не пара вердикту {self.verdict!r}: "
                f"законны {HISTORY_JOB_VERDICT_REASONS[self.verdict]}"
            )


# --- границы значений -------------------------------------------------------------------------


def _require_name(value: object, column: str, blank_word: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise HistoryJobError(
            blank_word,
            f"{column} = {value!r}: опознаватель строки обязан быть непустой строкой — по нему "
            "загрузчик приходит повторно (`AC-market-data-02`)",
        )
    if len(value) > NAME_MAX_CHARS:
        raise HistoryJobError(
            HISTORY_JOB_NAME_TOO_LONG,
            f"{column} длиной {len(value)} знаков превышает границу {NAME_MAX_CHARS}: имена "
            "приносит внешний слой, и неограниченная строка осела бы в выводе (`ADR-098` п. 4)",
        )


def _require_moment(value: object, column: str) -> datetime:
    if not isinstance(value, datetime):
        raise HistoryJobError(
            HISTORY_JOB_MOMENT_NOT_AWARE,
            f"{column} = {value!r}: момент обязан быть `datetime`",
        )
    if value.tzinfo is None or value.utcoffset() is None:
        raise HistoryJobError(
            HISTORY_JOB_MOMENT_NOT_AWARE,
            f"{column} = {value!r}: момент без пояса. Колонка — `timestamptz`, и база приняла "
            "бы такое значение, выставив часовой пояс сессии: одна и та же граница диапазона "
            "стала бы разным моментом в разных соединениях, а сравнение чекпойнта с `to_ts` "
            "(основа `AC-market-data-02`) перестало бы быть сверкой (§2.7, §4 «общие правила»)",
        )
    if value < MIN_PARTITION_MOMENT:
        raise HistoryJobError(
            HISTORY_JOB_MOMENT_BEFORE_FLOOR,
            f"{column} = {value.isoformat()} раньше пола {MIN_PARTITION_MOMENT.isoformat()}: "
            "моменты до него — почти всегда ошибка разрядности (секунды вместо микросекунд), и "
            "такое объявление диапазона требовало бы партиций, которых никто не создаёт (тот же "
            "пол, что у ряда свечи — `ADR-098` п. 4)",
        )
    return value


def _require_range(since: datetime, until: datetime) -> None:
    if until <= since:
        raise HistoryJobError(
            HISTORY_JOB_RANGE_REVERSED,
            f"диапазон [{since.isoformat()}, {until.isoformat()}) пуст или перевёрнут: верхняя "
            "граница обязана быть позже нижней, иначе «загрузка завершена» получилась бы из "
            "пропуска, а не из работы (`ck_history_jobs_range_ordered`)",
        )


def _require_reason(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HistoryJobError(
            HISTORY_JOB_REASON_BLANK,
            "причина остановки обязана быть непустой строкой: `ck_history_jobs_failed_names_error` "
            "требует её у состояния `failed`, а пустая строка превращает «загрузка встала» в "
            "«причина теряется»",
        )
    if len(value) > REASON_MAX_CHARS:
        raise HistoryJobError(
            HISTORY_JOB_REASON_TOO_LONG,
            f"причина длиной {len(value)} знаков превышает границу {REASON_MAX_CHARS}: здесь "
            "живёт код или короткая фраза нашего слоя, а не текст отказа источника — отказ "
            "брокера в значения и вывод не переносится (`ADR-054` п. 6, `ADR-043` п. 10)",
        )
    return value.strip()


def _require_state(value: object) -> str:
    if not isinstance(value, str) or value not in HISTORY_JOB_STATES:
        raise HistoryJobError(
            HISTORY_JOB_STATE_UNKNOWN,
            f"состояние {value!r} вне домена {HISTORY_JOB_STATES}: домен держит одна константа "
            "`HISTORY_JOB_STATES` в `packages/storage/models.py`, второго перечня нет "
            "(`ADR-099` п. 4)",
        )
    return value


def _require_progress_in_range(key: HistoryJobKey, moment: datetime) -> datetime:
    """Позиция чекпойнта обязана лежать внутри объявленного диапазона.

    Два слова вместо одного: «раньше начала» и «позже конца» — разные дефекты объявления, и
    читатель отказа не должен гадать, какой из них. Ограничение базы называет оба одним именем
    `ck_history_jobs_checkpoint_inside_range`, и это названо `ADR-099` п. 5.
    """
    _require_moment(moment, "checkpoint_ts")
    if moment < key.from_ts:
        raise HistoryJobError(
            HISTORY_JOB_PROGRESS_BEFORE_RANGE,
            f"чекпойнт {moment.isoformat()} раньше начала диапазона "
            f"{key.from_ts.isoformat()}: продолжать за его границей — значит загрузить то, чего "
            "не просили",
        )
    if moment > key.to_ts:
        raise HistoryJobError(
            HISTORY_JOB_PROGRESS_AFTER_RANGE,
            f"чекпойнт {moment.isoformat()} позже конца диапазона {key.to_ts.isoformat()}: "
            "полуюинтервал `[from_ts, to_ts)` замкнут на этой границе, и позиция за ней "
            "означала бы, что диапазон пройден без состояния `finished`",
        )
    return moment


# --- операторы и охраны: один текст на оффлайн-пробу и исполнитель --------------------------------


def key_conditions(key: HistoryJobKey) -> tuple[ColumnElement[bool], ...]:
    """Один предикат натурального ключа на все места записи и чтения (`ADR-098` п. 13)."""
    return (
        HistoryJobRecord.uid == key.uid,
        HistoryJobRecord.interval == key.interval,
        HistoryJobRecord.from_ts == key.from_ts,
        HistoryJobRecord.to_ts == key.to_ts,
    )


def build_advance_guard(moment: datetime) -> ColumnElement[bool]:
    """Охрана шага чекпойнта: только взятое в работу состояние и только строго вперёд.

    Текст заперт контрактом целиком (`ADR-099` п. 5): подмена `<` на `<=` разрешала бы пустую
    правку того же значения и двигала `updated_at` без прогресса; снятие сравнения состояния
    разрешала бы правку завершённого или остановленного диапазона.
    """
    return and_(
        HistoryJobRecord.state == HISTORY_JOB_IN_PROGRESS_STATE,
        or_(
            HistoryJobRecord.checkpoint_ts.is_(None),
            HistoryJobRecord.checkpoint_ts < moment,
        ),
    )


def build_state_guard(expected: str) -> ColumnElement[bool]:
    """Охрана перехода: строка обязана быть в том состоянии, из которого мы выходим.

    Это оптимистичная блокировка значением: база не знает держателя строки, зато отличает «мы
    решили переход из `pending`» от «пока мы решали, состояние уже изменили»
    (`HISTORY_JOB_STATE_CONCURRENT_CHANGE`).
    """
    return HistoryJobRecord.state == expected


def build_open_statement(key: HistoryJobKey) -> Insert:
    """Оператор объявления диапазона: `ON CONFLICT DO NOTHING` по натуральному ключу §4.4.

    Оператор собран отдельно от исполнения (`.returning()` навешивает исполнитель — тот же
    приём, что `build_upsert_statement` у носителя свечей, `ADR-098` п. 6): сборщик доступен
    оффлайновой сверке текста, а живая форма с `RETURNING` собирается в одной точке —
    в `open_history_job`. Исход вставки (`вставлено` против `конфликт`) читается из `RETURNING`,
    а не из догадок по коду `23505`, и финальным счётом остаётся перечитывание строки.
    """
    return (
        pg_insert(HistoryJobRecord)
        .values(
            **key.as_values(),
            state=HISTORY_JOB_PENDING_STATE,
            checkpoint_ts=None,
            error=None,
        )
        .on_conflict_do_nothing(index_elements=list(HISTORY_JOB_KEY_COLUMNS))
    )


def build_advance_statement(key: HistoryJobKey, moment: datetime) -> Update:
    """Оператор шага чекпойнта: `SET checkpoint_ts` под охраной и с `RETURNING` вторым счётом."""
    return (
        update(HistoryJobRecord)
        .where(*key_conditions(key))
        .where(build_advance_guard(moment))
        .values(checkpoint_ts=moment)
        .returning(HistoryJobRecord.id)
    )


def build_state_statement(
    key: HistoryJobKey, expected: str, state: str, error: str | None
) -> Update:
    """Оператор перехода состояния: `SET` наивен ровно на колонки тела `HISTORY_JOB_PAYLOAD_COLUMNS`."""
    return (
        update(HistoryJobRecord)
        .where(*key_conditions(key))
        .where(build_state_guard(expected))
        .values(state=state, error=error)
        .returning(HistoryJobRecord.id)
    )


# --- разбор отказов базы ------------------------------------------------------------------------


def _write_refusal(key: HistoryJobKey, error: DBAPIError) -> HistoryJobError:
    """Отказ базы — словом из закрытого перечня, а не текстом драйвера.

    Имя ограничения из диагностики называется обязательно: `ck_history_jobs_finished_has_progress`
    и `ck_history_jobs_state` значат разные вещи. Неизвестное нарушение получает своё слово
    (`HISTORY_JOB_CONSTRAINT_UNRECOGNIZED`), а не слово перехода: читатель отказа не должен
    искать причину, которой не было (`ADR-085` п. 12, `ADR-098` п. 7).
    """
    sqlstate = str(getattr(error.orig, "sqlstate", "") or "")
    diag = getattr(error.orig, "diag", None)
    constraint = str(getattr(diag, "constraint_name", "") or "")
    message = str(getattr(diag, "message_default", "") or getattr(error.orig, "args", ""))
    if constraint in HISTORY_JOB_KNOWN_CONSTRAINTS:
        return HistoryJobError(
            HISTORY_JOB_CONSTRAINT_VIOLATED,
            f"строка {key.label()} отклонена ограничением {constraint} (код "
            f"{sqlstate or 'неизвестен'}): {message.strip()}",
        )
    return HistoryJobError(
        HISTORY_JOB_CONSTRAINT_UNRECOGNIZED,
        f"отношение `history_jobs` отклонило строку {key.label()} по нарушению "
        f"{constraint or 'без имени'} (код {sqlstate or 'неизвестен'}): ожидались только "
        "`pk_history_jobs`, уникальный ключ и девять CHECK формы строки; подставлять под "
        "чужое нарушение слово перехода состояния нельзя",
    )


# --- операции -----------------------------------------------------------------------------------


def _record_to_row(record: HistoryJobRecord) -> HistoryJobRow:
    return HistoryJobRow(
        uid=record.uid,
        interval=record.interval,
        from_ts=record.from_ts,
        to_ts=record.to_ts,
        checkpoint_ts=record.checkpoint_ts,
        state=record.state,
        error=record.error,
        updated_at=record.updated_at,
    )


def _read_row(session: Session, key: HistoryJobKey) -> HistoryJobRow | None:
    """Чтение по натуральному ключу с `populate_existing`.

    Второй счёт обязан быть независим от карты идентичности того же процесса: после `UPDATE`
    объект с тем же первичным ключом уже лежит в сессии, и обычное чтение вернуло бы его
    устаревшие атрибуты — «прочитали то, что сами записали», а не то, что лежит в базе.
    """
    record = (
        session.execute(
            select(HistoryJobRecord)
            .where(*key_conditions(key))
            .execution_options(populate_existing=True)
        )
        .unique()
        .scalars()
        .one_or_none()
    )
    return None if record is None else _record_to_row(record)


def find_history_job(session: Session, key: HistoryJobKey) -> HistoryJobRow | None:
    """Одна строка по натуральному ключу; `None` — «строки нет», а не «строку не смотрели»."""
    return _read_row(session, key)


def open_history_job(session: Session, key: HistoryJobKey) -> HistoryJobResult:
    """Объявить диапазон загрузки: повторный вызов за то же объявление не создаёт дублей.

    `AC-market-data-02` («повторный запуск прерванной загрузки не создаёт дублей (уникальный индекс) и продолжает с последнего чекпойнта») и
    `REQ-market-data-02`: `INSERT … ON CONFLICT (uid, interval, from_ts, to_ts) DO NOTHING` по
    ключу §4.4, а итог читается **перечитыванием** строки, а не доверием счётчику: «конфликт,
    строк не вставлено» и «вставили, но строку уже успели снять» выглядят одинаково, если не
    перечитать (`HISTORY_JOB_OPEN_ROW_VANISHED`).
    """
    statement = build_open_statement(key).returning(HistoryJobRecord.id)
    try:
        returned = session.execute(statement).fetchall()
    except DBAPIError as error:
        raise _write_refusal(key, error) from error
    if len(returned) > 1:
        raise HistoryJobError(
            HISTORY_JOB_OPEN_COUNT_DIVERGED,
            f"оператор объявления диапазона вернул {len(returned)} строк вместо одной или нуля: "
            "натуральный ключ не может указывать больше чем на одну строку, и «строк нет» здесь "
            "неотлично от «строки плодятся»",
        )
    row = _read_row(session, key)
    if row is None:
        raise HistoryJobError(
            HISTORY_JOB_OPEN_ROW_VANISHED,
            f"после объявления диапазона {key.label()} строка не читается: оператор сказал "
            f"«{len(returned)} строк», а перечитывание — «пусто». Продолжать загрузку нечем",
        )
    if returned:
        return HistoryJobResult(
            verdict=HISTORY_JOB_OPENED, reason=HISTORY_JOB_OPENED_NEW_ROW, row=row
        )
    return HistoryJobResult(
        verdict=HISTORY_JOB_KEPT_EXISTING, reason=HISTORY_JOB_KEPT_EXISTING_ROW, row=row
    )


def advance_history_job_checkpoint(
    session: Session, key: HistoryJobKey, moment: datetime
) -> HistoryJobResult:
    """Шаг чекпойнта: новая позиция обязана быть строго впереди хранимой.

    Порядок решений заперт (`ADR-099` п. 5): сначала границы значения (иначе строка с позицией за
    диапазоном дошла бы до базы и была бы отвергнута `CHECK` без нашего слова), потом состояние
    (иначе правка закрытого диапазона выглядела бы «не удалось сдвинуть»), потом сам оператор,
    потом разбор прочитанного. Обратный порядок дал бы на `finished`-строке слово
    `…_KEPT_NOT_AHEAD` — вердикт «нас опередили» вместо «здесь править нельзя».
    """
    progress = _require_progress_in_range(key, moment)
    stored_before = _read_row(session, key)
    if stored_before is None:
        raise HistoryJobError(
            HISTORY_JOB_WRITE_ROW_VANISHED,
            f"шаг чекпойнта {key.label()} не начат: строки нет — продолжать нечего "
            "(сначала `open_history_job`)",
        )
    if stored_before.state not in HISTORY_JOB_ADVANCE_STATES:
        raise HistoryJobError(
            HISTORY_JOB_PROGRESS_NOT_ALLOWED,
            f"чекпойнт нельзя двигать в состоянии {stored_before.state!r}: прогресс измеряется "
            f"только у {HISTORY_JOB_ADVANCE_STATES} (`ck_history_jobs_pending_has_no_progress` "
            "и терминальность `finished`)",
        )
    statement = build_advance_statement(key, progress)
    try:
        returned = session.execute(statement).fetchall()
    except DBAPIError as error:
        raise _write_refusal(key, error) from error
    if len(returned) > 1:
        raise HistoryJobError(
            HISTORY_JOB_WRITE_COUNT_DIVERGED,
            f"оператор шага чекпойнта вернул {len(returned)} строк вместо одной или нуля: "
            "натуральный ключ обязан давать ровно одну строку",
        )
    stored_after = _read_row(session, key)
    if stored_after is None:
        raise HistoryJobError(
            HISTORY_JOB_WRITE_ROW_VANISHED,
            f"после шага чекпойнта {key.label()} строка не читается: оператор сказал "
            f"«{len(returned)} строк», а перечитывание — «пусто»",
        )
    if stored_after.checkpoint_ts == progress:
        if stored_before.checkpoint_ts == progress and not returned:
            # значение уже хранилось: охрана не пропустила правку, и это повтор доставки,
            # а не победа гонки (`ADR-099` п. 5)
            return HistoryJobResult(
                verdict=HISTORY_JOB_PROGRESS_KEPT,
                reason=HISTORY_JOB_PROGRESS_KEPT_EQUAL,
                row=stored_after,
            )
        if not returned:
            raise HistoryJobError(
                HISTORY_JOB_WRITE_COUNT_DIVERGED,
                f"охрана не пропустила правку, но в строке {key.label()} уже лежит "
                f"{progress.isoformat()}: счётчики разошлись, и объяснить это переходом нельзя",
            )
        return HistoryJobResult(
            verdict=HISTORY_JOB_PROGRESS_MOVED,
            reason=HISTORY_JOB_PROGRESS_MOVED_FORWARD,
            row=stored_after,
        )
    if not returned:
        if stored_after.state != HISTORY_JOB_IN_PROGRESS_STATE:
            raise HistoryJobError(
                HISTORY_JOB_PROGRESS_NOT_ALLOWED,
                f"чекпойнт не сдвинулся: состояние строки {key.label()} — "
                f"{stored_after.state!r}, а шаг чекпойнта разрешён у "
                f"{HISTORY_JOB_ADVANCE_STATES} (охрана `WHERE` не пропустила правку)",
            )
        return HistoryJobResult(
            verdict=HISTORY_JOB_PROGRESS_KEPT,
            reason=HISTORY_JOB_PROGRESS_KEPT_NOT_AHEAD,
            row=stored_after,
        )
    raise HistoryJobError(
        HISTORY_JOB_WRITE_COUNT_DIVERGED,
        f"оператор сказал «строка изменена», а в строке {key.label()} чекпойнт "
        f"{stored_after.checkpoint_ts.isoformat() if stored_after.checkpoint_ts else 'пуст'} "
        f"вместо {progress.isoformat()}: второй счёт не совпал с первым",
    )


def set_history_job_state(
    session: Session,
    key: HistoryJobKey,
    state: str,
    reason_text: str | None = None,
) -> HistoryJobResult:
    """Переход состояния по замкнутой таблице `HISTORY_JOB_TRANSITIONS`.

    Порядок решений заперт (`ADR-099` п. 5): сначала домен значения (иначе чужое имя дошло бы до
    базы и было бы отвергнуто `CHECK` без нашего слова), потом «то же состояние» (повтор — исход
    `показано`, а не отказ: повторный заход после отказа обязан быть идемпотентным), потом
    терминальность хранимого состояния, потом пара переходов, потом требования пары (`failed` —
    с причиной, `finished` — с чекпойнтом ровно на конце диапазона). Обратный порядок дал бы на
    `failed` без причины слово «переход запрещён» — причину, которой не было.
    """
    target = _require_state(state)
    stored_before = _read_row(session, key)
    if stored_before is None:
        raise HistoryJobError(
            HISTORY_JOB_WRITE_ROW_VANISHED,
            f"переход состояния {key.label()} не начат: строки нет — сначала объявление "
            "диапазона (`open_history_job`)",
        )
    if stored_before.state == target:
        return HistoryJobResult(
            verdict=HISTORY_JOB_STATE_KEPT,
            reason=HISTORY_JOB_STATE_KEPT_ALREADY_IN_STATE,
            row=stored_before,
        )
    if stored_before.state in HISTORY_JOB_FINAL_STATES:
        raise HistoryJobError(
            HISTORY_JOB_STATE_FINISHED_IS_FINAL,
            f"строка {key.label()} уже в терминальном состоянии {stored_before.state!r}: "
            "завершённую загрузку нельзя снова брать в работу — для другого периода нужно "
            "другое объявление диапазона (`ADR-099` п. 5)",
        )
    if (stored_before.state, target) not in HISTORY_JOB_TRANSITIONS:
        allowed = tuple(
            pair[1] for pair in HISTORY_JOB_TRANSITIONS if pair[0] == stored_before.state
        )
        raise HistoryJobError(
            HISTORY_JOB_STATE_TRANSITION_REFUSED,
            f"переход {stored_before.state!r} → {target!r} отсутствует в замкнутой таблице "
            f"HISTORY_JOB_TRANSITIONS; из {stored_before.state!r} разрешено "
            f"{allowed if allowed else 'ничего'}",
        )
    error_value: str | None = None
    if target == HISTORY_JOB_FAILED_STATE:
        if reason_text is None:
            raise HistoryJobError(
                HISTORY_JOB_FAILED_WITHOUT_REASON,
                f"переход в {HISTORY_JOB_FAILED_STATE!r} требует названной причины: "
                "`ck_history_jobs_failed_names_error` держит это и в базе, и здесь "
                "(`REQ-market-data-02`)",
            )
        error_value = _require_reason(reason_text)
    if target == HISTORY_JOB_FINISHED_STATE and stored_before.checkpoint_ts != stored_before.to_ts:
        raise HistoryJobError(
            HISTORY_JOB_FINISH_WITHOUT_PROGRESS,
            f"нельзя объявить диапазон {key.label()} завершённым: чекпойнт "
            f"{stored_before.checkpoint_ts.isoformat() if stored_before.checkpoint_ts else 'пуст'} "
            f"не равен концу диапазона {stored_before.to_ts.isoformat()}. То же утверждение "
            "держит `ck_history_jobs_finished_has_progress` (`AC-market-data-02`)",
        )
    statement = build_state_statement(key, stored_before.state, target, error_value)
    try:
        returned = session.execute(statement).fetchall()
    except DBAPIError as error:
        raise _write_refusal(key, error) from error
    if len(returned) > 1:
        raise HistoryJobError(
            HISTORY_JOB_WRITE_COUNT_DIVERGED,
            f"оператор перехода вернул {len(returned)} строк вместо одной или нуля",
        )
    stored_after = _read_row(session, key)
    if stored_after is None:
        raise HistoryJobError(
            HISTORY_JOB_WRITE_ROW_VANISHED,
            f"после перехода состояния {key.label()} строка не читается: оператор сказал "
            f"«{len(returned)} строк», а перечитывание — «пусто»",
        )
    if stored_after.state != target:
        raise HistoryJobError(
            HISTORY_JOB_STATE_CONCURRENT_CHANGE,
            f"охрана перехода не пропустила правку: хотели {stored_before.state!r} → "
            f"{target!r}, а в строке {stored_after.state!r}. Состояние менял кто-то ещё; выбор "
            "единственного держателя строки — контур `engine` (`T-402` `R7`), а не молчаливая "
            "перезапись (`ADR-099` п. 6)",
        )
    return HistoryJobResult(
        verdict=HISTORY_JOB_STATE_CHANGED,
        reason=HISTORY_JOB_STATE_CHANGED_BY_TRANSITION,
        row=stored_after,
    )


def begin_history_job(session: Session, key: HistoryJobKey) -> HistoryJobResult:
    """Перевести объявленный диапазон в работу: `pending → in_progress` или `failed → in_progress`.

    Одна функция на оба смысла: переход в таблице один и тот же, и вторая обёртка была бы
    вторым, не сверяемым ничем носителем одного правила. Второй смысл важен: при повторном заходе
    после отказа чекпойнт остаётся, а прежняя причина снимается (иначе «снова встали по старой
    причине» неотлично от «снова встали по новой»). Строка `AC-market-data-02` («продолжается с
    чекпойнта, а не начинается с начала») держится этим переходом вместе с `resume_moment`, а не
    догадкой по значению `checkpoint_ts`.
    """
    return set_history_job_state(session, key, HISTORY_JOB_IN_PROGRESS_STATE)


def finish_history_job(session: Session, key: HistoryJobKey) -> HistoryJobResult:
    """`in_progress → finished`: конец диапазона доказан позицией чекпойнта."""
    return set_history_job_state(session, key, HISTORY_JOB_FINISHED_STATE)


def fail_history_job(session: Session, key: HistoryJobKey, reason_text: str) -> HistoryJobResult:
    """`pending`/`in_progress → failed` с названной причиной (`REQ-market-data-02`)."""
    return set_history_job_state(session, key, HISTORY_JOB_FAILED_STATE, reason_text)


def resume_moment(row: HistoryJobRow) -> datetime:
    """Откуда продолжать загрузку: с чекпойнта, а если его нет — с начала диапазона.

    Машинная половина `AC-market-data-02`. Отсутствие чекпойнта — не ноль и не `updated_at`: это
    «прогресса ещё нет», и начинать надо с `from_ts` (тот же приём «пустоту не подменять нулём»,
    что `ADR-060` п. 4).
    """
    return row.checkpoint_ts if row.checkpoint_ts is not None else row.from_ts


def open_history_job_rows(
    session: Session, *, uid: str, interval: str
) -> tuple[HistoryJobRow, ...]:
    """Недоведённые диапазоны инструмента и интервала — в порядке конца диапазона.

    Единственная массовая выборка носителя; предикат состояния выведен из
    `HISTORY_JOB_UNFINISHED_STATES`, второго перечня состояний нет. Порядок задаёт `to_ts`:
    загрузчик идёт по истории слева направо, а порядок вставки о диапазонах ничего не говорит.
    """
    _require_name(uid, "uid", HISTORY_JOB_UID_BLANK)
    _require_name(interval, "interval", HISTORY_JOB_INTERVAL_BLANK)
    records = (
        session.execute(
            select(HistoryJobRecord)
            .where(
                HistoryJobRecord.uid == uid,
                HistoryJobRecord.interval == interval,
                HistoryJobRecord.state.in_(HISTORY_JOB_UNFINISHED_STATES),
            )
            .order_by(HistoryJobRecord.to_ts)
        )
        .unique()
        .scalars()
        .all()
    )
    return tuple(_record_to_row(record) for record in records)


def count_history_job_rows(
    session: Session, *, uid: str, interval: str, only_unfinished: bool = True
) -> int:
    """Число строк того же набора отдельным запросом — второй счёт против `open_history_job_rows`.

    Второй счёт нужен, чтобы «строк нет» не стало «мы всё загрузили»: при
    `only_unfinished=False` считаются и завершённые (приём `count_tape_rows` у ленты `ADR-095`).
    """
    _require_name(uid, "uid", HISTORY_JOB_UID_BLANK)
    _require_name(interval, "interval", HISTORY_JOB_INTERVAL_BLANK)
    conditions: list[ColumnElement[bool]] = [
        HistoryJobRecord.uid == uid,
        HistoryJobRecord.interval == interval,
    ]
    if only_unfinished:
        conditions.append(HistoryJobRecord.state.in_(HISTORY_JOB_UNFINISHED_STATES))
    value = session.execute(
        select(func.count()).select_from(HistoryJobRecord).where(*conditions)
    ).scalar_one_or_none()
    if value is None:
        raise HistoryJobError(
            HISTORY_JOB_READ_COUNT_UNMEASURED,
            f"запрос числа строк {uid}/{interval} не вернул значения: счёт не состоялся, а не "
            "«ноль» (`ADR-098` п. 7)",
        )
    return int(value)


#: Поля прочитанной строки — выводятся из самого ряда: второй копии перечня колонок нет.
HISTORY_JOB_ROW_FIELDS: Final[tuple[str, ...]] = tuple(item.name for item in fields(HistoryJobRow))
