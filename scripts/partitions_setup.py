#!/usr/bin/env python3
"""Окно партиций свечей вперёд становится вызываемой операцией: покрытие измеряется **тремя**
счётами, роль обязана быть названа заранее, а отказ привилегий называется словом переносчика
(`TZ` §4.12, `ADR-098` п. 8, `ADR-108`, задача `T-204` срез `R2`).

Модуль — **вызывающий слой** переносчика `packages/storage/partitions.py`. Правила партиционирования
уже принадлежат ему: имя партиции, границы месяца, «месяц — одна партиция», опережение
`DEFAULT_LOOKAHEAD_MONTHS = 3` (`TZ` §4.12), потолок `MAX_PARTITION_MONTHS_PER_CALL = 480`,
пол `MIN_PARTITION_MOMENT`, пять причин отказа и три исхода ряда. Здесь нет ни одного из этих
правил второй раз: здесь есть вопрос «**когда** и **чьей ролью** переносчика позвать» и ответ
оператору. Отсюда границы среза:

* **прав переносчик не заводит.** Ни `CREATE`, ни `ALTER TABLE … DETACH`, ни `DROP` в этом модуле
  нет — ни одним текстом. Он вызывает `ensure_partitions` / `missing_periods` / `list_partitions`
  и ничего больше. `DETACH` и `DROP` остаются несвязанными с расписанием глаголами (`ADR-003`:
  планировщика ретенции нет, его заводит только заказчик), и попытка «починить покрытие», удалив
  старый месяц, была бы потерей данных под видом обслуживания;
* **роль обязана быть названа до подключения.** `--tool ensure` берёт адрес с ролью-владельцем
  схемы (`packages.common.db.migration_url`, `TBOT_MIGRATION_DB_USER`, `ADR-018`) и отказывает
  `PARTITIONS_SETUP_ROLE_NOT_DECLARED`, если роль не объявлена. Молча подключить DDL ролью
  приложения — значит получить `42501` в самый неудобный момент (ночью, когда писатель свечей
  упрётся в отсутствие партиции), а не в момент запуска;
* **покрытие докладывается числом, а не ощущением.** `--tool check` отвечает на вопрос «падают ли
  ряды этого окна?» и ничего не меняет; `--tool ensure` наводит окно и обязан **перечитать
  каталог** после DDL. Три счёта: `missing_periods` до оператора, исходы самого оператора,
  каталог после оператора. Расхождение второго и третьего — `PARTITIONS_AHEAD_UNVERIFIED`, а не
  зелёный ответ: «DDL отработал» и «партиция появилась» — разные утверждения (приём `ADR-098`
  п. 8 для самой записи свечи и приём `ADR-095` для ленты).

Инструменты замкнуты (`TOOLS`): `check`, `ensure`. Планировщика здесь нет сознательно: `ADR-003`
отдаёт расписание заказчику, и «мы завели вызов, а когда его звать — потом решим» означало бы, что
через три месяца после деплоя `0013` писатель свечей начнёт отказывать `CANDLE_WRITE_NO_PARTITION`
(названный риск — `ADR-108` п. 9, `docs/HANDOFF.md`).

Коды возврата — общий набор `{0, 2, 3, 4}` (`ADR-029` п. 8, `ADR-085`): `0` — окно закрыто
(`PARTITIONS_AHEAD_COVERED`, `PARTITIONS_AHEAD_KEPT`, `PARTITIONS_AHEAD_CREATED`); `2` — ошибочный
запуск (инструмент, момент, адрес базы, не объявленная роль); `3` — состояние: окно не закрыто
(`PARTITIONS_AHEAD_MISSING`) или DDL отвергнут привилегиями (`PARTITIONS_AHEAD_DENIED`, и это
переносчиково слово, а не догадка); `4` — замер не состоялся (база недоступна, каталог не прочитан,
DDL отработал, а каталога нет). Единица занята `scripts/audit_verify.py` и не используется.

Значения секретов вывод не видят: отказ базы печатается родом исключения и разбором, из которого
вырезаны адрес и пароль (`ADR-019` — репозиторий публичный, артефакты прогонов публичны). Адрес базы
не берётся из аргументов: он читается конфигурацией процесса (`ADR-004`).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import IO, Final

from _bootstrap import ensure_repo_root_on_path
from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from packages.common.clock import utc_now
from packages.common.config import ConfigError, Settings, load_settings
from packages.common.db import migration_url, sqlalchemy_url
from packages.storage import partitions as carrier
from packages.storage.partitions import PartitionError

ROOT = ensure_repo_root_on_path()

# ─── коды возврата ───────────────────────────────────────────────────────────────────────────

EXIT_OK: Final = 0
#: Ошибочный запуск: не тот инструмент, момент не по форме, адреса базы нет, роль не объявлена.
#: Отказ «мы не могли навести окно» неотличим от «окно не навели» без отдельного кода.
EXIT_USAGE: Final = 2
#: Состояние базы: окно не закрыто (`PARTITIONS_AHEAD_MISSING`) или DDL отвергнут привилегиями
#: (`PARTITIONS_AHEAD_DENIED`).
EXIT_STATE: Final = 3
#: Замер не состоялся: база недоступна, каталог не прочитан, DDL отрапортован, а перечитки нет.
EXIT_UNMEASURED: Final = 4
EXIT_CODES: Final[tuple[int, ...]] = (EXIT_OK, EXIT_USAGE, EXIT_STATE, EXIT_UNMEASURED)

# ─── инструменты (замкнутый перечень) ────────────────────────────────────────────────────────

TOOL_CHECK: Final = "check"
TOOL_ENSURE: Final = "ensure"
TOOLS: Final[tuple[str, ...]] = (TOOL_CHECK, TOOL_ENSURE)

# ─── вердикты (замкнутый перечень) ───────────────────────────────────────────────────────────

#: Окно закрыто ещё до вызова: `--tool check` подтвердил, что ряду каждого месяца есть куда лечь.
PARTITIONS_AHEAD_COVERED: Final = "PARTITIONS_AHEAD_COVERED"
#: Окно закрыто, но этим вызовом не создана ни одна партиция (в том числе гонка: создали параллельно).
PARTITIONS_AHEAD_KEPT: Final = "PARTITIONS_AHEAD_KEPT"
#: Окно закрыто, и хотя бы одна партиция создана этим вызовом.
PARTITIONS_AHEAD_CREATED: Final = "PARTITIONS_AHEAD_CREATED"
#: Окно не закрыто: названы месяцы, ряда которых нет. Только чтение, ничего не менялось.
PARTITIONS_AHEAD_MISSING: Final = "PARTITIONS_AHEAD_MISSING"
#: DDL отвергнут привилегиями. Слово — переносчиково (`PARTITION_PRIVILEGE_DENIED`), не догадка:
#: подставлять под чужой отказ слово «привилегии» нельзя (`ADR-085` п. 12).
PARTITIONS_AHEAD_DENIED: Final = "PARTITIONS_AHEAD_DENIED"
#: Оператор отработал, а перечитка каталога показывает те же пропуски: «сделали» не доказано.
PARTITIONS_AHEAD_UNVERIFIED: Final = "PARTITIONS_AHEAD_UNVERIFIED"
#: Замер не состоялся. Слово обязано быть названо — зелёного «не измеряли» не бывает.
PARTITIONS_AHEAD_UNMEASURED: Final = "PARTITIONS_AHEAD_UNMEASURED"

PARTITIONS_AHEAD_VERDICTS: Final[tuple[str, ...]] = (
    PARTITIONS_AHEAD_COVERED,
    PARTITIONS_AHEAD_KEPT,
    PARTITIONS_AHEAD_CREATED,
    PARTITIONS_AHEAD_MISSING,
    PARTITIONS_AHEAD_DENIED,
    PARTITIONS_AHEAD_UNVERIFIED,
    PARTITIONS_AHEAD_UNMEASURED,
)

#: Что вправе сказать `check`: наводить он ничего не может, поэтому и вердиктов у него три.
CHECK_VERDICTS: Final[tuple[str, ...]] = (
    PARTITIONS_AHEAD_COVERED,
    PARTITIONS_AHEAD_MISSING,
    PARTITIONS_AHEAD_UNMEASURED,
)
#: Что вправе сказать `ensure`.
ENSURE_VERDICTS: Final[tuple[str, ...]] = (
    PARTITIONS_AHEAD_KEPT,
    PARTITIONS_AHEAD_CREATED,
    PARTITIONS_AHEAD_DENIED,
    PARTITIONS_AHEAD_UNVERIFIED,
    PARTITIONS_AHEAD_UNMEASURED,
)
#: Вердикты, которые **обязаны** называть слово причины. Зелёного «не измеряли» не бывает: без
#: слова отказ выглядел бы пустой клеткой, а `ADR-085` уже называл этот дефект (`OFFSITE_UNMEASURED`
#: обязан называться строкой доклада).
VERDICTS_REQUIRING_WORD: Final[tuple[str, ...]] = (
    PARTITIONS_AHEAD_UNMEASURED,
    PARTITIONS_AHEAD_UNVERIFIED,
    PARTITIONS_AHEAD_DENIED,
)
#: Код следует из вердикта, а не выбирается на месте: «вердикт и код расходятся» — это тот же дефект,
#: что «строка доклада и состояние разошлись» (`ADR-106`).
VERDICT_CODES: Final[dict[str, int]] = {
    PARTITIONS_AHEAD_COVERED: EXIT_OK,
    PARTITIONS_AHEAD_KEPT: EXIT_OK,
    PARTITIONS_AHEAD_CREATED: EXIT_OK,
    PARTITIONS_AHEAD_MISSING: EXIT_STATE,
    PARTITIONS_AHEAD_DENIED: EXIT_STATE,
    PARTITIONS_AHEAD_UNVERIFIED: EXIT_UNMEASURED,
    PARTITIONS_AHEAD_UNMEASURED: EXIT_UNMEASURED,
}

# ─── слова отказа самого среза (замкнутый перечень) ──────────────────────────────────────────

PARTITIONS_SETUP_TOOL_UNKNOWN: Final = "PARTITIONS_SETUP_TOOL_UNKNOWN"
#: Момент не разобран: не ISO-8601, без пояса, или это дата без часов.
PARTITIONS_SETUP_AT_FORM: Final = "PARTITIONS_SETUP_AT_FORM"
#: Момент раньше пола переносчика. Слово своё, а не переносчиково: это ошибка запуска, а не
#: состояние базы, и код у неё другой (`EXIT_USAGE`, а не `EXIT_UNMEASURED`).
PARTITIONS_SETUP_MOMENT_BEFORE_FLOOR: Final = "PARTITIONS_SETUP_MOMENT_BEFORE_FLOOR"
PARTITIONS_SETUP_DB_URL_MISSING: Final = "PARTITIONS_SETUP_DB_URL_MISSING"
#: `ensure` без объявленной роли-владельца. Причина — `ADR-018`: DDL под ролью приложения отказывает.
PARTITIONS_SETUP_ROLE_NOT_DECLARED: Final = "PARTITIONS_SETUP_ROLE_NOT_DECLARED"
#: База не отвечает, или каталог не прочитан до всякого оператора.
PARTITIONS_SETUP_DB_UNREACHABLE: Final = "PARTITIONS_SETUP_DB_UNREACHABLE"
#: Оператор отработал, а перечитка каталога пропуски не сняла.
PARTITIONS_SETUP_NOT_VERIFIED: Final = "PARTITIONS_SETUP_NOT_VERIFIED"
#: Доклад построен против собственных правил среза (например, `CREATED` без созданной партиции).
PARTITIONS_SETUP_REPORT_SHAPE: Final = "PARTITIONS_SETUP_REPORT_SHAPE"
#: Нештатная ветвь: отказ, которого перечень не ждал.
PARTITIONS_SETUP_MEASUREMENT_FAILED: Final = "PARTITIONS_SETUP_MEASUREMENT_FAILED"

PARTITIONS_SETUP_REFUSALS: Final[tuple[str, ...]] = (
    PARTITIONS_SETUP_TOOL_UNKNOWN,
    PARTITIONS_SETUP_AT_FORM,
    PARTITIONS_SETUP_MOMENT_BEFORE_FLOOR,
    PARTITIONS_SETUP_DB_URL_MISSING,
    PARTITIONS_SETUP_ROLE_NOT_DECLARED,
    PARTITIONS_SETUP_DB_UNREACHABLE,
    PARTITIONS_SETUP_NOT_VERIFIED,
    PARTITIONS_SETUP_REPORT_SHAPE,
    PARTITIONS_SETUP_MEASUREMENT_FAILED,
)

#: Чем ещё обязано быть названо поле `слово` доклада: словами переносчика. Второго перечня нет —
#: состав читается из закрытого перечня носителя (`ADR-107` выводит из носителя так же домены
#: колонок): снятое слово носителя красит и носитель, и этот срез.
CARRIER_REFUSALS: Final[tuple[str, ...]] = carrier.PARTITION_REFUSALS

# ─── источник момента (замкнутая пара) ────────────────────────────────────────────────────────

MOMENT_FROM_ARG: Final = "аргумент --at"
MOMENT_FROM_CLOCK: Final = "часы процесса"
MOMENT_SOURCES: Final[tuple[str, ...]] = (MOMENT_FROM_ARG, MOMENT_FROM_CLOCK)

#: Ключ итоговой строки доклада. Одна константа: разбор строки в шаге CI и в живых пробах читает
#: её же, а не литерал (приём `ADR-106` про обменные имена шагов).
SUMMARY_KEY: Final = "partitions_ahead"

#: Чем подменяется значение секрета в печатном разборе отказа.
MASKED_VALUE: Final = "‹значение сокрыто›"


class SetupError(Exception):
    """Отказ самого среза: причина — слово из `PARTITIONS_SETUP_REFUSALS`.

    Рода «дефект данных» и «ошибочное обращение» здесь разделены неверием: у модуля нет права
    решать, что данные свечей плохие, — за это отвечает переносчик и писатель (`ADR-100`, `ADR-101`
    держат два рода в слоях; здесь один род, потому что спрашивать не о чём: модуль не разбирает
    ряды).
    """

    def __init__(self, reason: str, detail: str) -> None:
        if reason not in PARTITIONS_SETUP_REFUSALS:
            reason = PARTITIONS_SETUP_MEASUREMENT_FAILED
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class CoverageReport:
    """Что модуль знает об окне партиций на момент вызова.

    Поля — три счёта, а не одно «сделали»: `не_закрыто_до` (чтение каталога до оператора),
    `создано` (исходы оператора), `не_закрыто_после` (тот же счёт каталога после оператора).
    Любая пара, где второй счёт совпал с ожиданием, а первый — нет, читается кодом вердикта.

    Конструктор проверяет сопряжение вердикта с числами: `CREATED` без созданной партиции,
    `MISSING` без названного месяца, `DENIED` не с переносчиковым словом привилегий — отказ
    построения доклада, а не «оператор так решил». Без этой проверки докладывалась бы зелёная
    строка при пустом результате (`ADR-106` про пустой счёт файла замера).
    """

    tool: str
    moment: datetime
    moment_source: str
    role: str
    periods: tuple[str, ...]
    missing_before: tuple[str, ...]
    created: tuple[str, ...]
    missing_after: tuple[str, ...]
    verdict: str
    word: str | None
    code: int

    def __post_init__(self) -> None:
        problems: list[str] = []
        if self.tool not in TOOLS:
            problems.append(f"инструмент {self.tool!r} вне перечня {TOOLS}")
        if self.verdict not in PARTITIONS_AHEAD_VERDICTS:
            problems.append(f"вердикт {self.verdict!r} вне перечня")
        allowed = CHECK_VERDICTS if self.tool == TOOL_CHECK else ENSURE_VERDICTS
        if self.verdict not in allowed:
            problems.append(f"вердикт {self.verdict!r} не принадлежит инструменту {self.tool!r}")
        if self.code != VERDICT_CODES.get(self.verdict, EXIT_UNMEASURED):
            problems.append(f"код {self.code} не соответствует вердикту {self.verdict!r}")
        if self.moment.tzinfo is None or self.moment.tzinfo.utcoffset(self.moment) is None:
            problems.append("момент доклада без пояса")
        if self.moment_source not in MOMENT_SOURCES:
            problems.append(f"источник момента {self.moment_source!r} вне пары")
        if not self.periods:
            problems.append("окно доклада пустое: «покрытия нет» неотлично от «мы не смотрели»")
        if self.verdict == PARTITIONS_AHEAD_COVERED and self.missing_before:
            problems.append("COVERED при незакрытых месяцах до вызова")
        if self.verdict == PARTITIONS_AHEAD_MISSING and not self.missing_before:
            problems.append("MISSING без названного месяца")
        if self.verdict == PARTITIONS_AHEAD_KEPT and (self.created or self.missing_after):
            problems.append("KEPT при созданных или оставшихся месяцах")
        if self.verdict == PARTITIONS_AHEAD_CREATED and (not self.created or self.missing_after):
            problems.append("CREATED при пустом счёте созданных или остатке пропусков")
        if self.verdict == PARTITIONS_AHEAD_DENIED and (
            self.created or self.missing_after != self.missing_before
        ):
            problems.append("DENIED при изменённом состоянии: отказ привилегий ничего не меняет")
        if self.verdict == PARTITIONS_AHEAD_UNVERIFIED and not self.missing_after:
            problems.append("UNVERIFIED при пустом счёте после оператора")
        if self.word is not None and self.word not in (
            *PARTITIONS_SETUP_REFUSALS,
            *CARRIER_REFUSALS,
        ):
            problems.append(f"слово {self.word!r} вне замкнутых перечней отказа")
        if self.verdict in VERDICTS_REQUIRING_WORD and self.word is None:
            problems.append(f"{self.verdict} обязан называть слово причины")
        if problems:
            raise SetupError(PARTITIONS_SETUP_REPORT_SHAPE, "; ".join(problems))

    @property
    def summary_line(self) -> str:
        """Одна машина-читаемая строка доклада: ключ, вердикт, код и три счёта."""
        parts = [
            SUMMARY_KEY,
            self.verdict,
            f"код={self.code}",
            f"окно={len(self.periods)}",
            f"до={len(self.missing_before)}",
            f"создано={len(self.created)}",
            f"после={len(self.missing_after)}",
        ]
        if self.word is not None:
            parts.append(f"слово={self.word}")
        return "\t".join(parts)


def expected_periods(
    moment: datetime, look_ahead: int = carrier.DEFAULT_LOOKAHEAD_MONTHS
) -> tuple[str, ...]:
    """Месяцы окна: месяц момента и `look_ahead` месяцев вперёд — то же опережение `TZ` §4.12.

    Шаг месяца — `month_bounds` переносчика (`ADR-098` п. 14, находка `N106`): собственной
    арифметики месяцев здесь нет, иначе два места разошлись бы на границе декабря и января.
    Этот перечень — **первый независимый счёт** окна: переносчик считает своё окно внутри
    `ensure_partitions` сам, а каталог после оператора даёт третий счёт.
    """
    if look_ahead < 0:
        raise SetupError(PARTITIONS_SETUP_AT_FORM, f"опережение {look_ahead} месяцев отрицательное")
    periods = [carrier.period_of(moment)]
    cursor = carrier.month_bounds(periods[-1])[1]
    for _ in range(look_ahead):
        periods.append(carrier.period_of(cursor))
        cursor = carrier.month_bounds(periods[-1])[1]
    return tuple(periods)


#: Шаг, на который правый край окна отступает от начала следующего месяца: переносчик берёт в
#: окно месяц, в котором стоит `until`, поэтому край обязан лежать внутри последнего месяца.
WINDOW_EDGE_STEP: Final = timedelta(microseconds=1)


def window_right_edge(period: str) -> datetime:
    """Правый край окна для переносчика: **последняя микросекунда** месяца, а не его конец.

    `periods_between` переносчика добавляет месяц, в котором стоит `until`
    (`packages/storage/partitions.py`, `ADR-098` п. 6). Первый момент следующего месяца в качестве
    края делал бы исполняемое окно шире объявленного ровно на месяц: первый живой прогон вскрыл
    доклад `окно=4`, `до=5`, `создано=5`, где пятым месяцем оказался следующий за окном
    (`ADR-108` п. 12, находка 1). Три счёта сходились **между собой** и расходились с объявленным
    перечнем `expected_periods`, то есть расхождение пряталось в одном месте. Поэтому край
    выводится одной функцией и всегда лежит внутри последнего месяца окна.
    """
    return carrier.month_bounds(period)[1] - WINDOW_EDGE_STEP


def coverage_window(periods: Sequence[str]) -> tuple[datetime, datetime]:
    """Границы окна для счёта пропусков: от начала первого месяца до последнего мига последнего.

    `missing_periods` идёт по месяцам сам (`periods_between`), поэтому окно задаётся границами, а
    не перечнем: второй грамматики окна в срезе нет.
    """
    if not periods:
        raise SetupError(PARTITIONS_SETUP_REPORT_SHAPE, "окно пустое: границ считать нечего")
    since = carrier.month_bounds(str(periods[0]))[0]
    return since, window_right_edge(str(periods[-1]))


def parse_moment(raw: str) -> datetime:
    """`--at` как ISO-8601 с поясом. Дата без часов — отказ, а не полночь по локальному поясу.

    Пол и признак осознанности moment-проверки берутся у переносчика (`_require_moment` того же
    модуля), но слово отказа своё: `PARTITIONS_SETUP_AT_FORM` — это ошибка запуска, у неё другой
    код возврата (`EXIT_USAGE`), чем у переносчиковых отказов про состояние базы.
    """
    try:
        moment = datetime.fromisoformat(raw.strip())
    except ValueError as error:
        raise SetupError(
            PARTITIONS_SETUP_AT_FORM,
            f"`--at {raw!r}` не разобран как ISO-8601 ({error}): нужен момент вида "
            "2026-12-16T08:00:00+00:00; дата без часов — не полночь, а неизвестный пояс",
        ) from error
    if moment.tzinfo is None or moment.tzinfo.utcoffset(moment) is None:
        raise SetupError(
            PARTITIONS_SETUP_AT_FORM,
            f"`--at {raw!r}` без пояса: месяц партиции зависит от пояса, а пояс процесса "
            "выводить молча нельзя (`ADR-098` п. 6: границы `FOR VALUES` пишутся с поясом)",
        )
    return moment.astimezone(UTC)


def moment_of(raw: str | None) -> tuple[datetime, str]:
    """Момент окна: аргумент оператора или часы процесса — и названный источник."""
    if raw is None:
        return utc_now(), MOMENT_FROM_CLOCK
    return parse_moment(raw), MOMENT_FROM_ARG


def require_floor(moment: datetime) -> None:
    """Пол момента — пол переносчика; отказ называется словом ошибки запуска."""
    if moment < carrier.MIN_PARTITION_MOMENT:
        raise SetupError(
            PARTITIONS_SETUP_MOMENT_BEFORE_FLOOR,
            f"момент {moment.isoformat()} раньше пола переносчика "
            f"{carrier.MIN_PARTITION_MOMENT.isoformat()}: партиции таких месяцев не заводятся "
            "(`ADR-098` п. 6), и спрашивать окно до этого момента бессмысленно",
        )


def plain_dsn(settings: Settings) -> str:
    """Адрес базы как строка: `db_url` — `SecretStr`, и это единственная точка его извлечения.

    Из аргументов командной строки адрес не берётся вовсе: строка процесса видна в `ps` и в
    журналах сессии (`ADR-004`).
    """
    if settings.db_url is None:
        raise SetupError(
            PARTITIONS_SETUP_DB_URL_MISSING,
            "адрес базы не прочитан (`TBOT_DB_URL` или секретный файл `db_url`): без адреса "
            "нельзя ни измерить окно, ни тем более его наводить",
        )
    return settings.db_url.get_secret_value()


def engine_for(settings: Settings, tool: str) -> tuple[Engine, str]:
    """Движок под нужную роль и имя этой роли для доклада.

    `check` читает каталог той ролью, что у адреса (`SELECT` на `pg_inherits` и на `pg_class` есть у
    `public`, поэтому роль приложения отвечает на вопрос о покрытии). `ensure` обязан получить
    роль-владельца: `migration_url` меняет в адресе **имя роли**, а значение секрета остаётся одним
    (`ADR-006`, `ADR-018`).
    """
    dsn = plain_dsn(settings)
    if tool == TOOL_ENSURE and not settings.migration_db_user:
        raise SetupError(
            PARTITIONS_SETUP_ROLE_NOT_DECLARED,
            "`--tool ensure` требует объявленную роль-владельца схемы "
            "(`TBOT_MIGRATION_DB_USER`, `ADR-018`): DDL партиций под ролью приложения отказывает "
            "кодом `42501` (замер `ADR-098` п. 7), поэтому падать нужно здесь, а не посреди "
            "записи свечи",
        )
    url = (
        sqlalchemy_url(dsn)
        if tool == TOOL_CHECK
        else migration_url(dsn, settings.migration_db_user)
    )
    try:
        role = make_url(url).username or ""
    except ValueError as error:
        raise SetupError(
            PARTITIONS_SETUP_DB_URL_MISSING, f"адрес базы не разобран ({error})"
        ) from error
    return create_engine(url), role


def secret_values(dsn: str) -> tuple[str, ...]:
    """Что обязаны вычесть из печатного разбора: адрес базы и пароль из него.

    Сообщение psycopg иногда содержит строку подключения целиком; репозиторий и артефакты прогонов
    публичны (`ADR-019`), поэтому значение секрета в вывод не идёт. Здесь значение тоже не
    печатается: наружу уходит только перечень (`ADR-043` держит тот же запрет AST-пробой).
    """
    if not dsn:
        return ()
    try:
        password = make_url(dsn).password
    except ValueError:
        return (dsn,)
    return (dsn, password) if password else (dsn,)


def scrub(text: str, secrets: Sequence[str]) -> str:
    """Заменить каждое прочитанное значение секрета на маску."""
    out = text
    for secret in secrets:
        if secret:
            out = out.replace(secret, MASKED_VALUE)
    return out


def measure_missing(session: Session, periods: Sequence[str]) -> tuple[str, ...]:
    """Первый и третий счёт: какие месяцы окна не накрыты партициями (счёт переносчика)."""
    since, until = coverage_window(periods)
    return carrier.missing_periods(session, since=since, until=until)


def report_of(
    tool: str,
    moment: datetime,
    moment_source: str,
    role: str,
    periods: tuple[str, ...],
    missing_before: tuple[str, ...],
    created: tuple[str, ...],
    missing_after: tuple[str, ...],
    verdict: str,
    word: str | None,
) -> CoverageReport:
    """Собрать доклад: код берётся из вердикта, а не выбирается на месте."""
    return CoverageReport(
        tool=tool,
        moment=moment,
        moment_source=moment_source,
        role=role,
        periods=periods,
        missing_before=missing_before,
        created=created,
        missing_after=missing_after,
        verdict=verdict,
        word=word,
        code=VERDICT_CODES[verdict],
    )


def run_coverage(
    session: Session,
    tool: str,
    moment: datetime,
    moment_source: str,
    role: str,
) -> CoverageReport:
    """Один проход: измерить окно, при `ensure` навести его и перечитать каталог.

    Ветвей отказа четыре, и у каждой своё слово: `MISSING` (чтение сказало «не накрыто»),
    `DENIED` (переносчиково `PARTITION_PRIVILEGE_DENIED`), `UNVERIFIED` (DDL прошёл, каталог тот
    же), `UNMEASURED` (остальное). Пустой счёт после оператора при непустом до — это `UNVERIFIED`,
    а не `CREATED`: «оператор не упал» не равно «партиция появилась» (`ADR-098` п. 8).
    """
    periods = expected_periods(moment)
    missing_before = measure_missing(session, periods)
    if tool == TOOL_CHECK:
        verdict = PARTITIONS_AHEAD_COVERED if not missing_before else PARTITIONS_AHEAD_MISSING
        return report_of(
            TOOL_CHECK,
            moment,
            moment_source,
            role,
            periods,
            missing_before,
            (),
            missing_before,
            verdict,
            None,
        )

    created: tuple[str, ...] = ()
    try:
        месяц_момента, край = coverage_window((carrier.period_of(moment),))
        outcome = carrier.ensure_partitions(
            session,
            since=месяц_момента,
            until=край,
            look_ahead_months=carrier.DEFAULT_LOOKAHEAD_MONTHS,
        )
    except PartitionError as error:
        session.rollback()
        if error.reason == carrier.PARTITION_PRIVILEGE_DENIED:
            after = measure_missing(session, periods)
            return report_of(
                TOOL_ENSURE,
                moment,
                moment_source,
                role,
                periods,
                missing_before,
                (),
                after,
                PARTITIONS_AHEAD_DENIED,
                error.reason,
            )
        after = measure_missing(session, periods)
        return report_of(
            TOOL_ENSURE,
            moment,
            moment_source,
            role,
            periods,
            missing_before,
            (),
            after,
            PARTITIONS_AHEAD_UNMEASURED,
            error.reason,
        )

    session.commit()
    created = tuple(item.period for item in outcome if item.verdict == carrier.PARTITION_CREATED)
    лишние = tuple(период for период in created if период not in periods)
    if лишние:
        # Оператор завёл месяц, которого объявленное окно не просило: «навели ровно окно» иначе
        # неотлично от «навели что-то другое» (`ADR-098` п. 8). Отказ, а не вердикт доклада:
        # закрытая инвариантность отчёта требует у `UNVERIFIED` непустого счёта после оператора,
        # а здесь как раз счёт пуст — состояния сверяются, но не тем признаком (`ADR-108` п. 12).
        session.rollback()
        raise SetupError(
            PARTITIONS_SETUP_NOT_VERIFIED,
            f"оператор создал месяцы вне объявленного окна: {', '.join(лишние)} при окне "
            f"{', '.join(periods)}: уже созданные партиции остаются в базе (срез не снимает "
            "партиций и не удаляет их — эти глаголы не связаны с расписанием, `ADR-003`), но "
            "подтвердить окно этим вызовом нельзя",
        )
    missing_after = measure_missing(session, periods)
    if missing_after:
        return report_of(
            TOOL_ENSURE,
            moment,
            moment_source,
            role,
            periods,
            missing_before,
            created,
            missing_after,
            PARTITIONS_AHEAD_UNVERIFIED,
            PARTITIONS_SETUP_NOT_VERIFIED,
        )
    verdict = PARTITIONS_AHEAD_CREATED if created else PARTITIONS_AHEAD_KEPT
    return report_of(
        TOOL_ENSURE,
        moment,
        moment_source,
        role,
        periods,
        missing_before,
        created,
        missing_after,
        verdict,
        None,
    )


def report_lines(report: CoverageReport) -> list[str]:
    """Человекочитаемая часть доклада: инструмент, момент, роль, окно, три счёта."""

    def months(names: Sequence[str]) -> str:
        return " ".join(names) if names else "нет"

    return [
        f"инструмент: {report.tool}; роль: {report.role}; момент: "
        f"{report.moment.isoformat()} ({report.moment_source})",
        f"окно ({len(report.periods)} мес.): {months(report.periods)}",
        f"не накрыто до оператора: {months(report.missing_before)}",
        f"создано оператором: {months(report.created)}",
        f"не накрыто после оператора: {months(report.missing_after)}",
    ]


def print_report(report: CoverageReport, out: IO[str]) -> None:
    for line in report_lines(report):
        print(line, file=out)
    print(report.summary_line, file=out)


def bounds_lines(out: IO[str]) -> None:
    """Границы переносчика — прочитанные, а не переписанные (`ADR-081` про argv-границы).

    Шаг CI и оператор читают числа здесь; литералов месяцев в исполняемом шаге нет, иначе число
    уехало бы из единственного источника (`ADR-098` п. 4: опережение и потолок живут в носителе).
    """
    print(f"месяцев_вперёд={carrier.DEFAULT_LOOKAHEAD_MONTHS}", file=out)
    print(f"потолок_месяцев_на_вызов={carrier.MAX_PARTITION_MONTHS_PER_CALL}", file=out)
    print(f"пол_момента={carrier.MIN_PARTITION_MOMENT.isoformat()}", file=out)
    print(f"инструменты={','.join(TOOLS)}", file=out)
    print(f"вердикты={','.join(PARTITIONS_AHEAD_VERDICTS)}", file=out)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="partitions_setup.py",
        description=(
            "Измерить и (при --tool ensure) накрыть окно партиций отношения `candles` "
            "(`TZ` §4.12, `ADR-098`, `ADR-108`)."
        ),
    )
    parser.add_argument(
        "--tool",
        default=TOOL_CHECK,
        help=f"что сделать: {', '.join(TOOLS)} (по умолчанию {TOOL_CHECK}; check ничего не меняет)",
    )
    parser.add_argument(
        "--at",
        default=None,
        help="момент окна, ISO-8601 с поясом; по умолчанию — часы процесса",
    )
    parser.add_argument(
        "--print-bounds",
        action="store_true",
        help="напечатать границы переносчика и выйти, к базе не обращаясь",
    )
    return parser


def checked_tool(name: str) -> str:
    """Инструмент обязан лежать в `TOOLS`: «навести окно» не выводится из «проверить окно»."""
    if name not in TOOLS:
        raise SetupError(
            PARTITIONS_SETUP_TOOL_UNKNOWN,
            f"инструмент {name!r} вне перечня {', '.join(TOOLS)}: у проверки и наводки разные "
            "права и разные коды возврата, поэтому третьего «просто починить» здесь нет",
        )
    return name


def unmeasured_report(
    tool: str, moment: datetime, moment_source: str, role: str, word: str
) -> CoverageReport:
    """Доклад «замер не состоялся»: окно названо, все три счёта пусты, слово причины названо.

    Пустые счётчики при этом не читаются как «покрытие есть»: строка доклада обязана называть
    причину, иначе отказ выглядел бы зелёным (`ADR-085` про `OFFSITE_UNMEASURED`).
    """
    return CoverageReport(
        tool=tool,
        moment=moment,
        moment_source=moment_source,
        role=role,
        periods=expected_periods(moment),
        missing_before=(),
        created=(),
        missing_after=(),
        verdict=PARTITIONS_AHEAD_UNMEASURED,
        word=word,
        code=VERDICT_CODES[PARTITIONS_AHEAD_UNMEASURED],
    )


def run(
    argv: Sequence[str] | None = None, out: IO[str] | None = None, err: IO[str] | None = None
) -> int:
    stream_out = out if out is not None else sys.stdout
    stream_err = err if err is not None else sys.stderr
    args = build_parser().parse_args(argv)

    try:
        tool = checked_tool(args.tool)
        if args.print_bounds:
            bounds_lines(stream_out)
            return EXIT_OK
        moment, moment_source = moment_of(args.at)
        require_floor(moment)
        settings = load_settings()
        engine, role = engine_for(settings, tool)
        secrets = secret_values(plain_dsn(settings))
    except SetupError as error:
        print(f"отказ: {error.reason}", file=stream_err)
        print(f"причина: {error.detail}", file=stream_err)
        return EXIT_USAGE
    except ConfigError as error:
        print(f"отказ: конфигурация процесса не прочитана: {error}", file=stream_err)
        return EXIT_USAGE

    try:
        with engine.connect() as connection:
            session = Session(connection)
            try:
                report = run_coverage(session, tool, moment, moment_source, role)
            finally:
                session.close()
    except PartitionError as error:
        print(f"отказ: {error.reason}", file=stream_err)
        print(f"причина: {error.detail}", file=stream_err)
        print(
            unmeasured_report(tool, moment, moment_source, role, error.reason).summary_line,
            file=stream_out,
        )
        return EXIT_UNMEASURED
    except SQLAlchemyError as error:
        print(
            f"отказ: {PARTITIONS_SETUP_DB_UNREACHABLE}: {type(error).__name__}: "
            f"{scrub(str(error), secrets)}",
            file=stream_err,
        )
        print(
            unmeasured_report(
                tool, moment, moment_source, role, PARTITIONS_SETUP_DB_UNREACHABLE
            ).summary_line,
            file=stream_out,
        )
        return EXIT_UNMEASURED
    finally:
        engine.dispose()

    if report.word is not None:
        # Слово причины уходит в stderr даже когда строку доклада напечатал `run_coverage`: оператор
        # обязан увидеть, **чем** именно закончился вызов (`ADR-085` про `OFFSITE_UNMEASURED`), а
        # машина читает единственную строку `SUMMARY_KEY` из stdout.
        print(f"отказ: {report.word}", file=stream_err)
    print_report(report, stream_out)
    return report.code


def main(argv: Sequence[str] | None = None) -> int:
    return run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
