"""Формы значений риск-гейта: снимок, вердикт правила, решение, два рода отказа.

Срез `R1` задачи `T-303`. Оформление —
`docs/adr/ADR-101-risk-gate-check-frame-code-registry-and-offline-risk-snapshot-gate.md`.

Модуль держит то, что в слое повторялось бы несколько раз: два класса отказа, закрытые слова
«значение источника испорчено» и «вызов неверен», проверки значений, закрытый реестр метрик
снимка и формы решения `Approved` / `Denied` текстом `docs/tz/02 §2.3`.

Два класса отказа различаются намеренно:

- `RiskDataError` — **значение источника** испорчено (ряд лимита вне столбцов `§4.8`, флаг не
  флаг, наивный момент, метрика не того рода, пустое обязательное поле). Это обязан чинить
  производитель значения.
- `RiskSetupError` — **обращение к слою** неверно (код правила вне перечня `R01…R35`, имя метрики
  вне реестра, пустой набор проверок, чужой род заявки). Это обязан чинить вызывающий слой.

Третьего рода отказа нет: «проверка не измерена» не превращается в исключение, а называется
вердиктом правила и словом в снимке (раздел 5 оформления `ADR-101`), иначе дыра в коде слоя
читалась бы как «брокер не прислал данных».

Чего здесь сознательно нет: носителя значения (таблицы `intents`, `risk_limits`, `risk_events`
из `docs/tz/04 §4.6`/`§4.8` срез не заводит, слот Alembic не занимает), своего источника времени
(`now` приходит параметром — приём `ADR-056` п. 3), базы, метрологии, журнала, сети, клиента
брокера, `float`. Класс `Intent` здесь **не** определяется: `docs/tz/02 §2.3` подписывает эскиз
адресом этого пакета, но копия класса в репозитории одна (`ADR-057`), и слой импортирует её из
`packages.strategy_engine.contract`.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from types import MappingProxyType
from typing import Final

from packages.instrument_catalog import admission, schedule, trading_status

# --- числа -----------------------------------------------------------------------------------

#: Пол длины служебного поля (имя ключа лимита, текст причины, хэш параметров). Число — граница
#: носителя, а не ТЗ: в `docs/tz` потолка длины для `decision_reason` и `key` нет, поэтому число
#: названо оформлением `ADR-101` и держится гейтом (приём `ADR-100` п. 10 для `TEXT_MAX_CHARS`).
TEXT_MAX_CHARS: Final = 512

#: Пол длины текста `message`/`reason` в строке журнала `§4.8`: он попадает в UI и Telegram,
#: поэтому обязан быть короче общего служебного поля, а не равняться ему.
MESSAGE_MAX_CHARS: Final = 240

#: Разрядность мер в базисных пунктах: `bps` — миллионные доли, и порядок величины назван
#: здесь, чтобы в правилах не появлялся литерал `10000`.

#: Основание процентов: `§6.5` описывает лимиты в процентах, а доля — это сотая часть.
PERCENT_BASE: Final = Decimal("100")

#: Секунд в минуте: `§6.1` `R25` считает темп заявок «в минуту», а `R11` — защитный интервал.
SECONDS_PER_MINUTE: Final = 60

#: Секунд в часе: `REQ-instrument-catalog-02` и `R09` держат возраст метаданных в часах.
SECONDS_PER_HOUR: Final = 3600

#: Секунд в сутках: возраст `timedelta` пересчитывается целыми разрядами (`days`, `seconds`),
#: а не `total_seconds()`: `float` в этот слой не заходит даже через стандартную библиотеку.
SECONDS_PER_DAY: Final = 86400

# --- слова отказов ---------------------------------------------------------------------------

#: Значение источника пустое там, где обязано называть ключ,Scope или причину.
RISK_ROW_TEXT_BLANK: Final = "RISK_ROW_TEXT_BLANK"
#: Значение источника длиннее названного поля.
RISK_ROW_TEXT_TOO_LONG: Final = "RISK_ROW_TEXT_TOO_LONG"
#: Наивный момент: `docs/tz/02 §2.7` — всё время в системе живёт осознанным.
RISK_ROW_MOMENT_NOT_AWARE: Final = "RISK_ROW_MOMENT_NOT_AWARE"
#: Дата вместо момента (или наоборот): `updated_at` — момент, а не день.
RISK_ROW_MOMENT_NOT_DATETIME: Final = "RISK_ROW_MOMENT_NOT_DATETIME"
#: Момент ряда передан текстом — строка вида `moment(text)`. Находка живого прогона
#: `49563505228`: такой ряд проходил слой и обоих носителей и отказывала только база
#: (`23514`, `ck_risk_events_ts_not_null`). «Текст вместо момента» обязан отличаться и от
#: «это не момент», и от «момент без пояса»: ISO-текст — законная форма **документа** снимка
#: (`risk-snapshot/1`, `_moment_text`/`_parse_moment` носителя), поэтому отказ момента в
#: строке не имеет права выглядеть отказом разбора документа (`ADR-110`).
RISK_ROW_MOMENT_AS_TEXT: Final = "RISK_ROW_MOMENT_AS_TEXT"
#: День ряда: в поле дня лежит `datetime`, а не `date`.
RISK_ROW_DAY_NOT_DATE: Final = "RISK_ROW_DAY_NOT_DATE"
#: Флаг ряда не `bool`: `1`/`"true"` из источника флагом не становится.
RISK_ROW_FLAG_NOT_BOOL: Final = "RISK_ROW_FLAG_NOT_BOOL"
#: Счёт (число заявок, число расхождений) не неотрицательное целое.
RISK_ROW_COUNT_NOT_NON_NEGATIVE: Final = "RISK_ROW_COUNT_NOT_NON_NEGATIVE"
#: Мера (эквити, просадка, возраст) не неотрицательный `Decimal`.
RISK_ROW_AMOUNT_NOT_NON_NEGATIVE: Final = "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE"
#: Цена/шаг/уровень достаточности — положительный `Decimal`, ноль не законен.
RISK_ROW_AMOUNT_NOT_POSITIVE: Final = "RISK_ROW_AMOUNT_NOT_POSITIVE"
#: Значение ряда вообще не `Decimal` (род `signed`: знак законен, а `float` — нет).
RISK_ROW_DECIMAL_EXPECTED: Final = "RISK_ROW_DECIMAL_EXPECTED"
#: Значение метрики не того рода, который объявлен в реестре `RISK_METRICS`.
RISK_ROW_METRIC_KIND: Final = "RISK_ROW_METRIC_KIND"
#: Значение метрики вне закрытого домена (уровень контура, уровень отключения, состояние).
RISK_ROW_DOMAIN_VALUE: Final = "RISK_ROW_DOMAIN_VALUE"
#: Ряд лимита называет пару `min_ok`/`max_ok`, где граница перевёрнута.
RISK_ROW_LIMIT_RANGE_REVERSED: Final = "RISK_ROW_LIMIT_RANGE_REVERSED"
#: Ряд лимита называет `unit`, не совпадающий с родом ключа из реестра.
RISK_ROW_LIMIT_UNIT_MISMATCH: Final = "RISK_ROW_LIMIT_UNIT_MISMATCH"
#: Ряд лимита называет Scope вне домена `§4.8` (`global`/`user`/`strategy`).
RISK_ROW_LIMIT_SCOPE_UNKNOWN: Final = "RISK_ROW_LIMIT_SCOPE_UNKNOWN"
#: Два ряда лимита описывают одну и ту же тройку `scope`/`ref_id`/`key` (`UNIQUE` из `§4.8`).
RISK_ROW_LIMIT_DUPLICATE: Final = "RISK_ROW_LIMIT_DUPLICATE"
#: Строка события риска вне колонок `risk_events` (`§4.8`) или без кода/уровня.
#: Уровень строгости строки `§4.8` вне закрытого перечня.
RISK_ROW_EVENT_SEVERITY_UNKNOWN: Final = "RISK_ROW_EVENT_SEVERITY_UNKNOWN"
#: Строка события риска называет код вне перечня `R01…R35`.
RISK_ROW_EVENT_CODE_UNKNOWN: Final = "RISK_ROW_EVENT_CODE_UNKNOWN"
#: Написание кода в строке `risk_events` не формы `R` + две цифры (`§6.4`).
RISK_ROW_EVENT_CODE_SHAPE: Final = "RISK_ROW_EVENT_CODE_SHAPE"
#: Строка `kill_switch_state` называет `id` вне `1` (проверка `id=1` из `docs/tz/04 §4.8`).
RISK_ROW_KILL_SWITCH_ID: Final = "RISK_ROW_KILL_SWITCH_ID"
#: Отключение рубильника названо без момента или без подтверждения: `§6.3` требует причину,
#: TOTP и пару `released_by`/`released_at`.
RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE: Final = "RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE"
#: Уровень ряда рубильника вне единственного перечня `KILL_SWITCH_LEVELS` (`§6.3`; колонку
#: уровня несёт отношение `kill_switch_state` с ревизии `0017`, `ADR-127`): уровня рубильника
#: с таким названием нет, и ряд с ним не описывает состояние.
RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN: Final = "RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN"
#: Строка `risk_events` называет Scope вне домена `§4.8`.
RISK_ROW_EVENT_SCOPE_UNKNOWN: Final = "RISK_ROW_EVENT_SCOPE_UNKNOWN"
#: Ряд лимита называет ключ вне реестра `RISK_LIMIT_KEYS` модуля `limits.py`.
RISK_ROW_LIMIT_KEY_UNKNOWN: Final = "RISK_ROW_LIMIT_KEY_UNKNOWN"
#: Значение лимита ряда не `Decimal`: `float` из источника отказывает (`ADR-056` п. 5).
RISK_ROW_LIMIT_VALUE_NOT_DECIMAL: Final = "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL"
#: Ряд лимита называет единицу, которой реестр не ставит в пару этому ключу.
RISK_ROW_LIMIT_UNIT_UNKNOWN: Final = "RISK_ROW_LIMIT_UNIT_UNKNOWN"
#: Ряд относится не к запрошенному ключу: инструмент или контур не совпали с запросом.
#: Ряд метрики называет имя вне реестра `RISK_METRICS`.
RISK_METRIC_NAME_UNKNOWN: Final = "RISK_METRIC_NAME_UNKNOWN"
#: Ряд метрики повторяется в снимке: одно имя не может значить два значения.
RISK_METRIC_NAME_DUPLICATE: Final = "RISK_METRIC_NAME_DUPLICATE"

#: Имя метрики вызвано, но вызывающий слой его не подал («не измерено» — не то же, что «ноль»).
RISK_FACT_NOT_SUPPLIED: Final = "RISK_FACT_NOT_SUPPLIED"
#: Код правила вне перечня `R01…R35` (`docs/tz/06 §6.4`). Второго слова об этом в слое нет:
#: модуль `codes.py` импортирует это же слово.
RISK_CODE_NOT_IN_REGISTRY: Final = "RISK_CODE_NOT_IN_REGISTRY"
#: Номер правила вне `1…RISK_RULE_COUNT`.
RISK_RULE_NUMBER_OUT_OF_RANGE: Final = "RISK_RULE_NUMBER_OUT_OF_RANGE"
#: Новое правило получило номер не в конец перечня (`§6.4`: коды добавляются только в конец).
RISK_CODE_NOT_APPENDED: Final = "RISK_CODE_NOT_APPENDED"
#: Группа правила вне `A…E`.
RISK_RULE_GROUP_UNKNOWN: Final = "RISK_RULE_GROUP_UNKNOWN"
#: Род relaxation-строки: правило понижается не тем ключом (пара вне реестра).
RISK_RELAX_PAIR_UNKNOWN: Final = "RISK_RELAX_PAIR_UNKNOWN"
#: Понижать строгость правила, которого в тройке `§6.4` нет: остальные правила — ядро.
RISK_RELAX_NOT_HEURISTIC: Final = "RISK_RELAX_NOT_HEURISTIC"
#: «Понижение» на самом деле строже текущего значения: направление обязаны называть.
RISK_RELAX_NOT_LESS_STRICT: Final = "RISK_RELAX_NOT_LESS_STRICT"
#: Понижение равно снятию правила (нули и пустые границы) — снятие не разрешено.
RISK_RELAX_NOT_DISABLING: Final = "RISK_RELAX_NOT_DISABLING"
#: Понижение строгости без записи основания: `§6.4` требует двойное подтверждение и запись.
RISK_RELAX_RECORD_MISSING: Final = "RISK_RELAX_RECORD_MISSING"
#: Значение понижения не `Decimal`.
RISK_RELAX_VALUE_NOT_DECIMAL: Final = "RISK_RELAX_VALUE_NOT_DECIMAL"
#: Понижение применяется к ключу, значения которого нет: сравнивать не с чем.
RISK_RELAX_BASE_MISSING: Final = "RISK_RELAX_BASE_MISSING"
#: Понижение строгости без двойного TOTP-подтверждения (`§6.5`, `§6.4`).
RISK_RELAX_TOTP_MISSING: Final = "RISK_RELAX_TOTP_MISSING"
#: Аргумент вызова пустой там, где обязан называть ключ или причину.
RISK_ARG_TEXT_BLANK: Final = "RISK_ARG_TEXT_BLANK"
#: Момент вызова (`now`) без часового пояса.
RISK_ARG_MOMENT_NOT_AWARE: Final = "RISK_ARG_MOMENT_NOT_AWARE"
#: Момент аргумента вызова передан текстом: то же различие, что у строки, но словом вызова.
RISK_ARG_MOMENT_AS_TEXT: Final = "RISK_ARG_MOMENT_AS_TEXT"
#: Момент аргумента вызова не `datetime` и не текст: число, дата, `None`.
RISK_ARG_MOMENT_NOT_DATETIME: Final = "RISK_ARG_MOMENT_NOT_DATETIME"
#: Набор значений пуст: такое решение не совпало бы ни с одним рядом.
RISK_ARG_VALUES_EMPTY: Final = "RISK_ARG_VALUES_EMPTY"
#: Повторяющийся аргумент: одно имя не может значить два значения.
RISK_ARG_DUPLICATE: Final = "RISK_ARG_DUPLICATE"
#: Род заявки вне закрытого перечня `docs/tz/02 §2.3`.
RISK_ARG_ORDER_TYPE_UNKNOWN: Final = "RISK_ARG_ORDER_TYPE_UNKNOWN"
#: Сторона вне закрытого перечня `docs/tz/02 §2.3`.
RISK_ARG_SIDE_UNKNOWN: Final = "RISK_ARG_SIDE_UNKNOWN"
#: Намерение передано слою не того рода (у объекта нет полей эскиза `§2.3`).
RISK_ARG_INTENT_SHAPE: Final = "RISK_ARG_INTENT_SHAPE"
#: Набор правил вызова вне перечня: «проверить только часть правил» — выбор вызывающего слоя,
#: и он обязан называть, какие правила опущены (`REQ-risk-gate-02` это запрещает молча).
RISK_ARG_RULE_SET_UNKNOWN: Final = "RISK_ARG_RULE_SET_UNKNOWN"

#: Грамматика написания кода правила: буква `R` и ровно две цифры (`§6.4` перечисляет
#: `R01`…`R35`). Принадлежность перечню проверяет `checks.py` — второго перечня кодов в `model.py`
#: нет, потому что перечень держит `codes.py`.
EVENT_CODE_SHAPE_RE: Final = re.compile(r"^R[0-9]{2}$")

#: Закрытый перечень слов «значение источника испорчено».
RISK_ROW_REFUSALS: Final[tuple[str, ...]] = (
    RISK_ROW_TEXT_BLANK,
    RISK_ROW_TEXT_TOO_LONG,
    RISK_ROW_MOMENT_NOT_AWARE,
    RISK_ROW_MOMENT_NOT_DATETIME,
    RISK_ROW_MOMENT_AS_TEXT,
    RISK_ROW_DAY_NOT_DATE,
    RISK_ROW_FLAG_NOT_BOOL,
    RISK_ROW_COUNT_NOT_NON_NEGATIVE,
    RISK_ROW_AMOUNT_NOT_NON_NEGATIVE,
    RISK_ROW_AMOUNT_NOT_POSITIVE,
    RISK_ROW_DECIMAL_EXPECTED,
    RISK_ROW_METRIC_KIND,
    RISK_ROW_DOMAIN_VALUE,
    RISK_ROW_LIMIT_RANGE_REVERSED,
    RISK_ROW_LIMIT_UNIT_MISMATCH,
    RISK_ROW_LIMIT_SCOPE_UNKNOWN,
    RISK_ROW_LIMIT_DUPLICATE,
    RISK_ROW_EVENT_SEVERITY_UNKNOWN,
    RISK_ROW_EVENT_CODE_UNKNOWN,
    RISK_ROW_EVENT_CODE_SHAPE,
    RISK_ROW_EVENT_SCOPE_UNKNOWN,
    RISK_ROW_KILL_SWITCH_ID,
    RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN,
    RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE,
    RISK_ROW_LIMIT_KEY_UNKNOWN,
    RISK_ROW_LIMIT_VALUE_NOT_DECIMAL,
    RISK_ROW_LIMIT_UNIT_UNKNOWN,
    RISK_METRIC_NAME_UNKNOWN,
    RISK_METRIC_NAME_DUPLICATE,
)

#: Закрытый перечень слов «обращение к слою неверно».
RISK_ARG_REFUSALS: Final[tuple[str, ...]] = (
    RISK_FACT_NOT_SUPPLIED,
    RISK_CODE_NOT_IN_REGISTRY,
    RISK_RULE_NUMBER_OUT_OF_RANGE,
    RISK_CODE_NOT_APPENDED,
    RISK_RULE_GROUP_UNKNOWN,
    RISK_RELAX_PAIR_UNKNOWN,
    RISK_RELAX_NOT_HEURISTIC,
    RISK_RELAX_NOT_LESS_STRICT,
    RISK_RELAX_NOT_DISABLING,
    RISK_RELAX_RECORD_MISSING,
    RISK_RELAX_VALUE_NOT_DECIMAL,
    RISK_RELAX_BASE_MISSING,
    RISK_RELAX_TOTP_MISSING,
    RISK_ARG_TEXT_BLANK,
    RISK_ARG_MOMENT_NOT_AWARE,
    RISK_ARG_MOMENT_AS_TEXT,
    RISK_ARG_MOMENT_NOT_DATETIME,
    RISK_ARG_VALUES_EMPTY,
    RISK_ARG_DUPLICATE,
    RISK_ARG_ORDER_TYPE_UNKNOWN,
    RISK_ARG_SIDE_UNKNOWN,
    RISK_ARG_INTENT_SHAPE,
    RISK_ARG_RULE_SET_UNKNOWN,
)

RISK_ALL_REFUSALS: Final[tuple[str, ...]] = RISK_ROW_REFUSALS + RISK_ARG_REFUSALS

# --- классы отказов --------------------------------------------------------------------------


class RiskError(ValueError):
    """Общий предок: у отказа слоя есть слово из закрытого перечня и названо место."""


class RiskDataError(RiskError):
    """Значение источника разобрать нельзя — ряд `risk_limits`, метрика или намерение испорчены."""


class RiskSetupError(RiskError):
    """Вызов слою собран неверно: код вызывающего слоя, а не данные источника."""


# --- закрытые домены -------------------------------------------------------------------------

#: Два решения риск-гейта текстом `docs/tz/02 §2.3` и проверкой `decision` из `docs/tz/04 §4.6`.
DECISION_APPROVED: Final = "approved"
DECISION_DENIED: Final = "denied"
DECISION_VALUES: Final[tuple[str, ...]] = (DECISION_APPROVED, DECISION_DENIED)

#: Исход проверки: правило прошло, правило не прошло, правило не применимо к этому намерению.
#: «Не измерено» — отдельный исход, а не прошедшее правило (`ADR-101` раздел 5).
#: Форма кода правила: буква `R` и ровно два номера. Сами номера перечисляет `codes.py`
#: (35 правил `docs/tz/06 §6.1`), а модель держит только **грамматику** — иначе в `Denied`
#: проехал бы код вида `R99` или `нет кода`, и журнал «почему не торговали» начал бы
#: называть правило, которого перечень не имеет. Границы диапазона гейт сверяет с перечнем.
RULE_CODE_PREFIX: Final = "R"
RULE_CODE_DIGITS: Final = 2
RULE_CODE_FIRST: Final = 1
RULE_CODE_LAST: Final = 35


def rule_code_grammar() -> tuple[str, ...]:
    """Коды, которые допускает грамматика модели: `R01` … `R{RULE_CODE_LAST}`."""
    return tuple(
        f"{RULE_CODE_PREFIX}{number:0{RULE_CODE_DIGITS}d}"
        for number in range(RULE_CODE_FIRST, RULE_CODE_LAST + 1)
    )


def require_rule_code(code: object, *, where: str) -> str:
    """Код правила обязан разбираться грамматикой; чужой — отказ, а не пустое значение."""
    token = str(code).strip() if isinstance(code, str) else ""
    if (
        not token.startswith(RULE_CODE_PREFIX)
        or len(token) != len(RULE_CODE_PREFIX) + RULE_CODE_DIGITS
        or not token[len(RULE_CODE_PREFIX) :].isdigit()
        or not RULE_CODE_FIRST <= int(token[len(RULE_CODE_PREFIX) :]) <= RULE_CODE_LAST
    ):
        raise RiskDataError(
            f"{RISK_CODE_NOT_IN_REGISTRY}: {where} называет {code!r}, а перечень — "
            f"{RULE_CODE_PREFIX}{RULE_CODE_FIRST:0{RULE_CODE_DIGITS}d}"
            f"…{RULE_CODE_PREFIX}{RULE_CODE_LAST:0{RULE_CODE_DIGITS}d} (`codes.py`)"
        )
    return token


RULE_PASSED: Final = "passed"
RULE_FAILED: Final = "failed"
RULE_NOT_APPLICABLE: Final = "not_applicable"
RULE_UNMEASURED: Final = "unmeasured"
RULE_VERDICTS: Final[tuple[str, ...]] = (
    RULE_PASSED,
    RULE_FAILED,
    RULE_NOT_APPLICABLE,
    RULE_UNMEASURED,
)

#: Слово «значение не подано вызывающим слоем» в снимке: отсутствие неотлично от нуля.
METRIC_UNMEASURED: Final = "RISK_METRIC_UNMEASURED"
#: Слово «метрику не успели прочитать»: проверка остановилась на первом отказе (`§6.2`).
METRIC_NOT_REACHED: Final = "RISK_METRIC_NOT_REACHED"

#: Роды значений метрик: закрытый перечень, а не произвольные типы.
METRIC_KIND_FLAG: Final = "flag"
METRIC_KIND_COUNT: Final = "count"
METRIC_KIND_AMOUNT: Final = "amount"
METRIC_KIND_LEVEL: Final = "level"
METRIC_KIND_TEXT: Final = "text"
METRIC_KIND_MOMENT: Final = "moment"
METRIC_KIND_LIST: Final = "list"
METRIC_KIND_SIGNED: Final = "signed"
METRIC_KINDS: Final[tuple[str, ...]] = (
    METRIC_KIND_FLAG,
    METRIC_KIND_COUNT,
    METRIC_KIND_AMOUNT,
    METRIC_KIND_LEVEL,
    METRIC_KIND_TEXT,
    METRIC_KIND_MOMENT,
    METRIC_KIND_LIST,
    METRIC_KIND_SIGNED,
)

#: Единицы меры: метрика без единицы обязана называть `none`, а не оставаться без пояснения.
UNIT_NONE: Final = "none"
UNIT_PERCENT: Final = "percent"
UNIT_BASIS_POINTS: Final = "bps"
UNIT_MILLISECONDS: Final = "ms"
UNIT_SECONDS: Final = "s"
UNIT_MINUTES: Final = "min"
UNIT_HOURS: Final = "h"
UNIT_LOTS: Final = "lots"
UNIT_SHARES: Final = "shares"
UNIT_ORDERS: Final = "orders"
UNIT_MISMATCHES: Final = "mismatches"
UNIT_CURRENCY: Final = "currency"
UNIT_FACTOR: Final = "factor"
UNIT_LEVELS: Final = "levels"
UNIT_FIELDS: Final = "fields"
UNIT_HANDLE: Final = "handle"
UNIT_STATE: Final = "state"
UNIT_LEVEL: Final = "level"
METRIC_UNITS: Final[tuple[str, ...]] = (
    UNIT_NONE,
    UNIT_PERCENT,
    UNIT_BASIS_POINTS,
    UNIT_MILLISECONDS,
    UNIT_SECONDS,
    UNIT_MINUTES,
    UNIT_HOURS,
    UNIT_LOTS,
    UNIT_SHARES,
    UNIT_ORDERS,
    UNIT_MISMATCHES,
    UNIT_CURRENCY,
    UNIT_FACTOR,
    UNIT_LEVELS,
    UNIT_FIELDS,
    UNIT_HANDLE,
    UNIT_STATE,
    UNIT_LEVEL,
)

#: Уровни рубильника текстом `docs/tz/06 §6.3` («глобальный», «пользовательский»,
#: «автоматический»). Третьего уровня перечень не имеет. С ревизии `0017` эти написания —
#: домен колонки `level` отношения `kill_switch_state` (`ADR-127`): второй перечень уровней
#: в схеме не заводится, охрана `ck_kill_switch_state_level_domain` выводится из этого кортежа
#: моделью, а литерал опубликованной ревизии сверяется с ней контрактом (приём `ADR-105` п. 6).
KILL_SWITCH_LEVEL_GLOBAL: Final = "глобальный"
KILL_SWITCH_LEVEL_USER: Final = "пользовательский"
KILL_SWITCH_LEVEL_AUTO: Final = "автоматический"
KILL_SWITCH_LEVELS: Final[tuple[str, ...]] = (
    KILL_SWITCH_LEVEL_GLOBAL,
    KILL_SWITCH_LEVEL_USER,
    KILL_SWITCH_LEVEL_AUTO,
)

#: Домен `strategies.state` проверкой `docs/tz/04 §4.7`: `R04` запрещает заявки вне
#: `running`/`armed`, а неизвестное состояние запрещает мутации (`ADR-070`).
STRATEGY_STATES: Final[tuple[str, ...]] = (
    "draft",
    "armed",
    "running",
    "paused",
    "stopped",
    "blocked_by_risk",
    "error",
    "quarantined",
    "archived",
)

#: Состояния экземпляра стратегии, которым заявка разрешена текстом `R04`.
STRATEGY_STATES_ORDER_ALLOWED: Final[tuple[str, ...]] = ("armed", "running")

#: Именованные события строки `risk_events` текстом `docs/tz/06 §6.6` п. 4:
#: `risk_events: margin_enabled` с параметрами. Это **не** код отказа `§6.4`: у записи о
#: циеремонии подтверждения флага маржи своего кода `RNN` нет, и выдумывать его слой не вправе.
#: Перечень закрыт: именованное событие вне него — отказ, а не «свободное имя».
MARGIN_ENABLED_EVENT: Final = "margin_enabled"
RISK_EVENT_NAMED_CODES: Final[tuple[str, ...]] = (MARGIN_ENABLED_EVENT,)

#: Значения `scope` проверкой `§4.8` (`risk_limits` и `risk_events`).
LIMIT_SCOPES: Final[tuple[str, ...]] = ("global", "user", "strategy")

#: Уровни строки `risk_events` (`§4.8` держит колонку `severity text` без проверки перечня):
#: перечень называет слой и обязано быть названным в оформлении — домыслом он не является.
EVENT_SEVERITIES: Final[tuple[str, ...]] = ("info", "warn", "error")

#: Роды заявок эскизом `§2.3` и `docs/tz/03 §3.3`: доступность рода решает каталог
#: инструментов, а риск-гейт читает готовый вердикт.
ORDER_TYPES: Final[tuple[str, ...]] = ("limit", "market", "bestprice")
ORDER_TYPES_MARKET_LIKE: Final[tuple[str, ...]] = ("market", "bestprice")
SIDES: Final[tuple[str, ...]] = ("buy", "sell")

#: Поля решения, которые заполняет сторона записи (`REQ-arch-04`: намерение и решение пишутся
#: в базу до обращения к брокеру), а не слой проверок. Второй копии перечня в слое нет.
RISK_RECORD_ASSIGNED_FIELDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "decision_id": (
            "идентификатор решения — первичный ключ строки `intents` (`docs/tz/04 §4.6`); "
            "его создаёт сторона записи до сетевого вызова (`REQ-arch-04`), а слой проверок "
            "не заводит генератора идентификаторов (иначе решение нельзя пересобрать)"
        )
    }
)

#: Шесть метрик, которые `docs/tz/06 §6.2` называет словами («эквити, дневной P&L, позиции,
#: доступные лоты, статус торгов, возраст данных»). Гейт сверяет фразы текста с именами реестра
#: **в обе стороны**: выдуманная метрика снимка и забытая названная красят CI одинаково.
RISK_TZ_SNAPSHOT_METRICS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "эквити": "equity",
        "дневной P&L": "day_pnl",
        "позиции": "position_lots",
        "доступные лоты": "buy_max_lots",
        "статус торгов": "trading_status_token",
        "возраст данных": "market_data_age_ms",
    }
)

# --- реестр метрик ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MetricSpec:
    """Объявление метрики снимка: имя, род значения, единица и закрытый домен (если есть).

    `domain` пуст у метрик без закрытого домена (числа, флаги, моменты). Метрика с доментом
    обязана называть значения так же, как их называет текст ТЗ: гейт сверяет домен с текстом.
    """

    name: str
    kind: str
    unit: str
    domain: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.name or self.name.strip() != self.name or " " in self.name:
            raise RiskDataError(f"{RISK_ROW_TEXT_BLANK}: имя метрики ({self.name!r})")
        if self.kind not in METRIC_KINDS:
            raise RiskDataError(f"{RISK_ROW_DOMAIN_VALUE}: род метрики ({self.kind})")
        if self.unit not in METRIC_UNITS:
            raise RiskDataError(f"{RISK_ROW_DOMAIN_VALUE}: единица метрики ({self.unit})")
        if self.domain and self.kind not in {METRIC_KIND_TEXT, METRIC_KIND_LIST}:
            raise RiskDataError(f"{RISK_ROW_DOMAIN_VALUE}: домен у метрики рода {self.kind}")


#: Метрики снимка (`docs/tz/06 §6.2`): имя → род значения, единица и закрытый домен.
#: Кто читает метрику — закрытый реестр `CHECK_SPECS` модуля `checks.py`; гейт сверяет оба
#: реестра **в обе стороны**: метрика без читателя и читатель без метрики красят CI одинаково.
#:
#: Домены трёх метрик берутся из `packages.instrument_catalog` (`ADR-100`), а не переписываются
#: вторым перечнем: статус торгов, вердикт допуска и вердикт окна сессии — одна грамматика на
#: пакет, иначе снимок риск-гейта и интерфейс каталога разошлись бы названиями.
RISK_METRICS: Final[MappingProxyType[str, MetricSpec]] = MappingProxyType(
    {
        spec.name: spec
        for spec in (
            MetricSpec("contour_strategy", METRIC_KIND_TEXT, UNIT_STATE),
            MetricSpec("contour_credential", METRIC_KIND_TEXT, UNIT_STATE),
            MetricSpec("boot_complete", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("kill_switch_engaged", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("kill_switch_reason", METRIC_KIND_TEXT, UNIT_NONE),
            MetricSpec("strategy_state", METRIC_KIND_TEXT, UNIT_STATE),
            MetricSpec("market_data_age_ms", METRIC_KIND_COUNT, UNIT_MILLISECONDS),
            MetricSpec("market_stream_gap_detected", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("reconcile_passed", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("position_mismatch_count", METRIC_KIND_COUNT, UNIT_MISMATCHES),
            MetricSpec("instrument_quarantined", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec(
                "catalog_admission_verdict",
                METRIC_KIND_TEXT,
                UNIT_STATE,
                (admission.CATALOG_ADMITTED, *admission.ADMISSION_REFUSALS),
            ),
            MetricSpec("metadata_missing_fields", METRIC_KIND_LIST, UNIT_FIELDS),
            MetricSpec("metadata_age_hours", METRIC_KIND_AMOUNT, UNIT_HOURS),
            MetricSpec("instrument_lot", METRIC_KIND_COUNT, UNIT_LOTS),
            MetricSpec(
                "trading_status_token",
                METRIC_KIND_TEXT,
                UNIT_STATE,
                trading_status.STATUS_TOKENS,
            ),
            MetricSpec(
                "availability_verdict",
                METRIC_KIND_TEXT,
                UNIT_STATE,
                trading_status.CATALOG_AVAILABILITY_VERDICTS,
            ),
            MetricSpec(
                "session_verdict",
                METRIC_KIND_TEXT,
                UNIT_STATE,
                schedule.CATALOG_WINDOW_VERDICTS,
            ),
            MetricSpec("last_price", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("price_band_low", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("price_band_high", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("spread_bps", METRIC_KIND_AMOUNT, UNIT_BASIS_POINTS),
            MetricSpec("min_price_increment", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("requested_shares", METRIC_KIND_SIGNED, UNIT_SHARES),
            MetricSpec("quantity_lots_declared", METRIC_KIND_SIGNED, UNIT_LOTS),
            MetricSpec("buy_max_lots", METRIC_KIND_COUNT, UNIT_LOTS),
            MetricSpec("buy_max_market_lots", METRIC_KIND_COUNT, UNIT_LOTS),
            MetricSpec("position_lots", METRIC_KIND_SIGNED, UNIT_LOTS),
            MetricSpec("creates_uncovered_position", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("margin_flag_confirmed", METRIC_KIND_FLAG, UNIT_NONE),
            # подтверждение флага маржи обязано быть названо записью risk_events (§6.6):
            # булево значение без записи циеремонию не доказывает
            MetricSpec("margin_confirmation_recorded", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("limit_rows_refused", METRIC_KIND_COUNT, UNIT_NONE),
            MetricSpec("funds_sufficiency_level", METRIC_KIND_LEVEL, UNIT_FACTOR),
            MetricSpec("missing_funds_amount", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("equity", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("day_pnl", METRIC_KIND_SIGNED, UNIT_CURRENCY),
            MetricSpec("day_start_equity", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("position_market_value", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("total_exposure_value", METRIC_KIND_AMOUNT, UNIT_CURRENCY),
            MetricSpec("active_orders_for_instrument", METRIC_KIND_COUNT, UNIT_ORDERS),
            MetricSpec("daily_block_engaged", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("strategy_drawdown_pct", METRIC_KIND_AMOUNT, UNIT_PERCENT),
            MetricSpec("expected_slippage_bps", METRIC_KIND_AMOUNT, UNIT_BASIS_POINTS),
            MetricSpec("max_slippage_bps_declared", METRIC_KIND_AMOUNT, UNIT_BASIS_POINTS),
            MetricSpec("max_slippage_bps_row", METRIC_KIND_AMOUNT, UNIT_BASIS_POINTS),
            MetricSpec("strategy_orders_last_minute", METRIC_KIND_COUNT, UNIT_ORDERS),
            MetricSpec("api_budget_allows", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("duplicate_intent_in_window", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("unknown_inflight_order", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("intent_schema_valid", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("params_hash_declared", METRIC_KIND_TEXT, UNIT_HANDLE),
            MetricSpec("params_hash_current", METRIC_KIND_TEXT, UNIT_HANDLE),
            MetricSpec("token_valid", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("token_expires_at", METRIC_KIND_MOMENT, UNIT_NONE),
            MetricSpec("clock_skew_seconds", METRIC_KIND_AMOUNT, UNIT_SECONDS),
            MetricSpec("db_healthy", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("db_read_only", METRIC_KIND_FLAG, UNIT_NONE),
            MetricSpec("db_disk_free_share_pct", METRIC_KIND_AMOUNT, UNIT_PERCENT),
            MetricSpec("manual_hold_engaged", METRIC_KIND_FLAG, UNIT_NONE),
        )
    }
)

#: Шесть метрик, которые `docs/tz/06 §6.2` называет словами («эквити, дневной P&L, позиции,
#: доступные лоты, статус торгов, возраст данных»): снимок обязан нести их значения, потому что
#: спор «почему не торговали» закрывается ими.
SNAPSHOT_CORE_METRICS: Final[tuple[str, ...]] = tuple(
    name for name in RISK_TZ_SNAPSHOT_METRICS.values()
)

# --- метрика и снимок ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MetricReading:
    """Одно измеренное (или не измеренное) значение метрики с единицей.

    `value` пуст только у пары `unit=RISK_METRIC_UNMEASURED`/`RISK_METRIC_NOT_REACHED` с
    названной причиной: отсутствие значения не подменяется нулём (приём `ADR-060` п. 4 для
    метрик бэктеста).
    """

    name: str
    value: object
    unit: str
    reason: str | None = None

    def __post_init__(self) -> None:
        spec = RISK_METRICS.get(self.name)
        if spec is None:
            raise RiskDataError(f"{RISK_METRIC_NAME_UNKNOWN}: {self.name}")
        if self.unit not in METRIC_UNITS and self.unit not in {
            METRIC_UNMEASURED,
            METRIC_NOT_REACHED,
        }:
            raise RiskDataError(f"{RISK_ROW_DOMAIN_VALUE}: единица {self.unit}")
        if self.unit in {METRIC_UNMEASURED, METRIC_NOT_REACHED}:
            if self.value is not None:
                raise RiskDataError(
                    f"{RISK_ROW_METRIC_KIND}: у {self.unit} значения быть не должно"
                )
            require_row_text(self.reason or "", where=f"{self.name}: причина", floor=1)
            return
        if self.unit != spec.unit:
            raise RiskDataError(
                f"{RISK_ROW_LIMIT_UNIT_MISMATCH}: {self.name} ждёт {spec.unit}, получено "
                f"{self.unit}"
            )
        check_metric_value(self.name, self.value)


def check_metric_value(name: str, value: object) -> None:
    """Значение метрики обязано соответствовать роду и домену из реестра `RISK_METRICS`."""
    spec = RISK_METRICS[name]
    if spec.kind == METRIC_KIND_FLAG:
        if not isinstance(value, bool):
            raise RiskDataError(
                f"{RISK_ROW_METRIC_KIND}: {name} ждёт flag, получено {type(value).__name__}"
            )
        return
    if spec.kind == METRIC_KIND_COUNT:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise RiskDataError(
                f"{RISK_ROW_METRIC_KIND}: {name} ждёт неотрицательное целое, получено "
                f"{type(value).__name__} ({value})"
            )
        return
    if spec.kind == METRIC_KIND_SIGNED:
        if not isinstance(value, Decimal):
            raise RiskDataError(
                f"{RISK_ROW_DECIMAL_EXPECTED}: {name} ждёт Decimal, получено "
                f"{type(value).__name__}"
            )
        return
    if spec.kind in {METRIC_KIND_AMOUNT, METRIC_KIND_LEVEL}:
        if not isinstance(value, Decimal):
            raise RiskDataError(
                f"{RISK_ROW_METRIC_KIND}: {name} ждёт Decimal, получено {type(value).__name__}"
            )
        if value < 0:
            raise RiskDataError(f"{RISK_ROW_AMOUNT_NOT_NON_NEGATIVE}: {name} ({value})")
        if spec.kind == METRIC_KIND_LEVEL and value == 0:
            raise RiskDataError(f"{RISK_ROW_AMOUNT_NOT_POSITIVE}: {name} (0)")
        return
    if spec.kind == METRIC_KIND_MOMENT:
        require_row_moment(value, where=name)
        return
    if spec.kind == METRIC_KIND_LIST:
        if not isinstance(value, tuple) or any(not isinstance(item, str) for item in value):
            raise RiskDataError(
                f"{RISK_ROW_METRIC_KIND}: {name} ждёт кортеж строк, получено "
                f"{type(value).__name__}"
            )
        return
    if not isinstance(value, str) or not value.strip():
        raise RiskDataError(
            f"{RISK_ROW_METRIC_KIND}: {name} ждёт непустую строку, получено "
            f"{type(value).__name__}"
        )
    if spec.domain and value not in spec.domain:
        raise RiskDataError(f"{RISK_ROW_DOMAIN_VALUE}: {name} ({value})")


@dataclass(frozen=True, slots=True)
class RiskFacts:
    """Набор значений метрик, поданных вызывающим слоем.

    Слой **не** читает базу, брокера и файлы: метрики ему подаёт вызывающий слой, и отсутствующее
    значение называется отдельно от нуля (`RISK_FACT_NOT_SUPPLIED`). Повтор имени — отказ, а не
    «последнее выигрывает».
    """

    values: Mapping[str, object] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        given = dict(self.values)
        checked: dict[str, object] = {}
        for name, value in given.items():
            if name not in RISK_METRICS:
                raise RiskDataError(f"{RISK_METRIC_NAME_UNKNOWN}: {name}")
            if name in checked:
                raise RiskDataError(f"{RISK_ARG_DUPLICATE}: {name}")
            if value is None:
                raise RiskDataError(f"{RISK_FACT_NOT_SUPPLIED}: {name}")
            check_metric_value(name, value)
            checked[name] = value
        object.__setattr__(self, "values", MappingProxyType(checked))

    def value(self, name: str) -> object:
        """Значение метрики или отказ с named-словом «не подано» (ноль вместо него — ложь)."""
        try:
            return self.values[name]
        except KeyError as error:
            raise RiskSetupError(f"{RISK_FACT_NOT_SUPPLIED}: {name}") from error

    def has(self, name: str) -> bool:
        """Подана ли метрика: «не подана» остаётся отдельным состоянием, а не ложью флага."""
        return name in self.values


@dataclass(frozen=True, slots=True)
class RuleVerdict:
    """Исход одной проверки: код, вердикт, слово причины и какие метрики были прочитаны."""

    code: str
    verdict: str
    reason: str
    metrics: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        require_rule_code(self.code, where="исход проверки")
        if self.verdict not in RULE_VERDICTS:
            raise RiskDataError(f"{RISK_ROW_DOMAIN_VALUE}: вердикт {self.verdict}")
        require_row_text(self.reason, where=f"{self.code}: причина", floor=1)
        for name in self.metrics:
            if name not in RISK_METRICS:
                raise RiskDataError(f"{RISK_METRIC_NAME_UNKNOWN}: {name}")
        if self.verdict in {RULE_FAILED, RULE_UNMEASURED} and not self.metrics:
            raise RiskDataError(
                f"{RISK_ROW_TEXT_BLANK}: {self.code} обязано назвать прочитанные метрики"
            )


@dataclass(frozen=True, slots=True)
class AppliedRelaxation:
    """Понижение строгости, применённое к правилу: пара «правило + ключ» и оба значения."""

    code: str
    limit_key: str
    before: Decimal
    after: Decimal

    def __post_init__(self) -> None:
        require_row_text(self.limit_key, where="relaxation: ключ", floor=1)
        if self.after < self.before:
            raise RiskDataError(
                f"{RISK_ROW_LIMIT_RANGE_REVERSED}: {self.code} {self.limit_key} "
                f"{self.before} -> {self.after}"
            )


@dataclass(frozen=True, slots=True)
class RiskSnapshot:
    """Снимок риска решения (`docs/tz/06 §6.2`) — форма значения без носителя.

    Несёт прочитанные метрики, лимиты, которые участвовали в сравнении, исходы проверок и
    применённые понижения строгости. Счётчики **пересчитываются** функциями слоя, а не хранятся
    полями: иначе число в снимке разошлось бы с его содержимым (приём `ADR-088` для сводок плана).

    Носителя у снимка срез не заводил: колонка `risk_snapshot jsonb` таблицы `intents`
    (`docs/tz/04 §4.6`) и её слот Alembic — остаток `R2`.
    """

    readings: Mapping[str, MetricReading]
    limits: Mapping[str, Decimal]
    rule_verdicts: tuple[RuleVerdict, ...]
    relaxations: tuple[AppliedRelaxation, ...] = ()

    def __post_init__(self) -> None:
        readings: dict[str, MetricReading] = {}
        for reading in self.readings.values():
            if not isinstance(reading, MetricReading):
                raise RiskDataError(f"{RISK_ROW_METRIC_KIND}: ряд снимка {reading!r}")
            if reading.name in readings:
                raise RiskDataError(f"{RISK_METRIC_NAME_DUPLICATE}: {reading.name}")
            readings[reading.name] = reading
        limits: dict[str, Decimal] = {}
        for key, value in self.limits.items():
            if not isinstance(value, Decimal):
                raise RiskDataError(
                    f"{RISK_ROW_AMOUNT_NOT_NON_NEGATIVE}: лимит {key} обязан быть Decimal"
                )
            limits[str(key)] = value
        verdicts = tuple(self.rule_verdicts)
        seen_codes: list[str] = []
        for verdict in verdicts:
            if verdict.code in seen_codes:
                raise RiskDataError(f"{RISK_ARG_DUPLICATE}: правило {verdict.code}")
            seen_codes.append(verdict.code)
        relaxations = tuple(self.relaxations)
        object.__setattr__(self, "readings", MappingProxyType(readings))
        object.__setattr__(self, "limits", MappingProxyType(limits))
        object.__setattr__(self, "rule_verdicts", verdicts)
        object.__setattr__(self, "relaxations", relaxations)

    def metric(self, name: str) -> MetricReading | None:
        """Прочитанное значение метрики или `None` (её не читали — это не «значение равно нулю»)."""
        return self.readings.get(name)

    def verdict_of(self, code: str) -> RuleVerdict | None:
        """Исход правила по коду или `None`, если до правила не дошло."""
        for verdict in self.rule_verdicts:
            if verdict.code == code:
                return verdict
        return None


# --- решения ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Approved:
    """Разрешение (`docs/tz/02 §2.3`: `Approved(decision_id, risk_snapshot)`)."""

    risk_snapshot: RiskSnapshot
    decision_id: str | None = None

    @property
    def decision(self) -> str:
        return DECISION_APPROVED

    @property
    def code(self) -> None:
        """У разрешения кода нет: пустое значение — отсутствующее, а не выдуманный `R00`."""
        return None

    @property
    def reason(self) -> str:
        return ""


@dataclass(frozen=True, slots=True)
class Denied:
    """Отказ (`docs/tz/02 §2.3`: `Denied(code, reason, risk_snapshot)`).

    `code` обязан быть из перечня `R01…R35` (`docs/tz/06 §6.4`): код вне перечня — отказ слоя,
    а не «неизвестный код».
    """

    code: str
    reason: str
    risk_snapshot: RiskSnapshot
    decision_id: str | None = None

    @property
    def decision(self) -> str:
        return DECISION_DENIED

    def __post_init__(self) -> None:
        require_row_text(self.reason, where="отказ: причина", floor=1, ceiling=MESSAGE_MAX_CHARS)
        require_rule_code(self.code, where="отказ")


Decision = Approved | Denied

# --- проверки значений -----------------------------------------------------------------------


def require_row_text(
    value: object, *, where: str, floor: int = 1, ceiling: int = TEXT_MAX_CHARS
) -> str:
    """Непустая строка ряда в названных границах; пустая — отказ, а не «значения нет»."""
    if not isinstance(value, str):
        raise RiskDataError(f"{RISK_ROW_TEXT_BLANK}: {where} ({type(value).__name__})")
    text = value.strip()
    if len(text) < floor:
        raise RiskDataError(f"{RISK_ROW_TEXT_BLANK}: {where} короче {floor}")
    if len(text) > ceiling:
        raise RiskDataError(f"{RISK_ROW_TEXT_TOO_LONG}: {where} длиннее {ceiling}")
    return text


def require_argument_text(value: object, *, where: str) -> str:
    """Строка аргумента вызова: пустой аргумент называется словом вызова."""
    if not isinstance(value, str) or not value.strip():
        raise RiskSetupError(f"{RISK_ARG_TEXT_BLANK}: {where}")
    if len(value.strip()) > TEXT_MAX_CHARS:
        raise RiskSetupError(f"{RISK_ROW_TEXT_TOO_LONG}: {where} длиннее {TEXT_MAX_CHARS} знаков")
    return value.strip()


def require_row_moment(value: object, *, where: str) -> datetime:
    """Момент ряда: осознанный `datetime` (`docs/tz/02 §2.7`); текст — отдельное слово.

    Три формы дефекта называются тремя словами: текст вместо момента, не момент вовсе,
    момент без пояса. Порядок ветвей — часть правила: текстовая ветвь стоит **до**
    проверки рода, иначе `str` попадал бы под слово «не момент» и находка
    `49563505228` осталась бы неразличимой (`ADR-110`).
    """
    if isinstance(value, str):
        raise RiskDataError(f"{RISK_ROW_MOMENT_AS_TEXT}: {where}")
    if not isinstance(value, datetime):
        raise RiskDataError(f"{RISK_ROW_MOMENT_NOT_DATETIME}: {where} ({type(value).__name__})")
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise RiskDataError(f"{RISK_ROW_MOMENT_NOT_AWARE}: {where}")
    return value


def require_argument_moment(value: object, *, where: str) -> datetime:
    """Момент вызова (`now`): отказ называется словом вызова, а не словом ряда.

    Ветвь текста стоит до проверки рода — иначе аргумент-строка назывался бы «момент без
    пояса», хотя пояс ни при чём (`ADR-110`).
    """
    if isinstance(value, str):
        raise RiskSetupError(f"{RISK_ARG_MOMENT_AS_TEXT}: {where}")
    if not isinstance(value, datetime):
        raise RiskSetupError(f"{RISK_ARG_MOMENT_NOT_DATETIME}: {where} ({type(value).__name__})")
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise RiskSetupError(f"{RISK_ARG_MOMENT_NOT_AWARE}: {where}")
    return value


def require_row_day(value: object, *, where: str) -> date:
    """День ряда: обязана быть `date`, а не моментом (`docs/tz/04 §4.3` держит `day date`).

    Срез поля дня не использует (счётчики дня — остаток `R2`), но проверка обязана быть общей:
    второго толкования дня в слое быть не может, а первую же половину-носитель обязана звать
    эту же точку, иначе `day` разойдётся с `updated_at`.
    """
    if isinstance(value, datetime) or not isinstance(value, date):
        raise RiskDataError(f"{RISK_ROW_DAY_NOT_DATE}: {where} ({type(value).__name__})")
    return value


def require_flag(value: object, *, where: str) -> bool:
    """Флаг ряда: только `bool`; `int`/`str` приведением не становятся."""
    if not isinstance(value, bool):
        raise RiskDataError(f"{RISK_ROW_FLAG_NOT_BOOL}: {where} ({type(value).__name__})")
    return value


def require_amount(value: object, *, where: str) -> Decimal:
    """Неотрицательный `Decimal` (`float` отказывает: `ADR-056` п. 5)."""
    if not isinstance(value, Decimal):
        raise RiskDataError(f"{RISK_ROW_AMOUNT_NOT_NON_NEGATIVE}: {where} ({type(value).__name__})")
    if value < 0:
        raise RiskDataError(f"{RISK_ROW_AMOUNT_NOT_NON_NEGATIVE}: {where} ({value})")
    return value


def require_positive_amount(value: object, *, where: str) -> Decimal:
    """Положительный `Decimal`: уровень достаточности и шаг цены нулём не бывают."""
    amount = require_amount(value, where=where)
    if amount == 0:
        raise RiskDataError(f"{RISK_ROW_AMOUNT_NOT_POSITIVE}: {where} (0)")
    return amount


def require_known_value(value: object, *, allowed: tuple[str, ...], where: str, word: str) -> str:
    """Значение из закрытого домена: чужое — отказ, а не «неизвестное»."""
    text = require_row_text(value, where=where, floor=1)
    if text not in allowed:
        raise RiskDataError(f"{word}: {where} ({text})")
    return text


# --- счётчики снимка -------------------------------------------------------------------------


def count_metrics_measured(snapshot: RiskSnapshot) -> int:
    """Сколько метрик снимка имеют значение."""
    return sum(1 for reading in snapshot.readings.values() if reading.value is not None)


def count_metrics_unmeasured(snapshot: RiskSnapshot) -> int:
    """Сколько метрик вызывающий слой не подал (названо словом, а не нулём)."""
    return sum(1 for reading in snapshot.readings.values() if reading.unit == METRIC_UNMEASURED)


def count_metrics_not_reached(snapshot: RiskSnapshot) -> int:
    """Сколько метрик не читались: проверка остановилась на первом отказе (`§6.2`)."""
    return sum(1 for reading in snapshot.readings.values() if reading.unit == METRIC_NOT_REACHED)


def count_rules_evaluated(snapshot: RiskSnapshot) -> int:
    """Сколько правил имеет исход в снимке."""
    return len(snapshot.rule_verdicts)


def count_rules_failed(snapshot: RiskSnapshot) -> int:
    """Сколько правил назвали намерение недопустимым."""
    return sum(1 for verdict in snapshot.rule_verdicts if verdict.verdict == RULE_FAILED)


def count_rules_unmeasured(snapshot: RiskSnapshot) -> int:
    """Сколько правил не смогли измерить значение: это находка, а не прошедшая проверка."""
    return sum(1 for verdict in snapshot.rule_verdicts if verdict.verdict == RULE_UNMEASURED)


def count_rules_not_applicable(snapshot: RiskSnapshot) -> int:
    """Сколько правил не применимы к этому намерению (рыночная заявка без цены и т. п.)."""
    return sum(1 for verdict in snapshot.rule_verdicts if verdict.verdict == RULE_NOT_APPLICABLE)


def count_rules_passed(snapshot: RiskSnapshot) -> int:
    """Сколько правил прошли."""
    return sum(1 for verdict in snapshot.rule_verdicts if verdict.verdict == RULE_PASSED)


# --- формы значений среза `R1`: строки `docs/tz/04 §4.8` ---


@dataclass(frozen=True, slots=True)
class KillSwitchRow:
    """Строка `kill_switch_state` (`docs/tz/04 §4.8`) как форма значения.

    Отношение держит **одну** строку (`id int pk check (id=1)`), поэтому ряд обязан назвать
    `id=1`: вторая строка не смогла бы описать «состояние рубильника» и обязана отказывать до
    записи. `reason` обязателен включённому рубильнику (`§6.3`: «отключение — только вручную, с
    TOTP и указанием причины»), пара `released_by`/`released_at` — либо вместе, либо никак.

    Уровень ряда — это уровень, на котором рубильник включён (или был включён до снятия):
    колонку `level` несёт отношение с ревизии `0017` (`ADR-127`, ответ заказчика
    `carrier_with_level`, ask `7061fd95-58db-4a11-aa7c-5f7ed8a3dc73`), и прежнее расхождение
    `ADR-101` раздела 8 этим закрыто: слова `KILL_SWITCH_LEVEL_UNCARRIED` больше нет. Уровень
    вне перечня `KILL_SWITCH_LEVELS` отказывает словом `RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN`.
    Заводское значение — глобальный уровень: одна строка `id=1` до первого включения описывает
    **снят** рубильник, а снятый рубильник не имеет уровня включения; глобальный уровень —
    единственный из трёх, для которого рубильник вообще мог быть включён до появления колонки
    (`§4.8`), и это значение называется здесь, а не подставляется молча.
    """

    engaged: bool
    id: int = 1
    level: str = KILL_SWITCH_LEVEL_GLOBAL
    reason: str | None = None
    engaged_by: str | None = None
    engaged_at: datetime | None = None
    released_by: str | None = None
    released_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.id != 1:
            raise RiskDataError(f"{RISK_ROW_KILL_SWITCH_ID}: {self.id} (проверка id=1 §4.8)")
        require_flag(self.engaged, where="kill_switch.engaged")
        if self.level not in KILL_SWITCH_LEVELS:
            raise RiskDataError(
                f"{RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN}: {self.level} (§6.3: три уровня,"
                " третьего нет; колонка level ряда — ADR-127)"
            )
        if self.engaged:
            require_row_text(self.reason or "", where="kill_switch.reason (рубильник включён)")
            require_row_text(
                self.engaged_by or "", where="kill_switch.engaged_by (§6.3: кто включил)"
            )
            if self.engaged_at is None:
                raise RiskDataError(
                    f"{RISK_ROW_MOMENT_NOT_DATETIME}: kill_switch.engaged_at момента нет (§6.3)"
                )
            require_row_moment(self.engaged_at, where="kill_switch.engaged_at")
        if (self.released_by is None) != (self.released_at is None):
            raise RiskDataError(
                f"{RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE}: released_by/released_at названы "
                "по отдельности (§6.3: отключение вручную, с TOTP и указанием причины)"
            )
        if self.released_at is not None:
            require_row_moment(self.released_at, where="kill_switch.released_at")


@dataclass(frozen=True, slots=True)
class RiskEventRow:
    """Строка `risk_events` (`docs/tz/04 §4.8`) как форма значения; носителя у среза нет.

    Колонки — `ts`, `scope`, `ref_id`, `code`, `severity`, `message`, `details`. `code` обязан
    быть из перечня `R01…R35` (`§6.4`: код — публичный протокол; грамматика — здесь, диапазон и
    принадлежность — `require_rule_code` того же слоя) **или** из закрытого перечня именованных
    событий `§6.6` (`RISK_EVENT_NAMED_CODES`); третьего способа назвать строку нет.
    `severity` — из закрытого
    перечня `EVENT_SEVERITIES` (колонка `text` проверки не держит, и это названное расхождение).
    """

    ts: datetime
    scope: str
    code: str
    message: str
    severity: str = "warn"
    ref_id: str | None = None
    details: MappingProxyType[str, str] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        require_row_moment(self.ts, where="risk_events.ts")
        if self.scope not in LIMIT_SCOPES:
            raise RiskDataError(
                f"{RISK_ROW_EVENT_SCOPE_UNKNOWN}: {self.scope} (проверка scope §4.8)"
            )
        if self.severity not in EVENT_SEVERITIES:
            raise RiskDataError(
                f"{RISK_ROW_EVENT_SEVERITY_UNKNOWN}: {self.severity} (колонка §4.8 проверки не "
                "держит — перечень называет слой)"
            )
        require_row_text(self.message, where="risk_events.message")
        if self.code in RISK_EVENT_NAMED_CODES:
            # именованное событие `§6.6` (не код отказа): запись циеремонии подтверждения
            # флага маржи называется текстом ТЗ, а не кодом `RNN`; грамматика `RNN` к ней не
            # относится, поэтому проверка порядка стоит здесь, а не «после формы»
            return
        if not EVENT_CODE_SHAPE_RE.match(self.code):
            raise RiskDataError(
                f"{RISK_ROW_EVENT_CODE_SHAPE}: {self.code} (написание кода §6.4 — буква и две "
                "цифры)"
            )
        # принадлежность перечню `R01…R35` проверяется здесь же, а не «где-то потом»: иначе
        # журнал «почему не торговали» назвал бы правило, которого перечень не имеет
        require_rule_code(self.code, where="risk_events")
        for key, value in self.details.items():
            require_row_text(str(key), where="risk_events.details ключ", floor=1)
            require_row_text(str(value), where=f"risk_events.details {key}", floor=1)


__all__ = [
    "DECISION_APPROVED",
    "DECISION_DENIED",
    "DECISION_VALUES",
    "EVENT_CODE_SHAPE_RE",
    "EVENT_SEVERITIES",
    "KILL_SWITCH_LEVELS",
    "KILL_SWITCH_LEVEL_AUTO",
    "KILL_SWITCH_LEVEL_GLOBAL",
    "KILL_SWITCH_LEVEL_USER",
    "LIMIT_SCOPES",
    "MARGIN_ENABLED_EVENT",
    "MESSAGE_MAX_CHARS",
    "METRIC_KINDS",
    "METRIC_KIND_AMOUNT",
    "METRIC_KIND_COUNT",
    "METRIC_KIND_FLAG",
    "METRIC_KIND_LEVEL",
    "METRIC_KIND_LIST",
    "METRIC_KIND_MOMENT",
    "METRIC_KIND_SIGNED",
    "METRIC_KIND_TEXT",
    "METRIC_NOT_REACHED",
    "METRIC_UNITS",
    "METRIC_UNMEASURED",
    "ORDER_TYPES",
    "ORDER_TYPES_MARKET_LIKE",
    "PERCENT_BASE",
    "RISK_ALL_REFUSALS",
    "RISK_ARG_DUPLICATE",
    "RISK_ARG_INTENT_SHAPE",
    "RISK_ARG_MOMENT_AS_TEXT",
    "RISK_ARG_MOMENT_NOT_AWARE",
    "RISK_ARG_MOMENT_NOT_DATETIME",
    "RISK_ARG_ORDER_TYPE_UNKNOWN",
    "RISK_ARG_REFUSALS",
    "RISK_ARG_RULE_SET_UNKNOWN",
    "RISK_ARG_SIDE_UNKNOWN",
    "RISK_ARG_TEXT_BLANK",
    "RISK_ARG_VALUES_EMPTY",
    "RISK_CODE_NOT_APPENDED",
    "RISK_CODE_NOT_IN_REGISTRY",
    "RISK_EVENT_NAMED_CODES",
    "RISK_FACT_NOT_SUPPLIED",
    "RISK_METRICS",
    "RISK_METRIC_NAME_DUPLICATE",
    "RISK_METRIC_NAME_UNKNOWN",
    "RISK_RECORD_ASSIGNED_FIELDS",
    "RISK_RELAX_BASE_MISSING",
    "RISK_RELAX_NOT_DISABLING",
    "RISK_RELAX_NOT_HEURISTIC",
    "RISK_RELAX_NOT_LESS_STRICT",
    "RISK_RELAX_PAIR_UNKNOWN",
    "RISK_RELAX_RECORD_MISSING",
    "RISK_RELAX_TOTP_MISSING",
    "RISK_RELAX_VALUE_NOT_DECIMAL",
    "RISK_ROW_AMOUNT_NOT_NON_NEGATIVE",
    "RISK_ROW_AMOUNT_NOT_POSITIVE",
    "RISK_ROW_COUNT_NOT_NON_NEGATIVE",
    "RISK_ROW_DAY_NOT_DATE",
    "RISK_ROW_DECIMAL_EXPECTED",
    "RISK_ROW_DOMAIN_VALUE",
    "RISK_ROW_EVENT_CODE_SHAPE",
    "RISK_ROW_EVENT_CODE_UNKNOWN",
    "RISK_ROW_EVENT_SCOPE_UNKNOWN",
    "RISK_ROW_EVENT_SEVERITY_UNKNOWN",
    "RISK_ROW_FLAG_NOT_BOOL",
    "RISK_ROW_KILL_SWITCH_ID",
    "RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN",
    "RISK_ROW_KILL_SWITCH_RELEASE_INCOMPLETE",
    "RISK_ROW_LIMIT_DUPLICATE",
    "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RISK_ROW_LIMIT_RANGE_REVERSED",
    "RISK_ROW_LIMIT_SCOPE_UNKNOWN",
    "RISK_ROW_LIMIT_UNIT_MISMATCH",
    "RISK_ROW_LIMIT_UNIT_UNKNOWN",
    "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL",
    "RISK_ROW_METRIC_KIND",
    "RISK_ROW_MOMENT_AS_TEXT",
    "RISK_ROW_MOMENT_NOT_AWARE",
    "RISK_ROW_MOMENT_NOT_DATETIME",
    "RISK_ROW_REFUSALS",
    "RISK_ROW_TEXT_BLANK",
    "RISK_ROW_TEXT_TOO_LONG",
    "RISK_RULE_GROUP_UNKNOWN",
    "RISK_RULE_NUMBER_OUT_OF_RANGE",
    "RISK_TZ_SNAPSHOT_METRICS",
    "RULE_CODE_DIGITS",
    "RULE_CODE_FIRST",
    "RULE_CODE_LAST",
    "RULE_CODE_PREFIX",
    "RULE_FAILED",
    "RULE_NOT_APPLICABLE",
    "RULE_PASSED",
    "RULE_UNMEASURED",
    "RULE_VERDICTS",
    "SECONDS_PER_DAY",
    "SECONDS_PER_HOUR",
    "SECONDS_PER_MINUTE",
    "SIDES",
    "SNAPSHOT_CORE_METRICS",
    "STRATEGY_STATES",
    "STRATEGY_STATES_ORDER_ALLOWED",
    "TEXT_MAX_CHARS",
    "UNIT_BASIS_POINTS",
    "UNIT_CURRENCY",
    "UNIT_FACTOR",
    "UNIT_FIELDS",
    "UNIT_HANDLE",
    "UNIT_HOURS",
    "UNIT_LEVEL",
    "UNIT_LEVELS",
    "UNIT_LOTS",
    "UNIT_MILLISECONDS",
    "UNIT_MINUTES",
    "UNIT_MISMATCHES",
    "UNIT_NONE",
    "UNIT_ORDERS",
    "UNIT_PERCENT",
    "UNIT_SECONDS",
    "UNIT_SHARES",
    "UNIT_STATE",
    "AppliedRelaxation",
    "Approved",
    "Decision",
    "Denied",
    "KillSwitchRow",
    "MetricReading",
    "MetricSpec",
    "RiskDataError",
    "RiskError",
    "RiskEventRow",
    "RiskFacts",
    "RiskSetupError",
    "RiskSnapshot",
    "RuleVerdict",
    "check_metric_value",
    "count_metrics_measured",
    "count_metrics_not_reached",
    "count_metrics_unmeasured",
    "count_rules_evaluated",
    "count_rules_failed",
    "count_rules_not_applicable",
    "count_rules_passed",
    "count_rules_unmeasured",
    "require_amount",
    "require_argument_moment",
    "require_argument_text",
    "require_flag",
    "require_known_value",
    "require_positive_amount",
    "require_row_day",
    "require_row_moment",
    "require_row_text",
    "require_rule_code",
    "rule_code_grammar",
]
