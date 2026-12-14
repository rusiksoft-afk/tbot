"""Реестр лимитов `docs/tz/06 §6.5`, форма ряда `risk_limits` и разрешение значений.

Срез `R1` задачи `T-303`. Оформление —
`docs/adr/ADR-101-risk-gate-check-frame-code-registry-and-offline-risk-snapshot-gate.md`.

`R30 RISK_CONFIG_OUT_OF_RANGE` (`docs/tz/06 §6.1`) запрещает торговлю, когда значения лимитов
вне разрешённого диапазона (`REQ-config-01`). Значит диапазону обязана иметь один носитель:
иначе сравнение «вне диапазона» и диапазон «до чего вправе опускать оператор» разъезжаются по
двум местам, и `R30` начинает отвечать за другой набор чисел.

Реестр держит ровно то, что называет таблица `§6.5`: ключ, единицу, консервативное значение по
умолчанию и коридор оператора. Гейт сверяет реестр с таблицей **в обе стороны** и требует,
чтобы число записей не усохло.

Три ключа (`max_spread_bps`, `max_slippage_bps`, `session_guard_min`) названы `§6.1`, но значения
по умолчанию в `§6.5` **не имеют** — у них `core_default` пуст. Это названное расхождение
(`ADR-101` раздел 8): значение подаёт вызывающий слой рядом `risk_limits`, а без него правило
называет отказ, а не подставленное число агента.

Что сознательно не перенесено в реестр: `capital_max_pct_per_strategy`, `grid.levels_max`,
`grid.volume_mult_max`, `grid.max_drawdown_pct`, `ta.risk_per_trade_pct`, `flatten_on_disconnect_s`
— `R1` их **хранит и охраняет**, но ни одно правило среза их не читает (сетка и режим усреднения —
`T-301`, аварийное выравнивание — `T-305`). Отсутствие читателя названо в гейте отдельной
границей, а не «забытой» строкой: выкинуть ключ из реестра значило бы потерять охрану `R30`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from types import MappingProxyType
from typing import Final

from packages.risk_gate.model import (
    LIMIT_SCOPES,
    RISK_ROW_LIMIT_DUPLICATE,
    RISK_ROW_LIMIT_KEY_UNKNOWN,
    RISK_ROW_LIMIT_RANGE_REVERSED,
    RISK_ROW_LIMIT_SCOPE_UNKNOWN,
    RISK_ROW_LIMIT_UNIT_MISMATCH,
    RISK_ROW_LIMIT_UNIT_UNKNOWN,
    RISK_ROW_LIMIT_VALUE_NOT_DECIMAL,
    RISK_ROW_TEXT_BLANK,
    UNIT_BASIS_POINTS,
    UNIT_FACTOR,
    UNIT_LEVELS,
    UNIT_MILLISECONDS,
    UNIT_MINUTES,
    UNIT_ORDERS,
    UNIT_PERCENT,
    UNIT_SECONDS,
    RiskDataError,
    RiskSetupError,
    require_row_moment,
    require_row_text,
)

# --- основа реестра ---------------------------------------------------------------------------

#: Основание записи реестра: строка таблицы `docs/tz/06 §6.5`.
BASIS_TZ_6_5: Final = "tz-6.5"

#: Основание записи: ключ назван правилами `docs/tz/06 §6.1`, значения по умолчанию в `§6.5` нет.
BASIS_TZ_6_1_ONLY: Final = "tz-6.1-only"

BASIS_VALUES: Final[tuple[str, ...]] = (BASIS_TZ_6_5, BASIS_TZ_6_1_ONLY)

#: Число строк таблицы `docs/tz/06 §6.5` на момент среза — граница закрытости реестра.
TZ_6_5_ROW_COUNT: Final = 15

#: Число ключей, названных правилами `§6.1`, но не таблицей `§6.5`: `max_spread_bps`,
#: `max_slippage_bps`, `session_guard_min` и `price_band_insurance_pct`.
TZ_6_1_ONLY_COUNT: Final = 4

#: Из них трое не имеют **никакого** значения по умолчанию: значение обязан подать ряд
#: `risk_limits`, иначе правило отказывает, а не подставляет число агента.
TZ_6_1_WITHOUT_DEFAULT_COUNT: Final = 3

#: Ключ, имя которого названо слоем, а число — текстом правила: «±20 % от последней цены как
#: страховка» (`§6.1` `R12`). Гейт сверяет число с текстом раздела, а имя — с этим реестром.
PRICE_BAND_INSURANCE_KEY: Final = "price_band_insurance_pct"

#: Потолок расхождения часов (`§6.1` `R32`: «расхождение часов > 2 с»). Число — из текста
#: правила, второго носителя у него нет; гейт сверяет его с `§6.1`.
CLOCK_SKEW_MAX_SECONDS: Final = Decimal("2")

#: Нижний порог свободного места на диске базы (`§6.1` `R34`: «< 10 % → только чтение»). Тоже
#: текст правила, а не `§6.5`: таблица этого ключа не держит.
DISK_FREE_SHARE_MIN_PERCENT: Final = Decimal("10")

#: Числа, которые названы **правилами** `§6.1`, а не таблицей `§6.5`: гейт сверяет каждое с
#: текстом раздела и требует, чтобы каждое было употреблено ровно одним правилом.
RULE_TZ_NUMBERS: Final[MappingProxyType[str, Decimal]] = MappingProxyType(
    {
        "R12": Decimal("20"),
        "R32": CLOCK_SKEW_MAX_SECONDS,
        "R34": DISK_FREE_SHARE_MIN_PERCENT,
    }
)


@dataclass(frozen=True, slots=True)
class LimitSpec:
    """Объявление лимита: ключ, единица, консервативное значение и коридор оператора."""

    key: str
    unit: str
    core_default: Decimal | None
    operator_min: Decimal | None
    operator_max: Decimal | None
    basis: str

    def __post_init__(self) -> None:
        require_row_text(self.key, where="ключ лимита", floor=2)
        if self.basis not in BASIS_VALUES:
            raise RiskDataError(f"{LIMIT_BASIS_UNKNOWN}: основание {self.key}")
        if self.unit not in {
            UNIT_PERCENT,
            UNIT_FACTOR,
            UNIT_LEVELS,
            UNIT_ORDERS,
            UNIT_MILLISECONDS,
            UNIT_SECONDS,
            UNIT_MINUTES,
            UNIT_BASIS_POINTS,
        }:
            raise RiskDataError(f"{RISK_ROW_LIMIT_UNIT_UNKNOWN}: {self.key} ({self.unit})")
        pair = (self.operator_min, self.operator_max)
        if any(part is not None and not isinstance(part, Decimal) for part in pair):
            raise RiskDataError(f"{RISK_ROW_LIMIT_VALUE_NOT_DECIMAL}: коридор {self.key}")
        if self.core_default is not None and not isinstance(self.core_default, Decimal):
            raise RiskDataError(f"{RISK_ROW_LIMIT_VALUE_NOT_DECIMAL}: значение {self.key}")
        if (
            self.operator_min is not None
            and self.operator_max is not None
            and self.operator_min > self.operator_max
        ):
            raise RiskDataError(f"{RISK_ROW_LIMIT_RANGE_REVERSED}: {self.key}")


def _tz65(key: str, unit: str, default: str, floor: str, ceiling: str) -> LimitSpec:
    return LimitSpec(
        key=key,
        unit=unit,
        core_default=Decimal(default),
        operator_min=Decimal(floor),
        operator_max=Decimal(ceiling),
        basis=BASIS_TZ_6_5,
    )


def _tz61(key: str, unit: str, default: str | None = None) -> LimitSpec:
    """Ключ, названный `§6.1`, но без строки в таблице `§6.5`.

    `default` задаётся только для `price_band_insurance_pct`: `§6.1` называет число «±20 % от
    последней цены как страховка», но не называет ключ — значит **число** текстовое, а **имя**
    ключа названо слоем и обязано быть здесь помеченным (`ADR-101` раздел 8).
    """
    return LimitSpec(
        key=key,
        unit=unit,
        core_default=Decimal(default) if default is not None else None,
        operator_min=None,
        operator_max=None,
        basis=BASIS_TZ_6_1_ONLY,
    )


#: Ключи лимитов `§6.5` целиком + три ключа, названных `§6.1` без значения по умолчанию.
RISK_LIMIT_SPECS: Final[MappingProxyType[str, LimitSpec]] = MappingProxyType(
    {
        spec.key: spec
        for spec in (
            _tz65("capital_max_pct_per_strategy", UNIT_PERCENT, "5", "1", "10"),
            _tz65("capital_safety_factor", UNIT_FACTOR, "0.9", "0.5", "1.0"),
            _tz65("daily_loss_limit_pct", UNIT_PERCENT, "3", "1", "5"),
            _tz65("max_position_pct", UNIT_PERCENT, "5", "1", "10"),
            _tz65("max_total_exposure_pct", UNIT_PERCENT, "30", "10", "50"),
            _tz65("grid.levels_max", UNIT_LEVELS, "6", "1", "6"),
            _tz65("grid.volume_mult_max", UNIT_FACTOR, "1.3", "1.0", "1.3"),
            _tz65("grid.max_drawdown_pct", UNIT_PERCENT, "4", "1", "15"),
            _tz65("ta.risk_per_trade_pct", UNIT_PERCENT, "0.5", "0.1", "2"),
            _tz65("margin_safety_min", UNIT_FACTOR, "1.35", "1.2", "3.0"),
            _tz65("max_orders_per_min_per_strategy", UNIT_ORDERS, "12", "1", "30"),
            _tz65("max_active_orders_per_instrument", UNIT_ORDERS, "10", "1", "20"),
            _tz65("max_price_age_ms", UNIT_MILLISECONDS, "3000", "500", "60000"),
            _tz65("dedup_window_s", UNIT_SECONDS, "5", "0", "60"),
            _tz65("flatten_on_disconnect_s", UNIT_SECONDS, "0", "0", "300"),
            _tz61("max_spread_bps", UNIT_BASIS_POINTS),
            _tz61("max_slippage_bps", UNIT_BASIS_POINTS),
            _tz61("session_guard_min", UNIT_MINUTES),
            _tz61("price_band_insurance_pct", UNIT_PERCENT, "20"),
        )
    }
)

#: Ключи в порядке реестра — его печатает доклад и его сверяет гейт с таблицей `§6.5`.
RISK_LIMIT_KEYS: Final[tuple[str, ...]] = tuple(RISK_LIMIT_SPECS)

#: Ключи, которые читает хотя бы одно правило среза `R1` (гейт требует: у каждого ключа либо
#: читатель, либо названная позиция «охраняется, но не читается»).
READ_LIMIT_KEYS: Final[tuple[str, ...]] = (
    "max_price_age_ms",
    "session_guard_min",
    "max_spread_bps",
    "max_slippage_bps",
    "margin_safety_min",
    "max_position_pct",
    "max_total_exposure_pct",
    "max_active_orders_per_instrument",
    "daily_loss_limit_pct",
    "grid.max_drawdown_pct",
    "max_orders_per_min_per_strategy",
    "dedup_window_s",
    "price_band_insurance_pct",
)

#: Ключи без читателя в срезе `R1` — названное состояние, а не потерянная строка таблицы.
UNREAD_LIMIT_KEYS: Final[tuple[str, ...]] = tuple(
    key for key in RISK_LIMIT_KEYS if key not in READ_LIMIT_KEYS
)

#: Правило, которое отвечает за ряд вне диапазона: одно на весь слой.
RISK_LIMIT_RULE_CODE: Final = "R30"

#: Обращение к реестру с основанием вне закрытого перечня основ — отказ сборки реестра,
#: а не «ключа нет»: эти два отказа обязаны различаться словами.
LIMIT_BASIS_UNKNOWN: Final = "RISK_LIMIT_BASIS_UNKNOWN"

#: Запрошен вердикт вне закрытого перечня вердиктов ряда лимита.
LIMIT_VERDICT_UNKNOWN: Final = "RISK_LIMIT_VERDICT_UNKNOWN"

#: Служебные слова реестра лимитов: каждое обязано выставляться хотя бы одной ветвью
#: (иначе слово выглядит отказом, которого не бывает).
LIMIT_SETUP_REFUSALS: Final[tuple[str, ...]] = (
    LIMIT_BASIS_UNKNOWN,
    LIMIT_VERDICT_UNKNOWN,
)

# --- вердикты разрешения ----------------------------------------------------------------------

#: Ряд в коридоре оператора и в системном диапазоне — значение принято.
LIMIT_ROW_IN_RANGE: Final = "RISK_LIMIT_ROW_IN_RANGE"

#: Ряд вне коридора оператора — `R30` обязан назвать ключ и границу.
LIMIT_ROW_OUT_OF_RANGE: Final = "RISK_LIMIT_ROW_OUT_OF_RANGE"

#: Ключ без значения по умолчанию и без ряда: значение не измерено, правила опираются на отказ.
LIMIT_ROW_VALUE_UNDECLARED: Final = "RISK_LIMIT_ROW_VALUE_UNDECLARED"

#: Ряд выше верхней границы коридора: повышение доступно только через PR + ADR + тест.
LIMIT_ROW_ABOVE_CEILING: Final = "RISK_LIMIT_ROW_ABOVE_CEILING"

#: Род разрешения лимита: закрытый перечень. Родо́в «разрешено молча» и «починим потом» нет.
LIMIT_ROW_VERDICTS: Final[tuple[str, ...]] = (
    LIMIT_ROW_IN_RANGE,
    LIMIT_ROW_OUT_OF_RANGE,
    RISK_ROW_LIMIT_KEY_UNKNOWN,
    LIMIT_ROW_VALUE_UNDECLARED,
    RISK_ROW_LIMIT_DUPLICATE,
    LIMIT_ROW_ABOVE_CEILING,
)

#: Что обязано появиться в системе, чтобы значение вышло за коридор оператора (`§6.5`).
RAISE_ABOVE_CEILING_BASIS: Final = (
    "повышение выше верхней границы диапазона недоступно оператору: только изменение "
    "системной константы через PR + ADR + тест (docs/tz/06 §6.5)"
)

#: Церемония `expert` из `§6.5`: администратор, двойное TOTP и запись в `risk_events`.
#: Слова держатся одной константой, чтобы отказ и ранбук называли одно и то же.
EXPERT_CEREMONY_REQUIREMENTS: Final[tuple[str, ...]] = (
    "двойным TOTP-подтверждением",
    "обязательной записью в `risk_events`",
)

# --- форма ряда -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LimitRow:
    """Ряд `risk_limits` (`docs/tz/04 §4.8`) как форма значения; носителя у среза нет.

    Колонки повторяются по именам и родам: `scope`, `ref_id`, `key`, `value numeric(24,8)`,
    `unit`, `min_ok`, `max_ok`, `updated_by`, `updated_at`. Проверка `scope` и `UNIQUE` держатся
    слоем, потому что база этих строк ещё не заведена: отказ обязан случиться до записи, а не
    после.
    """

    key: str
    value: Decimal
    scope: str = "global"
    ref_id: str | None = None
    unit: str = ""
    min_ok: Decimal | None = None
    max_ok: Decimal | None = None
    updated_by: str | None = None
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        require_row_text(self.key, where="ключ ряда лимита", floor=2)
        if self.key not in RISK_LIMIT_SPECS:
            raise RiskDataError(
                f"{RISK_ROW_LIMIT_KEY_UNKNOWN}: {self.key} (ключ обязан быть в "
                f"реестре docs/tz/06 §6.5)"
            )
        spec = RISK_LIMIT_SPECS[self.key]
        if not isinstance(self.value, Decimal):
            raise RiskDataError(f"{RISK_ROW_LIMIT_VALUE_NOT_DECIMAL}: {self.key}")
        if self.scope not in LIMIT_SCOPES:
            raise RiskDataError(f"{RISK_ROW_LIMIT_SCOPE_UNKNOWN}: {self.scope} (проверка §4.8)")
        if self.unit and self.unit != spec.unit:
            raise RiskDataError(
                f"{RISK_ROW_LIMIT_UNIT_MISMATCH}: {self.key} ждёт {spec.unit}, получено "
                f"{self.unit}"
            )
        if not self.unit:
            raise RiskDataError(f"{RISK_ROW_LIMIT_UNIT_UNKNOWN}: {self.key} без единицы")
        pair = (self.min_ok, self.max_ok)
        if any(part is not None and not isinstance(part, Decimal) for part in pair):
            raise RiskDataError(f"{RISK_ROW_LIMIT_VALUE_NOT_DECIMAL}: границы {self.key}")
        if self.min_ok is not None and self.max_ok is not None and self.min_ok > self.max_ok:
            raise RiskDataError(f"{RISK_ROW_LIMIT_RANGE_REVERSED}: {self.key}")
        if self.ref_id is not None:
            require_row_text(self.ref_id, where=f"{self.key}: ref_id", floor=1)
        if self.scope != "global" and not self.ref_id:
            raise RiskDataError(f"{RISK_ROW_TEXT_BLANK}: {self.scope} обязан назвать ref_id (§4.8)")
        if self.updated_by is not None:
            require_row_text(self.updated_by, where=f"{self.key}: updated_by", floor=1)
        if self.updated_at is not None:
            require_row_moment(self.updated_at, where=f"{self.key}: updated_at")


@dataclass(frozen=True, slots=True)
class LimitNote:
    """Почему ряд не принят: вердикт, ключ, названная граница и что с этим делать.

    Отказ без слова причины запрещён приёмом `ADR-083`: строка `intents.decision_reason`
    (`docs/tz/04 §4.6`) обязана отвечать, какой ключ и какая граница не сошлись.
    """

    verdict: str
    key: str
    detail: str

    def __post_init__(self) -> None:
        if self.verdict not in LIMIT_ROW_VERDICTS:
            raise RiskDataError(f"{LIMIT_VERDICT_UNKNOWN}: вердикт {self.verdict}")
        require_row_text(self.detail, where=f"{self.key}: причина", floor=1)


@dataclass(frozen=True, slots=True)
class EffectiveLimits:
    """Разрешённые значения лимитов одного решения: что принято, что отказало.

    Значения — только `Decimal`; отсутствие значения называется рядом `LimitNote`, а не нулём.
    """

    values: Mapping[str, Decimal]
    notes: tuple[LimitNote, ...] = ()

    def __post_init__(self) -> None:
        values: dict[str, Decimal] = {}
        for key, value in self.values.items():
            if key not in RISK_LIMIT_SPECS:
                raise RiskDataError(f"{RISK_ROW_LIMIT_KEY_UNKNOWN}: {key}")
            if not isinstance(value, Decimal):
                raise RiskDataError(f"{RISK_ROW_LIMIT_VALUE_NOT_DECIMAL}: {key}")
            values[key] = value
        notes = tuple(self.notes)
        object.__setattr__(self, "values", MappingProxyType(values))
        object.__setattr__(self, "notes", notes)

    def value_of(self, key: str) -> Decimal:
        """Значение лимита или отказ с named-словом: подставить ноль — значит соврать."""
        if key not in RISK_LIMIT_SPECS:
            raise RiskSetupError(f"{RISK_ROW_LIMIT_KEY_UNKNOWN}: {key}")
        try:
            return self.values[key]
        except KeyError as error:
            raise RiskSetupError(
                f"{LIMIT_ROW_VALUE_UNDECLARED}: {key} (значение не подано рядом и нет "
                f"значения по умолчанию в docs/tz/06 §6.5)"
            ) from error

    def has(self, key: str) -> bool:
        """Подано ли значение: отсутствие остаётся отдельным состоянием."""
        return key in self.values


def resolve_limits(rows: tuple[LimitRow, ...]) -> EffectiveLimits:
    """Разобрать ряды лимитов одного решения: коридор оператора, дубли, известные ключи.

    Порядок такой: сначала **известен ли ключ** (иначе сравнение с границами было бы сравнением
    с ничем), затем **уровень приоритета** (`strategy` важнее `user`, `user` важнее `global`:
    `§4.8` держит `UNIQUE` по тройке, а не по ключу), затем значение обязано попасть в коридор
    системного значения, иначе ряд отказывает и отвечает `R30`.
    """
    notes: list[LimitNote] = []
    winners: dict[str, tuple[int, LimitRow]] = {}
    seen_triples: list[tuple[str, str, str]] = []
    for row in rows:
        if row.key not in RISK_LIMIT_SPECS:
            notes.append(
                LimitNote(
                    RISK_ROW_LIMIT_KEY_UNKNOWN,
                    row.key,
                    f"ключа нет в реестре docs/tz/06 §6.5 ({RISK_LIMIT_RULE_CODE})",
                )
            )
            continue
        triple = (row.scope, row.ref_id or "", row.key)
        if triple in seen_triples:
            notes.append(
                LimitNote(
                    RISK_ROW_LIMIT_DUPLICATE,
                    row.key,
                    f"повтор тройки scope/ref_id/key ({row.scope}/{row.ref_id}) — UNIQUE §4.8",
                )
            )
            continue
        seen_triples.append(triple)
        rank = SCOPE_RANK[row.scope]
        current = winners.get(row.key)
        if current is None or rank > current[0]:
            winners[row.key] = (rank, row)
    values: dict[str, Decimal] = {}
    for key, (_rank, row) in winners.items():
        spec = RISK_LIMIT_SPECS[key]
        if spec.operator_min is None or spec.operator_max is None:
            # ключ назван §6.1 без коридора: значение принято как есть, но отсутствие
            # системного значения остаётся названным — правило не вправе его выдумать
            values[key] = row.value
            continue
        if row.value < spec.operator_min or row.value > spec.operator_max:
            verdict = (
                LIMIT_ROW_ABOVE_CEILING if row.value > spec.operator_max else LIMIT_ROW_OUT_OF_RANGE
            )
            notes.append(
                LimitNote(
                    verdict,
                    key,
                    f"значение {row.value} вне коридора {spec.operator_min}…"
                    f"{spec.operator_max} ({RAISE_ABOVE_CEILING_BASIS})",
                )
            )
            continue
        values[key] = row.value
    for key, spec in RISK_LIMIT_SPECS.items():
        if key in values:
            continue
        if spec.core_default is None:
            notes.append(
                LimitNote(
                    LIMIT_ROW_VALUE_UNDECLARED,
                    key,
                    f"ряда нет, а значения по умолчанию в §6.5 нет ({BASIS_TZ_6_1_ONLY})",
                )
            )
            continue
        values[key] = spec.core_default
    return EffectiveLimits(values=MappingProxyType(values), notes=tuple(notes))


#: Порядок приоритета рядов: стратегия перекрывает пользователя, пользователь — глобальный ряд.
SCOPE_RANK: Final[MappingProxyType[str, int]] = MappingProxyType(
    {"global": 0, "user": 1, "strategy": 2}
)


def notes_refusal_detail(notes: tuple[LimitNote, ...]) -> str:
    """Перечисление отказанных рядов для строки `R30`: ключ и граница, ничего не опуская.

    Пустого перечня не бывает: функция вызывается только когда заметки есть, и пустой набор
    красит проверки среза (иначе «`R30` сработал без причины» выглядело бы правдоподобно).
    Слово кода остаётся у правила — здесь только перечисление, иначе у отказа появилось бы
    два носителя текста.
    """
    if not notes:
        raise RiskSetupError(f"{RISK_ROW_TEXT_BLANK}: {RISK_LIMIT_RULE_CODE} без причины")
    return "; ".join(f"{note.key}: {note.detail}" for note in notes)


__all__ = [
    "BASIS_TZ_6_1_ONLY",
    "BASIS_TZ_6_5",
    "BASIS_VALUES",
    "CLOCK_SKEW_MAX_SECONDS",
    "DISK_FREE_SHARE_MIN_PERCENT",
    "EXPERT_CEREMONY_REQUIREMENTS",
    "LIMIT_BASIS_UNKNOWN",
    "LIMIT_ROW_ABOVE_CEILING",
    "LIMIT_ROW_IN_RANGE",
    "LIMIT_ROW_OUT_OF_RANGE",
    "LIMIT_ROW_VALUE_UNDECLARED",
    "LIMIT_ROW_VERDICTS",
    "LIMIT_SCOPES",
    "LIMIT_SETUP_REFUSALS",
    "LIMIT_VERDICT_UNKNOWN",
    "PRICE_BAND_INSURANCE_KEY",
    "RAISE_ABOVE_CEILING_BASIS",
    "READ_LIMIT_KEYS",
    "RISK_LIMIT_KEYS",
    "RISK_LIMIT_RULE_CODE",
    "RISK_LIMIT_SPECS",
    "RISK_ROW_LIMIT_DUPLICATE",
    "RISK_ROW_LIMIT_KEY_UNKNOWN",
    "RISK_ROW_LIMIT_RANGE_REVERSED",
    "RISK_ROW_LIMIT_SCOPE_UNKNOWN",
    "RISK_ROW_LIMIT_UNIT_MISMATCH",
    "RISK_ROW_LIMIT_UNIT_UNKNOWN",
    "RISK_ROW_LIMIT_VALUE_NOT_DECIMAL",
    "RISK_ROW_TEXT_BLANK",
    "RULE_TZ_NUMBERS",
    "SCOPE_RANK",
    "TZ_6_1_ONLY_COUNT",
    "TZ_6_1_WITHOUT_DEFAULT_COUNT",
    "TZ_6_5_ROW_COUNT",
    "UNIT_BASIS_POINTS",
    "UNIT_FACTOR",
    "UNIT_LEVELS",
    "UNIT_MILLISECONDS",
    "UNIT_MINUTES",
    "UNIT_ORDERS",
    "UNIT_PERCENT",
    "UNIT_SECONDS",
    "UNREAD_LIMIT_KEYS",
    "EffectiveLimits",
    "LimitNote",
    "LimitRow",
    "LimitSpec",
    "RiskDataError",
    "RiskSetupError",
    "notes_refusal_detail",
    "require_row_moment",
    "require_row_text",
    "resolve_limits",
]
