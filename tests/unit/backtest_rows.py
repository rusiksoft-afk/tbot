"""Общий носитель рядов и портов для проверок событийного движка (`T-502` `R1`).

Один генератор свечей и одна тестовая модель исполнения на две проверки
(`test_backtest_event_order`, `test_backtest_no_lookahead`): вторая копия тех же баров означала бы
два разных прогона под одним именем, и утверждение «ряд тот же» переставало бы быть проверяемым.
Тот же приём, что `tests/unit/indicator_rows.py` для индикаторных проверок.

Что здесь живёт:

* `BarSpec` + `rows_of` — ряд свечей по явной таблице (тест сам пишет цены: условие касания лимита
  зависит от `low`/`high`, а не от «красивого» ряда);
* `rising`/`falling`/`FLAT` — готовые ряды с предсказуемыми закрытиями;
* `poison` — «отравленные» бары: у будущих (или у текущего) баров `high`/`low`/`close`/`volume`
  меняются на предельно заметные значения;
* `ScriptStrategy` — стратегия-порт по плану от контекста, с журналом того, что она видела;
* `trend_only_plan` — план, читающий **только** закрытия закрытых баров: для проверок
  заглядывания вперёд он обязан быть чувствительным к закрытым барам и безразличным к будущим;
* `OpenTouchModel` — тестовая модель исполнения: лимит по касанию `low`/`high`, рыночная — по
  `open`; читает только `open`/`high`/`low`, комисию не считает (нуль назван явно) — это
  заглушка для порядка фаз, а не модель: правила модели исполнения живут в
  `packages/backtest/fill_model.py` и проверяются `test_backtest_fill_rules` и
  `test_backtest_forced_exit`;
* `NoFillModel` — модель, не исполняющая ничего (проверки отзыва и `expires_at`);
* `ScriptedModel` — модель по скрипту (проверки контроля движка над портом исполнения).

Цены здесь — предмет проверок, а не «реальные котировки»: ряд намеренно короткий, чтобы след фаз
читался глазами.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, fields, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import MappingProxyType
from typing import Final
from uuid import UUID

from packages.backtest import (
    CLOSED_BARS_ONLY,
    BacktestRun,
    ExecutionPort,
    ExecutionRequest,
    FillModelConfig,
    ForcedExit,
    OrderFill,
    StrategyPort,
    run_bars,
)
from packages.backtest.metrics import run_metrics
from packages.backtest.run_catalog import DatasetReference, RunRecord
from packages.backtest.warnings import evaluate_warnings
from packages.indicators import Candle
from packages.strategy_engine import (
    Explanation,
    Intent,
    Nothing,
    StrategyContext,
    StrategyDecision,
    StrategyOutput,
)

T0: Final = datetime(2026, 6, 1, 10, 0, tzinfo=UTC)
INTERVAL: Final = timedelta(minutes=1)
INTERVAL_NAME: Final = "1m"
UID: Final = "INSTR-M1"
STRATEGY_ID: Final = UUID("11111111-1111-5111-8111-111111111111")
START_CASH: Final = Decimal("100000")

#: Предельно заметные значения «отравленных» баров: если стратегия или движок прочитали поле
#: будущего бара, разница с обычным рядом видна в любом числе прогона.
POISON_HIGH: Final = Decimal("1000")
POISON_LOW: Final = Decimal("1")
POISON_CLOSE: Final = Decimal("999")
POISON_VOLUME: Final = 1_000_000


@dataclass(frozen=True, slots=True)
class BarSpec:
    """Одна свеча в таблице теста (без `ts`: момент даёт позиция в ряду)."""

    open: Decimal
    high: Decimal
    low: Decimal
    close: Decimal
    volume: int = 50


#: Ряд по умолчанию: шесть одинаковых баров, лимитная покупка по 95 проходима (`low` = 90),
#: рыночная исполняется по 100 (`open`).
FLAT: Final[tuple[BarSpec, ...]] = tuple(
    BarSpec(open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("105"))
    for _ in range(6)
)


def rows_of(
    specs: Sequence[BarSpec], *, start: datetime = T0, step: timedelta = INTERVAL
) -> tuple[Candle, ...]:
    """Свечи по таблице: `ts` — начало интервала, момент считается от позиции в ряду.

    `step` — длительность шага ряда (`INTERVAL` по умолчанию). Метрикам (`T-504`) нужны ряды,
    где бары разнесены на сутки и на месяц: группировки «по месяцам» и «дневные доходности»
    `TZ` §11.2 на минутном ряду схлопываются в одну группу. Шаг обязан совпадать с
    `interval_length` прогона, иначе правило закрытой свечи отнесёт бары к другому ряду.
    """
    return tuple(
        Candle(
            interval=INTERVAL_NAME,
            ts=start + index * step,
            open=spec.open,
            high=spec.high,
            low=spec.low,
            close=spec.close,
            volume=spec.volume,
            is_complete=True,
        )
        for index, spec in enumerate(specs)
    )


def rising(count: int = 6) -> tuple[BarSpec, ...]:
    """Ряд с растущими закрытиями: `trend_only_plan` даёт на нём сигнал покупки."""
    return tuple(
        BarSpec(
            open=Decimal(100 + 10 * index),
            high=Decimal(115 + 10 * index),
            low=Decimal(95 + 10 * index),
            close=Decimal(110 + 10 * index),
        )
        for index in range(count)
    )


def falling(count: int = 6) -> tuple[BarSpec, ...]:
    """Ряд с падающими закрытиями: сигнала нет."""
    return tuple(
        BarSpec(
            open=Decimal(200 - 10 * index),
            high=Decimal(205 - 10 * index),
            low=Decimal(195 - 10 * index),
            close=Decimal(190 - 10 * index),
        )
        for index in range(count)
    )


def poison(rows: Sequence[Candle], *, from_index: int) -> tuple[Candle, ...]:
    """Заменить `high`/`low`/`close`/`volume` у баров с `from_index` на предельно заметные.

    Свеча остаётся корректной по правилам `Candle` (`high` накрывает тело, `low` под телом), иначе
    отравленный ряд отвергался бы загрузчиком и проверка теряла смысл: отказывать должен не ряд, а
    порядок прогона. `open` не меняется: он легально доступен стратегии на текущем баре, и его
    подмена смешала бы два разных замера.
    """
    if from_index < 0:
        raise ValueError("`from_index` обязано быть ≥ 0")
    return tuple(
        replace(
            candle,
            high=POISON_HIGH,
            low=POISON_LOW,
            close=POISON_CLOSE,
            volume=POISON_VOLUME,
        )
        if index >= from_index
        else candle
        for index, candle in enumerate(rows)
    )


def intent_of(
    *,
    side: str = "buy",
    lots: int = 1,
    order_type: str = "limit",
    limit_price: Decimal | None = Decimal("95"),
    reason: str = "проверка порядка фаз",
    max_slippage_bps: int = 0,
    expires_at: datetime | None = None,
) -> Intent:
    """Намерение в форме `§2.3` с пустыми полями стороны записи (`ADR-057` п. 3)."""
    return Intent(
        instrument_uid=UID,
        side=side,
        quantity_lots=lots,
        order_type=order_type,
        price_type="point",
        time_in_force="day",
        reason=reason,
        allow_margin=False,
        max_slippage_bps=max_slippage_bps,
        limit_price=limit_price if order_type == "limit" else None,
        expires_at=expires_at,
    )


def nothing(text: str = "на закрытых барах сигнала нет") -> Nothing:
    """Молчание стратегии обязано быть названным (`REQ-arch-03`)."""
    return Nothing(reason=Explanation(text=text))


def trend_only_plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
    """Покупает лот рынком, если последнее закрытие закрытого ряда выше предыдущего.

    План читает **только** `close` баров из `closed_bars` — ровно то, что `§11.2` разрешает на
    моменте решения. Поэтому чувствительность проверки к отравленному будущему обязана быть нулевой,
    а к изменению закрытия закрытого бара — ненулевой: это два контрольных прогона рядом.
    """
    closed = context.market.closed_bars
    if len(closed) >= 2 and closed[-1].close > closed[-2].close:
        return (intent_of(order_type="market", limit_price=None, reason="рост закрытий"),)
    return (nothing(),)


def always_nothing_plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
    """План «ничего», кроме бара 0: там он выпускает одну лимитную заявку.

    Отдельный план нужен проверкам очереди: заявка выпущена на баре 0, а исполнение ищет её на
    баре 1, и между ними можно встроить отзыв.
    """
    if context.bar_index == 0:
        return (intent_of(),)
    return (nothing(),)


@dataclass(slots=True)
class ScriptStrategy:
    """Стратегия-порт: план от контекста и журнал того, что стратегия видела на каждом баре.

    Журнал (`sightings`, `current_bar_fields`) и есть носитель проверок: «стратегия видела ровно
    `n` закрытых баров», «в очереди была заявка 0», «у текущего бара поля `close` нет» читаются из
    него, а не из докстринга движка.
    """

    plan: Callable[[StrategyContext], tuple[StrategyDecision, ...]] = trend_only_plan
    sightings: list[StrategyContext] = field(default_factory=list)
    current_bar_fields: list[tuple[str, ...]] = field(default_factory=list)

    def decide(self, context: StrategyContext) -> StrategyOutput:
        self.sightings.append(context)
        self.current_bar_fields.append(tuple(f.name for f in fields(context.market.current_bar)))
        return StrategyOutput(
            decisions=tuple(self.plan(context)),
            explanation=Explanation(text=f"бар {context.bar_index} по плану проверки"),
        )


@dataclass(slots=True)
class OpenTouchModel:
    """Тестовая модель исполнения: лимит по касанию, рыночная — по открытию бара.

    Читает только `open`/`high`/`low` и никогда не читает `close` и `volume`: условие касания
    `§11.2` опирается на `low`/`high`, а доля объёма бара и проскальзывание относятся к `T-503`.
    `max_lots_per_fill` имитирует частичное исполнение: меньше запрошенного — и движок обязан
    оставить недоисполненный хвост.

    Это тестовая модель, а не реализация модели исполнения: движок требует порт обязательным
    параметром, а «своя» модель внутри движка означала бы исполнить `T-503` молча.

    Комисия у неё названа нулём явно (`commission`): поле `OrderFill` обязательно с реза `T-503`,
    и пропустить его заглушка не может, а нулевое значение здесь — отсутствие тарифа у
    заглушки, а не «комиссия учтена нулевая»: настоящий тариф считает `FillModel`.
    """

    max_lots_per_fill: int | None = None
    commission: Decimal = Decimal("0")
    calls: list[tuple[datetime, tuple[int, ...]]] = field(default_factory=list)

    def execute(self, request: ExecutionRequest) -> tuple[OrderFill | ForcedExit, ...]:
        self.calls.append((request.bar.ts, tuple(order.sequence for order in request.orders)))
        fills: list[OrderFill] = []
        for order in request.orders:
            intent = order.intent
            if intent.order_type == "limit":
                price = intent.limit_price
                assert price is not None
                if intent.side == "buy" and request.bar.low > price:
                    continue
                if intent.side == "sell" and request.bar.high < price:
                    continue
                fill_price = price
            else:
                fill_price = request.bar.open
            lots = intent.quantity_lots
            if self.max_lots_per_fill is not None:
                lots = min(lots, self.max_lots_per_fill)
            if lots < 1:
                continue
            fills.append(
                OrderFill(
                    sequence=order.sequence,
                    price=fill_price,
                    lots=lots,
                    commission=self.commission,
                )
            )
        return tuple(fills)


@dataclass(slots=True)
class NoFillModel:
    """Модель, которая не исполняет ничего: очередь обязана остаться в итоге прогона."""

    calls: list[tuple[datetime, tuple[int, ...]]] = field(default_factory=list)

    def execute(self, request: ExecutionRequest) -> tuple[OrderFill | ForcedExit, ...]:
        self.calls.append((request.bar.ts, tuple(order.sequence for order in request.orders)))
        return ()


@dataclass(slots=True)
class ScriptedModel:
    """Модель по скрипту: на каждом баре возвращает заранее заготовленные исполнения.

    Нужна проверкам контроля над портом: исполнение чужой заявки, повторное исполнение той же
    заявки, лишние лоты и нечисловая цена — это отказы движка, а не варианты модели.
    """

    script: Callable[[ExecutionRequest], tuple[OrderFill | ForcedExit, ...]]
    calls: list[datetime] = field(default_factory=list)

    def execute(self, request: ExecutionRequest) -> tuple[OrderFill | ForcedExit, ...]:
        self.calls.append(request.bar.ts)
        return self.script(request)


DAY: Final = timedelta(days=1)

#: Ряд метрик строится по закрытиям: эквити длинной позиции = лоты × `close`, поэтому второй
#: накопитель эквити в проверках не нужен (`ADR-060` п. 1).
FLAT_CLOSE_DELTA: Final = Decimal(1)


def nothing_plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
    """План без намерений на каждом баре: прогон, в котором нет ни одного исполнения."""
    del context
    return (nothing("намерений нет"),)


def specs_by_close(
    closes: Sequence[Decimal], *, volume: int = 50, delta: Decimal = FLAT_CLOSE_DELTA
) -> tuple[BarSpec, ...]:
    """Бары, где `open` = `close`, а `high`/`low` раздвинуты на `delta` от закрытия.

    Нужно метрикам: пока позиция длинная, эквити каждой свечи равно `лоты × close`, то есть ряд
    закрытий задаёт ряд эквити без второй книги. `low` на единицу ниже закрытия пропускает лимитную
    покупку по закрытию этого же бара, `high` на единицу выше — лимитную продажу.
    """
    return tuple(
        BarSpec(
            open=close,
            high=close + delta,
            low=close - delta,
            close=close,
            volume=volume,
        )
        for close in closes
    )


def long_plan(
    *, lots: int, entry: Decimal
) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """План одной лимитной покупки по цене `entry` на баре 0, дальше — названное молчание."""
    order = intent_of(side="buy", lots=lots, limit_price=entry, reason="открытие позиции")

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (order,)
        return (nothing("намерений нет"),)

    return plan


def long_run(
    closes: Sequence[Decimal],
    *,
    lots: int,
    step: timedelta = DAY,
    start: datetime = T0,
    commission: Decimal = Decimal("0"),
    last_trading_bar_ts: datetime | None = None,
) -> BacktestRun:
    """Длинная позиция по закрытию первого бара: эквити каждой свечи = `лоты × close`.

    Первый бар и бар исполнения обязаны иметь одинаковое закрытие: тогда покупка по лимиту
    `closes[0]` исполняется по этому же числу, кэш после исполнения обнуляется (начальный капитал
    равен стоимости позиции), и эквити ряда совпадает с рядом закрытий без поправок. Заявка
    выпущена на баре 0, исполнена на баре 1 — «заявки на след. бар» (`TZ` §11.2).

    `commission` меняет эквити на постоянное число: в проверках оно названо явно, а не прячется в
    капитале.
    """
    row = tuple(closes)
    if len(row) < 2:
        raise ValueError("ряду нужно не меньше двух свечей: заявка исполняется на баре 1")
    if row[0] != row[1]:
        raise ValueError(
            "закрытия первого и второго бара обязаны совпадать: иначе эквити ряда не равно"
            " `лоты × close`, и проверочные числа пришлось бы вычитать из двух разных схем"
        )
    rows = rows_of(specs_by_close(row), start=start, step=step)
    return run_of(
        rows,
        strategy=ScriptStrategy(plan=long_plan(lots=lots, entry=row[0])),
        model=OpenTouchModel(commission=commission),
        initial_cash=lots * row[0],
        interval_length=step,
        last_trading_bar_ts=last_trading_bar_ts,
    )


def cycle_plan(
    *,
    lots: int,
    buy_price: Decimal,
    sell_price: Decimal,
    buy_bar: int = 0,
    sell_bar: int = 2,
) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """План одного завершённого цикла: лимитная покупка на `buy_bar`, лимитная продажа на `sell_bar`.

    Цены лимитов обязана касаться `low`/`high` бара **исполнения** (следующего после решения):
    покупка проходит, когда `low ≤ buy_price`, продажа — когда `high ≥ sell_price`.
    """
    buy = intent_of(side="buy", lots=lots, limit_price=buy_price, reason="открытие цикла")
    sell = intent_of(side="sell", lots=lots, limit_price=sell_price, reason="закрытие цикла")

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == buy_bar:
            return (buy,)
        if context.bar_index == sell_bar:
            return (sell,)
        return (nothing("намерений нет"),)

    return plan


def round_trip_run(
    specs: Sequence[BarSpec],
    *,
    lots: int,
    buy_price: Decimal,
    sell_price: Decimal,
    buy_bar: int = 0,
    sell_bar: int = 2,
    step: timedelta = DAY,
    start: datetime = T0,
    commission: Decimal = Decimal("0"),
    initial_cash: Decimal = START_CASH,
) -> BacktestRun:
    """Ряд с одним завершённым циклом позиции: покупка и продажа лимитными заявками.

    Ряд подаётся таблицей `BarSpec` (не закрытиями): условия касания лимита зависят от
    `low`/`high`, и тест обязан видеть их явно.
    """
    rows = rows_of(tuple(specs), start=start, step=step)
    return run_of(
        rows,
        strategy=ScriptStrategy(
            plan=cycle_plan(
                lots=lots,
                buy_price=buy_price,
                sell_price=sell_price,
                buy_bar=buy_bar,
                sell_bar=sell_bar,
            )
        ),
        model=OpenTouchModel(commission=commission),
        initial_cash=initial_cash,
        interval_length=step,
    )


def run_of(
    rows: Sequence[Candle],
    strategy: StrategyPort,
    model: ExecutionPort,
    *,
    initial_cash: Decimal = START_CASH,
    look_ahead_mode: str = CLOSED_BARS_ONLY,
    interval_length: timedelta = INTERVAL,
    uid: str = UID,
    last_trading_bar_ts: datetime | None = None,
) -> BacktestRun:
    """Прогон с общими значениями: `uid`, идентификатор экземпляра, кэш и интервал ряда.

    `look_ahead_mode` передаётся явно (тот же разрешённый `closed_bars_only`, что и значение по
    умолчанию у `run_bars`): проверке запрета нужен способ подать запрещённое значение, а менять
    для этого подпись прогона нельзя. `last_trading_bar_ts` —
    то же, что подаёт датасет (`T-501`): момент последней доступной свечи, на которой
    движок требует закрыть позицию с пометкой `forced_exit` (`TZ` §11.2).
    """
    return run_bars(
        rows,
        uid=uid,
        interval_length=interval_length,
        strategy_id=STRATEGY_ID,
        strategy=strategy,
        execution=model,
        initial_cash=initial_cash,
        look_ahead_mode=look_ahead_mode,
        last_trading_bar_ts=last_trading_bar_ts,
    )


# --- эталонная запись прогона -------------------------------------------------------------

#: Имена параметров того же вида, что у записей каталога (`ADR-080`): проверка требует
#: `MappingProxyType`, а имена — грамматики имён параметров (секреты именами быть не могут).
RECORD_PARAMETERS: Final[MappingProxyType[str, object]] = MappingProxyType(
    {
        "ema_fast": 9,
        "ema_slow": 21,
        "entry_fraction": Decimal("0.05"),
        "signal": "пересечение",
        "allow_short": False,
    }
)


def record_of(
    *,
    run_uid: str = "run-2026-12-17-a1",
    label: str = "ряд для носителя подтверждений",
    closes: tuple[Decimal, ...] = (Decimal("10"), Decimal("10"), Decimal("11"), Decimal("12")),
    equity: Decimal = Decimal("10"),
    annual: Decimal = Decimal("365"),
    recorded_at: datetime = T0,
    parameters: MappingProxyType[str, object] = RECORD_PARAMETERS,
) -> RunRecord:
    """Законная запись прогона целиком, собранная из готовых отчётов.

    Один общий строитель на все проверки, которые читают `RunRecord` (приём
    `tests/unit/risk_gate_rows.py`: второго набора значений быть не может). Запись собирается
    прогоном движка и отчётами метрик и предупреждений по тому же ряду, а не подменой полей
    готовой записи: согласованность капиталов, числа баров и геометрии ряда предупреждений —
    часть значения (`ADR-080` п. 4), и половинка «поменяем капитал» отказывала бы не на смысле,
    а на сборке.
    """
    rows = rows_of(specs_by_close(closes), start=T0, step=DAY)
    run = run_of(
        rows,
        ScriptStrategy(plan=long_plan(lots=1, entry=closes[0])),
        OpenTouchModel(commission=Decimal("0")),
        initial_cash=equity,
        interval_length=DAY,
    )
    return RunRecord(
        run_uid=run_uid,
        recorded_at=recorded_at,
        strategy_id=STRATEGY_ID,
        dataset=DatasetReference(
            label=label,
            instrument_uid=UID,
            interval_length=DAY,
            rows=len(rows),
            first_bar_ts=rows[0].ts,
            last_bar_ts=rows[-1].ts,
            declared_rows_sha256=None,
        ),
        look_ahead_mode=CLOSED_BARS_ONLY,
        initial_equity=equity,
        annual_observations=annual,
        parameters=parameters,
        fill_model=FillModelConfig(
            commission_flat_bps=10,
            commission_min_fee=Decimal("0"),
            spread_source="constant_bps",
            spread_constant_bps=2,
        ),
        metrics=run_metrics(run, rows, initial_equity=equity, annual_observations=annual),
        warnings=evaluate_warnings(rows, interval_length=DAY, runs=(run,)),
    )
