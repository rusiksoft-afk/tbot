"""Событийный движок бэктеста: порядок событий внутри бара, запрет заглядывания вперёд и книга позиции.

Модуль исполняет `TZ` §11.2 (`ADR-057`, задача `T-502`, срез `R1`):

```
приход бара → расчёт индикаторов по закрытым барам → сигналы стратегии →
заявки на след. бар → исполнение заявок по правилам модели → обновление позиции/кэша
```

Порядок держится не комментарием, а следом фаз: каждая фаза пишет строку с номером бара,
моментом, состоянием кэша и позиции **после** фазы. `test_event_order` читает именно этот след,
поэтому перестановка фаз, пропуск фазы или изменение позиции раньше, чем оно исполнено, красят CI.

Что закреплено этим срезом:

1. **Заглядывания вперёд нет на трёх уровнях.**
   *(а)* Ряд закрытых баров движок собирает через `packages.indicators` — `is_closed` с
   сравнением `ts + interval_length ≤ now_utc` (`REQ-strategy-ta-01`, `AC-market-data-03`,
   `ADR-056` п. 1: точка отбора одна). *(б)* В закрытый ряд физически не попадают бары с номером
   не меньше текущего: счётчик закрытых баров движется по отсортированному ряду и остановлен
   индексом бара, на котором принимается решение. *(в)* Текущий бар отдаётся стратегии типом
   `CurrentBarFacts`, у которого нет `close`/`high`/`low`/`volume` (§11.2: «`close` текущего бара
   недоступен для решения внутри бара»). Проверка «отравленный бар в будущем не меняет сигнал»
   (`§13.3` п. 7) опирается на все три: подмена значений у будущих и текущего баров обязана дать
   **тот же** набор решений.

2. **`now_utc` контекста — момент начала текущего бара**, а не «сейчас» прогона. Только так один и
   тот же код стратегии видит тот же ответ на вопрос «какие свечи закрыты» и в бэктесте, и в бою
   (`REQ-arch-03`, `TZ` §5: время приходит в `StrategyContext.now_utc`; своего источника времени в
   движке нет — иначе воспроизводимость `§13.3` п. 8 была бы недостижима).

3. **Заявки уходят на следующий бар.** Фаза «заявки на след. бар» снимает намерение с очереди и
   ставит в очередь прогона с `intended_for_bar` следующего бара; в фазе исполнения того же бара
   участвуют только заявки, поставленные **на более раннем** баре. Иначе стратегия исполнялась бы по
   собственной цене закрытия, то есть по данным, которых в момент решения не было.

4. **Модели исполнения в этом срезе нет и она не подменена.** Движок требует порт `ExecutionPort`
   обязательным параметром (значения по умолчанию нет): без него прогон не запускается, а не
   «исполняет по-своему». Правила таблицы `§11.2` (условие касания цены,
   доля на одну заявку, проскальзывание, правило гэпа, комиссии и принудительный выход
   при делистинге) —
   задача `T-503`; в этом пакете нет ни одной из этих сущностей, и держит это контракт.

5. **Судьба неисполненной заявки.** У порта нет права снять заявку: он возвращает только
   исполнения. Снятое по `expires_at` намерение (это поле `§2.3` — «время жизни намерения внутри
   системы») движок снимает сам и называет в итоге прогона; остальные неисполненные остаются в
   очереди и перечисляются как `unexecuted`, а не исчезают молча. Частичное исполнение, снятие по
   `time_in_force` и перепостановка — решение модели (`T-503`), и здесь они не изобретаются.

6. **Риск-гейт не обходится, а ещё не заведён.** Заявка стратегии попадает в очередь движка напрямую:
   риск-гейт (`§6`, его закрытый перечень кодов отказов) существует как требование, а не как код (`T-403`), поэтому
   движок ничего не «не пропускает» и ничего не проверяет сам: ни маржи, ни дневного убытка, ни
   лотности (каталога инструментов `T-205` нет). Назвать это — не то же самое, что смоделировать
   риск-гейт в бэктесте: второй риск-гейт был бы хуже первого.

7. **Манифеста датасета здесь нет.** `REQ-backtest-01` («ни один прогон не может использовать данные
   вне датасета с манифестом») исполняет `T-501`; движок принимает ряд свечей от вызывающего слоя и
   не делает вид, что проверял манифест: в этом пакете нет ни манифеста датасета, ни хэша данных, ни
   разрывов истории.

Чего здесь сознательно нет (границы, а не недоделка): модели исполнения и комиссий (`T-503`),
метрик (`T-504`), оптимизатора и walk-forward (`T-505`), предупреждений UI (`§11.4`:
переобученность, разрывы, принудительные выходы) — `T-506`, датасетов и манифеста
(`T-501`), риск-гейта
(`T-403`), каталога инструментов и нормализации цены к шагу (`T-205`, `ADR-056` п. 3), конфигурации
стратегии и хэша параметров (`T-402`, `ADR-056` п. 4), хранения прогонов в базе (ревизий Alembic срез
не заводил: голова `0008`, слоты `0009`/`0010` забронированы `ADR-051`), метрологии и журнала
(`ADR-039`, `§8.7`), политики разрывов истории (`market-data`, `T-206`), оптимизации пересчёта
окон по партиям (прогон R1 линейный по барам, бюджетов `T-505` это не касается).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Protocol
from uuid import UUID

from packages.backtest.phases import (
    BAR_ARRIVAL,
    CLOSED_BARS_ONLY,
    INDICATORS_ON_CLOSED_BARS,
    LOOKAHEAD_MODES,
    M1_ALLOWED_LOOKAHEAD_MODES,
    ORDER_EXECUTION,
    ORDERS_FOR_NEXT_BAR,
    POSITION_AND_CASH_UPDATE,
    STRATEGY_SIGNALS,
    BacktestInputError,
    BacktestSetupError,
)
from packages.indicators import Candle, is_closed
from packages.indicators.series import require_candle_order
from packages.strategy_engine import (
    SIDES,
    CancelRequest,
    CurrentBarFacts,
    Intent,
    MarketSnapshot,
    Nothing,
    PendingOrder,
    PortfolioSnapshot,
    StrategyContext,
    StrategyDecision,
    StrategyOutput,
    decision_kind,
)

# --- порты, которые предоставляет вызывающий слой ---------------------------------------


class StrategyPort(Protocol):
    """Стратегия для движка: один вызов на бар, ответ — типизированный выход (`REQ-arch-03`).

    Порт, а не базовый класс: один и тот же код стратегии должен подходить и бэктесту, и бою
    (`REQ-arch-03`, `TZ` §5: «детерминированная функция от …»). Своей реализации стратегии здесь
    нет намеренно: `grid` — `T-404`, `ta` — `T-405`.
    """

    def decide(self, context: StrategyContext) -> StrategyOutput:
        """Вернуть набор решений на этом баре (пустой набор не легален — нужен `Nothing`)."""
        ...


class ExecutionPort(Protocol):
    """Модель исполнения: что исполняется из очереди на этом баре и по какой цене.

    Обязателен как параметр прогона: `§11.2` называет модель исполнения «обязательной к настройке,
    пессимистичной», а её реализация — `T-503`. Порт возвращает **только** исполнения: снять заявку,
    выставить частичную или отказать «по ликвидности» он вправе только через состав возврата
    (меньше исполненных лотов), а не через правку очереди движка.
    """

    def execute(self, request: ExecutionRequest) -> tuple[OrderFill, ...]:
        """Исполнить часть заявок очереди на текущем баре."""
        ...


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    """Что модель исполнения видит на фазе «исполнение заявок по правилам модели».

    `bar` — **полная** свеча, включая `close`: на этой фазе бар уже закрыт, и правила таблицы
    `§11.2` (`low≤price` для покупки, `high≥price` для продажи, объём бара против
    доли на одну заявку) читают именно его. Набор полей, доступный фазе, закрыт отображением
    `PHASE_BAR_FIELDS` — здесь это `{open, high, low, volume}` плюс `close` как факт закрытия бара.
    """

    bar: Candle
    orders: tuple[PendingOrder, ...]


@dataclass(frozen=True, slots=True)
class OrderFill:
    """Исполнение, возвращённое моделью: лоты и цена на конкретную заявку очереди.

    `lots` обязано быть не больше запрошенного объёма заявки: больше заявка не просила, и «лишние»
    лоты означали бы, что модель напечатала сделку, которую никто не выпускал. Частичное
    исполнение выражается тем же полем (меньше запрошенного) — отдельных флагов частичности у
    среза нет, их вводит `T-503` вместе с правилами очереди и доли в объёме бара.
    """

    sequence: int
    price: Decimal
    lots: int


# --- книга позиции и кэша ---------------------------------------------------------------


@dataclass(slots=True)
class Ledger:
    """Кэш, позиция в лотах и средняя цена позиции — состояние, которое меняет шестая фаза.

    Правило средней цены закрыто и названо: она меняется, когда позиция **растёт** в свою сторону
    (взвешенное среднее) или **переворачивается** через ноль (новая средняя — цена исполнения),
    и не меняется, когда позиция только сокращается. Иначе частичное закрытие позиции перекраивало
    бы среднюю цену и «срок удержания» каждой оставшейся лот-единицы.

    Арифметика — только `Decimal` (`TZ` §15: `float` для денег запрещён). Комиссий здесь нет:
    модель комиссии, её минимум и ставка за лот — это `T-503` (`§11.2`), и «комиссия ноль»
    в движке выглядела бы как учтённая комиссия с нулевым значением.
    """

    cash: Decimal
    position_lots: int = 0
    average_price: Decimal | None = None

    def apply_fill(self, *, side: str, price: Decimal, lots: int) -> None:
        """Применить одно исполнение."""
        if side not in SIDES:
            raise BacktestInputError(f"исполнение: сторона {side!r} вне перечня {list(SIDES)}")
        if isinstance(lots, bool) or not isinstance(lots, int) or lots < 1:
            raise BacktestInputError(f"исполнение: лоты обязаны быть целыми ≥ 1, получено {lots!r}")
        if not isinstance(price, Decimal) or not price.is_finite() or price <= 0:
            raise BacktestInputError(
                f"исполнение: цена обязана быть положительным конечным Decimal "
                f"(TZ §15: float для денег запрещён), {price!r}"
            )
        self.cash += price * lots if side == "sell" else -(price * lots)
        delta = lots if side == "buy" else -lots
        previous = self.position_lots
        updated = previous + delta
        if updated == 0:
            self.average_price = None
        elif previous == 0 or (previous > 0) == (delta > 0):
            if self.average_price is None:
                self.average_price = price
            else:
                self.average_price = (
                    Decimal(abs(previous)) * self.average_price + price * lots
                ) / Decimal(abs(updated))
        elif (previous > 0) != (updated > 0):
            # позиция перевернулась через ноль: оставшаяся часть открыта по цене этого исполнения
            self.average_price = price
        self.position_lots = updated

    def snapshot(self, *, last_closed_price: Decimal | None) -> PortfolioSnapshot:
        """Снимок портфеля для контекста стратегии (`REQ-arch-03`)."""
        return PortfolioSnapshot(
            cash=self.cash,
            position_lots=self.position_lots,
            average_price=self.average_price,
            last_closed_price=last_closed_price,
        )


# --- след прогона ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PhaseRecord:
    """Строка следа фаз: что исполнено на этом баре и каким стало состояние после фазы.

    `cash_after` и `position_after` нужны, чтобы порядок проверялся **последствием**, а не подписью:
    строка «обновление позиции/кэша» ничего не стоит, если кэш мог измениться раньше.
    """

    bar_index: int
    bar_ts: datetime
    phase: str
    cash_after: Decimal
    position_after: int
    detail: str


@dataclass(frozen=True, slots=True)
class AppliedFill:
    """Исполнение в терминах прогона: заявка, бар, сторона, цена, лоты."""

    sequence: int
    bar_index: int
    bar_ts: datetime
    side: str
    price: Decimal
    lots: int


@dataclass(frozen=True, slots=True)
class BarDecisions:
    """Решения стратегии на одном баре — для разбора прогона (`§11.4` требует причины входа/выхода)."""

    bar_index: int
    bar_ts: datetime
    closed_bar_count: int
    decisions: tuple[StrategyDecision, ...]


@dataclass(frozen=True, slots=True)
class BacktestRun:
    """Итог прогона: след фаз, решения, очередь, исполнения и финальное состояние книги.

    `unexecuted` и `expired` перечислены отдельно, потому что исчезновение заявки из прогона без
    строки в итоге — это ровно тот тихий исход, из-за которого результат бэктеста становится
    вредным (`TZ` §11 преамбула).
    """

    uid: str
    interval: str
    look_ahead_mode: str
    bars: int
    phase_trace: tuple[PhaseRecord, ...]
    decisions: tuple[BarDecisions, ...]
    closed_bar_counts: tuple[int, ...]
    orders: tuple[PendingOrder, ...]
    fills: tuple[AppliedFill, ...]
    cancelled_sequences: tuple[int, ...]
    expired_sequences: tuple[int, ...]
    unexecuted: tuple[PendingOrder, ...]
    cash: Decimal
    position_lots: int
    average_price: Decimal | None


class PhaseRecorder:
    """Пишет строки следа фаз: фаза, бар и состояние книги **после** фазы.

    Состояние кэша и позиции снимается здесь, а не в самом движке: именно пары «фаза → что стало
    с деньгами» читают проверки порядка (`test_event_order`), и строка «обновление позиции/кэша»
    ничего не стоит, если кэш мог измениться раньше.
    """

    __slots__ = ("ledger", "trace")

    def __init__(self, trace: list[PhaseRecord], ledger: Ledger) -> None:
        self.trace = trace
        self.ledger = ledger

    def note(self, bar_index: int, bar_ts: datetime, phase: str, detail: str) -> None:
        self.trace.append(
            PhaseRecord(
                bar_index=bar_index,
                bar_ts=bar_ts,
                phase=phase,
                cash_after=self.ledger.cash,
                position_after=self.ledger.position_lots,
                detail=detail,
            )
        )


# --- прогон -----------------------------------------------------------------------------


def run_bars(
    candles: Sequence[Candle],
    *,
    uid: str,
    interval_length: timedelta,
    strategy_id: UUID,
    strategy: StrategyPort,
    execution: ExecutionPort,
    initial_cash: Decimal,
    look_ahead_mode: str = CLOSED_BARS_ONLY,
) -> BacktestRun:
    """Прогнать событийный движок по ряду свечей — ровно в порядке фаз `§11.2`.

    Порядок параметров намеренно «ключевые после одного позиционного»: все значения, влияющие на
    числа (интервал, стратегия, модель, кэш, режим), обязан назвать вызывающий слой. Значений по
    умолчанию нет ни у одного из них, кроме `look_ahead_mode`, и то только потому, что
    `bar_close_assumption` запрещён (`§11.2`) и молча его подставить нельзя.

    Отказы: `BacktestSetupError` — конфигурация (режим look-ahead вне разрешённого, нечисловой
    кэш, неположительный интервал); `BacktestInputError` — ряд свечей и выход стратегии
    (пустой ряд, наивное время, смешанные интервалы, незакрытая свеча, отмена несуществующей
    заявки, исполнение чужой заявки или больше запрошенных лотов).
    """
    _require_look_ahead_mode(look_ahead_mode)
    if interval_length <= timedelta(0):
        raise BacktestSetupError(
            f"длительность интервала обязана быть положительной, получено {interval_length}"
        )
    if not isinstance(initial_cash, Decimal) or not initial_cash.is_finite():
        raise BacktestSetupError(
            f"начальный кэш обязан быть конечным Decimal (TZ §15: float для денег запрещён), "
            f"получено {initial_cash!r}"
        )
    if not uid:
        raise BacktestSetupError("пустой `uid` инструмента: прогон нельзя соотнести с инструментом")
    if not candles:
        raise BacktestInputError("пустой ряд свечей: гонять нечего")

    rows = tuple(candles)
    require_candle_order(rows)
    for row in rows:
        if not row.is_complete:
            raise BacktestInputError(
                f"свеча {row.ts}: `is_complete = false` в ряду истории — дефект загрузчика "
                f"(§4.4 REQ-market-data-03), а не рынка"
            )
        if row.interval != rows[0].interval:
            raise BacktestInputError(
                f"свеча {row.ts} интервала {row.interval!r} не равна интервалу прогона "
                f"{rows[0].interval!r}"
            )
    interval = rows[0].interval

    ledger = Ledger(cash=initial_cash)
    trace: list[PhaseRecord] = []
    decisions: list[BarDecisions] = []
    closed_counts: list[int] = []
    orders: list[PendingOrder] = []
    pending: list[PendingOrder] = []
    fills: list[AppliedFill] = []
    cancelled: list[int] = []
    expired: list[int] = []
    sequence = 0
    closed_count = 0

    recorder = PhaseRecorder(trace, ledger)
    for index, current in enumerate(rows):
        closed_count = _advance_closed_prefix(
            rows,
            up_to=index,
            already=closed_count,
            interval_length=interval_length,
            now_utc=current.ts,
        )
        closed = rows[:closed_count]
        last_closed_price = closed[-1].close if closed else None

        # 1. приход бара
        recorder.note(index, current.ts, BAR_ARRIVAL, f"бар {index}: {current.ts.isoformat()}")
        closed_counts.append(len(closed))

        # 2. расчёт индикаторов по закрытым барам: движок отдаёт ряд закрытых баров и отмечает
        # фазу, значения считает стратегия через `packages.indicators` (окна — из конфигурации
        # стратегии, `REQ-strategy-engine-03`, `ADR-056` п. 4).
        recorder.note(
            index, current.ts, INDICATORS_ON_CLOSED_BARS, f"закрытых баров в окне: {len(closed)}"
        )

        # 3. сигналы стратегии
        context = StrategyContext(
            now_utc=current.ts,
            market=MarketSnapshot(
                uid=uid,
                interval=interval,
                closed_bars=closed,
                current_bar=CurrentBarFacts(ts=current.ts, interval=interval, open=current.open),
            ),
            portfolio=ledger.snapshot(last_closed_price=last_closed_price),
            pending=tuple(pending),
            bar_index=index,
            strategy_id=strategy_id,
        )
        output = _require_strategy_output(strategy.decide(context))
        kinds = tuple(decision_kind(decision) for decision in output.decisions)
        recorder.note(
            index,
            current.ts,
            STRATEGY_SIGNALS,
            "решения: " + (", ".join(kinds) if kinds else "нет"),
        )
        decisions.append(
            BarDecisions(
                bar_index=index,
                bar_ts=current.ts,
                closed_bar_count=len(closed),
                decisions=output.decisions,
            )
        )

        # 4. заявки на след. бар
        next_bar_ts = rows[index + 1].ts if index + 1 < len(rows) else current.ts + interval_length
        released: list[PendingOrder] = []
        for decision in output.decisions:
            if isinstance(decision, CancelRequest):
                pending = _cancel_pending(pending, decision, bar_ts=current.ts)
                cancelled.append(decision.sequence)
                continue
            if isinstance(decision, Nothing):
                continue
            intent = decision.без_ключей_стороны_записи()
            if intent.instrument_uid != uid:
                raise BacktestInputError(
                    f"намерение по инструменту {intent.instrument_uid!r} вне инструмента прогона "
                    f"{uid!r}: движок одного инструмента не исполняет чужие намерения"
                )
            released.append(
                PendingOrder(
                    sequence=sequence,
                    placed_at_bar=current.ts,
                    intended_for_bar=next_bar_ts,
                    intent=intent,
                )
            )
            sequence += 1
        orders.extend(released)
        pending.extend(released)
        pending, just_expired = _expire_pending(pending, now_utc=current.ts)
        expired.extend(order.sequence for order in just_expired)
        recorder.note(
            index,
            current.ts,
            ORDERS_FOR_NEXT_BAR,
            f"выпущено: {len(released)}, в очереди: {len(pending)}, снято по expires_at: "
            f"{len(just_expired)}",
        )

        # 5. исполнение заявок по правилам модели (правила — `T-503`, здесь только порт)
        eligible = tuple(
            order
            for order in pending
            if order.placed_at_bar < current.ts and order.intended_for_bar <= current.ts
        )
        verdicts = execution.execute(ExecutionRequest(bar=current, orders=eligible))
        if not isinstance(verdicts, tuple):
            raise BacktestInputError(
                f"модель исполнения обязана вернуть кортеж исполнений, получено "
                f"{type(verdicts).__name__}"
            )
        _require_fits_orders(verdicts, eligible)
        recorder.note(
            index,
            current.ts,
            ORDER_EXECUTION,
            f"заявок в окне: {len(eligible)}, исполнений: {len(verdicts)}",
        )

        # 6. обновление позиции/кэша
        for fill in verdicts:
            order = next(item for item in eligible if item.sequence == fill.sequence)
            ledger.apply_fill(side=order.intent.side, price=fill.price, lots=fill.lots)
            fills.append(
                AppliedFill(
                    sequence=fill.sequence,
                    bar_index=index,
                    bar_ts=current.ts,
                    side=order.intent.side,
                    price=fill.price,
                    lots=fill.lots,
                )
            )
            if fill.lots == order.intent.quantity_lots:
                pending = [item for item in pending if item.sequence != fill.sequence]
            else:
                pending = [
                    item if item.sequence != fill.sequence else _shrink_order(item, fill.lots)
                    for item in pending
                ]
        recorder.note(
            index,
            current.ts,
            POSITION_AND_CASH_UPDATE,
            f"кэш: {ledger.cash}, позиция: {ledger.position_lots} л., "
            f"средняя: {ledger.average_price}",
        )

    return BacktestRun(
        uid=uid,
        interval=interval,
        look_ahead_mode=look_ahead_mode,
        bars=len(rows),
        phase_trace=tuple(trace),
        decisions=tuple(decisions),
        closed_bar_counts=tuple(closed_counts),
        orders=tuple(orders),
        fills=tuple(fills),
        cancelled_sequences=tuple(cancelled),
        expired_sequences=tuple(expired),
        unexecuted=tuple(pending),
        cash=ledger.cash,
        position_lots=ledger.position_lots,
        average_price=ledger.average_price,
    )


# --- служебное ---------------------------------------------------------------------------


def _require_look_ahead_mode(mode: object) -> str:
    """Проверить режим заглядывания вперёд: неизвестный — отказ, запрещённый — отдельный отказ.

    Два текста отказа держатся раздельно намеренно: «такого режима нет» и «этот режим запрещён
    `TZ` §11.2 для стратегий M1» — разные причины, и оператор обязан получить разные объяснения.
    """
    if not isinstance(mode, str) or mode not in LOOKAHEAD_MODES:
        raise BacktestSetupError(
            f"режим look-ahead {mode!r} вне замкнутого перечня {sorted(LOOKAHEAD_MODES)}"
        )
    if mode not in M1_ALLOWED_LOOKAHEAD_MODES:
        raise BacktestSetupError(
            f"режим look-ahead {mode!r} запрещён для стратегий M1 (`TZ` §11.2): "
            f"разрешены {list(M1_ALLOWED_LOOKAHEAD_MODES)} — {LOOKAHEAD_MODES[mode]}"
        )
    return mode


def _advance_closed_prefix(
    rows: tuple[Candle, ...],
    *,
    up_to: int,
    already: int,
    interval_length: timedelta,
    now_utc: datetime,
) -> int:
    """Сдвинуть границу закрытых баров и вернуть её.

    Каждый ответ «закрыта ли свеча» идёт через `packages.indicators.is_closed` — единственную точку
    отбора (`ADR-056` п. 1): сравнение `ts + interval_length ≤ now_utc` плюс `is_complete`.
    Движок не сравнивает время сам и не заводит своего правила. Граница обязана пройти по всему
    ряду, поэтому цикл остановлен индексом `up_to`: бар, на котором принимается решение, и любые
    бары после него в закрытый ряд попасть не могут даже при формально «закрытом» `is_complete`.
    """
    boundary = already
    while boundary < up_to and is_closed(
        rows[boundary], interval_length=interval_length, now_utc=now_utc
    ):
        boundary += 1
    return boundary


def _require_strategy_output(output: object) -> StrategyOutput:
    """Проверить форму ответа стратегии до того, как он попал в очередь заявок."""
    if not isinstance(output, StrategyOutput):
        raise BacktestInputError(
            f"выход стратегии обязано быть `StrategyOutput` (REQ-arch-03), получено "
            f"{type(output).__name__}"
        )
    return output


def _cancel_pending(
    pending: list[PendingOrder], request: CancelRequest, *, bar_ts: datetime
) -> list[PendingOrder]:
    """Снять заявку по `sequence`; отзыв вне показанной очереди — отказ.

    Отказ обязан быть отказом, а не молчанием: «отзыв заявки, которой нет» в прогоне выглядит как
    исполненное решение стратегии, и разбор (`§11.4`) показал бы причину выхода, которой не было.

    Очередь одна на весь отзыв — та, что движок показал стратегии в контексте этого бара
    (`StrategyContext.pending`, фаза «сигналы стратегии»): в неё входят намерения, выпущенные на
    **более раннем** баре. Заявка этого же бара в ней ещё не появилась (её номер присваивается
    движком на фазе «заявки на след. бар»), а исполненная и снятая заявка из неё убрана, поэтому
    отказ у всех трёх случаев один, с перечнем доступных номеров: «отзыв не адресован ничему» —
    честная формулировка, а не «заявки не существует вообще».
    """
    if not any(order.sequence == request.sequence for order in pending):
        raise BacktestInputError(
            f"отзыв заявки {request.sequence}: её нет в очереди, показанной на баре "
            f"{bar_ts.isoformat()} (доступные номера {[order.sequence for order in pending]}: "
            f"это намерения с более ранних баров; выпущенная на этом же баре и уже исполненная "
            f"заявка вне очереди)"
        )
    return [order for order in pending if order.sequence != request.sequence]


def _expire_pending(
    pending: list[PendingOrder], *, now_utc: datetime
) -> tuple[list[PendingOrder], tuple[PendingOrder, ...]]:
    """Снять намерения, у которых истёк `expires_at` (поле `§2.3` — время жизни внутри системы)."""
    alive: list[PendingOrder] = []
    gone: list[PendingOrder] = []
    for order in pending:
        deadline = order.intent.expires_at
        if deadline is not None and deadline <= now_utc:
            gone.append(order)
        else:
            alive.append(order)
    return alive, tuple(gone)


def _shrink_order(order: PendingOrder, filled_lots: int) -> PendingOrder:
    """Уменьшить остаток заявки после частичного исполнения.

    Частичное исполнение — право модели (§11.2: «иначе — частичное»), а движок
    обязан оставить остаток, а не всю заявку: иначе одно и то же исполнение посчитается дважды.
    """
    remainder = order.intent.quantity_lots - filled_lots
    return PendingOrder(
        sequence=order.sequence,
        placed_at_bar=order.placed_at_bar,
        intended_for_bar=order.intended_for_bar,
        intent=Intent(
            instrument_uid=order.intent.instrument_uid,
            side=order.intent.side,
            quantity_lots=remainder,
            order_type=order.intent.order_type,
            price_type=order.intent.price_type,
            time_in_force=order.intent.time_in_force,
            reason=order.intent.reason,
            allow_margin=order.intent.allow_margin,
            max_slippage_bps=order.intent.max_slippage_bps,
            limit_price=order.intent.limit_price,
            expires_at=order.intent.expires_at,
        ),
    )


def _require_fits_orders(fills: tuple[OrderFill, ...], orders: tuple[PendingOrder, ...]) -> None:
    """Проверить исполнения модели: только известные заявки, только её сторона и не больше лотов.

    Это контроль над портом, а не модель исполнения: движок не решает, *будет ли* исполнено, но
    обязан отвергнуть исполнение, которого не просил, — иначе итог прогона перестаёт быть следствием
    решений стратегии.
    """
    by_sequence = {order.sequence: order for order in orders}
    seen: set[int] = set()
    for fill in fills:
        order = by_sequence.get(fill.sequence)
        if order is None:
            raise BacktestInputError(
                f"исполнение заявки {fill.sequence}: её не было в окне этого бара "
                f"(в окне {[item.sequence for item in orders]})"
            )
        if fill.sequence in seen:
            raise BacktestInputError(
                f"исполнение заявки {fill.sequence} встречается дважды за бар: одно намерение "
                f"не может дать две сделки (`REQ-order-executor-01` об идемпотентности)"
            )
        seen.add(fill.sequence)
        if isinstance(fill.lots, bool) or not isinstance(fill.lots, int) or fill.lots < 1:
            raise BacktestInputError(
                f"исполнение заявки {fill.sequence}: лоты обязаны быть целыми ≥ 1, "
                f"получено {fill.lots!r}"
            )
        if fill.lots > order.intent.quantity_lots:
            raise BacktestInputError(
                f"исполнение заявки {fill.sequence}: {fill.lots} л. больше запрошенных "
                f"{order.intent.quantity_lots}"
            )
        if not isinstance(fill.price, Decimal) or not fill.price.is_finite() or fill.price <= 0:
            raise BacktestInputError(
                f"исполнение заявки {fill.sequence}: цена обязана быть положительным конечным "
                f"Decimal (TZ §15), получено {fill.price!r}"
            )


__all__ = [
    "AppliedFill",
    "BacktestRun",
    "BarDecisions",
    "ExecutionPort",
    "ExecutionRequest",
    "Ledger",
    "OrderFill",
    "PhaseRecord",
    "StrategyPort",
    "run_bars",
]
