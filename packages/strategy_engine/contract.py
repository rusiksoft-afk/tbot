"""Типизированный контракт стратегии: вход и выход по `REQ-arch-03` (`TZ` §2.3, `TZ` §5, `ADR-057`).

Модуль заведён срезом `T-502` `R1` (событийный движок бэктеста) и берёт от модуля
`strategy-engine` (`CAPABILITY_MAP` №13) **только** эту половину: набор типов, через которые
стратегия общается с миром. Причина — `TZ` §11.2 п. 3: «Один код стратегии для бэктеста и боя
(`REQ-arch-03`), движок предоставляет тот же `StrategyContext`». Если бы движок бэктеста объявил
свои `MarketSnapshot`/`StrategyContext`, а боевой планировщик (`T-402`) — свои, стратегия получила
бы два разных входа на одном имени, и требование «одного кода» осталось бы строкой в документе:
расхождение типов не увидел бы ни один тест.

Что здесь закреплено:

1. **Вход — ровно три именованных объекта** (`REQ-arch-03`: `MarketSnapshot`,
   `PortfolioSnapshot`, `StrategyContext`). Поле времени называется именно `now_utc`: `TZ` §5
   держит его именем («время передаётся в `StrategyContext.now_utc`»), и своего источника времени
   ни у стратегии, ни у движка нет.
2. **Выход — ровно три варианта** (`Intent`, `CancelRequest`, `Nothing`) плюс `Explanation`:
   `TZ` §5 — «набор `Intent | CancelRequest | Nothing` + объяснение». Четвёртого варианта нет:
   «тихий» выход вроде `Hold` означал бы отсутствие обоснования, а `§2.3` требует обоснование у
   каждого намерения (`reason` — «человекочитаемое обоснование + хэш правил»).
3. **Стратегия не печатает идентификаторов.** `intent_id` и `strategy_id` в модели `Intent` есть
   (их называет эскиз `§2.3`), но заполняет их сторона, создающая запись намерения: `§7.2` п. 1 —
   «до сетевого вызова: создан `Intent`, получено `Approved`, создан `client_key` (UUID) … записан
   в `orders`». Для стратегии эти поля обязаны быть пустыми, иначе один и тот же код стратегии
   принёс бы чужие ключи, и `§7.1`/`R27` (запрет повторной отправки с новым клиентским ключом)
   потеряли бы опору.
4. **Цены — только `Decimal`** (`TZ` §15 прямо запрещает `float` для денег). Проверка типа явная,
   потому что значения приходят из конфигурации (JSON), где `float` появляется молча.
5. **Значения доменов замкнуты и выписаны из `§2.3`**: стороны `buy`/`sell`, типы заявок
   `limit`/`market`/`bestprice`, `price_type` `point`/`currency`, `time_in_force`
   `day`/`fill_and_kill`/`fill_or_kill`. Контракт читает эти перечни из текста ТЗ в обе стороны —
   «добавить своё значение» и «забыть названное» красят CI одинаково.

Чего здесь сознательно нет (границы, а не недоделка):

- **носителя `params` и `StrategyState`** (`TZ` §5: стратегия — функция от `(MarketSnapshot,
  PortfolioSnapshot, StrategyState, Params)`): `ADR-056` п. 4 уже назвал этот носитель зоной
  `T-402`, и срез его не подменяет. Стратегия этого среза получает рынок, портфель и очередь своих
  заявок; конфигурация экземпляра, JSON-Schema параметров и хэш параметров — `T-402`;
- **схемы таблицы событий стратегии и прочих таблиц**: ревизии Alembic не заводилось (голова `0008`,
  слоты `0009`/`0010` забронированы `ADR-051`);
- **нормализации цены к `min_price_increment`**: `§2.3` рисует `limit_price` «уже нормализованную»,
  а делает это `order_executor` (`ADR-056` п. 3: шаг цены — свойство заявки). Каталога инструментов
  в репозитории нет (`instrument-catalog`, `T-205`), поэтому и шага, к которому нормализовать, в
  этом срезе нет — граница названа, а не забыта;
- **жизненного цикла экземпляра, контуров `sandbox`/`paper`/`production` и реестра стратегий**
  (`REQ-arch-05…07`, `T-402`);
- **метрик, комиссий и модели исполнения** (`T-504`, `T-503`).

Чистоту слоя держит контракт: ни базы, ни метрологии, ни журнала, ни сети, ни имён брокера;
направление импортов — стандартная библиотека и `packages.indicators` (`CAPABILITY_MAP`: `backtest`
→ `indicators`, а `AC-arch-03` требует, чтобы слой стратегии не импортировал `broker_gateway`,
`order_executor`, `storage`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from types import MappingProxyType
from typing import Final
from uuid import UUID

from packages.indicators import Candle

# --- закрытые перечни значений (`TZ` §2.3) ---------------------------------------------

#: Стороны намерения. `§2.3`: `side: Literal["buy", "sell"]`.
SIDES: Final[tuple[str, ...]] = ("buy", "sell")

#: Типы заявок. `§2.3`: `order_type: Literal["limit", "market", "bestprice"]`. `TZ` §5.1 держит
#: `entry_order_type` (`limit`/`bestprice`) и `exit_order_type` (`limit`/`market`) — объединение
#: тех же трёх значений, четвёртого типа заявки в ТЗ нет.
ORDER_TYPES: Final[tuple[str, ...]] = ("limit", "market", "bestprice")

#: Способ задать цену. `§2.3`: `price_type: Literal["point", "currency"]`; `TZ` §5.3 для срочного
#: рынка держит `POINT`.
PRICE_TYPES: Final[tuple[str, ...]] = ("point", "currency")

#: Условия исполнения по времени. `§2.3`:
#: `time_in_force: Literal["day", "fill_and_kill", "fill_or_kill"]`.
TIME_IN_FORCE_VALUES: Final[tuple[str, ...]] = ("day", "fill_and_kill", "fill_or_kill")

#: Типизированный выход стратегии (`REQ-arch-03`, `TZ` §5). Четвёртого варианта нет намеренно.
STRATEGY_OUTPUT_KINDS: Final[tuple[str, ...]] = ("Intent", "CancelRequest", "Nothing")

#: Типизированный вход стратегии (`REQ-arch-03`). Контракт сверяет эти имена с текстом `REQ-arch-03`
#: и с классами модуля в обе стороны.
STRATEGY_INPUT_KINDS: Final[tuple[str, ...]] = (
    "MarketSnapshot",
    "PortfolioSnapshot",
    "StrategyContext",
)

#: Поля `Intent`, которые заполняет не стратегия. Отступление от эскиза `§2.3` закрыто перечнем с
#: основанием на каждое (тот же приём, что `ALLOWED_NOT_NULL_DEVIATIONS` в `ADR-051`):
#: `intent_id` — клиентский ключ идемпотенности, его создаёт сторона записи намерения (`§7.2` п. 1),
#: а в бэктесте ни сети, ни записи в БД нет; `strategy_id` — идентификатор экземпляра и его контура,
#: который знает планировщик (`REQ-arch-05`), а не код стратегии.
ENGINE_ASSIGNED_INTENT_FIELDS: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "intent_id": (
            "клиентский ключ создаётся до сетевого вызова стороной записи намерения "
            "(`TZ` §7.2 п. 1, `REQ-order-executor-01`); стратегия обязана оставить его пустым"
        ),
        "strategy_id": (
            "идентификатор экземпляра стратегии и её контура знает планировщик (`REQ-arch-05`), "
            "а не код стратегии"
        ),
    }
)

# --- отказ -----------------------------------------------------------------------------


class StrategyContractError(ValueError):
    """Нарушение формы входа или выхода стратегии.

    Отказ один на весь контракт: вызывающий слой (движок бэктеста, боевой планировщик) обязан
    отвергнуть кривой выход **до** того, как он попадёт в очередь заявок: «сигнал странной формы» в
    торговом контуре стоит дороже, чем остановленный прогон.
    """


# --- проверки формы --------------------------------------------------------------------


def require_price(value: object, *, where: str) -> Decimal:
    """Проверить, что цена — конечное `Decimal`, и вернуть её без изменений.

    Тип проверяется явно, а не через аннотацию: значения приходят из конфигурации и ответов
    источника, а `float` (`TZ` §15: для денег запрещён) дошёл бы до арифметики и дал бы тихую
    потерю разрядов вместо отказа. `bool` отсекается вместе с не-числами: арифметически это 0/1,
    но как цена заявки это опечатка конфигурации.
    """
    if isinstance(value, bool) or not isinstance(value, Decimal):
        raise StrategyContractError(f"{where}: ожидается Decimal, получено {type(value).__name__}")
    if not value.is_finite():
        raise StrategyContractError(f"{where} не конечна ({value})")
    return value


def require_aware_moment(value: object, *, where: str) -> datetime:
    """Проверить осознанный момент (`TZ` §2.7: наивное время в системе не живёт)."""
    if not isinstance(value, datetime):
        raise StrategyContractError(f"{where}: ожидается datetime, получено {type(value).__name__}")
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise StrategyContractError(f"{where}: наивное время недопустимо (TZ §2.7)")
    return value


def require_lots(value: object, *, where: str) -> int:
    """Проверить целое число лотов не меньше единицы (`§2.3`: «только целые лоты»)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise StrategyContractError(
            f"{where}: ожидается целое число лотов, получено {type(value).__name__}"
        )
    if value < 1:
        raise StrategyContractError(f"{where}: обязано быть ≥ 1, получено {value}")
    return value


def require_known_value(value: object, *, allowed: tuple[str, ...], where: str) -> str:
    """Проверить значение из закрытого перечня (`§2.3`).

    Перечень замкнут, а не «проверяется по месту»: новое значение домена означает либо правку ТЗ,
    либо самовольство слоя, и в обоих случаях CI обязан краснеть, а не пропускать значение дальше.
    """
    if not isinstance(value, str) or value not in allowed:
        raise StrategyContractError(f"{where}: ожидает одно из {list(allowed)}, получено {value!r}")
    return value


def require_text(value: object, *, where: str) -> str:
    """Проверить непустой человекочитаемый текст (`§2.3`: `reason` обязателен)."""
    if not isinstance(value, str) or not value.strip():
        raise StrategyContractError(f"{where}: обязан быть непустой строкой (TZ §2.3: reason)")
    return value


# --- вход стратегии ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CurrentBarFacts:
    """Текущий бар ровно в том объёме, который `TZ` §11.2 разрешает на момент решения.

    Поля закрыты списком `open` (плюс `ts` и `interval` как опознаватели бара). `high`, `low`,
    `close` и `volume` здесь **отсутствуют конструктивно**: §11.2 держит запрет сильнее, чем
    «правило» — «`close` текущего бара недоступен для решения внутри бара». Проверка «стратегия не
    прочитала `close`» не существовала бы, если бы поле было, а слой только следил бы за
    обращениями: тип без поля превращает заглядывание вперёд из нарушения в отсутствие носителя.
    `high`/`low`/`volume` добавляет только модель исполнения (`§11.2`: условия `low≤price`,
    `high≥price`, объём бара против доли на одну заявку), и это `T-503`, а не этот срез.
    """

    ts: datetime
    interval: str
    open: Decimal

    def __post_init__(self) -> None:
        require_aware_moment(self.ts, where="текущий бар: ts")
        if not self.interval:
            raise StrategyContractError("текущий бар: пустое имя интервала")
        require_price(self.open, where="текущий бар: open")


@dataclass(frozen=True, slots=True)
class MarketSnapshot:
    """Снимок рынка на момент решения (`REQ-arch-03`).

    `closed_bars` — ряд **только закрытых** свечей (`REQ-strategy-ta-01`, `AC-market-data-03`);
    отбор делает `packages.indicators`, и `ADR-056` держит точку отбора одной. Здесь свечной ряд
    только проверяется на совместимость с интервалом снимка: смешать `5MIN` и `DAY` в одном окне —
    дефект вызова, а не рынка.
    """

    uid: str
    interval: str
    closed_bars: tuple[Candle, ...]
    current_bar: CurrentBarFacts

    def __post_init__(self) -> None:
        if not self.uid:
            raise StrategyContractError("снимок рынка: пустой `uid` инструмента")
        if not self.interval:
            raise StrategyContractError("снимок рынка: пустое имя интервала")
        if self.current_bar.interval != self.interval:
            raise StrategyContractError(
                f"снимок рынка: интервал текущего бара {self.current_bar.interval!r} не равен "
                f"интервалу снимка {self.interval!r}"
            )
        for candle in self.closed_bars:
            if candle.interval != self.interval:
                raise StrategyContractError(
                    f"снимок рынка: свеча {candle.ts} интервала {candle.interval!r} не относится "
                    f"к интервалу {self.interval!r}"
                )
            if candle.ts >= self.current_bar.ts:
                raise StrategyContractError(
                    f"снимок рынка: свеча {candle.ts} не раньше текущего бара "
                    f"{self.current_bar.ts} — незакрытый бар попал в закрытый ряд"
                )


@dataclass(frozen=True, slots=True)
class PortfolioSnapshot:
    """Снимок портфеля на момент решения (`REQ-arch-03`).

    Полей из ТЗ у этого типа нет — `§2.3` называет только имя. Набор минимальный и закрыт тем, что
    действительно нужно стратегии и что движок вправе посчитать без каталога инструментов: кэш,
    позиция в лотах со знаком, средняя цена позиции и цена последней **закрытой** свечи. Оценка по
    `last_closed_price` — следствие того же запрета, что и отбор свечей: незакрытая свеча не может
    быть основанием ни для сигнала, ни для оценки (`AC-market-data-03`). Комиссии, стоимость
    позиции и метрики — `T-503`/`T-504`, здесь их нет.
    """

    cash: Decimal
    position_lots: int
    average_price: Decimal | None
    last_closed_price: Decimal | None

    def __post_init__(self) -> None:
        require_price(self.cash, where="портфель: cash")
        if isinstance(self.position_lots, bool) or not isinstance(self.position_lots, int):
            raise StrategyContractError(
                f"портфель: position_lots обязано быть целым, получено "
                f"{type(self.position_lots).__name__}"
            )
        for name, value in (
            ("average_price", self.average_price),
            ("last_closed_price", self.last_closed_price),
        ):
            if value is not None:
                require_price(value, where=f"портфель: {name}")
        if self.position_lots != 0 and self.average_price is None:
            raise StrategyContractError(
                f"портфель: при позиции {self.position_lots} средняя цена обязана быть известна"
            )


# --- выход стратегии --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Explanation:
    """Объяснение решения (`REQ-arch-03`: типизированный выход включает `Explanation`).

    `text` — человекочитаемое обоснование; `basis` — ссылки, по которым решение можно пересобрать
    (имена параметров и правил). Хэша правил здесь намеренно нет: `R29 PARAMS_HASH_MISMATCH` и
    канонизация `params` относятся к конфигурации экземпляра, а её носитель — `T-402`
    (`ADR-056` п. 4).
    """

    text: str
    basis: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        require_text(self.text, where="объяснение: text")
        for item in self.basis:
            require_text(item, where="объяснение: basis")


@dataclass(frozen=True, slots=True)
class Intent:
    """Намерение стратегии: имена и поля — по эскизу `TZ` §2.3.

    Порядок полей повторяет эскиз (`§2.3` подписывает его как `packages/risk_gate/model.py`, и
    второй копии `Intent` в репозитории контракт не даёт завести). Отступления два, они закрыты
    перечнем `ENGINE_ASSIGNED_INTENT_FIELDS` с основанием на каждое: `intent_id` и `strategy_id`
    стратегия обязана оставить пустыми, а заполняет их сторона, создающая запись намерения (в бою —
    `order-executor` до сетевого вызова, `§7.2` п. 1; в бэктесте — движок на фазе «заявки на след.
    бар»).

    Цена здесь **не** нормализована к шагу инструмента: шаг знает каталог инструментов
    (`instrument-catalog`, `T-205`), а нормализует её `order_executor` (`ADR-056` п. 3).
    """

    instrument_uid: str
    side: str
    quantity_lots: int
    order_type: str
    price_type: str
    time_in_force: str
    reason: str
    allow_margin: bool
    max_slippage_bps: int
    limit_price: Decimal | None = None
    expires_at: datetime | None = None
    intent_id: UUID | None = None
    strategy_id: UUID | None = None

    def __post_init__(self) -> None:
        if not self.instrument_uid:
            raise StrategyContractError("намерение: пустой `instrument_uid`")
        require_known_value(self.side, allowed=SIDES, where="намерение: side")
        require_known_value(self.order_type, allowed=ORDER_TYPES, where="намерение: order_type")
        require_known_value(self.price_type, allowed=PRICE_TYPES, where="намерение: price_type")
        require_known_value(
            self.time_in_force, allowed=TIME_IN_FORCE_VALUES, where="намерение: time_in_force"
        )
        require_lots(self.quantity_lots, where="намерение: quantity_lots")
        require_text(self.reason, where="намерение: reason")
        if not isinstance(self.allow_margin, bool):
            raise StrategyContractError(
                f"намерение: allow_margin обязано быть булевым (§2.3: согласованный флаг "
                f"стратегии), получено {type(self.allow_margin).__name__}"
            )
        if isinstance(self.max_slippage_bps, bool) or not isinstance(self.max_slippage_bps, int):
            raise StrategyContractError(
                f"намерение: max_slippage_bps обязано быть целым, получено "
                f"{type(self.max_slippage_bps).__name__}"
            )
        if self.max_slippage_bps < 0:
            raise StrategyContractError(
                f"намерение: max_slippage_bps обязано быть ≥ 0, получено {self.max_slippage_bps}"
            )
        if self.limit_price is not None:
            require_price(self.limit_price, where="намерение: limit_price")
        if self.order_type == "limit" and self.limit_price is None:
            raise StrategyContractError(
                "намерение: заявка `limit` без `limit_price` не существует — цену задаёт стратегия"
            )
        if self.order_type in {"market", "bestprice"} and self.limit_price is not None:
            raise StrategyContractError(
                f"намерение: у заявки `{self.order_type}` цены быть не должно "
                f"(§5.1: `market` — с `max_slippage_bps`, а не с ценой)"
            )
        if self.expires_at is not None:
            require_aware_moment(self.expires_at, where="намерение: expires_at")

    def без_ключей_стороны_записи(self) -> Intent:
        """Проверить, что стратегия не заполнила чужие поля, и вернуть себя же.

        Нужен движку на фазе «сигналы стратегии»: отказ ловится до очереди заявок и до любых
        изменений портфеля, а не после них.
        """
        for name, basis in ENGINE_ASSIGNED_INTENT_FIELDS.items():
            value = getattr(self, name)
            if value is not None:
                raise StrategyContractError(
                    f"намерение: поле `{name}` заполняет не стратегия ({basis}); получено {value!r}"
                )
        return self


@dataclass(frozen=True, slots=True)
class CancelRequest:
    """Отзыв намерения, которое ещё не передано модели исполнения (`REQ-arch-03`).

    Ссылка — `sequence` очереди прогона, а не `intent_id`: до фазы исполнения записи с клиентским
    ключом нет (см. `PendingOrder`). Состояния собственной заявки (`§7.1`) и отмена у брокера
    (`§7.3`) — половина `order-executor` (`T-403`); здесь отзывается только намерение движка.
    """

    sequence: int
    reason: Explanation

    def __post_init__(self) -> None:
        if self.sequence < 0:
            raise StrategyContractError(
                f"отзыв: sequence обязано быть ≥ 0, получено {self.sequence}"
            )
        if not isinstance(self.reason, Explanation):
            raise StrategyContractError(
                f"отзыв: объяснение обязательно (§5: «+ объяснение»), получено "
                f"{type(self.reason).__name__}"
            )


@dataclass(frozen=True, slots=True)
class Nothing:
    """Решение «ничего не делать» — тоже с объяснением.

    Отдельный тип нужен, чтобы молчание стратегии было различимым в прогоне: пустой набор решений
    нельзя отличить от «стратегия не вызвана», а `§11.4` требует таблицу сделок с причинами
    входа/выхода и разбор прогона.
    """

    reason: Explanation

    def __post_init__(self) -> None:
        if not isinstance(self.reason, Explanation):
            raise StrategyContractError(
                f"решение `Nothing`: объяснение обязательно, получено {type(self.reason).__name__}"
            )


type StrategyDecision = Intent | CancelRequest | Nothing


@dataclass(frozen=True, slots=True)
class StrategyOutput:
    """Набор решений стратегии на одном баре плюс объяснение (`TZ` §5).

    `decisions` — кортеж, а не список: выход стратегии не должен меняться после того, как движок
    его принял (иначе «заявки на след. бар» зависели бы от порядка мутаций). Пустой набор **не**
    легален: молчание обязано быть названным (`Nothing` с объяснением), иначе «стратегия не
    ответила» и «стратегия решила ничего» становятся одним и тем же исходом, а `REQ-arch-03`
    требует типизированного выхода.
    """

    decisions: tuple[StrategyDecision, ...]
    explanation: Explanation

    def __post_init__(self) -> None:
        if not isinstance(self.decisions, tuple):
            raise StrategyContractError(
                f"выход стратегии: решения обязаны быть кортежем, получено "
                f"{type(self.decisions).__name__}"
            )
        if not self.decisions:
            raise StrategyContractError(
                "выход стратегии пуст: молчание обязано быть `Nothing` с объяснением "
                "(REQ-arch-03: типизированный выход)"
            )
        for decision in self.decisions:
            if not isinstance(decision, Intent | CancelRequest | Nothing):
                raise StrategyContractError(
                    f"выход стратегии: решение вне замкнутого набора "
                    f"{list(STRATEGY_OUTPUT_KINDS)}: {type(decision).__name__}"
                )
        if not isinstance(self.explanation, Explanation):
            raise StrategyContractError(
                "выход стратегии: объяснение обязательно (§5: «+ объяснение»)"
            )


def decision_kind(decision: StrategyDecision) -> str:
    """Имя варианта выхода — одно из `STRATEGY_OUTPUT_KINDS`.

    Нужна одна точка: движок и проверки не пишут `isinstance`-цепочки в двух местах, а новый
    вариант выхода красит контракт по имени, а не по молчаливому `else`.
    """
    name = type(decision).__name__
    if name not in STRATEGY_OUTPUT_KINDS:
        raise StrategyContractError(f"выход стратегии: неизвестный вариант {name}")
    return name


# --- контекст стратегии -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PendingOrder:
    """Намерение стратегии, ожидающее исполнения на следующем баре.

    `sequence` — порядковый номер внутри прогона (не UUID: клиентский ключ идемпотенности относится
    к записи намерения, `§7.2` п. 1, и в бэктесте его носителя нет). Именно `sequence` стратегия
    называет в `CancelRequest`, а очередь в контексте нужна, чтобы отмена была адресной: отменять
    «все свои заявки» стратегия не может, потому что у неё нет списка, которого она не видит.
    """

    sequence: int
    placed_at_bar: datetime
    intended_for_bar: datetime
    intent: Intent

    def __post_init__(self) -> None:
        require_aware_moment(self.placed_at_bar, where="заявка: placed_at_bar")
        require_aware_moment(self.intended_for_bar, where="заявка: intended_for_bar")
        if self.sequence < 0:
            raise StrategyContractError(
                f"заявка: sequence обязано быть ≥ 0, получено {self.sequence}"
            )
        if self.intended_for_bar <= self.placed_at_bar:
            raise StrategyContractError(
                f"заявка {self.sequence}: `intended_for_bar` обязана быть позже `placed_at_bar` "
                f"(§11.2: «заявки на след. бар»)"
            )
        self.intent.без_ключей_стороны_записи()


@dataclass(frozen=True, slots=True)
class StrategyContext:
    """Контекст, который движок даёт стратегии на одном баре.

    Имя поля времени — `now_utc`: `TZ` §5 называет его («время передаётся в
    `StrategyContext.now_utc`»), и движок передаёт им момент **начала** текущего бара, а не
    «сейчас» прогона: только так правило `REQ-strategy-ta-01` (`ts + interval ≤ now`) отвечает на
    вопрос о закрытых свечах одинаково в бэктесте и в бою (`ADR-056` п. 1).

    `bar_index` и `pending` — то, что делает отмену адресной, а прогон — разбираемым: номер бара
    попадает в след фаз, а очередь показывает стратегии её собственные не снятые намерения.
    """

    now_utc: datetime
    market: MarketSnapshot
    portfolio: PortfolioSnapshot
    pending: tuple[PendingOrder, ...]
    bar_index: int
    strategy_id: UUID

    def __post_init__(self) -> None:
        require_aware_moment(self.now_utc, where="контекст: now_utc")
        if self.now_utc != self.market.current_bar.ts:
            raise StrategyContractError(
                f"контекст: now_utc {self.now_utc} не равен началу текущего бара "
                f"{self.market.current_bar.ts} — решение принимается на границе бара"
            )
        if self.bar_index < 0:
            raise StrategyContractError(
                f"контекст: bar_index обязано быть ≥ 0, получено {self.bar_index}"
            )
        sequences = [order.sequence for order in self.pending]
        if len(set(sequences)) != len(sequences):
            raise StrategyContractError("контекст: очередь заявок содержит повторный `sequence`")


__all__ = [
    "ENGINE_ASSIGNED_INTENT_FIELDS",
    "ORDER_TYPES",
    "PRICE_TYPES",
    "SIDES",
    "STRATEGY_INPUT_KINDS",
    "STRATEGY_OUTPUT_KINDS",
    "TIME_IN_FORCE_VALUES",
    "CancelRequest",
    "CurrentBarFacts",
    "Explanation",
    "Intent",
    "MarketSnapshot",
    "Nothing",
    "PendingOrder",
    "PortfolioSnapshot",
    "StrategyContext",
    "StrategyContractError",
    "StrategyDecision",
    "StrategyOutput",
    "decision_kind",
    "require_aware_moment",
    "require_known_value",
    "require_lots",
    "require_price",
    "require_text",
]
