"""`backtest` (`CAPABILITY_MAP` №16): событийный движок прогона по истории — первая половина.

Срез `T-502` `R1` (задача `T-502`, `ADR-057`, `TZ` §11.2) заводит от модуля №16 ровно то, что
держит порядок и запрет заглядывания вперёд: фазы внутри бара (`phases.py`), сам движок с очередью
заявок и книгой позиции (`engine.py`) и общий с боевым контуром типизированный контракт стратегии
(`packages/strategy_engine`, `REQ-arch-03`).

Что закреплено пакетом:

1. **Порядок событий внутри бара — шесть фаз в порядке `§11.2`**, закрытый реестр `EVENT_PHASES`
   и дословные написания ТЗ `PHASE_TZ_SPELLINGS` (сверяются с текстом ТЗ в обе стороны
   контрактом `tests/contract/test_backtest_engine_contract.py`). Движок пишет след фаз с состоянием
   кэша и позиции после каждой фазы, поэтому порядок проверяется последствием, а не подписью.
2. **Запрет заглядывания вперёд держится типом, а не правилом.** На момент решения стратегия
   получает только бары, закрытые по правилу `ts + interval ≤ now_utc` (одна точка отбора —
   `packages.indicators`, `ADR-056` п. 1), и текущий бар в объёме `CurrentBarFacts`, где полей
   `close`/`high`/`low`/`volume` нет вовсе (`§11.2`: «`close` текущего бара недоступен для решения
   внутри бара»).
3. **Заявки — на следующий бар.** Намерение, выпущенное на фазе «заявки на след. бар», исполняется
   не раньше следующего бара: иначе стратегия получала бы исполнение по цене, которой в момент
   решения не существовало.
4. **Один код стратегии с боевым** (`REQ-arch-03`): контекст, снимки и выход объявлены один раз в
   `packages/strategy_engine`, второй копии этих типов в репозитории контракт не даёт завести.

5. **Модель исполнения — отдельный модуль, а не правило движка** (`fill_model.py`, срез
   `T-503`, `ADR-059`): условие касания лимита по стороне, пессимистичная очередь в объёме бара,
   доля объёма бара на одну заявку, проскальзывание рыночных заявок, правило гэпа, тариф
   комиссии (значения задаёт оператор, потому что API брокера комиссий не отдаёт), источник
   спреда, корпоративные действия, дивиденды, налог и вердикт о принудительном закрытии позиции
   при делистинге. Написания и числа ячеек таблицы `§11.2` сверяются с текстом ТЗ в обе стороны
   контрактом `tests/contract/test_backtest_fill_model_contract.py`; тем же контрактом правилам
   запрещено появляться в движке — движок держит только контроль над ответом порта (`ADR-057`
   п. 5 в редакции `ADR-059` п. 2).

6. **Метрики — отдельный модуль, а не формулы движка** (`metrics.py`, срез `T-504`, `ADR-060`):
   закрытый набор `§11.2` (27 скалярных метрик и 3 ряда) одной формулой, у каждой записи единица
   и версия формул `backtest.metrics/1`, отсутствующее значение — причиной из закрытого перечня, а
   не нулём, единственный источник чисел — след прогона (`ADR-057` п. 2), второй книги денег в
   слое нет, обязательный стресс-срез `slippage_bps ±5` — разность двух готовых отчётов.
   Правил модели исполнения в `metrics.py` тоже нет (`ADR-059`).
7. **Оптимизатор и walk-forward — отдельный модуль** (`optimizer.py`, срез `T-505` `R1`,
   `ADR-061`): сетка и случайный поиск (третьего метода `§11.3` без отдельного решения нет),
   разделение ряда на окна «обучение → проверка» сдвигом вперёд — не меньше пяти окон, блоки не
   пересекаются, хвост ряда называется числом; оценка точки — по совокупности окон проверки, а не
   по обучению; вердикт правила «соседи отличаются не больше чем на 30 %» называется словом `§11.3`
   (состояние `overfit`), а не кодом предупреждения `§11.4`; бюджеты `§11.3` — отказом с числами, а
   не усечением. Значения параметров сетки принадлежат вызывающему слою: носителя `params`
   стратегии в пакете нет (`T-402`). Показателей второй раз слой не считает: прогоны исполняет
   `run_bars`, значения цели берутся из отчёта `run_metrics` (`ADR-060`).
8. **Предупреждения `§11.4` — отдельный модуль** (`warnings.py`, срез `T-506` `R1`, `ADR-062`):
   четыре кода в порядке текста раздела, три исхода (`raised` / `clear` / `unmeasured`) вместо
   булева флага и закрытый словарь причин; переобученность — **перевод вердикта оптимизатора**
   (`ADR-061` п. 8), а не второе правило устойчивости: порога и формулы отклонения в этом слое
   нет; принудительные выходы считаются по пометке `forced_exit` из следа движка (`ADR-057` п. 5);
   предупреждение о выключенном допущении рождается из разницы «запрошено → исполнено» (движок
   запрещённый режим отвергает отказом); предупреждение о разрывах ряда в этом срезе **неизмеримо
   и не снимается**: ровная сетка не отличает выходной день от потерянной свечи без носителя
   торговых сессий (`T-205`), печатается только геометрия ряда; гейт `REQ-backtest-03` отвечает
   тремя исходами и предупреждений не закрывает: подтверждения оператора и имени события журнала
   `§8.7` у слоя нет (`ADR-025`).


Чего здесь сознательно нет (границы, а не недоделка):

- **стакана и событий корпоративных действий** (`T-205`, `T-206`, `T-501`): модель исполнения на
  отсутствующий носитель отказывает (`DEFERRED_CARRIERS`), а не подменяет его нулевым спредом или
  «скорректированной» ценой;
- **датасетов, манифеста и контроля полноты** (`REQ-backtest-01`: манифест датасета,
  разрывы истории) — `T-501` и `T-206`; движок принимает ряд от вызывающего слоя и не делает вид,
  что проверял манифест: воспроизводимость по `§13.3` п. 8 в этом срезе доказана на уровне движка
  (тот же ряд + те же порты → тот же след), а не на уровне датасета с хэшем;
- **второй половины `T-505`**: предложенная конфигурация никуда не сохраняется (носителя
  прогонов нет, `ADR-060` п. 2), предупреждение о переобученных параметрах показывает UI поверх
  кода, посчитанного слоем `warnings.py` (`T-506`, `ADR-062`), параллельного пула прогонов нет —
  лимит воркеров из `§11.3` держится проверкой бюджета (`LAYER_CONCURRENCY = 1`), и третьего метода
  поиска нет: `§11.3` относит его к опциональным и требует отдельного решения (`ADR-061` п. 9);
- **карточки прогона, страницы консоли и подтверждения оператора** (вторая половина `T-506`:
  `apps/web/routes/backtests.py`, график эквити, таблица сделок, распределение P&L, носитель
  значений прогонов и предупреждений, явное подтверждение оператора с записью в журнал по
  `REQ-backtest-03`) — предупреждения `§11.4` считаются оффлайн-слоем `warnings.py` (`ADR-062`),
  а показывает и закрывает их UI: страницы и носителя значения в пакете нет, имени события журнала
  под подтверждение в реестре `§8.7` не заводилось (`ADR-025`);
- **риск-гейта и каталога инструментов** (`§6`, коды `R01…R35`, `min_price_increment`) — `T-403` и
  `T-205`: движок ничего не «не пропускает» и не нормализует цены — второй риск-гейт внутри
  бэктеста был бы хуже отсутствующего;
- **хранения прогонов в базе** (таблиц прогонов и их метрик) — ревизий Alembic срез не
  заводил: голова `0008`, слоты `0009`/`0010` забронированы `ADR-051`;
- **метрик метрологии и журнала** (`§12.2`, `§8.7`) — `ADR-039` держит реестры замкнутыми, рядов у
  этого среза не заводилось;
- **стратегий** — `grid` (`T-404`) и `ta` (`T-405`): здесь только порт стратегии.
"""

from packages.backtest.engine import (
    AppliedFill,
    AppliedForcedExit,
    BacktestRun,
    BarDecisions,
    ExecutionPort,
    ExecutionRequest,
    ForcedExit,
    Ledger,
    OrderFill,
    PhaseRecord,
    PhaseRecorder,
    StrategyPort,
    run_bars,
)
from packages.backtest.fill_model import (
    BASIS_POINTS,
    COMMISSION_MODEL_COMPONENTS,
    COMMISSION_PER_LOT_FEE,
    CORPORATE_ACTIONS_ADJUSTED_PRICES,
    CORPORATE_ACTIONS_MODES,
    CORPORATE_ACTIONS_RAW_PRICES,
    DEFERRED_CARRIERS,
    DIVIDENDS_REINVEST_DEFAULT,
    GAP_RULE_WORSE_PRICE,
    GAP_RULES,
    LIMIT_TOUCH_CONDITIONS,
    MARKET_SLIPPAGE_BPS,
    OPERATOR_ONLY_FIELDS,
    ORDER_TYPE_PRICE_RULES,
    PARTICIPATION_CAP,
    QUEUE_POSITION_PESSIMISTIC,
    QUEUE_POSITIONS,
    SPREAD_SOURCE_CONSTANT_BPS,
    SPREAD_SOURCE_ORDERBOOK,
    SPREAD_SOURCES,
    TAX_AGENT_NOTE,
    TAX_MODES,
    TAX_OFF,
    UNSUPPORTED_ORDER_TYPES,
    FillModel,
    FillModelConfig,
)
from packages.backtest.phases import (
    BAR_ARRIVAL,
    BAR_CLOSE_ASSUMPTION,
    CLOSED_BARS_ONLY,
    CLOSED_CANDLE_ONLY_FIELDS,
    DECISION_PHASES,
    EVENT_PHASES,
    FORCED_EXIT_MARKER,
    INDICATORS_ON_CLOSED_BARS,
    LOOKAHEAD_MODES,
    M1_ALLOWED_LOOKAHEAD_MODES,
    ORDER_EXECUTION,
    ORDERS_FOR_NEXT_BAR,
    PHASE_BAR_FIELDS,
    PHASE_TZ_SPELLINGS,
    POSITION_AND_CASH_UPDATE,
    STRATEGY_SIGNALS,
    BacktestError,
    BacktestInputError,
    BacktestSetupError,
)

__all__ = [
    "BAR_ARRIVAL",
    "BAR_CLOSE_ASSUMPTION",
    "BASIS_POINTS",
    "CLOSED_BARS_ONLY",
    "CLOSED_CANDLE_ONLY_FIELDS",
    "COMMISSION_MODEL_COMPONENTS",
    "COMMISSION_PER_LOT_FEE",
    "CORPORATE_ACTIONS_ADJUSTED_PRICES",
    "CORPORATE_ACTIONS_MODES",
    "CORPORATE_ACTIONS_RAW_PRICES",
    "DECISION_PHASES",
    "DEFERRED_CARRIERS",
    "DIVIDENDS_REINVEST_DEFAULT",
    "EVENT_PHASES",
    "FORCED_EXIT_MARKER",
    "GAP_RULES",
    "GAP_RULE_WORSE_PRICE",
    "INDICATORS_ON_CLOSED_BARS",
    "LIMIT_TOUCH_CONDITIONS",
    "LOOKAHEAD_MODES",
    "M1_ALLOWED_LOOKAHEAD_MODES",
    "MARKET_SLIPPAGE_BPS",
    "OPERATOR_ONLY_FIELDS",
    "ORDERS_FOR_NEXT_BAR",
    "ORDER_EXECUTION",
    "ORDER_TYPE_PRICE_RULES",
    "PARTICIPATION_CAP",
    "PHASE_BAR_FIELDS",
    "PHASE_TZ_SPELLINGS",
    "POSITION_AND_CASH_UPDATE",
    "QUEUE_POSITIONS",
    "QUEUE_POSITION_PESSIMISTIC",
    "SPREAD_SOURCES",
    "SPREAD_SOURCE_CONSTANT_BPS",
    "SPREAD_SOURCE_ORDERBOOK",
    "STRATEGY_SIGNALS",
    "TAX_AGENT_NOTE",
    "TAX_MODES",
    "TAX_OFF",
    "UNSUPPORTED_ORDER_TYPES",
    "AppliedFill",
    "AppliedForcedExit",
    "BacktestError",
    "BacktestInputError",
    "BacktestRun",
    "BacktestSetupError",
    "BarDecisions",
    "ExecutionPort",
    "ExecutionRequest",
    "FillModel",
    "FillModelConfig",
    "ForcedExit",
    "Ledger",
    "OrderFill",
    "PhaseRecord",
    "PhaseRecorder",
    "StrategyPort",
    "run_bars",
]
