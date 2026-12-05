"""`strategy-engine` (`CAPABILITY_MAP` №13) — пока только типизированный контракт стратегии.

Срез `T-502` `R1` (событийный движок бэктеста, `ADR-057`) завёл от этого модуля ровно
**половину `REQ-arch-03`**: вход и выход, через которые стратегия общается с миром, — чтобы у бэктеста и боя был
один код стратегии (`TZ` §11.2 п. 3: «движок предоставляет тот же `StrategyContext`»).

Остальное от модуля №13 не заведено и не изображается сделанным: жизненный цикл экземпляра,
контуры `sandbox`/`paper`/`production`, реестр стратегий (plugin registry), схема
событий стратегии,
загрузка состояния и носитель `params` — это задача `T-402` (её приёмка — `REQ-strategy-engine-01…03`,
`REQ-arch-05…07`, `AC-arch-07`), а отношения схемы требуют ревизии Alembic, слоты которой
забронированы (`ADR-051`: голова `0008`, `0009`/`0010` не занимать).
"""

from packages.strategy_engine.contract import (
    ENGINE_ASSIGNED_INTENT_FIELDS,
    ORDER_TYPES,
    PRICE_TYPES,
    SIDES,
    STRATEGY_INPUT_KINDS,
    STRATEGY_OUTPUT_KINDS,
    TIME_IN_FORCE_VALUES,
    CancelRequest,
    CurrentBarFacts,
    Explanation,
    Intent,
    MarketSnapshot,
    Nothing,
    PendingOrder,
    PortfolioSnapshot,
    StrategyContext,
    StrategyContractError,
    StrategyDecision,
    StrategyOutput,
    decision_kind,
    require_aware_moment,
    require_known_value,
    require_lots,
    require_price,
    require_text,
)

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
