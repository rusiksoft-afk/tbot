"""Эталоный набор значений риск-гейта: один генератор на два файла проверок.

Срез `R1` задачи `T-303`. Оформление — раздел 10 оформления `ADR-101`.

Модуль **не** является проверкой (имя без `test_`): он подаёт базовый набор полей
`DecisionContext`, на котором проходят все 35 правил, и рядом — три лимитных ряда,
без которых зелёного решения не бывает (`session_guard_min`, `max_spread_bps`,
`max_slippage_bps` названы `docs/tz/06 §6.1`, но значения по умолчанию в `§6.5` не
имеют: их обязаны подать строки `risk_limits`, и это названное поведение слоя, а не
доделка).

Контракт `tests/contract/test_risk_gate_contract.py` запрещает второму файлу проверок
заводить свой генератор: второй базовый набор значений означал бы два разных ответа на
вопрос «что считается зелёным решением».
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any

import packages.risk_gate.checks as gate
import packages.risk_gate.limits as gate_limits
import packages.risk_gate.model as gate_model
from packages.instrument_catalog import admission as catalog_admission
from packages.instrument_catalog import card as catalog_card
from packages.instrument_catalog import schedule as catalog_schedule
from packages.instrument_catalog import trading_status as catalog_status
from packages.strategy_engine.contract import Intent

#: Момент решения: среди дня основной сессии `MOEX` 15.12.2026 (вторник, торговый день).
MOMENT: datetime = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)

#: Ряды лимитов, без которых решение не бывает зелёным: ключи названы `§6.1`, а значения
#: по умолчанию `§6.5` не даёт. Подаются вызывающим слоем как строки `risk_limits`.
LIMIT_ROWS_GREEN: tuple[gate_limits.LimitRow, ...] = (
    gate_limits.LimitRow(key="session_guard_min", value=Decimal("2"), unit=gate_model.UNIT_MINUTES),
    gate_limits.LimitRow(
        key="max_spread_bps", value=Decimal("30"), unit=gate_model.UNIT_BASIS_POINTS
    ),
    gate_limits.LimitRow(
        key="max_slippage_bps", value=Decimal("30"), unit=gate_model.UNIT_BASIS_POINTS
    ),
)

RESOLVED_GREEN = gate_limits.resolve_limits(LIMIT_ROWS_GREEN)


def instrument_card(
    *,
    lot: int | None = 10,
    tick: Decimal | None = Decimal("0.01"),
    confirmed_at: datetime | None = MOMENT - timedelta(hours=1),
    deleted_at: datetime | None = None,
) -> catalog_card.InstrumentCard:
    """Карточка инструмента: расчётная группа полна, подтверждение свежее."""
    return catalog_card.InstrumentCard(
        uid="u-sber",
        ticker="SBER",
        class_code="TQBR",
        instrument_type="CS",
        exchange="MOEX",
        real_exchange="MOEX",
        figi="FIGI-SBER",
        name="Сбербанк",
        currency="RUB",
        status="A",
        sector="Banks",
        country="RU",
        liquidation=None,
        lot=lot,
        min_price_increment=tick,
        price=Decimal("300"),
        tradable=True,
        is_in_default_portfolio=True,
        first_one_min_trading=None,
        deleted_at=deleted_at,
        confirmed_at=confirmed_at,
    )


def trading_status_row(
    *,
    status: str = "NORMAL_TRADING",
    limit_available: bool = True,
    market_available: bool = True,
    age_seconds: int = 5,
) -> catalog_status.TradingStatusRow:
    """Ряд `instrument_trading_status`: статус и два флага доступности родa заявок."""
    return catalog_status.TradingStatusRow(
        uid="u-sber",
        ts=MOMENT - timedelta(seconds=age_seconds),
        status=status,
        limit_available=limit_available,
        market_available=market_available,
    )


def schedule_row(
    *,
    is_trading_day: bool = True,
    day: date = date(2026, 12, 15),
) -> catalog_schedule.TradingScheduleRow:
    """Ряд расписания биржи: основная и вечерняя сессии, клиринга в середине нет."""
    return catalog_schedule.TradingScheduleRow(
        exchange="MOEX",
        day=day,
        is_trading_day=is_trading_day,
        start_ts=datetime(2026, 12, 15, 6, 50, tzinfo=UTC),
        end_ts=datetime(2026, 12, 15, 23, 50, tzinfo=UTC),
        start_main=datetime(2026, 12, 15, 6, 50, tzinfo=UTC),
        end_main=datetime(2026, 12, 15, 17, 0, tzinfo=UTC),
        start_evening=datetime(2026, 12, 15, 19, 0, tzinfo=UTC),
        end_evening=datetime(2026, 12, 15, 23, 50, tzinfo=UTC),
    )


def intent(
    *,
    side: str = "buy",
    quantity_lots: int = 1,
    order_type: str = "limit",
    limit_price: Decimal | None = Decimal("300"),
    max_slippage_bps: int = 20,
    allow_margin: bool = False,
) -> Intent:
    """Намерение `§2.3`: покупка одной лотовой заявки лимитом."""
    return Intent(
        instrument_uid="u-sber",
        side=side,
        quantity_lots=quantity_lots,
        order_type=order_type,
        price_type="currency",
        time_in_force="day",
        reason="проверка риск-гейта",
        allow_margin=allow_margin,
        max_slippage_bps=max_slippage_bps,
        limit_price=limit_price,
    )


def intent_payload(
    *,
    side: str = "buy",
    quantity_lots: object = 1,
    order_type: str = "limit",
    limit_price: object = Decimal("300"),
    allow_margin: bool = False,
    max_slippage_bps: object = 20,
    omit: str | None = None,
) -> dict[str, object]:
    """Разбор колонки `payload jsonb`: проволочная форма намерения (`§4.6`)."""
    payload: dict[str, object] = {
        "instrument_uid": "u-sber",
        "side": side,
        "quantity_lots": quantity_lots,
        "order_type": order_type,
        "price_type": "currency",
        "time_in_force": "day",
        "reason": "проверка риск-гейта",
        "allow_margin": allow_margin,
        "max_slippage_bps": max_slippage_bps,
        "limit_price": limit_price,
    }
    if omit is not None:
        payload.pop(omit)
    return payload


def base_values() -> dict[str, object]:
    """Поля решения, на котором проходят все 35 правил (базовый набор)."""
    return {
        # A. контекст и режим
        "contour": "paper",
        "credential_contour": "paper",
        "boot_complete": True,
        "kill_switch": gate.KillSwitchRow(engaged=False),
        "strategy_state": "running",
        "params_hash_declared": "hash-a",
        "params_hash_current": "hash-a",
        # B. инструмент и биржа
        "market_data_age_ms": 500,
        "market_stream_gap_detected": False,
        "reconcile_passed": True,
        "position_mismatch_count": 0,
        "instrument_quarantined": False,
        "admission_verdict": catalog_admission.CATALOG_ADMITTED,
        "instrument_card": instrument_card(),
        "trading_status_row": trading_status_row(),
        "schedule_row": schedule_row(),
        "now": MOMENT,
        # C. объём и покрытие
        "last_price": Decimal("300"),
        "price_band_low": Decimal("240"),
        "price_band_high": Decimal("360"),
        "spread_bps": Decimal("5"),
        "requested_shares": 10,
        "buy_max_lots": 100,
        "buy_max_market_lots": 100,
        "position_lots": Decimal("10"),
        "creates_uncovered_position": False,
        "margin_flag_confirmed": False,
        "margin_confirmation": None,
        "funds_sufficiency_level": Decimal("2"),
        "missing_funds_amount": Decimal("0"),
        "equity": Decimal("1000000"),
        "position_market_value": Decimal("3000"),
        "total_exposure_value": Decimal("3000"),
        "active_orders_for_instrument": 0,
        # D. убыток и темп
        "day_pnl": Decimal("0"),
        "day_start_equity": Decimal("1000000"),
        "daily_block_engaged": False,
        "strategy_drawdown_pct": Decimal("0"),
        "expected_slippage_bps": Decimal("5"),
        "strategy_orders_last_minute": 1,
        "api_budget_allows": True,
        # E. целостность и безопасность
        "duplicate_intent_in_window": False,
        "unknown_inflight_order": False,
        "intent_payload": intent_payload(),
        "token_valid": True,
        "token_expires_at": MOMENT + timedelta(days=30),
        "clock_skew_seconds": Decimal("0.2"),
        "db_healthy": True,
        "db_read_only": False,
        "db_disk_free_share_pct": Decimal("40"),
        "manual_hold_engaged": False,
        # намерение и разрешение значений
        "intent": intent(),
        "resolved": RESOLVED_GREEN,
        "relaxations": (),
    }


def margin_confirmation(code: str = "margin_enabled") -> gate.RiskEventRow:
    """Запись циеремонии `§6.6`: подтверждение флага маржи называется строкой `risk_events`."""
    return gate.RiskEventRow(
        ts=MOMENT,
        scope="strategy",
        code=code,
        message="флаг маржи подтверждён: UI + TOTP + предупреждение (пункт 4 §6.6)",
    )


def context(**overrides: object) -> gate.DecisionContext:
    """Базовое решение с заменами: одна замена — одно названное правило."""
    values: dict[str, Any] = base_values()
    unknown = set(overrides) - set(values)
    if unknown:
        raise AssertionError(f"поля решения вне набора: {sorted(unknown)}")
    values.update(overrides)
    return gate.DecisionContext(**values)


def limit_view(rows: tuple[gate_limits.LimitRow, ...] = LIMIT_ROWS_GREEN) -> gate.LimitView:
    """Разрешённые лимиты базового решения: ряды `§6.5` плюс понижения вызывающего слоя."""
    return gate.build_limit_view(gate_limits.resolve_limits(rows), ())
