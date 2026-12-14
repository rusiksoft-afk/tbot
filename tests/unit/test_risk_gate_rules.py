"""Правила риск-гейта: поведенческие пробы `R01…R35` по одному названому полю.

Срез `R1` задачи `T-303`. Оформление — раздел 10 оформления `ADR-101`.

Пробы зовут функцию правила **напрямую** (`RULE_FUNCS[code]`), чтобы отказ `R22` не
прятался за более ранним отказом `R05`: порядок обхода проверяет отдельный файл
`tests/unit/test_risk_gate_frame.py`. Базовый набор полей подаёт общий носитель
`tests/unit/risk_gate_rows.py`; замена ровно одного поля обязана изменить ровно одно
правило — так видно, что охрана висит на значении, а не на удачном стечении обстоятельств.

Основания: `docs/tz/06 §6.1` (перечень правил), `§6.2` (первое неудовлетворённое условие),
`§6.5` (значения и коридор), `§6.6` (маржинальная торговля), `§6.7` (неопределённость =
отказ), `docs/tz/02 §2.5` (последовательность загрузки), `ADR-100` (вердикты каталога).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from decimal import Decimal

import pytest

import packages.risk_gate.checks as gate
import packages.risk_gate.model as gate_model
from packages.instrument_catalog import admission as catalog_admission
from packages.instrument_catalog import trading_status as catalog_status
from packages.strategy_engine import contract
from tests.unit import risk_gate_rows as rows


def run_rule(code: str, **overrides: object) -> gate.RuleOutcome:
    """Одно правило на базовом наборе с заменами; лимиты — ряды базового решения."""
    context = rows.context(**overrides)
    return gate.RULE_FUNCS[code](context, rows.limit_view())


def assert_refused(code: str, outcome: gate.RuleOutcome, verdict: str = gate.RULE_FAILED) -> None:
    """Исход назван, а причина обязана называть код правила и основание."""
    assert outcome.verdict == verdict
    assert outcome.reason.startswith(f"{code} ") or code in outcome.reason
    assert outcome.readings, f"{code} отказал без прочитанных значений"


# --- A. контекст и режим ----------------------------------------------------------------------


def test_r01_контур_стратегии_и_токена_разошлись() -> None:
    outcome = run_rule("R01", contour="production", credential_contour="paper")
    assert_refused("R01", outcome)
    assert "paper" in outcome.reason
    assert "production" in outcome.reason


def test_r01_контура_вовсе_нет() -> None:
    with pytest.raises(gate_model.RiskSetupError) as caught:
        rows.context(contour="")
    assert gate_model.RISK_ROW_DOMAIN_VALUE in str(caught.value)


def test_r02_загрузка_не_завершена() -> None:
    outcome = run_rule("R02", boot_complete=False)
    assert_refused("R02", outcome)
    assert "2.5" in outcome.reason


def test_r03_руильник_включён() -> None:
    outcome = run_rule(
        "R03",
        kill_switch=gate.KillSwitchRow(
            engaged=True,
            reason="автомат по просадке",
            engaged_by="jobs/integrity",
            engaged_at=rows.MOMENT,
        ),
    )
    assert_refused("R03", outcome)
    assert "автомат по просадке" in outcome.reason


def test_r03_состояния_рубильника_нет_это_не_выключено() -> None:
    outcome = run_rule("R03", kill_switch=None)
    assert_refused("R03", outcome, gate.RULE_UNMEASURED)


def test_r04_состояние_не_разрешает_заявки() -> None:
    outcome = run_rule("R04", strategy_state="stopped")
    assert_refused("R04", outcome)


def test_r04_неизвестное_состояние_запрещает_мутации() -> None:
    outcome = run_rule("R04", strategy_state="вне домена")
    assert_refused("R04", outcome)


# --- B. инструмент и биржа --------------------------------------------------------------------


def test_r05_данные_старше_предела() -> None:
    outcome = run_rule("R05", market_data_age_ms=9000)
    assert_refused("R05", outcome)
    assert "3000" in outcome.reason


def test_r05_разрыв_потока_не_подтверждает_цену() -> None:
    outcome = run_rule("R05", market_stream_gap_detected=True)
    assert_refused("R05", outcome)


def test_r05_возраста_данных_нет() -> None:
    outcome = run_rule("R05", market_data_age_ms=None)
    assert_refused("R05", outcome, gate.RULE_UNMEASURED)


def test_r06_сверка_не_пройдена() -> None:
    assert_refused("R06", run_rule("R06", reconcile_passed=False))


def test_r06_расхождения_по_инструменту() -> None:
    outcome = run_rule("R06", position_mismatch_count=2)
    assert_refused("R06", outcome)
    assert "2" in outcome.reason


def test_r07_инструмент_в_изоляции() -> None:
    assert_refused("R07", run_rule("R07", instrument_quarantined=True))


def test_r08_каталог_отказал_допуску() -> None:
    outcome = run_rule("R08", admission_verdict=catalog_admission.CATALOG_WHITELIST_EMPTY)
    assert_refused("R08", outcome)
    assert catalog_admission.CATALOG_WHITELIST_EMPTY in outcome.reason


def test_r08_вердикт_вне_перечня_каталога() -> None:
    outcome = run_rule("R08", admission_verdict="допуска нет, но слово чужое")
    assert_refused("R08", outcome, gate.RULE_UNMEASURED)


def test_r09_карточки_нет() -> None:
    outcome = run_rule("R09", instrument_card=None)
    assert_refused("R09", outcome, gate.RULE_UNMEASURED)


def test_r09_расчётных_полей_не_хватает() -> None:
    outcome = run_rule("R09", instrument_card=rows.instrument_card(tick=None))
    assert_refused("R09", outcome)
    assert "min_price_increment" in outcome.reason


def test_r09_момент_подтверждения_не_измерен() -> None:
    outcome = run_rule("R09", instrument_card=rows.instrument_card(confirmed_at=None))
    assert_refused("R09", outcome, gate.RULE_UNMEASURED)


def test_r09_метаданные_старше_суток() -> None:
    outcome = run_rule(
        "R09",
        instrument_card=rows.instrument_card(confirmed_at=rows.MOMENT - timedelta(hours=30)),
    )
    assert_refused("R09", outcome)
    assert "24" in outcome.reason


def test_r10_ряда_торгового_статуса_нет() -> None:
    outcome = run_rule("R10", trading_status_row=None)
    assert_refused("R10", outcome, gate.RULE_UNMEASURED)


def test_r10_класс_статуса_запрещает_торги() -> None:
    outcome = run_rule(
        "R10",
        trading_status_row=rows.trading_status_row(
            status="NOT_AVAILABLE_FOR_TRADING", limit_available=False, market_available=False
        ),
    )
    assert_refused("R10", outcome)
    assert catalog_status.TRADING_STATUS_FORBIDDEN in outcome.reason


def test_r10_флага_рода_заявки_не_хватает() -> None:
    outcome = run_rule("R10", trading_status_row=rows.trading_status_row(limit_available=False))
    assert_refused("R10", outcome)
    assert catalog_status.CATALOG_ORDER_TYPE_UNAVAILABLE in outcome.reason


def test_r10_статус_просрочен_и_не_отвечает() -> None:
    outcome = run_rule("R10", trading_status_row=rows.trading_status_row(age_seconds=45))
    assert_refused("R10", outcome)
    assert catalog_status.CATALOG_STATUS_STALE_30S in outcome.reason


def test_r10_рода_заявки_вне_перечня_не_бывает() -> None:
    """Охрана «род вне перечня §3.3» стоит за грамматикой `Intent` и недосягаема для неё.

    Намерение с чужим `order_type` не собирается (`packages/strategy_engine/contract.py`),
    поэтому отдельной поведенческой пробы на этот отказ правила нет: граница названа
    оформлением `ADR-101` — тот же класс, что «мёртвые охраны за входными грамматиками
    домена» в `ADR-091`.
    """
    with pytest.raises(contract.StrategyContractError) as caught:
        rows.intent(order_type="вне перечня")
    assert "order_type" in str(caught.value)


def test_r11_расписания_нет() -> None:
    outcome = run_rule("R11", schedule_row=None)
    assert_refused("R11", outcome, gate.RULE_UNMEASURED)


def test_r11_момент_вне_окна_торгов() -> None:
    late: datetime = rows.MOMENT.replace(hour=23, minute=55)
    outcome = run_rule("R11", now=late)
    assert_refused("R11", outcome)
    assert "окна" in outcome.reason


def test_r11_клиринг_разрывает_основную_сессию() -> None:
    outcome = run_rule("R11", now=rows.MOMENT.replace(hour=18, minute=0))
    assert_refused("R11", outcome)


def test_r11_защитного_интервала_не_достать() -> None:
    from packages.risk_gate import limits as gate_limits

    empty = gate_limits.resolve_limits(())
    context = rows.context(resolved=empty)
    outcome = gate.RULE_FUNCS["R11"](context, gate.build_limit_view(empty, ()))
    # без строки `session_guard_min` значение не измерено, и правило обязано это назвать
    assert outcome.verdict == gate.RULE_UNMEASURED
    assert "session_guard_min" in outcome.reason


def test_r12_страховка_от_последней_цены() -> None:
    outcome = run_rule(
        "R12",
        price_band_low=None,
        price_band_high=None,
        intent=rows.intent(limit_price=Decimal("420")),
    )
    assert_refused("R12", outcome)
    assert "20" in outcome.reason


def test_r12_цена_за_границами_биржи() -> None:
    outcome = run_rule(
        "R12", price_band_high=Decimal("310"), intent=rows.intent(limit_price=Decimal("320"))
    )
    assert_refused("R12", outcome)


def test_r12_границ_биржи_и_последней_цены_нет() -> None:
    outcome = run_rule("R12", price_band_low=None, price_band_high=None, last_price=None)
    assert_refused("R12", outcome, gate.RULE_UNMEASURED)


def test_r13_спред_хуже_предела() -> None:
    outcome = run_rule("R13", spread_bps=Decimal("120"))
    assert_refused("R13", outcome)
    assert "30" in outcome.reason


def test_r14_цена_не_кратна_шагу() -> None:
    outcome = run_rule("R14", intent=rows.intent(limit_price=Decimal("300.005")))
    assert_refused("R14", outcome)
    assert "0.01" in outcome.reason


def test_r14_шага_цены_в_карточке_нет() -> None:
    context = rows.context(instrument_card=rows.instrument_card(tick=None))
    outcome = gate.RULE_FUNCS["R14"](context, rows.limit_view())
    # `R09` уже назвал бы отсутствие поля, но проба зовёт `R14` напрямую: отказ свой
    assert_refused("R14", outcome, gate.RULE_UNMEASURED)


# --- C. объём и покрытие ----------------------------------------------------------------------


def test_r15_штуки_не_кратно_лотности() -> None:
    outcome = run_rule("R15", requested_shares=15)
    assert_refused("R15", outcome)
    assert "15" in outcome.reason
    assert "10" in outcome.reason


def test_r15_нулевое_количество_в_штуках() -> None:
    assert_refused("R15", run_rule("R15", requested_shares=0))


def test_r15_без_штук_проверяется_только_положительность() -> None:
    outcome = run_rule("R15", requested_shares=None)
    assert outcome.verdict == gate.RULE_PASSED
    assert "не объявлено" in outcome.reason


def test_r16_доступных_лотов_не_хватает() -> None:
    outcome = run_rule("R16", buy_max_lots=0)
    assert_refused("R16", outcome)


def test_r16_рыночной_заявке_нужен_отдельный_расчёт() -> None:
    outcome = run_rule(
        "R16",
        buy_max_lots=None,
        buy_max_market_lots=0,
        intent=rows.intent(order_type="market", limit_price=None),
    )
    assert_refused("R16", outcome)


def test_r17_продажи_позиции_нет() -> None:
    outcome = run_rule("R17", intent=rows.intent(side="sell"), position_lots=Decimal("0"))
    assert_refused("R17", outcome)


def test_r17_на_покупке_правило_не_применяется() -> None:
    outcome = run_rule("R17")
    assert outcome.verdict == gate.RULE_NOT_APPLICABLE


MARGIN_ON: dict[str, object] = {
    "creates_uncovered_position": True,
    "margin_flag_confirmed": True,
    # §6.6: флаг подтверждается циеремонией, а она доказывается записью risk_events
    "margin_confirmation": rows.margin_confirmation(),
    "intent": rows.intent(allow_margin=True),
}


def test_r18_флаг_маржи_не_подтверждён() -> None:
    values = dict(MARGIN_ON)
    values["margin_flag_confirmed"] = False
    outcome = run_rule("R18", **values)
    assert_refused("R18", outcome)
    assert "AC-risk-gate-04" in outcome.reason


def test_r18_подтверждённый_флаг_пропускает_сделку() -> None:
    outcome = run_rule("R18", **MARGIN_ON)
    assert outcome.verdict == gate.RULE_PASSED, outcome.reason


def test_r18_флаг_без_записи_журнала_не_доказывает_циеремонию() -> None:
    """§6.6: UI + TOTP + warning + запись. Булево значение без записи — не измерено."""
    values = dict(MARGIN_ON)
    values["margin_confirmation"] = None
    outcome = run_rule("R18", **values)
    assert outcome.verdict == gate.RULE_UNMEASURED
    assert "§6.6" in outcome.reason
    decision = gate.decide(rows.context(**values))
    assert decision.decision == gate_model.DECISION_DENIED
    assert decision.code == "R18"


def test_r18_запись_под_чужим_именем_отказывает() -> None:
    """§6.6 п. 4: подтверждение ведётся записью `margin_enabled`, а не кодом отказа."""
    values = dict(MARGIN_ON)
    values["margin_confirmation"] = rows.margin_confirmation(code="R12")
    outcome = run_rule("R18", **values)
    assert_refused("R18", outcome)
    assert "R12" in outcome.reason


def test_r18_имя_записи_вне_обоих_перечней_отказывает_до_правила() -> None:
    """Ни кода `R99` (`§6.4`), ни выдуманного именованного события слой не принимает."""
    with pytest.raises(gate_model.RiskDataError) as caught:
        rows.margin_confirmation(code="R99")
    assert gate_model.RISK_CODE_NOT_IN_REGISTRY in str(caught.value)
    for alien in ("margin_disabled", "MARGIN_ENABLED", ""):
        with pytest.raises(gate_model.RiskDataError) as caught:
            rows.margin_confirmation(code=alien)
        assert gate_model.RISK_ROW_EVENT_CODE_SHAPE in str(caught.value)


def test_r18_намерение_без_маржи_а_слой_видит_непокрытую() -> None:
    outcome = run_rule("R18", creates_uncovered_position=True, margin_flag_confirmed=True)
    assert_refused("R18", outcome)
    assert "allow_margin" in outcome.reason


def test_r19_уровень_достаточности_ниже_порога() -> None:
    outcome = run_rule("R19", **MARGIN_ON, funds_sufficiency_level=Decimal("1.1"))
    assert_refused("R19", outcome)
    assert "1.35" in outcome.reason


def test_r19_не_хватает_средств() -> None:
    outcome = run_rule("R19", **MARGIN_ON, missing_funds_amount=Decimal("120"))
    assert_refused("R19", outcome)


def test_r19_уровня_достаточности_нет() -> None:
    values = dict(MARGIN_ON)
    values["funds_sufficiency_level"] = None
    outcome = run_rule("R19", **values)
    assert_refused("R19", outcome, gate.RULE_UNMEASURED)
    assert "margin_safety_min" in outcome.reason


def test_r19_порог_из_реестра_живёт_без_ряда() -> None:
    # `margin_safety_min` (§6.5) имеет значение по умолчанию, поэтому ряд не обязателен:
    # порог даёт реестр лимитов, а не строка `risk_limits`. Пустой перечень рядов не делает
    # правило неизмеримым — и это отличается от трёх ключей §6.1 без значения по умолчанию
    # (`session_guard_min`, `max_spread_bps`, `max_slippage_bps`), где `R11`/`R13`/`R24`
    # обязаны отказать именно отсутствием ряда.
    from packages.risk_gate import limits as gate_limits

    empty = gate_limits.resolve_limits(())
    values = dict(MARGIN_ON)
    values["resolved"] = empty
    context = rows.context(**values)
    outcome = gate.RULE_FUNCS["R19"](context, gate.build_limit_view(empty, ()))
    assert outcome.verdict == gate.RULE_PASSED, outcome.reason
    assert "1.35" in outcome.reason


def test_r20_позиция_сверх_доли_капитала() -> None:
    outcome = run_rule("R20", position_market_value=Decimal("90000"))
    assert_refused("R20", outcome)
    assert "50000" in outcome.reason


def test_r20_суммарный_риск_сверх_предела() -> None:
    outcome = run_rule("R20", total_exposure_value=Decimal("450000"))
    assert_refused("R20", outcome)
    assert "300000" in outcome.reason


def test_r21_слишком_много_активных_заявок() -> None:
    outcome = run_rule("R21", active_orders_for_instrument=15)
    assert_refused("R21", outcome)
    assert "10" in outcome.reason


# --- D. убыток и темп -------------------------------------------------------------------------


def test_r22_дневной_блок_включён() -> None:
    outcome = run_rule("R22", daily_block_engaged=True)
    assert_refused("R22", outcome)
    assert "TOTP" in outcome.reason


def test_r22_дневной_убыток_достиг_предела() -> None:
    outcome = run_rule("R22", day_pnl=Decimal("-40000"))
    assert_refused("R22", outcome)
    assert "3 %" in outcome.reason


def test_r23_просадка_сверх_предела() -> None:
    outcome = run_rule("R23", strategy_drawdown_pct=Decimal("9"))
    assert_refused("R23", outcome)
    assert "4" in outcome.reason


def test_r24_проскальзывание_сверх_предела() -> None:
    outcome = run_rule(
        "R24",
        expected_slippage_bps=Decimal("90"),
        intent=rows.intent(order_type="market", limit_price=None),
    )
    assert_refused("R24", outcome)
    assert "20" in outcome.reason  # объявленный стратегией предел строже ряда
    assert "30" in outcome.reason  # ряд назван вторым числом в той же причине


def test_r24_проскальзывания_нет_считать_отказ() -> None:
    outcome = run_rule(
        "R24",
        expected_slippage_bps=None,
        intent=rows.intent(order_type="market", limit_price=None),
    )
    assert_refused("R24", outcome, gate.RULE_UNMEASURED)


def test_r24_на_лимитной_заявке_не_применяется() -> None:
    assert run_rule("R24").verdict == gate.RULE_NOT_APPLICABLE


def test_r25_темп_заявок_сверх_предела() -> None:
    outcome = run_rule("R25", strategy_orders_last_minute=30)
    assert_refused("R25", outcome)
    assert "12" in outcome.reason


def test_r25_бюджет_обращений_исчерпан() -> None:
    outcome = run_rule("R25", api_budget_allows=False)
    assert_refused("R25", outcome)
    assert "ADR-055" in outcome.reason


def test_r26_повтор_намерения_в_окне() -> None:
    assert_refused("R26", run_rule("R26", duplicate_intent_in_window=True))


def test_r27_заявка_в_неизвестности() -> None:
    outcome = run_rule("R27", unknown_inflight_order=True)
    assert_refused("R27", outcome)
    assert "6.7" in outcome.reason


# --- E. целостность и безопасность -----------------------------------------------------------


def test_r28_проволочная_форма_не_собрана() -> None:
    outcome = run_rule("R28", intent_payload=None)
    assert_refused("R28", outcome, gate.RULE_UNMEASURED)


def test_r28_обязательного_поля_нет() -> None:
    outcome = run_rule("R28", intent_payload=rows.intent_payload(omit="side"))
    assert_refused("R28", outcome)
    assert "side" in outcome.reason


def test_r28_значение_не_децимальное() -> None:
    outcome = run_rule("R28", intent_payload=rows.intent_payload(limit_price=300.0))
    assert_refused("R28", outcome)
    assert "float" in outcome.reason


def test_r28_значение_вне_домена() -> None:
    outcome = run_rule("R28", intent_payload=rows.intent_payload(side="продажа"))
    assert_refused("R28", outcome)
    assert "side" in outcome.reason


def test_r29_отпечатки_разошлись() -> None:
    outcome = run_rule("R29", params_hash_current="hash-b")
    assert_refused("R29", outcome)


def test_r29_одного_отпечатка_нет() -> None:
    outcome = run_rule("R29", params_hash_declared="")
    assert_refused("R29", outcome, gate.RULE_UNMEASURED)


def test_r30_ряд_вне_коридора_оператора() -> None:
    from packages.risk_gate import limits as gate_limits

    bad = gate_limits.resolve_limits(
        (
            *rows.LIMIT_ROWS_GREEN,
            gate_limits.LimitRow(
                key="max_position_pct", value=Decimal("40"), unit=gate_limits.UNIT_PERCENT
            ),
        )
    )
    context = rows.context(resolved=bad)
    outcome = gate.RULE_FUNCS["R30"](context, gate.build_limit_view(bad, ()))
    assert_refused("R30", outcome)
    assert "max_position_pct" in outcome.reason


def test_r30_на_зелёном_наборе_проходит() -> None:
    assert run_rule("R30").verdict == gate.RULE_PASSED


def test_r31_токен_недействителен() -> None:
    assert_refused("R31", run_rule("R31", token_valid=False))


def test_r31_срок_токена_истёк() -> None:
    outcome = run_rule("R31", token_expires_at=rows.MOMENT - timedelta(days=1))
    assert_refused("R31", outcome)


def test_r32_расхождение_часов_сверх_двух_секунд() -> None:
    outcome = run_rule("R32", clock_skew_seconds=Decimal("9"))
    assert_refused("R32", outcome)
    assert "2" in outcome.reason


def test_r33_база_недоступна() -> None:
    assert_refused("R33", run_rule("R33", db_healthy=False))


def test_r33_база_в_режиме_только_чтение() -> None:
    outcome = run_rule("R33", db_read_only=True)
    assert_refused("R33", outcome)


def test_r34_свободного_места_мало() -> None:
    outcome = run_rule("R34", db_disk_free_share_pct=Decimal("3"))
    assert_refused("R34", outcome)
    assert "10" in outcome.reason


def test_r34_доли_свободного_места_нет() -> None:
    outcome = run_rule("R34", db_disk_free_share_pct=None)
    assert_refused("R34", outcome, gate.RULE_UNMEASURED)


def test_r35_ручной_стоп() -> None:
    assert_refused("R35", run_rule("R35", manual_hold_engaged=True))


# --- зелёный базовый набор --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("R01", gate.RULE_PASSED),
        ("R02", gate.RULE_PASSED),
        ("R03", gate.RULE_PASSED),
        ("R04", gate.RULE_PASSED),
        ("R05", gate.RULE_PASSED),
        ("R06", gate.RULE_PASSED),
        ("R07", gate.RULE_PASSED),
        ("R08", gate.RULE_PASSED),
        ("R09", gate.RULE_PASSED),
        ("R10", gate.RULE_PASSED),
        ("R11", gate.RULE_PASSED),
        ("R12", gate.RULE_PASSED),
        ("R13", gate.RULE_PASSED),
        ("R14", gate.RULE_PASSED),
        ("R15", gate.RULE_PASSED),
        ("R16", gate.RULE_PASSED),
        ("R17", gate.RULE_NOT_APPLICABLE),
        ("R18", gate.RULE_PASSED),
        ("R19", gate.RULE_NOT_APPLICABLE),
        ("R20", gate.RULE_PASSED),
        ("R21", gate.RULE_PASSED),
        ("R22", gate.RULE_PASSED),
        ("R23", gate.RULE_PASSED),
        ("R24", gate.RULE_NOT_APPLICABLE),
        ("R25", gate.RULE_PASSED),
        ("R26", gate.RULE_PASSED),
        ("R27", gate.RULE_PASSED),
        ("R28", gate.RULE_PASSED),
        ("R29", gate.RULE_PASSED),
        ("R30", gate.RULE_PASSED),
        ("R31", gate.RULE_PASSED),
        ("R32", gate.RULE_PASSED),
        ("R33", gate.RULE_PASSED),
        ("R34", gate.RULE_PASSED),
        ("R35", gate.RULE_PASSED),
    ],
)
def test_базовый_набор_проходит_каждое_правило(code: str, expected: str) -> None:
    outcome = run_rule(code)
    assert outcome.verdict == expected, f"{code}: {outcome.reason}"
