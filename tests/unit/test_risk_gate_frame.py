"""Каркас решения риск-гейта: порядок `A→E`, снимок `§6.2`, счётчики, понижения строгости.

Срез `R1` задачи `T-303`. Оформление — раздел 10 оформления `ADR-101`.

Здесь проверяется **рамка**, а не отдельные правила (их мерит
`tests/unit/test_risk_gate_rules.py`): что обход идёт в порядке перечня `§6.1` и обрывается на
первом неудовлетворённом или неизмеренном условии (`§6.2`), что снимок несёт прочитанные значения
всех участвовавших метрик, что правила «до которых не дошло» названы словом
`RISK_METRIC_NOT_REACHED` (иначе «мы не проверяли» выглядит как «мы проверили и прошло»), и что
понижение строгости доступно только эвристическим правилам и только с церемонией `expert`
(`REQ-risk-gate-02`, `§6.5`).

Базовый набор значений подаёт общий носитель `tests/unit/risk_gate_rows.py`.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import date
from decimal import Decimal
from types import MappingProxyType
from typing import Any

import pytest

import packages.risk_gate.checks as gate
import packages.risk_gate.model as gate_model
from packages.risk_gate import codes
from packages.risk_gate.model import (
    DECISION_APPROVED,
    DECISION_DENIED,
    METRIC_NOT_REACHED,
    RULE_FAILED,
    RULE_NOT_APPLICABLE,
    RULE_PASSED,
    RiskDataError,
    RiskSetupError,
    RiskSnapshot,
    RuleVerdict,
)
from tests.unit import risk_gate_rows as rows

#: Метрика, которую читает только `R35` (последнее правило группы E): по ней видно, что до
#: правила не дошло.
LAST_RULE_METRIC = "manual_hold_engaged"


def relax(code: str, key: str, value: Decimal) -> gate.RelaxationRecord:
    """Понижение строгости с полной церемонией `expert` (`§6.5`)."""
    return gate.RelaxationRecord(
        code=code,
        limit_key=key,
        value=value,
        totp_confirmed_twice=True,
        record=gate_model.RiskEventRow(
            ts=rows.MOMENT,
            scope="strategy",
            code=code,
            message=f"понижение строгости {key} до {value}",
            details=MappingProxyType({"кем": "администратор", "почему": "учебный прогон"}),
        ),
        basis="docs/tz/06 §6.5: expert, двойное TOTP, запись в risk_events",
    )


# --- порядок обхода и первый отказ -------------------------------------------------------------


def test_зелёное_решение_разрешает_намерение() -> None:
    decision = gate.decide(rows.context())
    assert decision.decision == DECISION_APPROVED
    assert decision.code is None
    assert decision.reason == ""


def test_обход_идёт_в_порядке_перечня_и_не_пропускает_правил() -> None:
    decision = gate.decide(rows.context())
    assert tuple(item.code for item in decision.risk_snapshot.rule_verdicts) == gate.CHECK_ORDER
    assert codes.codes_in_order() == gate.CHECK_ORDER
    assert len(gate.CHECK_ORDER) == 35


def test_группы_идут_A_через_E_без_перескоков() -> None:
    groups = [codes.rule_by_code(code).group for code in gate.CHECK_ORDER]
    ranks = [codes.GROUP_LETTERS.index(group) for group in groups]
    assert ranks == sorted(ranks)
    assert set(ranks) == set(range(len(codes.GROUP_LETTERS)))


def test_первое_отказавшее_правило_названо_кодом() -> None:
    decision = gate.decide(
        rows.context(
            kill_switch=gate.KillSwitchRow(
                engaged=True,
                reason="автомат по просадке",
                engaged_by="jobs/integrity",
                engaged_at=rows.MOMENT,
            )
        )
    )
    assert decision.decision == DECISION_DENIED
    assert decision.code == "R03"
    assert decision.reason.startswith("R03")


def test_строго_первое_условие_выбирается_по_порядку_a_e() -> None:
    """Три поломанных правила сразу: отказ обязан нести код самого раннего (`§6.2`)."""
    decision = gate.decide(
        rows.context(
            market_data_age_ms=9000,  # R05
            day_pnl=Decimal("-40000"),  # R22
            manual_hold_engaged=True,  # R35
        )
    )
    assert decision.code == "R05"


def test_до_правил_не_дошло_и_это_названо_словом() -> None:
    decision = gate.decide(rows.context(market_data_age_ms=9000))
    snapshot = decision.risk_snapshot
    assert snapshot.verdict_of("R35") is None
    reading = snapshot.metric(LAST_RULE_METRIC)
    assert reading is not None
    assert reading.unit == METRIC_NOT_REACHED
    assert reading.value is None
    assert reading.reason is not None
    assert "R05" in reading.reason  # названо и то, на чём оборвался обход


def test_правила_до_отказа_сохранили_исходы_и_значения() -> None:
    decision = gate.decide(rows.context(market_data_age_ms=9000))
    snapshot = decision.risk_snapshot
    verdict = snapshot.verdict_of("R04")
    assert verdict is not None
    assert verdict.verdict == RULE_PASSED
    age = snapshot.metric("market_data_age_ms")
    assert age is not None
    assert age.value == 9000


def test_неизмеренное_значение_блокирует_заявку_своим_кодом() -> None:
    """`§6.7`: «не смог измерить» не бывает прошедшей проверкой."""
    decision = gate.decide(rows.context(db_disk_free_share_pct=None))
    assert decision.decision == DECISION_DENIED
    assert decision.code == "R34"
    assert "не измерить" in decision.reason  # §6.7: неизмеренное блокирует, а не проезжает


def test_неприменимое_правило_не_обрывает_обход() -> None:
    """Лимитная заявка: `R24` не применим, а обход идёт дальше до `R35`."""
    decision = gate.decide(rows.context())
    verdict = decision.risk_snapshot.verdict_of("R24")
    assert verdict is not None
    assert verdict.verdict == RULE_NOT_APPLICABLE
    assert decision.risk_snapshot.verdict_of("R35") is not None
    assert decision.decision == DECISION_APPROVED


@pytest.mark.parametrize(
    ("override_key", "override_value", "expected"),
    [
        ("reconcile_passed", False, "R06"),
        ("instrument_quarantined", True, "R07"),
        ("spread_bps", Decimal("500"), "R13"),
        ("active_orders_for_instrument", 99, "R21"),
        ("unknown_inflight_order", True, "R27"),
        ("db_healthy", False, "R33"),
    ],
)
def test_отказ_называет_код_из_перечня(
    override_key: str, override_value: object, expected: str
) -> None:
    decision = gate.decide(rows.context(**{override_key: override_value}))
    assert decision.code == expected
    assert decision.code in codes.codes_in_order()


# --- снимок `§6.2` -----------------------------------------------------------------------------


def test_снимок_несёт_шесть_метрик_названных_текстом_риска() -> None:
    snapshot = gate.decide(rows.context()).risk_snapshot
    for tz_word, metric_name in gate_model.RISK_TZ_SNAPSHOT_METRICS.items():
        reading = snapshot.metric(metric_name)
        assert reading is not None, f"§6.2 называет {tz_word!r}: снимок его не несёт"
        # значение либо прочитано, либо названо словом причины (правилу оно не потребовалось):
        # третьего состояния в снимке нет — «молча пусто» означало бы потерю ответа
        assert reading.value is not None or reading.reason


def test_снимок_отказа_несёт_значения_отказавшего_правила() -> None:
    snapshot = gate.decide(rows.context(spread_bps=Decimal("500"))).risk_snapshot
    verdict = snapshot.verdict_of("R13")
    assert verdict is not None
    for name in verdict.metrics:
        assert snapshot.metric(name) is not None
    spread = snapshot.metric("spread_bps")
    assert spread is not None
    assert spread.value == Decimal("500")


def test_снимок_несёт_значения_лимитов_которые_участвовали() -> None:
    snapshot = gate.decide(rows.context()).risk_snapshot
    assert snapshot.limits["max_spread_bps"] == Decimal("30")
    assert snapshot.limits["margin_safety_min"] == Decimal("1.35")


def test_счётчики_пересчитываются_и_покрывают_исполненные_правила() -> None:
    snapshot = gate.decide(rows.context()).risk_snapshot
    passed = gate_model.count_rules_passed(snapshot)
    failed = gate_model.count_rules_failed(snapshot)
    unmeasured = gate_model.count_rules_unmeasured(snapshot)
    not_applicable = gate_model.count_rules_not_applicable(snapshot)
    assert passed + failed + unmeasured + not_applicable == len(snapshot.rule_verdicts)
    assert failed == 0
    assert unmeasured == 0
    assert not_applicable == 3  # R17, R19, R24 на лимитной заявке без непокрытой позиции
    assert passed == 32


def test_счётчики_отказа_отвечают_за_один_отказ() -> None:
    snapshot = gate.decide(rows.context(spread_bps=Decimal("500"))).risk_snapshot
    assert gate_model.count_rules_failed(snapshot) == 1
    assert gate_model.count_rules_passed(snapshot) == 12  # до R13 дошло, после — нет


def test_снимок_неизменяем_и_не_несёт_дублей() -> None:
    snapshot = gate.decide(rows.context()).risk_snapshot
    readings: Any = snapshot.readings
    with pytest.raises(TypeError):
        readings["equity"] = None
    # дубль ловится по **имени** ряда: ключ отображения может отличаться, и это не спасает
    duplicate = dict(snapshot.readings)
    duplicate["тот же ряд вторым ключом"] = gate_model.MetricReading(
        name="equity", value=Decimal("1"), unit="currency"
    )
    with pytest.raises(RiskDataError) as caught:
        RiskSnapshot(
            readings=MappingProxyType(duplicate),
            limits=snapshot.limits,
            rule_verdicts=snapshot.rule_verdicts,
        )
    assert gate_model.RISK_METRIC_NAME_DUPLICATE in str(caught.value)


def test_исход_с_чужим_кодом_или_вердиктом_отказывает() -> None:
    with pytest.raises(RiskDataError) as caught:
        RuleVerdict(code="R36", verdict=RULE_PASSED, reason="R36 нет в перечне")
    assert gate_model.RISK_CODE_NOT_IN_REGISTRY in str(caught.value)
    with pytest.raises(RiskDataError) as caught:
        RuleVerdict(code="R01", verdict="прошло", reason="вердикта с таким словом нет")
    assert gate_model.RISK_ROW_DOMAIN_VALUE in str(caught.value)


def test_отказ_с_кодом_вне_грамматики_отказывает() -> None:
    """`§6.4`: код отказа обязан быть из перечня, а не «неизвестным кодом» в журнале."""
    snapshot = gate.decide(rows.context()).risk_snapshot
    for alien in ("R36", "R0", "нет кода", "RR01", ""):
        with pytest.raises(RiskDataError) as caught:
            gate_model.Denied(code=alien, reason="проверка формы кода", risk_snapshot=snapshot)
        assert gate_model.RISK_CODE_NOT_IN_REGISTRY in str(caught.value)


def test_отказ_без_причины_отказывает() -> None:
    snapshot = gate.decide(rows.context()).risk_snapshot
    with pytest.raises(RiskDataError):
        gate_model.Denied(code="R05", reason="  ", risk_snapshot=snapshot)


def test_отказ_без_прочитанных_метрик_отказывает() -> None:
    with pytest.raises(RiskDataError) as caught:
        RuleVerdict(code="R13", verdict=RULE_FAILED, reason="R13 без метрик")
    assert gate_model.RISK_ROW_TEXT_BLANK in str(caught.value)


def test_решение_неизменяемо() -> None:
    decision: Any = gate.decide(rows.context(market_data_age_ms=9000))
    with pytest.raises(FrozenInstanceError):
        decision.code = "R01"


def test_одинаковый_вход_даёт_одинаковое_решение() -> None:
    assert gate.decide(rows.context()) == gate.decide(rows.context())
    assert gate.decide(rows.context(spread_bps=Decimal("500"))) == gate.decide(
        rows.context(spread_bps=Decimal("500"))
    )


# --- реестр правил -----------------------------------------------------------------------------


def test_реестр_правил_и_функции_сходятся_с_перечнем_кодов() -> None:
    assert set(gate.CHECK_SPECS) == set(gate.CHECK_ORDER)
    assert set(gate.RULE_FUNCS) == set(gate.CHECK_ORDER)
    for code, spec in gate.CHECK_SPECS.items():
        assert spec.code == code
        assert spec.note.strip()
        assert spec.applicability in gate.APPLICABILITY_VALUES


def test_реестр_кодов_сверяется_с_текстом_tz_в_обе_стороны() -> None:
    """35 кодов, имена текстовые, порядок `A→E`: гейт читает раздел `§6.1`."""
    registry = codes.RISK_RULE_BY_CODE
    assert len(registry) == 35
    assert tuple(registry) == codes.codes_in_order()
    for rule in registry.values():
        assert rule.token.isupper()
        assert rule.title.strip()
        assert rule.code == f"R{rule.number:02}"
        assert rule.group in codes.GROUP_LETTERS


def test_эвристическими_помечены_ровно_три_правила() -> None:
    assert codes.HEURISTIC_RULE_CODES == ("R12", "R13", "R24")
    for code in codes.HEURISTIC_RULE_CODES:
        assert gate.RELAXATION_PAIRS[code]


# --- понижения строгости -----------------------------------------------------------------------


def test_понижение_эвристического_правила_применяется_и_видно_в_снимке() -> None:
    """Спред хуже обычного предела, но эксперт поднял потолок: заявка проходит."""
    record = relax("R13", "max_spread_bps", Decimal("900"))
    decision = gate.decide(rows.context(relaxations=(record,), spread_bps=Decimal("500")))
    assert decision.decision == DECISION_APPROVED, decision.reason
    applied = decision.risk_snapshot.relaxations
    assert len(applied) == 1
    assert applied[0].code == "R13"
    assert applied[0].before == Decimal("30")
    assert applied[0].after == Decimal("900")
    assert decision.risk_snapshot.limits["max_spread_bps"] == Decimal("900")


def test_ядро_выключить_нельзя_даже_ceremonialnym_ponizheniem() -> None:
    """`REQ-risk-gate-02`: `R10` не понижается ни при каких предпосылках."""
    with pytest.raises(RiskSetupError) as caught:
        relax("R10", "max_spread_bps", Decimal("90"))
    assert gate_model.RISK_RELAX_NOT_HEURISTIC in str(caught.value)


def test_понижение_не_своего_ключа_отказывает() -> None:
    with pytest.raises(RiskSetupError) as caught:
        relax("R13", "max_position_pct", Decimal("9"))
    assert gate_model.RISK_RELAX_PAIR_UNKNOWN in str(caught.value)


def test_понижение_которое_не_делает_строже_отказывает() -> None:
    with pytest.raises(RiskSetupError) as caught:
        gate.build_limit_view(rows.RESOLVED_GREEN, (relax("R13", "max_spread_bps", Decimal("30")),))
    assert gate_model.RISK_RELAX_NOT_LESS_STRICT in str(caught.value)


def test_ноль_не_снимает_правило() -> None:
    with pytest.raises(RiskSetupError) as caught:
        relax("R13", "max_spread_bps", Decimal("0"))
    assert gate_model.RISK_RELAX_NOT_DISABLING in str(caught.value)


def test_без_двойного_totp_понижения_не_бывает() -> None:
    values: dict[str, Any] = {
        "code": "R13",
        "limit_key": "max_spread_bps",
        "value": Decimal("900"),
        "totp_confirmed_twice": False,
        "record": None,
        "basis": "docs/tz/06 §6.5",
    }
    with pytest.raises(RiskSetupError) as caught:
        gate.RelaxationRecord(**values)
    assert gate_model.RISK_RELAX_TOTP_MISSING in str(caught.value)


def test_без_записи_в_журнал_понижения_не_бывает() -> None:
    values: dict[str, Any] = {
        "code": "R13",
        "limit_key": "max_spread_bps",
        "value": Decimal("900"),
        "totp_confirmed_twice": True,
        "record": None,
        "basis": "docs/tz/06 §6.4",
    }
    with pytest.raises(RiskSetupError) as caught:
        gate.RelaxationRecord(**values)
    assert gate_model.RISK_RELAX_RECORD_MISSING in str(caught.value)


def test_запись_журнала_должна_называть_то_же_правило() -> None:
    record = relax("R13", "max_spread_bps", Decimal("900"))
    alien = gate_model.RiskEventRow(
        ts=rows.MOMENT, scope="strategy", code="R12", message="чужое правило"
    )
    with pytest.raises(RiskSetupError) as caught:
        gate.RelaxationRecord(
            code="R13",
            limit_key="max_spread_bps",
            value=Decimal("900"),
            totp_confirmed_twice=True,
            record=alien,
            basis="docs/tz/06 §6.4",
        )
    assert gate_model.RISK_ROW_EVENT_CODE_UNKNOWN in str(caught.value)
    assert record.applied(Decimal("30")).after == Decimal("900")


def test_значение_которого_нет_понижать_нечего() -> None:
    from packages.risk_gate import limits as gate_limits

    empty = gate_limits.resolve_limits(())
    with pytest.raises(RiskSetupError) as caught:
        gate.build_limit_view(empty, (relax("R13", "max_spread_bps", Decimal("900")),))
    assert gate_model.RISK_RELAX_BASE_MISSING in str(caught.value)


# --- метрики снимка ----------------------------------------------------------------------------


def test_метрика_не_того_рода_отказывает() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate_model.MetricReading(name="equity", value="триста", unit="currency")
    assert gate_model.RISK_ROW_METRIC_KIND in str(caught.value)


def test_метрика_со_своим_доменом_сверяет_значение_с_ним() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate_model.MetricReading(name="trading_status_token", value="TORGOVKA", unit="state")
    assert gate_model.RISK_ROW_DOMAIN_VALUE in str(caught.value)


def test_единица_метрики_берётся_из_реестра_а_не_из_правила() -> None:
    reading = gate_model.MetricReading(name="spread_bps", value=Decimal("5"), unit="bps")
    assert reading.unit == "bps"
    # слова единицы вне закрытого перечня единиц
    with pytest.raises(RiskDataError) as caught:
        gate_model.MetricReading(name="spread_bps", value=Decimal("5"), unit="проценты")
    assert gate_model.RISK_ROW_DOMAIN_VALUE in str(caught.value)
    # законная единица, но не та, что объявлена метрике
    with pytest.raises(RiskDataError) as caught:
        gate_model.MetricReading(name="spread_bps", value=Decimal("5"), unit="percent")
    assert gate_model.RISK_ROW_LIMIT_UNIT_MISMATCH in str(caught.value)


def test_неизмеренный_ряд_обязан_назвать_причину() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate_model.MetricReading(name="equity", value=None, unit=gate_model.METRIC_UNMEASURED)
    assert gate_model.RISK_ROW_TEXT_BLANK in str(caught.value)


def test_момент_метрики_должен_быть_моментом() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate_model.MetricReading(name="token_expires_at", value="завтра", unit="none")
    assert gate_model.RISK_ROW_MOMENT_AS_TEXT in str(caught.value)
    with pytest.raises(RiskDataError) as caught:
        gate_model.MetricReading(name="token_expires_at", value=date(2026, 12, 20), unit="none")
    assert gate_model.RISK_ROW_MOMENT_NOT_DATETIME in str(caught.value)


def test_вид_лимитов_отвечает_отказом_на_ключ_без_значения() -> None:
    view = gate.build_limit_view(rows.RESOLVED_GREEN, ())
    assert view.has("max_spread_bps")
    assert not view.has("нет_такого")
    with pytest.raises(RiskSetupError) as caught:
        view.of("нет_такого")
    assert gate_model.RISK_RELAX_BASE_MISSING in str(caught.value)
    # отсутствие значения (ключа §6.1 без ряда) — тоже отказ вида, а не ноль
    from packages.risk_gate import limits as gate_limits

    empty = gate.build_limit_view(gate_limits.resolve_limits(()), ())
    assert not empty.has("max_spread_bps")
    with pytest.raises(RiskSetupError) as caught:
        empty.of("max_spread_bps")
    assert gate_model.RISK_RELAX_BASE_MISSING in str(caught.value)


def test_вид_лимитов_показывает_пониженные_ключи() -> None:
    view = gate.build_limit_view(
        rows.RESOLVED_GREEN, (relax("R24", "max_slippage_bps", Decimal("45")),)
    )
    assert view.relaxed_keys() == ("max_slippage_bps",)
    assert view.of("max_slippage_bps") == Decimal("45")
    assert view.relaxations[0].code == "R24"
    assert view.refused_notes() == ()
