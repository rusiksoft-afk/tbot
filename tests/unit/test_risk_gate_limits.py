"""Реестр лимитов `docs/tz/06 §6.5`, форма ряда `risk_limits` и разрешение значений.

Срез `R1` задачи `T-303`. Оформление — раздел 10 оформления `ADR-101`.

Здесь мерится **разрешение одного числа**: у `R30 RISK_CONFIG_OUT_OF_RANGE` (`§6.1`) один носитель
диапазона, приоритет рядов (`§4.8`: стратегия → пользователь → глобальный) читается порядком, а
не угадкой, ключ без значения по умолчанию остаётся отсутствием (правило обязано отказаться, а не
подставить число агента), и каждый род отказа называется своим словом.

Числа и имена реестра сверяются с текстом `§6.5` гейтом
`tests/contract/test_risk_gate_codes.py`; здесь — поведение разрешения.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest

import packages.risk_gate.model as gate_model
from packages.risk_gate import limits as gate
from packages.risk_gate.model import (
    RISK_ROW_LIMIT_DUPLICATE,
    RISK_ROW_LIMIT_KEY_UNKNOWN,
    RISK_ROW_LIMIT_RANGE_REVERSED,
    RISK_ROW_LIMIT_SCOPE_UNKNOWN,
    RISK_ROW_LIMIT_UNIT_MISMATCH,
    RISK_ROW_LIMIT_UNIT_UNKNOWN,
    RISK_ROW_LIMIT_VALUE_NOT_DECIMAL,
    RISK_ROW_MOMENT_NOT_AWARE,
    RISK_ROW_TEXT_BLANK,
    RiskDataError,
    RiskSetupError,
)

#: Ряд, который проходит все охраны: ключ из `§6.5`, единица реестра, значение в коридоре.
GOOD_ROW = gate.LimitRow(
    key="max_position_pct",
    value=Decimal("7"),
    unit="percent",
    updated_by="operator",
    updated_at=datetime(2026, 12, 14, 12, 0, tzinfo=UTC),
)


def row(
    key: str,
    value: str,
    *,
    scope: str = "global",
    ref_id: str | None = None,
) -> gate.LimitRow:
    """Ряд реестра с единицей из реестра: единицу подставляет сам тест, а не слой."""
    unit = gate.RISK_LIMIT_SPECS[key].unit
    return gate.LimitRow(
        key=key,
        value=Decimal(value),
        unit=unit,
        scope=scope,
        ref_id=ref_id,
        updated_by="operator",
        updated_at=datetime(2026, 12, 14, 12, 0, tzinfo=UTC),
    )


def notes_of(resolved: gate.EffectiveLimits, verdict: str) -> tuple[gate.LimitNote, ...]:
    """Заметки данного рода: отказ обязан называть ключ, а не только код."""
    return tuple(note for note in resolved.notes if note.verdict == verdict)


def refusals(resolved: gate.EffectiveLimits) -> tuple[gate.LimitNote, ...]:
    """Отличные от «значения по умолчанию нет» отказы: три ключа `§6.1` без числа отказыывают
    всегда, и это законное состояние реестра, а не дефект ряда."""
    return tuple(note for note in resolved.notes if note.verdict != gate.LIMIT_ROW_VALUE_UNDECLARED)


# --- реестр -----------------------------------------------------------------------------------


def test_реестр_покрывает_таблицу_и_ключи_названные_правилами() -> None:
    assert len(gate.RISK_LIMIT_SPECS) == gate.TZ_6_5_ROW_COUNT + gate.TZ_6_1_ONLY_COUNT
    by_basis: dict[str, list[gate.LimitSpec]] = {basis: [] for basis in gate.BASIS_VALUES}
    for spec in gate.RISK_LIMIT_SPECS.values():
        by_basis[spec.basis].append(spec)
    assert len(by_basis[gate.BASIS_TZ_6_5]) == gate.TZ_6_5_ROW_COUNT
    assert len(by_basis[gate.BASIS_TZ_6_1_ONLY]) == gate.TZ_6_1_ONLY_COUNT


def test_строка_таблицы_держит_значение_и_коридор_оператора() -> None:
    for spec in gate.RISK_LIMIT_SPECS.values():
        if spec.basis != gate.BASIS_TZ_6_5:
            continue
        assert spec.core_default is not None
        assert spec.operator_min is not None
        assert spec.operator_max is not None
        assert spec.operator_min <= spec.core_default
        assert spec.core_default <= spec.operator_max


def test_ключей_без_значения_по_умолчанию_ровно_три() -> None:
    """`§6.1` называет их правилами, `§6.5` не называет число: подставить его — выдумать."""
    without = [
        spec.key
        for spec in gate.RISK_LIMIT_SPECS.values()
        if spec.core_default is None and spec.basis == gate.BASIS_TZ_6_1_ONLY
    ]
    assert len(without) == gate.TZ_6_1_WITHOUT_DEFAULT_COUNT
    assert set(without) == {"max_spread_bps", "max_slippage_bps", "session_guard_min"}


def test_страховка_ценового_коридора_названа_именем_а_числом_текстом() -> None:
    spec = gate.RISK_LIMIT_SPECS[gate.PRICE_BAND_INSURANCE_KEY]
    assert spec.basis == gate.BASIS_TZ_6_1_ONLY
    assert spec.core_default == gate.RULE_TZ_NUMBERS["R12"]
    assert spec.operator_min is None
    assert spec.operator_max is None


def test_единицы_реестра_закрыты_а_не_выведены_из_правил() -> None:
    units = {spec.unit for spec in gate.RISK_LIMIT_SPECS.values()}
    assert units <= set(gate_model.METRIC_UNITS)
    assert "" not in units


def test_читатели_и_охраняемые_без_читателя_не_пересекаются() -> None:
    assert set(gate.READ_LIMIT_KEYS).isdisjoint(gate.UNREAD_LIMIT_KEYS)
    union = set(gate.READ_LIMIT_KEYS) | set(gate.UNREAD_LIMIT_KEYS)
    assert union == set(gate.RISK_LIMIT_KEYS)
    assert len(gate.READ_LIMIT_KEYS) == 13
    assert len(gate.UNREAD_LIMIT_KEYS) == 6
    assert set(gate.UNREAD_LIMIT_KEYS) == {
        "capital_max_pct_per_strategy",
        "capital_safety_factor",
        "grid.levels_max",
        "grid.volume_mult_max",
        "ta.risk_per_trade_pct",
        "flatten_on_disconnect_s",
    }


def test_числа_названные_правилами_сверены_с_кодами() -> None:
    numbers = gate.RULE_TZ_NUMBERS
    assert set(numbers) == {"R12", "R32", "R34"}
    assert numbers["R32"] == gate.CLOCK_SKEW_MAX_SECONDS
    assert numbers["R34"] == gate.DISK_FREE_SHARE_MIN_PERCENT
    for code in numbers:
        assert code in {f"R{n:02d}" for n in range(1, 36)}


def test_основа_записи_вне_закрытого_перечня_отказывает() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate.LimitSpec(
            key="max_position_pct",
            unit="percent",
            core_default=Decimal("5"),
            operator_min=Decimal("1"),
            operator_max=Decimal("10"),
            basis="на глаз",
        )
    assert gate.LIMIT_BASIS_UNKNOWN in str(caught.value)


def test_вердикт_ряда_вне_закрытого_перечня_отказывает() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate.LimitNote(verdict="починим потом", key="max_position_pct", detail="проверка")
    assert gate.LIMIT_VERDICT_UNKNOWN in str(caught.value)
    assert gate.LIMIT_VERDICT_UNKNOWN in gate.LIMIT_SETUP_REFUSALS


def test_каждый_род_отказа_производим_разрешением() -> None:
    """Закрытый перечень вердиктов обязан покрываться ветвями, а не только перечисляться."""
    produced = {
        gate.LIMIT_ROW_IN_RANGE: gate.resolve_limits((GOOD_ROW,)),
        gate.LIMIT_ROW_OUT_OF_RANGE: gate.resolve_limits((row("max_position_pct", "0.5"),)),
        gate.LIMIT_ROW_ABOVE_CEILING: gate.resolve_limits((row("max_position_pct", "50"),)),
        gate.LIMIT_ROW_VALUE_UNDECLARED: gate.resolve_limits(()),
        RISK_ROW_LIMIT_DUPLICATE: gate.resolve_limits((GOOD_ROW, GOOD_ROW)),
    }
    for verdict, resolved in produced.items():
        if verdict == gate.LIMIT_ROW_IN_RANGE:
            assert notes_of(resolved, verdict) == ()
            continue
        assert notes_of(resolved, verdict), f"{verdict} не выставляется ни одной ветвью"
    # пятое слово перечня — род «ключа нет в реестре»: он рождается рядом вне реестра
    assert RISK_ROW_LIMIT_KEY_UNKNOWN in gate.LIMIT_ROW_VERDICTS


def test_пустого_перечисления_отказа_не_бывает() -> None:
    with pytest.raises(RiskSetupError) as caught:
        gate.notes_refusal_detail(())
    assert RISK_ROW_TEXT_BLANK in str(caught.value)


def test_перечисление_отказа_называет_каждый_ключ_и_границу() -> None:
    resolved = gate.resolve_limits((row("max_position_pct", "50"), row("max_spread_bps", "5")))
    listed = gate.notes_refusal_detail(
        tuple(note for note in resolved.notes if note.key != "max_spread_bps")
    )
    assert "max_position_pct" in listed
    assert "50" in listed
    assert gate.RAISE_ABOVE_CEILING_BASIS in listed
    assert "10" in listed  # верхняя граница коридора названа числом
    assert ";" in listed  # два ряда — два перечисления, ни один не опущен


# --- форма ряда -------------------------------------------------------------------------------


def test_ключа_нет_в_реестре() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate.LimitRow(key="max_spreads_bps", value=Decimal("30"), unit="bps")
    assert RISK_ROW_LIMIT_KEY_UNKNOWN in str(caught.value)


def test_единица_обязана_быть_названной() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate.LimitRow(key="max_position_pct", value=Decimal("5"))
    assert RISK_ROW_LIMIT_UNIT_UNKNOWN in str(caught.value)


def test_единица_не_та_что_у_ключа() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate.LimitRow(key="max_position_pct", value=Decimal("5"), unit="bps")
    assert RISK_ROW_LIMIT_UNIT_MISMATCH in str(caught.value)


def test_значение_обязано_быть_decimal() -> None:
    bad_value: Any = 5.0
    with pytest.raises(RiskDataError) as caught:
        gate.LimitRow(key="max_position_pct", value=bad_value, unit="percent")
    assert RISK_ROW_LIMIT_VALUE_NOT_DECIMAL in str(caught.value)


def test_границы_ряда_перевёрнуты() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate.LimitRow(
            key="max_position_pct",
            value=Decimal("5"),
            unit="percent",
            min_ok=Decimal("9"),
            max_ok=Decimal("2"),
        )
    assert RISK_ROW_LIMIT_RANGE_REVERSED in str(caught.value)


def test_границы_ряда_не_decimal() -> None:
    bad_min: Any = 1
    bad_max: Any = 9
    with pytest.raises(RiskDataError) as caught:
        gate.LimitRow(
            key="max_position_pct",
            value=Decimal("5"),
            unit="percent",
            min_ok=bad_min,
            max_ok=bad_max,
        )
    assert RISK_ROW_LIMIT_VALUE_NOT_DECIMAL in str(caught.value)


def test_чужой_scope_отказывает() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate.LimitRow(key="max_position_pct", value=Decimal("5"), unit="percent", scope="broker")
    assert RISK_ROW_LIMIT_SCOPE_UNKNOWN in str(caught.value)


def test_неглобальный_ряд_обязан_назвать_ref_id() -> None:
    for scope in ("user", "strategy"):
        with pytest.raises(RiskDataError) as caught:
            gate.LimitRow(key="max_position_pct", value=Decimal("5"), unit="percent", scope=scope)
        assert RISK_ROW_TEXT_BLANK in str(caught.value)


def test_метка_правки_наивным_моментом_отказывает_а_отсутствие_законно() -> None:
    # колонки `updated_by`/`updated_at` (`§4.8`) необязательны: отсутствие названо отсутствием,
    # а вот наивный момент — это подмена часов пояса, он отказывает
    plain = gate.LimitRow(key="max_position_pct", value=Decimal("5"), unit="percent")
    assert plain.updated_at is None
    with pytest.raises(RiskDataError) as caught:
        gate.LimitRow(
            key="max_position_pct",
            value=Decimal("5"),
            unit="percent",
            updated_by="operator",
            updated_at=datetime.now(UTC).replace(tzinfo=None),
        )
    assert RISK_ROW_MOMENT_NOT_AWARE in str(caught.value)


# --- разрешение -------------------------------------------------------------------------------


def test_без_рядов_значения_из_значений_по_умолчанию_а_три_ключа_отсутствуют() -> None:
    resolved = gate.resolve_limits(())
    assert len(resolved.values) == len(gate.RISK_LIMIT_SPECS) - gate.TZ_6_1_WITHOUT_DEFAULT_COUNT
    undeclared = notes_of(resolved, gate.LIMIT_ROW_VALUE_UNDECLARED)
    assert {note.key for note in undeclared} == {
        "max_spread_bps",
        "max_slippage_bps",
        "session_guard_min",
    }
    assert not resolved.has("max_spread_bps")


def test_ряд_перекрывает_значение_по_умолчанию() -> None:
    resolved = gate.resolve_limits((row("max_position_pct", "1"),))
    assert resolved.value_of("max_position_pct") == Decimal("1")
    assert refusals(resolved) == ()


def test_ряд_ниже_коридора_отказывает_а_не_принимается() -> None:
    resolved = gate.resolve_limits((row("daily_loss_limit_pct", "0.5"),))
    notes = notes_of(resolved, gate.LIMIT_ROW_OUT_OF_RANGE)
    assert len(notes) == 1
    assert "1" in notes[0].detail
    assert "5" in notes[0].detail


def test_ряд_ровно_на_границах_коридора_принят_без_вердиктов() -> None:
    """Срез `R61`, находка `K0132`: сравнения коридора строгие, значение ровно на границе —
    не выход за коридор. Без этой пробы ослабление `>` в `>=` на верхней границе молчало."""
    spec = gate.RISK_LIMIT_SPECS["max_position_pct"]
    assert spec.operator_min is not None
    assert spec.operator_max is not None
    low = gate.resolve_limits((row("max_position_pct", str(spec.operator_min)),))
    high = gate.resolve_limits((row("max_position_pct", str(spec.operator_max)),))
    assert refusals(low) == ()
    assert refusals(high) == ()
    assert notes_of(low, gate.LIMIT_ROW_OUT_OF_RANGE) == ()
    assert notes_of(high, gate.LIMIT_ROW_ABOVE_CEILING) == ()


def test_ряд_выше_потолка_называет_основание_повышения() -> None:
    resolved = gate.resolve_limits((row("grid.levels_max", "9"),))
    notes = notes_of(resolved, gate.LIMIT_ROW_ABOVE_CEILING)
    assert len(notes) == 1
    assert gate.RAISE_ABOVE_CEILING_BASIS in notes[0].detail
    assert "PR + ADR + тест" in notes[0].detail


def test_ключ_без_коридора_принимается_как_есть() -> None:
    """`§6.1` не задаёт коридора этим ключам: слой не вправе придумывать его сам."""
    resolved = gate.resolve_limits(
        (row("max_spread_bps", "4"), row("max_slippage_bps", "60"), row("session_guard_min", "45"))
    )
    assert refusals(resolved) == ()
    assert resolved.value_of("max_spread_bps") == Decimal("4")
    assert resolved.value_of("session_guard_min") == Decimal("45")


def test_приоритет_рядов_стратегия_пользователь_глобальный() -> None:
    resolved = gate.resolve_limits(
        (
            row("max_position_pct", "8"),
            row("max_position_pct", "6", scope="user", ref_id="u-1"),
            row("max_position_pct", "2", scope="strategy", ref_id="s-1"),
        )
    )
    assert resolved.value_of("max_position_pct") == Decimal("2")
    assert refusals(resolved) == ()


def test_отказанный_ряд_стратегии_не_отдаёт_значение_низшему_уровню() -> None:
    """Названная граница (`ADR-101` раздел 8): победивший ряд отказывает — значением
    становится **системное**, а не ряд низшего уровня. Глобальный ряд 8 не проталкивается
    молча: он был перекрыт рядом стратегии, а перекрывающий ряд не принят. Отказ назван
    словом, и `R30` на нём блокирует решение — зелёного исхода с неочевидным числом у
    этого состояния нет.
    """
    resolved = gate.resolve_limits(
        (
            row("max_position_pct", "8"),
            row("max_position_pct", "99", scope="strategy", ref_id="s-1"),
        )
    )
    assert notes_of(resolved, gate.LIMIT_ROW_ABOVE_CEILING)
    assert (
        resolved.value_of("max_position_pct")
        == gate.RISK_LIMIT_SPECS["max_position_pct"].core_default
    )


def test_повтор_тройки_отказывает_а_разные_уровни_нет() -> None:
    duplicated = gate.resolve_limits((GOOD_ROW, GOOD_ROW))
    assert len(notes_of(duplicated, RISK_ROW_LIMIT_DUPLICATE)) == 1
    assert "UNIQUE" in notes_of(duplicated, RISK_ROW_LIMIT_DUPLICATE)[0].detail
    distinct = gate.resolve_limits(
        (
            GOOD_ROW,
            gate.LimitRow(
                key="max_position_pct",
                value=Decimal("3"),
                unit="percent",
                scope="user",
                ref_id="u-9",
            ),
        )
    )
    assert notes_of(distinct, RISK_ROW_LIMIT_DUPLICATE) == ()


def test_значения_отсутствующего_ключа_не_подставляются() -> None:
    resolved = gate.resolve_limits(())
    with pytest.raises(RiskSetupError) as caught:
        resolved.value_of("max_spread_bps")
    assert gate.LIMIT_ROW_VALUE_UNDECLARED in str(caught.value)
    with pytest.raises(RiskSetupError) as caught:
        resolved.value_of("макс_спред")
    assert RISK_ROW_LIMIT_KEY_UNKNOWN in str(caught.value)


def test_форма_разрешения_отвергает_чужой_ключ_и_не_decimal() -> None:
    with pytest.raises(RiskDataError) as caught:
        gate.EffectiveLimits(values={"no_such_key": Decimal("1")})
    assert RISK_ROW_LIMIT_KEY_UNKNOWN in str(caught.value)
    bad_values: dict[str, Any] = {"max_position_pct": 5}
    with pytest.raises(RiskDataError) as caught:
        gate.EffectiveLimits(values=bad_values)
    assert RISK_ROW_LIMIT_VALUE_NOT_DECIMAL in str(caught.value)


def test_разрешение_не_читает_время_и_не_имеет_побочных_эффектов() -> None:
    left = gate.resolve_limits((GOOD_ROW,))
    right = gate.resolve_limits((GOOD_ROW,))
    assert left.values == right.values
    assert left.notes == right.notes
    mutable: Any = left.values
    with pytest.raises(TypeError):
        mutable["max_position_pct"] = Decimal("1")


def test_ключ_вне_коридора_не_оставляет_правила_без_сводки() -> None:
    """Отказ ряда обязан дожить до `R30`: пустой перечень заметок означал бы «всё чисто»."""

    def too_low(key: str) -> str:
        default = gate.RISK_LIMIT_SPECS[key].core_default
        assert default is not None
        return str(default - Decimal("100"))

    resolved = gate.resolve_limits(
        tuple(row(key, too_low(key)) for key in ("max_position_pct", "max_total_exposure_pct"))
    )
    assert len(refusals(resolved)) == 2
    listed = gate.notes_refusal_detail(refusals(resolved))
    for key in ("max_position_pct", "max_total_exposure_pct"):
        assert key in listed


def test_момент_правки_свежего_ряда_не_влияет_на_разрешение() -> None:
    fresh = gate.LimitRow(
        key="dedup_window_s",
        value=Decimal("2"),
        unit="s",
        updated_by="operator",
        updated_at=datetime.now(UTC) - timedelta(minutes=5),
    )
    resolved = gate.resolve_limits((fresh,))
    assert resolved.value_of("dedup_window_s") == Decimal("2")
    assert refusals(resolved) == ()
