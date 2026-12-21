"""Рубильник `docs/tz/06 §6.3`: циеремония, производители автоматического уровня, вердикт намерению.

Срез `R1` задачи `T-304`. Оформление —
`docs/adr/ADR-126-risk-gate-kill-switch-ceremony-automatic-triggers-and-reaction-budget-gate.md`.

Набор держит три вещи, которые не держит рамка `checks.py`: каждое слово модуля выставлено
достижимой ветвью (снятая ветвь красит эту половину, а не только гейт), закрытые реестры
сверяются с текстом ТЗ **в обе стороны**, и вердикт «не измерено» отделён от «разрешено»
словом-основанием.
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import cast

import pytest

from packages.risk_gate import codes as gate_codes
from packages.risk_gate import killswitch as gate_kill
from packages.risk_gate import model as gate_model

ROOT = Path(__file__).resolve().parents[2]


def _assigned_names(body: ast.Module) -> set[str]:
    """Имена верхнеуровневых присваиваний носителя: `ast.Assign` несёт список `targets`,
    `ast.AnnAssign` — одно `target`, и путать их нельзя (проба иначе падает на атрибуте)."""
    names: set[str] = set()
    for node in body.body:
        if isinstance(node, ast.Assign):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    return names


CARRIER = ROOT / "packages" / "risk_gate" / "killswitch.py"

#: Момент с поясом: своего источника времени у слоя нет (`ADR-056` п. 3), поэтому все пробы
#: подают моменты руками.
ZONE = UTC
ZERO = datetime(2026, 12, 20, 12, 0, 0, tzinfo=ZONE)


def moment(seconds: int, microseconds: int = 0) -> datetime:
    return ZERO + timedelta(seconds=seconds, microseconds=microseconds)


def engaged_row() -> gate_model.KillSwitchRow:
    return gate_model.KillSwitchRow(
        engaged=True,
        reason="серия отказов брокера",
        engaged_by="admin-1",
        engaged_at=moment(0),
    )


def quiet_row() -> gate_model.KillSwitchRow:
    return gate_model.KillSwitchRow(engaged=False)


def engagement(level: str = gate_model.KILL_SWITCH_LEVEL_GLOBAL) -> gate_kill.KillSwitchEngagement:
    return gate_kill.kill_switch_engagement(level, actor="admin-1", reason="серия отказов")


def discharge(
    level: str = gate_model.KILL_SWITCH_LEVEL_GLOBAL,
    *,
    totp: bool = True,
    second: bool = True,
) -> gate_kill.KillSwitchDischarge:
    return gate_kill.kill_switch_discharge(
        level,
        actor="admin-2",
        reason="учения §13.5",
        totp_confirmed=totp,
        second_factor_confirmed=second,
    )


# --- уровни и циеремония: текст ТЗ и закрытые реестры -----------------------------------------


def test_уровни_взяты_из_единственного_перечня_модели_а_не_переписаны() -> None:
    """Второго перечня уровней нет: модуль **импортирует** `model.KILL_SWITCH_LEVELS`."""
    assert gate_kill.KILL_SWITCH_LEVELS is gate_model.KILL_SWITCH_LEVELS
    assert gate_kill.KILL_SWITCH_LEVEL_GLOBAL is gate_model.KILL_SWITCH_LEVEL_GLOBAL
    # Слово «не несётся» снято срезом `ADR-127` (колонка `level` в отношении, ревизия `0017`):
    # ни модель, ни модуль не имеют права его вернуть — иначе вернутся и снятые ветви.
    assert not hasattr(gate_model, "KILL_SWITCH_LEVEL_UNCARRIED")
    assert not hasattr(gate_kill, "KILL_SWITCH_LEVEL_UNCARRIED")
    assigned = _assigned_names(ast.parse(CARRIER.read_text("utf-8")))
    assert "KILL_SWITCH_LEVELS" not in assigned
    assert "KILL_SWITCH_LEVEL_GLOBAL" not in assigned


def test_три_уровня_покрыты_факторами_и_областями_без_разрывов() -> None:
    """Каждый уровень единственного перечня имеет перечень факторов и перечень `scope`."""
    assert set(gate_kill.KILL_SWITCH_DISCHARGE_FACTORS) == set(gate_model.KILL_SWITCH_LEVELS)
    assert set(gate_kill.KILL_SWITCH_SCOPES_BY_LEVEL) == set(gate_model.KILL_SWITCH_LEVELS)
    for scopes in gate_kill.KILL_SWITCH_SCOPES_BY_LEVEL.values():
        assert set(scopes) <= set(gate_model.LIMIT_SCOPES)
    assert gate_kill.KILL_SWITCH_SCOPES_BY_LEVEL[gate_model.KILL_SWITCH_LEVEL_GLOBAL] == ("global",)
    assert gate_kill.KILL_SWITCH_DISCHARGE_FACTORS[gate_model.KILL_SWITCH_LEVEL_GLOBAL] == (
        gate_kill.KILL_SWITCH_FACTOR_TOTP,
        gate_kill.KILL_SWITCH_FACTOR_SECOND_ADMIN,
    )
    for level in (gate_model.KILL_SWITCH_LEVEL_USER, gate_model.KILL_SWITCH_LEVEL_AUTO):
        assert gate_kill.KILL_SWITCH_DISCHARGE_FACTORS[level] == (
            gate_kill.KILL_SWITCH_FACTOR_TOTP,
        )


def test_факторы_подтверждения_названы_словами_текста_и_закрыты() -> None:
    """Факторы — слова `§6.3` и `docs/tz/08 §10`; выдуманное «подтверждение» отказывает."""
    assert set(gate_kill.KILL_SWITCH_FACTORS) == {"TOTP", "второй админ-фактор"}
    with pytest.raises(gate_model.RiskSetupError) as caught:
        gate_kill.KillSwitchDischarge(
            level=gate_model.KILL_SWITCH_LEVEL_USER,
            actor="admin-1",
            reason="учения",
            factors=(gate_kill.KILL_SWITCH_FACTOR_TOTP, "sms"),
        )
    assert gate_kill.RISK_KILL_SWITCH_FACTOR_UNKNOWN in str(caught.value)


def test_снятие_без_totp_и_снятие_без_второго_фактора_называются_разными_словами() -> None:
    """Два разных требования текста: `§6.3` (TOTP при любом снятии) и `docs/tz/08 §10`
    (второй админ-фактор для `off`) — одно слово на каждое, иначе циеремония глобального
    уровня свелась бы к пользовательской."""
    with pytest.raises(gate_model.RiskSetupError) as totp:
        gate_kill.kill_switch_discharge(
            gate_model.KILL_SWITCH_LEVEL_USER,
            actor="admin-1",
            reason="учения",
            totp_confirmed=False,
        )
    assert gate_kill.RISK_KILL_SWITCH_TOTP_REQUIRED in str(totp.value)
    with pytest.raises(gate_model.RiskSetupError) as second:
        discharge(gate_model.KILL_SWITCH_LEVEL_GLOBAL, totp=True, second=False)
    assert gate_kill.RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED in str(second.value)
    accepted = discharge(gate_model.KILL_SWITCH_LEVEL_GLOBAL)
    assert accepted.factors == (
        gate_kill.KILL_SWITCH_FACTOR_TOTP,
        gate_kill.KILL_SWITCH_FACTOR_SECOND_ADMIN,
    )
    user_ok = discharge(gate_model.KILL_SWITCH_LEVEL_USER, second=False)
    assert user_ok.factors == (gate_kill.KILL_SWITCH_FACTOR_TOTP,)


def test_актор_и_причина_требуются_и_включению_и_снятию_и_называются_своими_словами() -> None:
    for probes in (
        (
            lambda: gate_kill.kill_switch_engagement(
                gate_model.KILL_SWITCH_LEVEL_GLOBAL, actor=" ", reason="р"
            ),
            gate_kill.RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED,
        ),
        (
            lambda: gate_kill.kill_switch_engagement(
                gate_model.KILL_SWITCH_LEVEL_GLOBAL, actor="а", reason="  "
            ),
            gate_kill.RISK_KILL_SWITCH_REASON_REQUIRED,
        ),
        (
            lambda: gate_kill.kill_switch_discharge(
                gate_model.KILL_SWITCH_LEVEL_GLOBAL,
                actor="",
                reason="р",
                totp_confirmed=True,
                second_factor_confirmed=True,
            ),
            gate_kill.RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED,
        ),
        (
            lambda: gate_kill.kill_switch_discharge(
                gate_model.KILL_SWITCH_LEVEL_GLOBAL,
                actor="а",
                reason="",
                totp_confirmed=True,
                second_factor_confirmed=True,
            ),
            gate_kill.RISK_KILL_SWITCH_REASON_REQUIRED,
        ),
    ):
        call, word = probes
        with pytest.raises(gate_model.RiskSetupError) as caught:
            call()
        assert word in str(caught.value)
    assert gate_kill.require_actor_and_reason(" admin ", " р ", where="проба") == ("admin", "р")


def test_неизвестный_уровень_отказывается_словем_модуля_во_всех_трех_точках() -> None:
    for call in (
        lambda: gate_kill.kill_switch_engagement("nope", actor="а", reason="р"),
        lambda: gate_kill.kill_switch_discharge("nope", actor="а", reason="р", totp_confirmed=True),
        lambda: gate_kill.kill_switch_level_scopes("nope"),
    ):
        with pytest.raises(gate_model.RiskSetupError) as caught:
            call()
        assert gate_kill.RISK_KILL_SWITCH_LEVEL_UNKNOWN in str(caught.value)


# --- отдельные действия (§6.3): два имени и своё подтверждение --------------------------------


def test_отдельные_действия_сверяются_с_текстом_tz_в_обе_стороны() -> None:
    """Два действия текста `§6.3`; формулировка текста без имени и имя без формулировки — находка."""
    section = (ROOT / "docs" / "tz" / "06-risk-engine.md").read_text("utf-8")
    block = section[section.index("## 6.3") : section.index("## 6.4")]
    for name, wording in gate_kill.KILL_SWITCH_ACTION_TZ_WORDS.items():
        assert wording in block, (name, wording)
    assert set(gate_kill.KILL_SWITCH_ACTIONS) == {
        gate_kill.KILL_SWITCH_ACTION_CANCEL_ORDERS,
        gate_kill.KILL_SWITCH_ACTION_CLOSE_POSITIONS,
    }
    assert len(gate_kill.KILL_SWITCH_ACTION_TZ_WORDS) == 2


def test_действие_требует_своего_подтверждения_а_чужое_имя_отказывается() -> None:
    accepted = gate_kill.kill_switch_action(
        gate_kill.KILL_SWITCH_ACTION_CLOSE_POSITIONS, confirmed=True
    )
    assert accepted.confirmed is True
    with pytest.raises(gate_model.RiskSetupError) as unconfirmed:
        gate_kill.kill_switch_action(gate_kill.KILL_SWITCH_ACTION_CANCEL_ORDERS, confirmed=False)
    assert gate_kill.RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED in str(unconfirmed.value)
    with pytest.raises(gate_model.RiskSetupError) as foreign:
        gate_kill.kill_switch_action("flatten_everything", confirmed=True)
    assert gate_kill.RISK_KILL_SWITCH_ACTION_UNKNOWN in str(foreign.value)


def test_подтверждение_обязано_быть_флагом_а_не_числом_или_строкой() -> None:
    """`1`/`""` вместо флага — дефект вызова, а не «не подтверждено» (приём `require_flag`)."""
    for fake in (cast(bool, 1), cast(bool, 0), cast(bool, "true"), cast(bool, None)):
        with pytest.raises(gate_model.RiskSetupError) as caught:
            gate_kill.kill_switch_action(
                gate_kill.KILL_SWITCH_ACTION_CLOSE_POSITIONS, confirmed=fake
            )
        assert gate_kill.RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED in str(caught.value)


# --- производители автоматического уровня ------------------------------------------------------


def test_производители_автоматического_уровня_сверяются_с_текстом_в_обе_стороны() -> None:
    """`§6.3` называет производителей словом `R22/R23/R19`: и состав, и форма перечисления."""
    section = (ROOT / "docs" / "tz" / "06-risk-engine.md").read_text("utf-8")
    block = section[section.index("## 6.3") : section.index("## 6.4")]
    assert gate_kill.KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM in block
    assert gate_kill.KILL_SWITCH_AUTOMATIC_TRIGGER_CODES == ("R22", "R23", "R19")
    for code in gate_kill.KILL_SWITCH_AUTOMATIC_TRIGGER_CODES:
        assert code in gate_codes.RISK_RULE_BY_CODE
    assert (
        "/".join(gate_kill.KILL_SWITCH_AUTOMATIC_TRIGGER_CODES)
        == gate_kill.KILL_SWITCH_AUTOMATIC_TRIGGER_TZ_FORM
    )


def test_порядок_кодов_фиксирует_текст_а_не_порядок_вызова() -> None:
    """Набор сработавших правил не выбирает себе порядок: `set` на входе и обратный перечень
    дают одну и ту же нормализованную тройку (приём `RiskFacts.__post_init__`)."""
    full = gate_kill.kill_switch_automatic(gate_kill.KILL_SWITCH_AUTOMATIC_TRIGGER_CODES)
    assert full.codes == ("R22", "R23", "R19")
    for probe in ({"R23", "R19"}, ["R19", "R23"], ("R23", "R22", "R22")):
        assert gate_kill.kill_switch_automatic(probe).codes == (
            gate_kill.kill_switch_trigger_order(probe)
        ), probe
    assert gate_kill.kill_switch_automatic(["R22", "R22"]).codes == ("R22",)
    assert gate_kill.kill_switch_trigger_order(["R19", "R23"]) == ("R23", "R19")
    assert gate_kill.kill_switch_trigger_order(set()) == ()


def test_пустой_набор_чужой_код_и_несовпадение_порядка_называются_разными_словами() -> None:
    """Код, которого нет в реестре, отличается от кода, который реестр знает, но который текст
    рубильника не называет producer-ом: «сработало R07» уровень не включает."""
    with pytest.raises(gate_model.RiskSetupError) as empty:
        gate_kill.kill_switch_automatic([])
    assert gate_kill.RISK_KILL_SWITCH_TRIGGER_NONE in str(empty.value)
    with pytest.raises(gate_model.RiskSetupError) as unknown:
        gate_kill.kill_switch_automatic(["R99"])
    assert gate_kill.RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN in str(unknown.value)
    with pytest.raises(gate_model.RiskSetupError) as foreign:
        gate_kill.kill_switch_automatic(["R07"])
    assert gate_kill.RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC in str(foreign.value)
    assert gate_kill.kill_switch_automatic(["R19", "R22"]).codes == ("R22", "R19")


# --- ряд состояния: переходы и названная граница несения --------------------------------------


def test_включение_несёт_актора_момент_и_причину_а_повтор_называется_словем() -> None:
    row = gate_kill.kill_switch_row_engaged(quiet_row(), engagement=engagement(), at=moment(5))
    assert row.engaged is True
    assert (row.engaged_by, row.reason) == ("admin-1", "серия отказов")
    assert row.engaged_at == moment(5)
    assert row.id == 1
    assert row.released_by is None
    assert row.released_at is None
    with pytest.raises(gate_model.RiskSetupError) as again:
        gate_kill.kill_switch_row_engaged(row, engagement=engagement(), at=moment(9))
    assert gate_kill.RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED in str(again.value)


def test_снятие_несёт_пару_released_не_трогая_прежние_значения_а_пустой_ряд_отказывается() -> None:
    before = engaged_row()
    after = gate_kill.kill_switch_row_released(before, discharge=discharge(), at=moment(30))
    assert after.engaged is False
    assert (after.released_by, after.released_at) == ("admin-2", moment(30))
    assert (after.reason, after.engaged_by, after.engaged_at) == (
        before.reason,
        before.engaged_by,
        before.engaged_at,
    )
    with pytest.raises(gate_model.RiskSetupError) as nothing:
        gate_kill.kill_switch_row_released(quiet_row(), discharge=discharge(), at=moment(30))
    assert gate_kill.RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED in str(nothing.value)


def test_уровень_включения_несётся_рядом_а_уровень_вне_перечня_отказывается_словем_модели() -> None:
    """Носитель держит уровень: колонка `level` отношения `kill_switch_state` заведена срезом
    `T-304` `R2` (`ADR-127`, ревизия `0017`, ответ заказчика `carrier_with_level`). Ветви,
    отказывавшие `user`/`auto` словом `KILL_SWITCH_LEVEL_UNCARRIED`, сняты как не имеющие
    основания: уровень включения ряда — уровень намерения, снятие уровень сохраняет, а уровень
    вне единственного перечня `model.KILL_SWITCH_LEVELS` отказывает словом модели до записи."""
    for level in (gate_model.KILL_SWITCH_LEVEL_USER, gate_model.KILL_SWITCH_LEVEL_AUTO):
        engaged = gate_kill.kill_switch_row_engaged(
            quiet_row(), engagement=engagement(level), at=moment(1)
        )
        assert engaged.engaged is True, level
        assert engaged.level == level, level
        released = gate_kill.kill_switch_row_released(
            engaged, discharge=discharge(level), at=moment(30)
        )
        assert released.engaged is False, level
        assert released.level == level, level
    for bad in ("nope", "", "Глобальный"):
        with pytest.raises(gate_model.RiskDataError) as caught:
            gate_model.KillSwitchRow(engaged=False, level=bad)
        assert gate_model.RISK_ROW_KILL_SWITCH_LEVEL_UNKNOWN in str(caught.value), bad


def test_ряд_поданный_не_той_формой_отказывается_словем_слоя_а_не_базы() -> None:
    for fake in ("не ряд", 7, None, cast(gate_model.KillSwitchRow, object())):
        with pytest.raises(gate_model.RiskSetupError) as caught:
            gate_kill.kill_switch_row_engaged(fake, engagement=engagement(), at=moment(1))
        assert gate_kill.RISK_KILL_SWITCH_ROW_FORM in str(caught.value)


def test_снятие_и_вердикт_отсекают_ряд_чужой_формы_до_счётов_состояния() -> None:
    """Две оставшиеся точки `RISK_KILL_SWITCH_ROW_FORM` — снятие и вердикт намерению.

    В `kill_switch_row_engaged` отсечка формы стоит раньше счёта состояния и покрыта предыдущей
    пробой; в `kill_switch_row_released` она стоит позже проверки уровня, а в
    `kill_switch_intent_verdict` — позже проверки области. Без отдельной пробы обе ветви остаются
    без производителя (замер покрытия среза: 97 %, две строки не достижимы ни одним рядом).
    """
    for fake in ("не ряд", 7, cast(gate_model.KillSwitchRow, object())):
        with pytest.raises(gate_model.RiskSetupError) as released:
            gate_kill.kill_switch_row_released(fake, discharge=discharge(), at=moment(1))
        assert gate_kill.RISK_KILL_SWITCH_ROW_FORM in str(released.value)
        with pytest.raises(gate_model.RiskSetupError) as verdict:
            gate_kill.kill_switch_intent_verdict(
                gate_model.KILL_SWITCH_LEVEL_GLOBAL, "global", row=fake
            )
        assert gate_kill.RISK_KILL_SWITCH_ROW_FORM in str(verdict.value)


def test_охраны_формы_в_конструкторах_снятия_и_вердикта_реакции_достижимы_рядом() -> None:
    """Две охранные ветви `__post_init__` обязаны иметь производителя-пробу.

    `factors` ряда снятия обязан быть кортежем (иначе закрытая пара факторов циеремонии `docs/tz/08
    §10` превращается в произвольную строку), а вердикт реакции — элементом закрытого перечня.
    Первая съёмка покрытия показала у этих двух ветвей отсутствующего производителя (строки 293 и
    417), и они закрыты пробами, а не понижением границ или подавлением.
    """
    with pytest.raises(gate_model.RiskSetupError) as factors:
        gate_kill.KillSwitchDischarge(
            level=gate_model.KILL_SWITCH_LEVEL_GLOBAL,
            actor="admin-2",
            reason="учения §13.5",
            factors=cast(tuple[str, ...], "totp"),
        )
    assert gate_kill.RISK_KILL_SWITCH_FACTOR_UNKNOWN in str(factors.value)
    with pytest.raises(gate_model.RiskDataError) as verdict:
        gate_kill.KillSwitchReactionVerdict(verdict="не вердикт", elapsed_seconds=Decimal("1"))
    assert gate_kill.RISK_KILL_SWITCH_ROW_FORM in str(verdict.value)


# --- вердикт намерению: «не измерено» отделено от «разрешено» ----------------------------------


def test_глобальный_уровень_оценивается_по_несомому_ряду_тремя_исходами() -> None:
    blocked = gate_kill.kill_switch_intent_verdict(
        gate_model.KILL_SWITCH_LEVEL_GLOBAL, "global", row=engaged_row()
    )
    assert blocked.verdict == gate_kill.KILL_SWITCH_INTENT_BLOCKED
    assert blocked.word == ""
    allowed = gate_kill.kill_switch_intent_verdict(
        gate_model.KILL_SWITCH_LEVEL_GLOBAL, "global", row=quiet_row()
    )
    assert allowed.verdict == gate_kill.KILL_SWITCH_INTENT_ALLOWED
    missing = gate_kill.kill_switch_intent_verdict(gate_model.KILL_SWITCH_LEVEL_GLOBAL, "global")
    assert missing.verdict == gate_kill.KILL_SWITCH_INTENT_UNMEASURED
    assert missing.word == gate_kill.RISK_KILL_SWITCH_ROW_MISSING


def test_прочие_уровни_оцениваются_по_тому_же_ряду_тремя_исходами_без_молчаливого_допуска() -> None:
    """Ряд один (`check (id=1)`) и отвечает про рубильник целиком (`ADR-127` раздел 4): прежнее
    «всегда не измерено» для `user`/`auto` снято вместе с расхождением, которое его порождало.
    «Не измерено» отделено от «разрешено» по-прежнему: `allowed` произносит только прочитанный
    снятый ряд, отсутствующий ряд — слово `RISK_KILL_SWITCH_ROW_MISSING`."""
    for level, scope in (
        (gate_model.KILL_SWITCH_LEVEL_USER, "user"),
        (gate_model.KILL_SWITCH_LEVEL_AUTO, "strategy"),
        (gate_model.KILL_SWITCH_LEVEL_AUTO, "user"),
    ):
        blocked = gate_kill.kill_switch_intent_verdict(level, scope, row=engaged_row())
        assert blocked.verdict == gate_kill.KILL_SWITCH_INTENT_BLOCKED, (level, scope)
        assert blocked.word == "", (level, scope)
        allowed = gate_kill.kill_switch_intent_verdict(level, scope, row=quiet_row())
        assert allowed.verdict == gate_kill.KILL_SWITCH_INTENT_ALLOWED, (level, scope)
        missing = gate_kill.kill_switch_intent_verdict(level, scope)
        assert missing.verdict == gate_kill.KILL_SWITCH_INTENT_UNMEASURED, (level, scope)
        assert missing.word == gate_kill.RISK_KILL_SWITCH_ROW_MISSING, (level, scope)
    # включённый на `user` ряд блокирует и намерение глобального уровня: строка одна
    user_engaged = gate_kill.kill_switch_row_engaged(
        quiet_row(), engagement=engagement(gate_model.KILL_SWITCH_LEVEL_USER), at=moment(1)
    )
    blocked_global = gate_kill.kill_switch_intent_verdict(
        gate_model.KILL_SWITCH_LEVEL_GLOBAL, "global", row=user_engaged
    )
    assert blocked_global.verdict == gate_kill.KILL_SWITCH_INTENT_BLOCKED


def test_область_уровня_ограничена_доменом_разрешений_двумя_словами() -> None:
    """Домен `scope` — `model.LIMIT_SCOPES` (`§4.8`); «своя область» уровня — отдельное слово."""
    assert gate_kill.LIMIT_SCOPES is gate_model.LIMIT_SCOPES
    assert gate_kill.kill_switch_level_scopes(gate_model.KILL_SWITCH_LEVEL_AUTO) == (
        "user",
        "strategy",
    )
    with pytest.raises(gate_model.RiskSetupError) as foreign:
        gate_kill.kill_switch_intent_verdict(gate_model.KILL_SWITCH_LEVEL_GLOBAL, "strategy")
    assert gate_kill.RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL in str(foreign.value)
    with pytest.raises(gate_model.RiskSetupError) as unknown:
        gate_kill.kill_switch_intent_verdict(gate_model.KILL_SWITCH_LEVEL_USER, "nope")
    assert gate_kill.RISK_KILL_SWITCH_SCOPE_UNKNOWN in str(unknown.value)


def test_вердикт_намерения_парный_не_несёт_слова_у_решённого_и_требует_его_у_не_измерено() -> None:
    with pytest.raises(gate_model.RiskDataError) as naked:
        gate_kill.KillSwitchIntentVerdict(verdict=gate_kill.KILL_SWITCH_INTENT_UNMEASURED)
    assert gate_kill.RISK_KILL_SWITCH_ROW_MISSING in str(naked.value)
    with pytest.raises(gate_model.RiskDataError) as wordy:
        gate_kill.KillSwitchIntentVerdict(
            verdict=gate_kill.KILL_SWITCH_INTENT_ALLOWED,
            word=gate_kill.RISK_KILL_SWITCH_ROW_MISSING,
        )
    assert gate_kill.RISK_KILL_SWITCH_ROW_FORM in str(wordy.value)
    with pytest.raises(gate_model.RiskDataError) as foreign:
        gate_kill.KillSwitchIntentVerdict(verdict="maybe")
    assert gate_kill.RISK_KILL_SWITCH_ROW_FORM in str(foreign.value)
    assert set(gate_kill.KILL_SWITCH_INTENT_VERDICTS) == {
        gate_kill.KILL_SWITCH_INTENT_ALLOWED,
        gate_kill.KILL_SWITCH_INTENT_BLOCKED,
        gate_kill.KILL_SWITCH_INTENT_UNMEASURED,
    }


# --- бюджет исполнения (REQ-risk-gate-03) -----------------------------------------------------


def test_граница_бюджета_читается_точно_и_на_границе_бюджет_не_превышен() -> None:
    """`≤2 с`: ровно `2 с` — в бюджете, `2 с + 1 мкс` — сверх; `float` границу не портит."""
    inside = gate_kill.kill_switch_reaction(pressed_at=moment(0), refused_at=moment(2))
    assert inside.verdict == gate_kill.KILL_SWITCH_REACTION_WITHIN
    assert inside.elapsed_seconds == Decimal(2)
    over = gate_kill.kill_switch_reaction(pressed_at=moment(0), refused_at=moment(2, 1))
    assert over.verdict == gate_kill.KILL_SWITCH_REACTION_OVER
    assert over.elapsed_seconds == Decimal("2.000001")
    assert isinstance(inside.elapsed_seconds, Decimal)
    day = gate_kill.kill_switch_reaction(pressed_at=moment(0), refused_at=moment(86_400 + 3, 5))
    assert day.verdict == gate_kill.KILL_SWITCH_REACTION_OVER
    assert day.elapsed_seconds == Decimal("86403.000005")


def test_порядок_моментов_и_форма_момента_отсекаются_словом_слоя() -> None:
    """Отказ раньше нажатия — отказ, а не «в бюджете» от отрицательного промежутка; текстовый
    момент отсекается до измерения (приём `ADR-110`)."""
    with pytest.raises(gate_model.RiskSetupError) as order:
        gate_kill.kill_switch_reaction(pressed_at=moment(9), refused_at=moment(1))
    assert gate_kill.RISK_KILL_SWITCH_REACTION_ORDER in str(order.value)
    for fake in ("2026-12-20T12:00:00+00:00", None, moment(0).replace(tzinfo=None)):
        with pytest.raises(gate_model.RiskSetupError) as caught:
            gate_kill.kill_switch_reaction(pressed_at=cast(datetime, fake), refused_at=moment(9))
        assert str(caught.value).startswith("RISK_ARG_MOMENT")


def test_пара_вердикт_длительность_сверяется_с_бюджетом_на_ряде_и_число_одно() -> None:
    """Ряд, где вердикт не соответствует длительности, отказывает: вердикт нельзя подобрать
    к произвольной длительности (число бюджета — одна константа слоя)."""
    with pytest.raises(gate_model.RiskDataError) as inside:
        gate_kill.KillSwitchReactionVerdict(
            verdict=gate_kill.KILL_SWITCH_REACTION_WITHIN, elapsed_seconds=Decimal("5")
        )
    assert gate_kill.RISK_KILL_SWITCH_REACTION_ORDER in str(inside.value)
    with pytest.raises(gate_model.RiskDataError) as outside:
        gate_kill.KillSwitchReactionVerdict(
            verdict=gate_kill.KILL_SWITCH_REACTION_OVER, elapsed_seconds=Decimal("1")
        )
    assert gate_kill.RISK_KILL_SWITCH_REACTION_ORDER in str(outside.value)
    with pytest.raises(gate_model.RiskDataError) as naive:
        gate_kill.KillSwitchReactionVerdict(
            verdict=gate_kill.KILL_SWITCH_REACTION_WITHIN,
            elapsed_seconds=cast(Decimal, 2.0),
        )
    assert gate_kill.RISK_KILL_SWITCH_ROW_FORM in str(naive.value)
    with pytest.raises(gate_model.RiskDataError) as negative:
        gate_kill.KillSwitchReactionVerdict(
            verdict=gate_kill.KILL_SWITCH_REACTION_WITHIN, elapsed_seconds=Decimal("-1")
        )
    assert gate_kill.RISK_KILL_SWITCH_REACTION_ORDER in str(negative.value)
    assert gate_kill.KILL_SWITCH_ENGAGEMENT_MAX_SECONDS == 2
    assert set(gate_kill.KILL_SWITCH_REACTION_VERDICTS) == {
        gate_kill.KILL_SWITCH_REACTION_WITHIN,
        gate_kill.KILL_SWITCH_REACTION_OVER,
    }


# --- закрытость перечней и держание слова -----------------------------------------------------


def test_закрытый_перечень_слов_модуля_совпадает_с_составом_по_именам() -> None:
    эталон = {
        "RISK_KILL_SWITCH_LEVEL_UNKNOWN",
        "RISK_KILL_SWITCH_ACTOR_TEXT_REQUIRED",
        "RISK_KILL_SWITCH_REASON_REQUIRED",
        "RISK_KILL_SWITCH_TOTP_REQUIRED",
        "RISK_KILL_SWITCH_SECOND_FACTOR_REQUIRED",
        "RISK_KILL_SWITCH_FACTOR_UNKNOWN",
        "RISK_KILL_SWITCH_LEVEL_ALREADY_ENGAGED",
        "RISK_KILL_SWITCH_LEVEL_NOT_ENGAGED",
        "RISK_KILL_SWITCH_TRIGGER_NONE",
        "RISK_KILL_SWITCH_TRIGGER_CODE_UNKNOWN",
        "RISK_KILL_SWITCH_TRIGGER_NOT_AUTOMATIC",
        "RISK_KILL_SWITCH_ACTION_UNKNOWN",
        "RISK_KILL_SWITCH_ACTION_CONFIRMATION_REQUIRED",
        "RISK_KILL_SWITCH_SCOPE_UNKNOWN",
        "RISK_KILL_SWITCH_SCOPE_NOT_IN_LEVEL",
        "RISK_KILL_SWITCH_ROW_FORM",
        "RISK_KILL_SWITCH_REACTION_ORDER",
        "RISK_KILL_SWITCH_ROW_MISSING",
    }
    assert set(gate_kill.KILL_SWITCH_REFUSALS) == эталон
    assert len(gate_kill.KILL_SWITCH_REFUSALS) == len(эталон)


def test_каждое_слово_модуля_произносится_ветвью_или_точкой_вердикта() -> None:
    """Ни одного слова «про запас»: у каждого слова перечня находится ветвь `raise` или
    точка вердикта (аргумент `word=`), иначе закрытый реестр переживал бы снятие ветви."""
    body = ast.parse(CARRIER.read_text("utf-8"))
    raised_names: set[str] = set()
    for node in ast.walk(body):
        if isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call):
            raised_names |= {arg.id for arg in ast.walk(node.exc) if isinstance(arg, ast.Name)}
    verdict_names: set[str] = set()
    for node in ast.walk(body):
        if isinstance(node, ast.keyword) and node.arg in {"word", "verdict"}:
            verdict_names |= {sub.id for sub in ast.walk(node.value) if isinstance(sub, ast.Name)}
    produced = {
        getattr(gate_kill, name)
        for name in (raised_names | verdict_names)
        if isinstance(getattr(gate_kill, name, None), str)
    }
    silent = sorted(set(gate_kill.KILL_SWITCH_REFUSALS) - produced)
    assert not silent, silent
    assert len(produced) >= 19, produced


def test_модуль_не_заводит_источника_времени_метрологии_базы_и_плывущих_чисел() -> None:
    """Моменты приходят параметрами (`ADR-056` п. 3), длительность — `Decimal` (`ADR-060`),
    базы, метрологии и клиента брокера у слоя нет."""
    text = CARRIER.read_text("utf-8")
    for banned in (
        "datetime.now",
        "utcnow",
        "monotonic",
        "time.",
        "float(",
        "total_seconds(",
        "packages.storage",
        "packages.common.metrics",
        "packages.broker_gateway",
        "subprocess",
        "psycopg",
    ):
        assert banned not in text, banned


def test_число_бюджета_одно_а_тексты_tz_не_становятся_вторым_перечнем() -> None:
    """Единственное целое число модуля — константа бюджета `≤2 с`; тексты ТЗ читаются
    пробами этой половины, а не хранятся в носителе списком фраз."""
    body = ast.parse(CARRIER.read_text("utf-8"))
    numbers: set[int] = set()
    for node in ast.walk(body):
        if not isinstance(node, ast.Assign | ast.AnnAssign):
            continue
        value = node.value
        if isinstance(value, ast.Constant) and isinstance(value.value, int):
            numbers.add(value.value)
    assert numbers == {2}
    assert gate_kill.KILL_SWITCH_ENGAGEMENT_MAX_SECONDS == 2
    text = CARRIER.read_text("utf-8")
    for wording in (
        "отменяет активные заявки",
        "снимает позиции",
        "изменение конфигурации стратегии",
        "состояние рубильника",
    ):
        assert wording not in text, wording
