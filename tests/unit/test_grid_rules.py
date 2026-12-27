"""Оффлайн-доказательство девяти ситуационных планов `packages/strategy_grid/rules.py`.

Основание — `docs/adr/ADR-142-strategy-grid-rules-nine-situations-offline-gate.md`
(`TZ` §5.1 «Поведение в специфических ситуациях», `T-404`). Файл **не** заменяет живую
половину гейта путей `ADR-064`… и не подменяет собой исполнение: план отвечает
флагованными словами, ничего не исполняет и не читает брокера. Носителя значения нет
(ревизий не заводилось), писателя `strategy_events: cycle_closed` нет (`ADR-094`/`ADR-095`).

Эталонные значения параметров — общие с двумя прежними наборами (`grid_rows.py`);
второго генератора параметров здесь нет намеренно.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable
from decimal import Decimal
from typing import cast

import pytest

from packages.common.config import Contour
from packages.instrument_catalog import trading_status as catalog_status
from packages.strategy_grid import rules as grid_rules
from packages.strategy_grid.levels import (
    GRID_LEVEL_MOVE_FACT_REQUIRED,
    GRID_LEVEL_RSI_NOT_SUPPLIED,
)
from packages.strategy_grid.params import (
    GridParams,
    GridParamsDataError,
    GridParamsSetupError,
    parse_grid_params,
)
from tests.unit.grid_rows import full_declared, grid_params


def _forged_params(**over: object) -> GridParams:
    """Конфигурация с подменённым хранимым значением — мимо разбора.

    Разбор `§5.1` такие строки не пропускает, поэтому внедоменное значение подаёт
    прямая сборка ряда: слой обязан назвать дефект сам, а не прятать его за отказом
    разборщика (приём `object_set` из `grid_rows.py`).
    """

    base = grid_params()
    values = dict(base.values)
    values.update(over)
    return GridParams(
        values=values,
        sources=dict(base.sources),
        contour=base.contour,
        ceremony_required=base.ceremony_required,
        undeclared_facts=base.undeclared_facts,
    )


# --- реестр ситуаций и имена планов ----------------------------------------------------------


def test_реестр_situаций_равен_девяти_строкам_порядка() -> None:
    assert len(grid_rules.GRID_RULE_TZ51_SITUATIONS) == 9
    assert len(set(grid_rules.GRID_RULE_TZ51_SITUATIONS)) == 9
    for situation_key, function_name, marks in grid_rules.GRID_RULE_TZ51_SITUATIONS:
        assert situation_key
        assert callable(getattr(grid_rules, function_name))
        assert function_name in grid_rules.__all__
        assert set(marks) <= set(grid_rules.GRID_RULE_EVENT_MARKS)


def test_отметки_ленты_замкнуты_перечнем_и_их_ровно_три() -> None:
    assert len(grid_rules.GRID_RULE_EVENT_MARKS) == 3
    assert len(set(grid_rules.GRID_RULE_EVENT_MARKS)) == 3


# --- `restart` -------------------------------------------------------------------------------


def test_рестарт_без_активных_уровней_строит_новую_таблицу() -> None:
    assert grid_rules.grid_restart_plan(active_levels_present=False, reconciliation_done=False) == (
        grid_rules.GRID_RULE_RESTART_FRESH_TABLE,
    )


def test_рестарт_со_сверкой_исполнений_до_создания_уровней() -> None:
    assert grid_rules.grid_restart_plan(active_levels_present=True, reconciliation_done=False) == (
        grid_rules.GRID_RULE_RESTART_RECONCILE_FIRST,
    )


def test_рестарт_со_сверенными_заявками_строит_таблицу_по_ним() -> None:
    assert grid_rules.grid_restart_plan(active_levels_present=True, reconciliation_done=True) == (
        grid_rules.GRID_RULE_RESTART_TABLE_FROM_ORDERS,
    )


def test_флаги_рестарта_вне_рода_отказывают_двумя_точками() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_restart_plan(active_levels_present="да", reconciliation_done=True)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_RESTART_ACTIVE_FLAG_NOT_FLAG)
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_restart_plan(active_levels_present=True, reconciliation_done=None)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_RESTART_DONE_FLAG_NOT_FLAG)


# --- `gap fill` ------------------------------------------------------------------------------


def test_гэп_переносит_уровни_и_ставит_отметку_ленты() -> None:
    verdict = grid_rules.grid_gap_plan(grid_params(recenter_mode="off"), crossed_levels=2)
    assert grid_rules.GRID_RULE_GAP_SHIFT_LEVELS in verdict
    assert "gap_skipped" in verdict


def test_гэп_при_always_исполняет_по_рынку_без_отметки_пропуска() -> None:
    verdict = grid_rules.grid_gap_plan(grid_params(recenter_mode="always"), crossed_levels=2)
    assert verdict == (grid_rules.GRID_RULE_GAP_FILL_AT_MARKET,)
    assert "gap_skipped" not in verdict


def test_гэп_без_пересечённых_уровней_отказывает_словом_данных() -> None:
    with pytest.raises(GridParamsDataError) as caught:
        grid_rules.grid_gap_plan(grid_params(recenter_mode="off"), crossed_levels=0)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_GAP_LEVELS_BELOW_ONE)


def test_число_уровней_гэпа_не_число_отказывает_словом_обращения() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_gap_plan(grid_params(recenter_mode="off"), crossed_levels=2.0)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_GAP_LEVELS_NOT_NUMBER)


def test_внедоменное_значение_recenter_mode_называется_словом_данных() -> None:
    with pytest.raises(GridParamsDataError) as caught:
        grid_rules.grid_gap_plan(_forged_params(recenter_mode="sometimes"), crossed_levels=1)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_GAP_RECENTER_MODE_UNKNOWN)


def test_гэп_без_параметров_отказывает_словом_обращения() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_gap_plan(cast(GridParams, None), crossed_levels=1)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_GAP_ARG_NOT_PARAMS)


# --- `trading halt / clearing break` ----------------------------------------------------------


def test_аукцион_снимает_заявки_только_до_клиринга_и_только_при_истинном_флаге() -> None:
    verdict = grid_rules.grid_trading_halt_plan(minutes_to_clearing=3, cancel_before_clearing=True)
    assert grid_rules.GRID_RULE_HALT_NO_NEW_ORDERS in verdict
    assert grid_rules.GRID_RULE_HALT_CANCEL_BEFORE_CLEARING in verdict
    assert grid_rules.GRID_RULE_HALT_KEEP_ACTIVE_ORDERS not in verdict


def test_аукцион_вне_стражевого_окна_оставляет_активные_уровни() -> None:
    verdict = grid_rules.grid_trading_halt_plan(minutes_to_clearing=9, cancel_before_clearing=True)
    assert verdict == (
        grid_rules.GRID_RULE_HALT_NO_NEW_ORDERS,
        grid_rules.GRID_RULE_HALT_KEEP_ACTIVE_ORDERS,
    )


def test_стражевое_окно_одной_константой_из_клетки_минут() -> None:
    assert grid_rules.GRID_CLEARING_GUARD_MINUTES == 5


def test_минуты_до_клиринга_не_число_отказывают_словом_обращения() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_trading_halt_plan(minutes_to_clearing="три", cancel_before_clearing=True)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_HALT_MINUTES_NOT_NUMBER)


def test_флаг_снятия_заявок_вне_рода_отказывает() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_trading_halt_plan(minutes_to_clearing=1, cancel_before_clearing=1)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_HALT_FLAG_NOT_FLAG)


def test_нецелое_число_минут_отказывает_до_сравнения_со_стражевым_окном() -> None:
    """Находка матрицы `ADR-143` (`K0009`): ослабление `!=` читалось только здесь.

    Первая охрана `_require_count` отсекает нечисловые рода, а вторая сверяет
    `Decimal` с целым. Переворот `!=` в `==` впускает нецелое значение внутрь
    плана — этот ряд краснеет до всякого сравнения со стражевым окном.
    """
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_trading_halt_plan(
            minutes_to_clearing=Decimal("2.5"), cancel_before_clearing=True
        )
    assert str(caught.value).startswith(grid_rules.GRID_RULE_HALT_MINUTES_NOT_NUMBER)


def test_стражевое_окно_на_границе_пять_минут_снимает_заявки_целым_decimal() -> None:
    """Находка матрицы `ADR-143` (`K0010`): ослабление `<=` видно на самой границе.

    `GRID_CLEARING_GUARD_MINUTES` выводится из клетки минут (`TZ` §5.1), а шаг
    `<=` → `<` на границе перестал бы снимать заявки до клиринга. Ряд держит
    границу значением, а не текстом отказа.
    """
    verdict = grid_rules.grid_trading_halt_plan(
        minutes_to_clearing=Decimal("5"), cancel_before_clearing=True
    )
    assert verdict == (
        grid_rules.GRID_RULE_HALT_NO_NEW_ORDERS,
        grid_rules.GRID_RULE_HALT_CANCEL_BEFORE_CLEARING,
    )


def test_слово_запрета_торговли_выведено_из_соседнего_домена() -> None:
    assert (
        grid_rules.GRID_RULE_HALT_TRADING_STATUS_FORBIDDEN
        == catalog_status.TRADING_STATUS_FORBIDDEN
    )
    assert grid_rules.GRID_RULE_HALT_TRADING_STATUS_NAME == "trading_status"
    assert grid_rules.GRID_RULE_HALT_NEIGHBOUR_WORDS == (
        grid_rules.GRID_RULE_HALT_TRADING_STATUS_FORBIDDEN,
        grid_rules.GRID_RULE_HALT_TRADING_STATUS_NAME,
    )


# --- `volatility halt` ------------------------------------------------------------------------


def _volatility_params() -> GridParams:
    return grid_params(
        pause_rsi_low=Decimal("30"),
        pause_rsi_high=Decimal("70"),
        pause_move_pct_5m=Decimal("2"),
    )


def test_пауза_по_RSI_оставляет_уровни_с_отметкой_ленты() -> None:
    verdict = grid_rules.grid_volatility_plan(
        _volatility_params(), rsi=90, price_now=Decimal("100"), price_5m_ago=Decimal("100")
    )
    assert grid_rules.GRID_RULE_VOLATILITY_PAUSE_NEW_TABLES in verdict
    assert grid_rules.GRID_RULE_VOLATILITY_KEEP_LEVELS in verdict
    assert "pause_by_volatility" in verdict


def test_пауза_по_импульсу_цены_тоже_ставит_отметку_ленты() -> None:
    verdict = grid_rules.grid_volatility_plan(
        _volatility_params(), rsi=50, price_now=Decimal("120"), price_5m_ago=Decimal("100")
    )
    assert "pause_by_volatility" in verdict


def test_оба_факта_внутри_порогов_разрешают_вход() -> None:
    assert grid_rules.grid_volatility_plan(
        _volatility_params(), rsi=50, price_now=Decimal("100"), price_5m_ago=Decimal("99.5")
    ) == (grid_rules.GRID_RULE_VOLATILITY_ENTRY_ALLOWED,)


def test_факта_RSI_нет_это_не_состояние_без_паузы() -> None:
    with pytest.raises(GridParamsDataError) as caught:
        grid_rules.grid_volatility_plan(
            _volatility_params(),
            rsi=None,
            price_now=Decimal("100"),
            price_5m_ago=Decimal("100"),
        )
    assert str(caught.value).startswith(GRID_LEVEL_RSI_NOT_SUPPLIED)


def test_пары_фактов_цены_получают_один_отказ() -> None:
    with pytest.raises(GridParamsDataError):
        grid_rules.grid_volatility_plan(
            _volatility_params(), rsi=50, price_now=None, price_5m_ago=Decimal("100")
        )
    with pytest.raises(GridParamsDataError) as caught:
        grid_rules.grid_volatility_plan(
            _volatility_params(), rsi=50, price_now=Decimal("100"), price_5m_ago=None
        )
    assert str(caught.value).startswith(GRID_LEVEL_MOVE_FACT_REQUIRED)


# --- `one_cycle_only` -------------------------------------------------------------------------


def test_порядок_цикла_заперт_а_хвост_зависит_от_флага() -> None:
    stopping = grid_rules.grid_cycle_plan(one_cycle_only=True)
    assert stopping[:3] == (
        grid_rules.GRID_RULE_CYCLE_CANCEL_REMAINING,
        grid_rules.GRID_RULE_CYCLE_CLOSE_POSITION,
        "cycle_closed",
    )
    assert stopping[3] == grid_rules.GRID_RULE_CYCLE_STOP_AFTER_ONE
    assert grid_rules.grid_cycle_plan(one_cycle_only=False)[3] == (
        grid_rules.GRID_RULE_CYCLE_REBUILD_TABLE
    )


def test_флаг_цикла_вне_рода_отказывает() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_cycle_plan(one_cycle_only="true")
    assert str(caught.value).startswith(grid_rules.GRID_RULE_CYCLE_FLAG_NOT_FLAG)


# --- `max_drawdown_pct` ------------------------------------------------------------------------


def test_просадка_выбирает_способ_закрытия_по_значению_стоп_режима() -> None:
    by_stop = grid_rules.grid_drawdown_plan(grid_params(stop_mode="stop_order"))
    by_market = grid_rules.grid_drawdown_plan(grid_params(stop_mode="market_order"))
    assert grid_rules.GRID_RULE_DRAWDOWN_CLOSE_BY_STOP_ORDER in by_stop
    assert grid_rules.GRID_RULE_DRAWDOWN_CLOSE_BY_STOP_ORDER not in by_market
    assert grid_rules.GRID_RULE_DRAWDOWN_CLOSE_BY_MARKET_ORDER in by_market


def test_просадка_при_выключенном_стопе_отказывает_словом_конфликта() -> None:
    with pytest.raises(GridParamsDataError) as caught:
        grid_rules.grid_drawdown_plan(_forged_params(stop_mode="off"))
    assert str(caught.value).startswith(grid_rules.GRID_RULE_DRAWDOWN_STOP_MODE_CONFLICT)


def test_внедоменное_значение_stop_mode_называется_словом_данных() -> None:
    with pytest.raises(GridParamsDataError) as caught:
        grid_rules.grid_drawdown_plan(_forged_params(stop_mode="twice"))
    assert str(caught.value).startswith(grid_rules.GRID_RULE_DRAWDOWN_STOP_MODE_UNKNOWN)


def test_снятие_блокировки_называется_требованием_а_не_церемонией() -> None:
    verdict = grid_rules.grid_drawdown_plan(grid_params(stop_mode="stop_order"))
    assert grid_rules.GRID_RULE_DRAWDOWN_UNLOCK_MANUAL_OPERATOR in verdict
    for word in (
        grid_rules.GRID_RULE_DRAWDOWN_BLOCKED_BY_RISK,
        grid_rules.GRID_RULE_DRAWDOWN_UNLOCK_MANUAL_OPERATOR,
    ):
        assert "totp" not in word.lower()


# --- `REJECTED` --------------------------------------------------------------------------------


def test_отказ_по_цене_повторяется_ровно_один_раз_с_прежней_ценой() -> None:
    assert grid_rules.grid_rejection_plan(price_out_of_range=True, attempts_used=1) == (
        grid_rules.GRID_RULE_REJECTION_RETRY_FIXED_PRICE,
    )
    assert grid_rules.GRID_RULE_REJECTION_REPEATS == 1


def test_после_второго_отказа_остановка_и_оповещение() -> None:
    assert grid_rules.grid_rejection_plan(price_out_of_range=True, attempts_used=2) == (
        grid_rules.GRID_RULE_REJECTION_STOP_WITH_ALERT,
    )


def test_иная_причина_отказа_не_имеет_права_на_повтор() -> None:
    assert grid_rules.grid_rejection_plan(price_out_of_range=False, attempts_used=1) == (
        grid_rules.GRID_RULE_REJECTION_STOP_WITH_ALERT,
    )


def test_повторов_ещё_не_было_число_отказывает_словом_данных() -> None:
    with pytest.raises(GridParamsDataError) as caught:
        grid_rules.grid_rejection_plan(price_out_of_range=True, attempts_used=0)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_REJECTION_ATTEMPTS_BELOW_ONE)


def test_число_попыток_не_число_и_причина_не_флаг_отказывают_двумя_словами() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_rejection_plan(price_out_of_range=True, attempts_used="1")
    assert str(caught.value).startswith(grid_rules.GRID_RULE_REJECTION_ATTEMPTS_NOT_NUMBER)
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_rejection_plan(price_out_of_range="цена", attempts_used=1)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_REJECTION_REASON_NOT_FLAG)


# --- `recenter on price move` -------------------------------------------------------------------


def test_перенос_таблицы_запрещён_при_исполненных_уровнях_и_запрете() -> None:
    assert grid_rules.grid_recenter_plan(
        grid_params(recenter_allow_if_filled=False), executed_levels_present=True
    ) == (grid_rules.GRID_RULE_RECENTER_FORBIDDEN_FILLED,)


def test_перенос_разрешён_флагом_или_без_исполненных_уровней() -> None:
    assert grid_rules.grid_recenter_plan(
        grid_params(recenter_allow_if_filled=True), executed_levels_present=True
    ) == (grid_rules.GRID_RULE_RECENTER_SUPERSEDE_AND_PLAN,)
    assert grid_rules.grid_recenter_plan(
        grid_params(recenter_allow_if_filled=False), executed_levels_present=False
    ) == (grid_rules.GRID_RULE_RECENTER_SUPERSEDE_AND_PLAN,)


def test_режимы_переноса_выведены_из_домена_параметров_без_второго_перечня() -> None:
    from packages.strategy_grid.params import GRID_PARAM_SPECS

    assert GRID_PARAM_SPECS["recenter_mode"].domain == grid_rules.GRID_RULE_RECENTER_MODES


def test_флаг_переноса_вне_рода_отказывает() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_recenter_plan(grid_params(), executed_levels_present="есть")
    assert str(caught.value).startswith(grid_rules.GRID_RULE_RECENTER_FLAG_NOT_FLAG)


# --- `token expired (401)` ----------------------------------------------------------------------


#: Разделение объёма остановки по контуру: **перечня контуров слой не заводит** —
#: поле `contour` читается рядом разбора `§5.1`, а имя боевого контура берётся у
#: `packages.common.config.Contour` тем же импортом, что у `params.py` (`ADR-087`).
#: Клетки: контур и число слов ответа — единственный боевой контур добавляет слово
#: остановки всех стратегий экземпляра.
GRID_RULE_TOKEN_ROWS: tuple[tuple[Contour, int], ...] = (
    (Contour.PRODUCTION, 3),
    (Contour.SANDBOX, 2),
    (Contour.PAPER, 2),
)
assert len(GRID_RULE_TOKEN_ROWS) == 3

#: Каждое внедоменное обращение к ситуации называется своим словом — общего слова
#: «не те аргументы» у слоя нет, и закрытый перечень сходится с реестром отказов
#: ошибочного обращения (приём закрытого перевода `REFUSAL_TO_NOTE` из `ADR-116`).
GRID_RULE_ARG_NOT_PARAMS: tuple[tuple[str, str, dict[str, object]], ...] = (
    ("grid_gap_plan", grid_rules.GRID_RULE_GAP_ARG_NOT_PARAMS, {"crossed_levels": True}),
    (
        "grid_volatility_plan",
        grid_rules.GRID_RULE_VOLATILITY_ARG_NOT_PARAMS,
        {"rsi": Decimal("75"), "price_now": Decimal("100"), "price_5m_ago": Decimal("99")},
    ),
    ("grid_drawdown_plan", grid_rules.GRID_RULE_DRAWDOWN_ARG_NOT_PARAMS, {}),
    (
        "grid_recenter_plan",
        grid_rules.GRID_RULE_RECENTER_ARG_NOT_PARAMS,
        {"executed_levels_present": True},
    ),
    (
        "grid_token_expired_plan",
        grid_rules.GRID_RULE_BROKER_ACCESS_ARG_NOT_PARAMS,
        {"broker_access_lost": True},
    ),
)
assert len(GRID_RULE_ARG_NOT_PARAMS) == 5


def _token_params(contour: Contour) -> GridParams:
    return parse_grid_params(full_declared(), contour=contour, commission_bps=Decimal("5"))


def test_токен_отвечает_разным_объёмом_остановки_по_контуру_перечня_не_заводя() -> None:
    common = (
        grid_rules.GRID_RULE_BROKER_ACCESS_NO_NEW_ORDERS,
        grid_rules.GRID_RULE_BROKER_ACCESS_ALERT_NEW_CREDENTIAL_REQUIRED,
    )
    for contour, expected_words in GRID_RULE_TOKEN_ROWS:
        plan = grid_rules.grid_token_expired_plan(_token_params(contour), broker_access_lost=True)
        assert len(plan) == expected_words
        blocked = grid_rules.GRID_RULE_BROKER_ACCESS_BLOCKED_ALL_CONTOUR_STRATEGIES
        if contour is Contour.PRODUCTION:
            assert plan == (blocked, *common)
        else:
            assert plan == common
            assert blocked not in plan
    source = inspect.getsource(grid_rules.grid_token_expired_plan)
    for banned in ("минут", "секунд", "число повторов"):
        assert banned not in source
    # второго перечня контуров в носителе нет: сравнение одно, литералов имён
    # контуров в модуле — ноль (то же по дереву носителя держит гейт `ADR-142`)
    assert source.count("== Contour.PRODUCTION.value") == 1
    whole = inspect.getsource(grid_rules)
    for literal in (
        f'"{Contour.PRODUCTION.value}"',
        f'"{Contour.SANDBOX.value}"',
        f'"{Contour.PAPER.value}"',
    ):
        assert literal not in whole


def test_каждая_внедоменная_позиция_параметров_называется_своим_словом() -> None:
    for function_name, word, extra in GRID_RULE_ARG_NOT_PARAMS:
        plan = getattr(grid_rules, function_name)
        with pytest.raises(GridParamsSetupError) as caught:
            plan({}, **extra)  # тип не GridParams — ошибочное обращение до вердикта
        assert str(caught.value).startswith(word)
    words = {word for _, word, _ in GRID_RULE_ARG_NOT_PARAMS}
    assert words <= set(grid_rules.GRID_RULE_SETUP_REFUSALS)


def test_ситуация_не_отвечает_вердиктом_на_неподтверждённую_потерю_доступа() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_token_expired_plan(
            _token_params(Contour.PRODUCTION), broker_access_lost=False
        )
    assert str(caught.value).startswith(grid_rules.GRID_RULE_BROKER_ACCESS_NOT_LOST)


def test_отказ_не_напечатает_вердикт_а_вердикт_не_станет_словом_отказа() -> None:
    # «что делать» (вердикт) и «почему отказали» (слово отказа) — разные закрытые
    # перечни: пересечения нет, и текст отказа несёт ровно своё слово из реестра.
    assert not set(grid_rules.GRID_RULE_REFUSALS) & set(grid_rules.GRID_RULE_VERDICTS)
    refusal_words = set(grid_rules.GRID_RULE_REFUSALS)

    def _word_tokens(text: str) -> set[str]:
        return {t for t in text.split(": ")[0].split() if t.startswith("GRID_RULE_")}

    for function_name, word, extra in GRID_RULE_ARG_NOT_PARAMS:
        plan = getattr(grid_rules, function_name)
        with pytest.raises(GridParamsSetupError) as caught:
            plan({}, **extra)
        tokens = _word_tokens(str(caught.value))
        assert tokens == {word}
        assert tokens <= refusal_words
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_token_expired_plan(_token_params(Contour.SANDBOX), broker_access_lost=False)
    assert _word_tokens(str(caught.value)) == {grid_rules.GRID_RULE_BROKER_ACCESS_NOT_LOST}
    for verdict in grid_rules.GRID_RULE_VERDICTS:
        assert verdict not in refusal_words


# --- границы обращения к слою --------------------------------------------------------------------


def test_обращение_не_с_параметрами_отказывает_пятью_словами() -> None:
    calls: dict[str, Callable[[], tuple[str, ...]]] = {
        grid_rules.GRID_RULE_GAP_ARG_NOT_PARAMS: lambda: grid_rules.grid_gap_plan(
            cast(GridParams, "params"), crossed_levels=1
        ),
        grid_rules.GRID_RULE_VOLATILITY_ARG_NOT_PARAMS: lambda: grid_rules.grid_volatility_plan(
            cast(GridParams, "params"),
            rsi=50,
            price_now=Decimal(1),
            price_5m_ago=Decimal(1),
        ),
        grid_rules.GRID_RULE_DRAWDOWN_ARG_NOT_PARAMS: lambda: grid_rules.grid_drawdown_plan(
            cast(GridParams, "params")
        ),
        grid_rules.GRID_RULE_RECENTER_ARG_NOT_PARAMS: lambda: grid_rules.grid_recenter_plan(
            cast(GridParams, "params"), executed_levels_present=False
        ),
        grid_rules.GRID_RULE_BROKER_ACCESS_ARG_NOT_PARAMS: lambda: grid_rules.grid_token_expired_plan(
            cast(GridParams, "params"), broker_access_lost=True
        ),
    }
    for word, call in calls.items():
        with pytest.raises(GridParamsSetupError) as caught:
            call()
        assert str(caught.value).startswith(word)


def test_пары_флагов_вне_рода_отказывают_двумя_словами() -> None:
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_recenter_plan(grid_params(), executed_levels_present=0)
    assert str(caught.value).startswith(grid_rules.GRID_RULE_RECENTER_FLAG_NOT_FLAG)
    with pytest.raises(GridParamsSetupError) as caught:
        grid_rules.grid_trading_halt_plan(minutes_to_clearing=1, cancel_before_clearing="да")
    assert str(caught.value).startswith(grid_rules.GRID_RULE_HALT_FLAG_NOT_FLAG)


# --- реестры слов и родство отказов ---------------------------------------------------------------


def test_каждое_отказывающее_слово_произнесено_телом_носителя() -> None:
    import ast

    tree = ast.parse(_rules_source())
    produced = {
        node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.id, str)
    }
    for word in grid_rules.GRID_RULE_REFUSALS:
        assert word in produced, word


def test_каждое_вердиктное_слово_произнесено_телом_носителя() -> None:
    import ast

    tree = ast.parse(_rules_source())
    produced = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    for word in grid_rules.GRID_RULE_VERDICTS:
        assert word in produced, word


def test_отметки_ленты_произносятся_литералами_а_имена_слов_значением_совпадают() -> None:
    import ast

    tree = ast.parse(_rules_source())
    constants = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    for mark in grid_rules.GRID_RULE_EVENT_MARKS:
        assert mark in constants, mark
    for word in grid_rules.GRID_RULE_REFUSALS + grid_rules.GRID_RULE_VERDICTS:
        assert getattr(grid_rules, word) == word, word


def test_родство_отказов_общее_и_правила_не_заводят_своих_классов() -> None:
    import ast

    tree = ast.parse(_rules_source())
    assert [node.name for node in tree.body if isinstance(node, ast.ClassDef)] == []
    for name in ("GridParamsDataError", "GridParamsSetupError"):
        assert getattr(grid_rules, name) is getattr(
            __import__("packages.strategy_grid.params", fromlist=[name]), name
        )


def _rules_source() -> str:
    from pathlib import Path

    return Path(grid_rules.__file__).read_text(encoding="utf-8")
