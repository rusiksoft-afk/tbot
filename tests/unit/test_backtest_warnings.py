"""Поведенческие проверки слоя кодов предупреждений `TZ` §11.4 (`T-506` `R1`, `ADR-062`).

Задача `T-506`: «UI бэктестов + предупреждения + запрет запуска при незакрытых предупреждениях»,
приёмка `REQ-backtest-03`. Здесь закрыта **оффлайн-половина**: четыре кода
(`FRAGILE`, `GAPS_IN_DATA`, `FORCED_EXITS`, `LOOKAHEAD_DISABLED`), посчитанные по следу прогона и по
вердикту устойчивости оптимизатора, и вердикт допуска. Страницы, хранения прогонов, графика эквити
и подтверждения оператора с записью в журнале здесь нет: носитель значения — позиция
`docs/HANDOFF.md §4`, слот Alembic `0009` не занимался.

Что держат эти проверки (и чего они не подменяют):

* **недоделанный замер не бывает чистым**: без следов `FORCED_EXITS` и `LOOKAHEAD_DISABLED` остаются
  `unmeasured` с причиной, а не «нулём выходов» и «допущения не просили» (приём `ADR-036`);
* **`FRAGILE` — следствие вердикта `§11.3`**: у слоя два прочтения вердикта (`overfit` → поднят,
  `stable` → снят), третьего порога в слое нет, а `unmeasured` переносит причины оптимизатора
  дословно (`ADR-061` п. 7);
* **`GAPS_IN_DATA` измерить нечем, и слой не делает вид**: ряд с разрывом и ряд без разрывов дают
  **тот же** исход `unmeasured`, но разные числа; `clear` этому коду слой не выдаёт ни при каком
  ряду (контракт читает ещё и источник `gaps_warning`);
* **`LOOKAHEAD_DISABLED` рождается из отказа движка**: `run_bars` запрещённый
  `bar_close_assumption` отвергает, и только повторный запуск после отказа — тот случай, который
  обязан быть напечатан оператору (`ADR-057` п. 5);
* **пометка `forced_exit` — единственное, по чему считается код**: синоним отвергается, потому что
  молча проигнорированная пометка и есть способ потерять предупреждение (`ADR-057` п. 5);
* **числа карточки неотделимы от полей**: `detail` называет те же числа, что и предмет, а
  усечённый след или след вне ряда — отказ, а не «предупреждений меньше».

Ряды и порты — общий носитель `tests/unit/backtest_rows.py`; модель исполнения на прогоне с
принудительным выходом — боевая `FillModel` (заглушка не показала бы позицию, против которой
сверяется объём выхода, `ADR-059` п. 6).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import timedelta
from decimal import Decimal
from typing import Final

import pytest

from packages.backtest import (
    BAR_CLOSE_ASSUMPTION,
    CLOSED_BARS_ONLY,
    AppliedForcedExit,
    BacktestRun,
    BacktestSetupError,
    FillModel,
    FillModelConfig,
)
from packages.backtest.optimizer import (
    MAX_NEIGHBOUR_DIFFERENCE_PERCENT,
    STABILITY_OVERFIT,
    STABILITY_STABLE,
    STABILITY_UNMEASURED,
    StabilityOutcome,
)
from packages.backtest.warnings import (
    PRODUCTION_USE_BLOCKED,
    PRODUCTION_USE_BOUNDARY,
    PRODUCTION_USE_CLEAN,
    PRODUCTION_USE_UNMEASURED,
    WARNING_CLEAR,
    WARNING_CODES,
    WARNING_DISCLAIMER,
    WARNING_FORCED_EXITS,
    WARNING_FRAGILE,
    WARNING_GAPS_IN_DATA,
    WARNING_LOOKAHEAD_DISABLED,
    WARNING_RAISED,
    WARNING_REASON_MODE_NOT_REPORTED,
    WARNING_REASON_NO_TRACES,
    WARNING_REASON_POINT_NOT_REPORTED,
    WARNING_REASON_SESSION_CARRIER_ABSENT,
    WARNING_UNMEASURED,
    RowGeometry,
    WarningItem,
    WarningReport,
    WarningSetupError,
    evaluate_warnings,
    forced_exit_warning,
    gaps_warning,
    look_ahead_warning,
    production_use_verdict,
    row_geometry,
    stability_warning,
)
from packages.indicators import Candle
from packages.strategy_engine import StrategyContext, StrategyDecision
from tests.unit.backtest_rows import (
    INTERVAL,
    BarSpec,
    ScriptStrategy,
    intent_of,
    nothing,
    rows_of,
    run_of,
)

ZERO: Final = Decimal("0")

#: Ряд как в проверке принудительного выхода: лимитная покупка по 95 проходима (`low` 90),
#: закрытие 105 — последняя доступная цена, по которой движок обязан закрыть позицию на границе
#: торгов (`§11.2`).
PLAIN: Final[tuple[BarSpec, ...]] = tuple(
    BarSpec(
        open=Decimal("100"),
        high=Decimal("110"),
        low=Decimal("90"),
        close=Decimal("105"),
        volume=100,
    )
    for _ in range(4)
)


def buy_on_first_bar(lots: int = 1) -> Callable[[StrategyContext], tuple[StrategyDecision, ...]]:
    """План: одна лимитная покупка на баре 0, дальше — названное молчание."""
    order = intent_of(lots=lots, limit_price=Decimal("95"))

    def plan(context: StrategyContext) -> tuple[StrategyDecision, ...]:
        if context.bar_index == 0:
            return (order,)
        return (nothing("на этом баре намерений нет"),)

    return plan


def fill_model() -> FillModel:
    """Тариф оператора: 10 б.п. с суммы сделки, без минимума (значений по умолчанию у модели нет)."""
    return FillModel(
        config=FillModelConfig(
            commission_flat_bps=10,
            commission_min_fee=ZERO,
            spread_source="constant_bps",
            spread_constant_bps=0,
        )
    )


def exit_run() -> tuple[tuple[Candle, ...], BacktestRun]:
    """Прогон с принудительным выходом: граница торгов — последняя свеча ряда (`§11.2`)."""
    rows = rows_of(PLAIN)
    return rows, run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar()),
        fill_model(),
        initial_cash=Decimal("100000"),
        interval_length=INTERVAL,
        last_trading_bar_ts=rows[-1].ts,
    )


def quiet_run() -> tuple[tuple[Candle, ...], BacktestRun]:
    """Прогон без принудительных выходов: граница торгов ряду не задавалась."""
    rows = rows_of(PLAIN)
    return rows, run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar()),
        fill_model(),
        initial_cash=Decimal("100000"),
        interval_length=INTERVAL,
    )


def stable_outcome(*, difference: str = "12") -> StabilityOutcome:
    return StabilityOutcome(
        state=STABILITY_STABLE,
        limit_percent=Decimal(MAX_NEIGHBOUR_DIFFERENCE_PERCENT),
        max_difference_percent=Decimal(difference),
        neighbours=(1, 2),
        reasons=(),
    )


def overfit_outcome(*, difference: str | None = "45") -> StabilityOutcome:
    return StabilityOutcome(
        state=STABILITY_OVERFIT,
        limit_percent=Decimal(MAX_NEIGHBOUR_DIFFERENCE_PERCENT),
        max_difference_percent=None if difference is None else Decimal(difference),
        neighbours=(1, 2),
        reasons=(),
    )


def unmeasured_outcome(*, reasons: tuple[str, ...] = ("SINGLE_POINT_GRID",)) -> StabilityOutcome:
    return StabilityOutcome(
        state=STABILITY_UNMEASURED,
        limit_percent=Decimal(MAX_NEIGHBOUR_DIFFERENCE_PERCENT),
        max_difference_percent=None,
        neighbours=(),
        reasons=reasons,
    )


def clear_item(
    code: str, *, measured: Decimal | None, unit: str | None, detail: str
) -> WarningItem:
    """Снятый код, собранный вручную: нужен ровно для того, чтобы видеть границу слоя."""
    return WarningItem(
        code=code,
        verdict=WARNING_CLEAR,
        measured=measured,
        unit=unit,
        reasons=(),
        detail=detail,
    )


# --- исход «не измерено» ----------------------------------------------------------------


def test_bez_sledov_kody_ne_nazyvayutsya_nulyom() -> None:
    """Ни одного следа — ни одного «нуля»: `FORCED_EXITS` и `LOOKAHEAD_DISABLED` не измерены.

    Это ровно тот дефект, который молча поднимает допуск: «выходов не было» и «след не принесли»
    печатаются одинаковым нулём, если слой их не различает (`ADR-036`: несостоявшийся замер не
    бывает зелёным).
    """
    rows = rows_of(PLAIN)
    report = evaluate_warnings(rows, interval_length=INTERVAL)
    assert report.item(WARNING_FORCED_EXITS).verdict == WARNING_UNMEASURED
    assert report.item(WARNING_FORCED_EXITS).measured is None
    assert report.item(WARNING_FORCED_EXITS).reasons == (WARNING_REASON_NO_TRACES,)
    assert report.item(WARNING_LOOKAHEAD_DISABLED).reasons == (WARNING_REASON_NO_TRACES,)
    assert report.item(WARNING_FRAGILE).reasons == (WARNING_REASON_POINT_NOT_REPORTED,)
    assert report.raised_codes == ()
    assert set(report.unmeasured_codes) == set(WARNING_CODES)
    assert report.production_use == PRODUCTION_USE_UNMEASURED
    assert report.row_geometry.holes == 0
    assert report.row_geometry.bars == len(PLAIN)


def test_ryad_bez_ryivov_ne_nazyvaet_propuskii_izmerennymi() -> None:
    """Равномерный ряд — не доказательство полноты: `GAPS_IN_DATA` остаётся `unmeasured`.

    `clear` означал бы «ряд полон», а различить выходной день и потерянную свечу может только
    носитель торговых сессий (`T-205`). Числа при этом настоящие: разрывов ноль.
    """
    rows = rows_of(PLAIN)
    report = evaluate_warnings(rows, interval_length=INTERVAL)
    item = report.item(WARNING_GAPS_IN_DATA)
    assert item.verdict == WARNING_UNMEASURED
    assert item.reasons == (WARNING_REASON_SESSION_CARRIER_ABSENT,)
    assert item.measured == ZERO
    assert item.unit == "missing_bars"


def test_ryad_s_ryivom_pechataet_chisla_no_ne_nazyvaetsya_propuskom() -> None:
    """Разрыв в 8 интервалов печатается числами и **не** меняет исход кода.

    Два прогона рядом (без разрыва и с разрывом) обязывают слой различать «факт геометрии» и
    «вывод о потере данных»: иначе предупреждение о пропусках стало бы предупреждением о выходных.
    """
    front = rows_of(PLAIN[:3])
    back = rows_of(PLAIN[3:], start=front[0].ts + 10 * INTERVAL)
    rows = front + back
    geometry = row_geometry(rows, interval_length=INTERVAL)
    assert (geometry.holes, geometry.missing_bars, geometry.largest_step_multiple) == (1, 7, 8)
    assert geometry.bars == len(PLAIN)

    item = gaps_warning(geometry)
    assert item.verdict == WARNING_UNMEASURED
    assert item.reasons == (WARNING_REASON_SESSION_CARRIER_ABSENT,)
    assert item.measured == Decimal(7)
    assert "1" in item.detail
    assert "7" in item.detail
    assert "8" in item.detail
    assert "T-205" in item.detail


def test_nemereno_bez_prichiny_otvergaetsya() -> None:
    """`unmeasured` без причины — отказ: у слоя нет права называть причину «не знаю»."""
    with pytest.raises(WarningSetupError, match="без причины"):
        WarningItem(
            code=WARNING_FORCED_EXITS,
            verdict=WARNING_UNMEASURED,
            measured=None,
            unit=None,
            reasons=(),
            detail="проверка",
        )


def test_prichina_vne_zakrytogo_perechnya_otvergaetsya() -> None:
    """Размытая причина (`NOT_MEASURED`) не проходит: перечень причин закрыт."""
    with pytest.raises(WarningSetupError, match="вне закрытого перечня"):
        WarningItem(
            code=WARNING_FRAGILE,
            verdict=WARNING_UNMEASURED,
            measured=None,
            unit=None,
            reasons=("NOT_MEASURED",),
            detail="проверка",
        )


# --- `FORCED_EXITS` ---------------------------------------------------------------------


def test_prinuditelnyy_vyhod_podnimaet_kod_s_chislom() -> None:
    """Пометка `forced_exit` из следа движка поднимает код и называет число.

    Прогон построен боевой `FillModel` и реальной границей торгов: код обязан считаться по
    настоящему следу, а не по подставной строке (`ADR-059` п. 6).
    """
    rows, run = exit_run()
    report = evaluate_warnings(
        rows,
        interval_length=INTERVAL,
        runs=(run,),
        requested_look_ahead_mode=CLOSED_BARS_ONLY,
    )
    item = report.item(WARNING_FORCED_EXITS)
    assert item.verdict == WARNING_RAISED
    assert item.measured == Decimal(1)
    assert item.measured == Decimal(len(run.forced_exits))
    assert item.unit == "count"
    assert "forced_exit" in item.detail
    assert run.forced_exits[0].marker == "forced_exit"


def test_progon_bez_vyhodov_nazyvaet_nol() -> None:
    """Прогон без границы торгов: код снят, и ноль назван измеренным числом, а не пустотой."""
    _, run = quiet_run()
    item = forced_exit_warning((run,))
    assert item.verdict == WARNING_CLEAR
    assert item.measured == ZERO
    assert run.forced_exits == ()


def test_chuzhaya_pometka_vyhoda_otvergaetsya() -> None:
    """Пометка-синоним — отказ слоя: молча проигнорировать её — значит потерять предупреждение."""
    _, run = quiet_run()
    fake = replace(run, forced_exits=(_exit_row(marker="liquidation"),))
    with pytest.raises(WarningSetupError, match="не равна `forced_exit`"):
        forced_exit_warning((fake,))


def test_lishnie_vyhody_skadyvayutsya_po_vsem_progonam() -> None:
    """Число кода — сумма по всем принесённым прогонам, а не «один прогон»."""
    rows_a, run_a = exit_run()
    rows_b, run_b = exit_run()
    second = replace(run_b, uid="INSTR-M1-B")
    item = forced_exit_warning((run_a, second))
    assert item.verdict == WARNING_RAISED
    assert item.measured == Decimal(2)
    assert rows_a == rows_b


def _exit_row(*, marker: str) -> AppliedForcedExit:
    return AppliedForcedExit(
        bar_index=3,
        bar_ts=rows_of(PLAIN)[-1].ts,
        marker=marker,
        price=Decimal("105"),
        lots=1,
        commission=Decimal("0.11"),
    )


# --- след обязан совпадать с рядом ------------------------------------------------------


def test_usechonnyy_sled_otvergaetsya() -> None:
    """Усечённый след — отказ: без строк фаз предупреждение считалось бы по недоделанному следу."""
    rows, run = quiet_run()
    truncated = replace(run, phase_trace=run.phase_trace[:-3])
    with pytest.raises(WarningSetupError, match="усечённый след"):
        evaluate_warnings(rows, interval_length=INTERVAL, runs=(truncated,))


def test_sled_vne_ryada_otvergaetsya() -> None:
    """Ряд короче прогона — отказ: числа разрывов считались бы по чужому ряду."""
    rows, run = quiet_run()
    with pytest.raises(WarningSetupError, match="баров следа вне ряда"):
        evaluate_warnings(rows[:2], interval_length=INTERVAL, runs=(run,))


def test_interval_ryada_ne_ravnyy_intervalu_progona_otvergaetsya() -> None:
    """Ряд другого интервала — отказ: «тот же ряд» обязан быть названным, а не похожим."""
    rows, run = quiet_run()
    other = tuple(replace(row, interval="5m") for row in rows)
    with pytest.raises(WarningSetupError, match="не равен интервалу ряда"):
        evaluate_warnings(other, interval_length=INTERVAL, runs=(run,))


def test_odinakovye_uid_sledov_otvergaetsya() -> None:
    """Один и тот же `uid` дважды: предупреждение посчитало бы один след дважды."""
    rows, run = quiet_run()
    with pytest.raises(WarningSetupError, match="одинаковые `uid`"):
        evaluate_warnings(rows, interval_length=INTERVAL, runs=(run, run))


# --- `LOOKAHEAD_DISABLED` --------------------------------------------------------------


def test_zaproshennoe_dopuscenie_podnimaet_kod_posle_otka_dvizhka() -> None:
    """Запрошенное `bar_close_assumption` поднимает код: движок его отверг, а числа остались.

    Первая половина проверки — отказ движка (`ADR-057` п. 5), вторая — повторный запуск с
    разрешённым режимом: оператор обязан увидеть, что сделки посчитаны не по запрошенному
    сценарию. Без первой половины проверка становится безразличной к запрету.
    """
    rows = rows_of(PLAIN)
    with pytest.raises(BacktestSetupError, match="bar_close_assumption"):
        run_of(
            rows,
            ScriptStrategy(plan=buy_on_first_bar()),
            fill_model(),
            initial_cash=Decimal("100000"),
            interval_length=INTERVAL,
            look_ahead_mode=BAR_CLOSE_ASSUMPTION,
        )
    run = run_of(
        rows,
        ScriptStrategy(plan=buy_on_first_bar()),
        fill_model(),
        initial_cash=Decimal("100000"),
        interval_length=INTERVAL,
    )
    assert run.look_ahead_mode == CLOSED_BARS_ONLY
    item = look_ahead_warning((run,), requested_look_ahead_mode=BAR_CLOSE_ASSUMPTION)
    assert item.verdict == WARNING_RAISED
    assert item.measured is None
    assert item.unit is None
    assert "bar_close_assumption" in item.detail


def test_sovpadenie_zaprosa_i_progona_snyaet_kod() -> None:
    """Запрошен ровно тот режим, что исполнен: код снят, без причины и без числа."""
    _, run = quiet_run()
    item = look_ahead_warning((run,), requested_look_ahead_mode=CLOSED_BARS_ONLY)
    assert item.verdict == WARNING_CLEAR
    assert item.reasons == ()
    assert item.measured is None


def test_nenazvannyy_zaproshennyy_rezhim_ne_chitaetsya_kak_chistyy() -> None:
    """Вызывающий слой не назвал запрошенный режим — `unmeasured`, а не «допущения не просили»."""
    _, run = quiet_run()
    item = look_ahead_warning((run,), requested_look_ahead_mode=None)
    assert item.verdict == WARNING_UNMEASURED
    assert item.reasons == (WARNING_REASON_MODE_NOT_REPORTED,)


def test_neznakomoe_imya_rezhima_otvergaetsya() -> None:
    """Опечатка в имени режима не должна читаться ни как «чисто», ни как «выключено»."""
    _, run = quiet_run()
    with pytest.raises(WarningSetupError, match="вне перечня"):
        look_ahead_warning((run,), requested_look_ahead_mode="close_assumption")


def test_progony_v_raznykh_rezhimakh_otvergayutsya() -> None:
    """Прогоны в разных режимах — отказ: у предупреждения нет ответа «какой из прогонов»."""
    _, run_a = quiet_run()
    _, run_b = quiet_run()
    mixed = replace(run_b, uid="INSTR-M1-B", look_ahead_mode=BAR_CLOSE_ASSUMPTION)
    with pytest.raises(WarningSetupError, match="в разных режимах"):
        look_ahead_warning((run_a, mixed), requested_look_ahead_mode=CLOSED_BARS_ONLY)


# --- `FRAGILE` как следствие вердикта --------------------------------------------------


def test_FRAGILE_za_overfit_podnyat_i_nazyvaet_otklonenie() -> None:
    """Вердикт `overfit` поднимает код с отклонением оптимизатора: второго порога в слое нет."""
    item = stability_warning(overfit_outcome())
    assert item.verdict == WARNING_RAISED
    assert item.measured == Decimal(45)
    assert item.unit == "percent"
    assert str(MAX_NEIGHBOUR_DIFFERENCE_PERCENT) in item.detail
    assert "45" in item.detail


def test_FRAGILE_pri_stable_snyat() -> None:
    """Вердикт `stable` снимает код, и снятие названо измеренным отклонением."""
    item = stability_warning(stable_outcome())
    assert item.verdict == WARNING_CLEAR
    assert item.measured == Decimal(12)
    assert item.reasons == ()


def test_FRAGILE_perenosit_prichiny_optimizatora_doslovno() -> None:
    """Причины неизмеренного вердикта переносятся из отчёта поиска, а не сочиняются заново.

    Иначе оператор читал бы в карточке одно слово, а в отчёте поиска — другое, и сверить «почему
    правило не отработало» было бы нечем.
    """
    outcome = unmeasured_outcome(reasons=("NEIGHBOURS_NOT_DEFINED_BY_SAMPLE", "BASE_VALUE_ZERO"))
    item = stability_warning(outcome)
    assert item.verdict == WARNING_UNMEASURED
    assert item.reasons == outcome.reasons
    assert item.measured is None


def test_FRAGILE_bez_tochki_poiska_ne_izmeren() -> None:
    """Прогону не сопоставлена точка поиска: код не измерен с названной причиной."""
    item = stability_warning(None)
    assert item.verdict == WARNING_UNMEASURED
    assert item.reasons == (WARNING_REASON_POINT_NOT_REPORTED,)


def test_unmeasured_verdict_bez_prichiny_otvergaetsya() -> None:
    """`unmeasured` вердикт без причины — отказ: слой не вправе придумывать её за оптимизатор."""
    with pytest.raises(WarningSetupError, match="без причины"):
        stability_warning(unmeasured_outcome(reasons=()))


def test_overfit_bez_chisla_otvergaetsya() -> None:
    """`overfit` без измеренного отклонения — отказ: поднятый код обязан называть число."""
    with pytest.raises(WarningSetupError, match="без измеренного отклонения"):
        stability_warning(overfit_outcome(difference=None))


def test_raised_pri_edinice_bez_chisla_otvergaetsya() -> None:
    """Поднятый код при наличии единицы, но без числа, собран быть не может."""
    with pytest.raises(WarningSetupError, match="без числа"):
        WarningItem(
            code=WARNING_FRAGILE,
            verdict=WARNING_RAISED,
            measured=None,
            unit="percent",
            reasons=(),
            detail="проверка",
        )


def test_edinica_koda_ne_podstavlyaetsya() -> None:
    """Единица закреплена за кодом: `ratio` вместо `percent` — отказ."""
    with pytest.raises(WarningSetupError, match="не равна закреплённой"):
        WarningItem(
            code=WARNING_FRAGILE,
            verdict=WARNING_RAISED,
            measured=Decimal(45),
            unit="ratio",
            reasons=(),
            detail="проверка",
        )


def test_u_lookahead_net_izmerennogo_chisla() -> None:
    """У `LOOKAHEAD_DISABLED` числа нет: подставленная единица — отказ."""
    with pytest.raises(WarningSetupError, match="нет измеренного числа"):
        WarningItem(
            code=WARNING_LOOKAHEAD_DISABLED,
            verdict=WARNING_RAISED,
            measured=Decimal(1),
            unit="count",
            reasons=(),
            detail="проверка",
        )


def test_chislo_bez_edinicy_ne_sobiraetsya_ni_dlya_odnogo_koda() -> None:
    """Число без единицы не собирается ни для одного кода — посылка запасной ветви веб-слоя.

    `apps/web/routes/backtests.py: _measured_text` держит ветвь «число есть, единицы нет»
    страховкой, которой носитель не производит: у кода без единицы (`LOOKAHEAD_DISABLED`) числа
    нет вовсе, а у трёх кодов с закреплённой единицей `unit=None` рядом с числом отвергается
    (`ADR-062`). Матрица подмен исходного кода слоя (срез `ADR-117`, ряд `P047`) показала, что
    снятие тела этой ветви не красит ни одной пробы страницы: ветвь недостижима на законных
    рядах. Проба держит именно посылку — иначе «недостижимая страховка» перестала бы быть
    недостижимой молча, а страница начала бы печатать число с пустой единицей.
    """
    for код, число, исход in (
        (WARNING_FRAGILE, Decimal(45), WARNING_RAISED),
        (WARNING_GAPS_IN_DATA, ZERO, WARNING_CLEAR),
        (WARNING_FORCED_EXITS, ZERO, WARNING_CLEAR),
    ):
        with pytest.raises(WarningSetupError, match="не равна закреплённой"):
            WarningItem(
                code=код,
                verdict=исход,
                measured=число,
                unit=None,
                reasons=(),
                detail="проверка: единица снята рядом с числом",
            )
    with pytest.raises(WarningSetupError, match="нет измеренного числа"):
        WarningItem(
            code=WARNING_LOOKAHEAD_DISABLED,
            verdict=WARNING_CLEAR,
            measured=Decimal(1),
            unit=None,
            reasons=(),
            detail="проверка: у этого кода числа нет ни с единицей, ни без",
        )


# --- допуск `REQ-backtest-03` ----------------------------------------------------------


def test_dopusk_zablokirovan_podnyatym_preduprezhdeniem() -> None:
    """Поднятое предупреждение блокирует допуск; перечень поднятых назван кодами `§11.4`."""
    rows, run = exit_run()
    report = evaluate_warnings(
        rows,
        interval_length=INTERVAL,
        runs=(run,),
        stability=stable_outcome(),
        requested_look_ahead_mode=CLOSED_BARS_ONLY,
    )
    assert report.production_use == PRODUCTION_USE_BLOCKED
    assert report.raised_codes == (WARNING_FORCED_EXITS,)
    assert report.unmeasured_codes == (WARNING_GAPS_IN_DATA,)
    assert report.item(WARNING_FRAGILE).verdict == WARNING_CLEAR


def test_dopusk_ne_chist_kogda_chto_to_ne_izmereno() -> None:
    """Ни одного поднятого, но есть немереное: прогон нельзя назвать «без предупреждений»."""
    rows, run = quiet_run()
    report = evaluate_warnings(
        rows,
        interval_length=INTERVAL,
        runs=(run,),
        stability=stable_outcome(),
        requested_look_ahead_mode=CLOSED_BARS_ONLY,
    )
    assert report.production_use == PRODUCTION_USE_UNMEASURED
    assert report.raised_codes == ()
    assert report.unmeasured_codes == (WARNING_GAPS_IN_DATA,)


def test_chistyy_dopusk_opredelen_no_sloyu_nedosyagaem() -> None:
    """Третий исход гейта определён, но достижим только когда измерим `GAPS_IN_DATA`.

    Проверка собирает четыре снятых кода вручную и показывает, что `no_warnings_raised` —
    следствие исходов, а не «состояние по умолчанию». Она же называет границу слоя: `clear` для
    `GAPS_IN_DATA` можно подставить только руками, а `gaps_warning` его не выдаёт (контракт читает
    источник функции, `ADR-062`).
    """
    items = (
        clear_item(
            WARNING_FRAGILE,
            measured=Decimal(12),
            unit="percent",
            detail="вручную собрано: этот код измерим",
        ),
        clear_item(
            WARNING_GAPS_IN_DATA,
            measured=ZERO,
            unit="missing_bars",
            detail="вручную собрано: носителя торговых сессий нет",
        ),
        clear_item(
            WARNING_FORCED_EXITS,
            measured=ZERO,
            unit="count",
            detail="вручную собрано: след без выходов",
        ),
        clear_item(
            WARNING_LOOKAHEAD_DISABLED,
            measured=None,
            unit=None,
            detail="вручную собрано: запрос совпал с прогоном",
        ),
    )
    assert production_use_verdict(items) == PRODUCTION_USE_CLEAN

    geometry = row_geometry(rows_of(PLAIN), interval_length=INTERVAL)
    assert (
        production_use_verdict((items[0], gaps_warning(geometry), items[2], items[3]))
        == PRODUCTION_USE_UNMEASURED
    )
    # Отчёт — то, что читает UI: собрать в нём «ряд полон» нельзя даже руками, пока код стоит
    # в `WARNING_UNMEASURABLE_CODES`.
    with pytest.raises(WarningSetupError, match="не измеримы и не могут быть сняты"):
        WarningReport(
            items=items,
            production_use=PRODUCTION_USE_CLEAN,
            row_geometry=geometry,
            boundary=PRODUCTION_USE_BOUNDARY,
        )


def test_kody_pechatayutsya_v_poryadke_stroki_TZ() -> None:
    """Порядок кодов в отчёте — порядок перечня `§11.4`, а не алфавит."""
    rows = rows_of(PLAIN)
    report = evaluate_warnings(rows, interval_length=INTERVAL)
    assert tuple(item.code for item in report.items) == WARNING_CODES
    assert WARNING_CODES[0] == WARNING_FRAGILE
    assert report.item(WARNING_GAPS_IN_DATA) is report.items[1]


def test_chuzhogo_koda_v_otchyote_ne_sushchestvuet() -> None:
    """`SUSPECT_MISMATCH` — код `§11.5`, а не `§11.4`: слой его не ищет и не печатает."""
    rows = rows_of(PLAIN)
    report = evaluate_warnings(rows, interval_length=INTERVAL)
    with pytest.raises(WarningSetupError, match="вне перечня"):
        report.item("SUSPECT_MISMATCH")


def test_otchet_ne_pereopredelyaet_granicu_dopusk() -> None:
    """Граница «слой не закрывает предупреждения» вызывающим слоем не переписывается."""
    rows = rows_of(PLAIN)
    base = evaluate_warnings(rows, interval_length=INTERVAL)
    with pytest.raises(WarningSetupError, match="не обязана переписываться"):
        replace(base, boundary="оператор подтвердил — предупреждения закрыты")
    assert base.boundary == PRODUCTION_USE_BOUNDARY
    assert "истории" in WARNING_DISCLAIMER
    assert "реальной торговле" in WARNING_DISCLAIMER


def test_geometriya_perevernutogo_ryada_otvergaetsya() -> None:
    """Перевёрнутая пара границ и «пропуски без разрывов» — отказ геометрии."""
    geometry = row_geometry(rows_of(PLAIN), interval_length=INTERVAL)
    with pytest.raises(WarningSetupError, match="перевёрнуты"):
        replace(geometry, first_bar_ts=geometry.last_bar_ts, bars=2)
    with pytest.raises(WarningSetupError, match="противоречит геометрии"):
        replace(geometry, holes=0, missing_bars=3)


def test_nevozrastayushchiy_ryad_otvergaetsya() -> None:
    """Свеча, идущая в ряду позже предыдущей по позиции, но не по времени, — дефект загрузки."""
    rows = rows_of(PLAIN)
    swapped: Sequence[Candle] = (rows[0], rows[2], rows[1], rows[3])
    with pytest.raises(WarningSetupError, match="не возрастает"):
        row_geometry(swapped, interval_length=INTERVAL)


def test_pustoy_ryad_i_nepolozhitelnyy_interval_otvergayutsya() -> None:
    """Пустой ряд и неположительный интервал — отказ до отчёта, а не «ноль предупреждений»."""
    with pytest.raises(WarningSetupError, match="пустой ряд"):
        row_geometry((), interval_length=INTERVAL)
    with pytest.raises(WarningSetupError, match="положительной"):
        row_geometry(rows_of(PLAIN), interval_length=timedelta(0))
    with pytest.raises(WarningSetupError, match="положительной"):
        evaluate_warnings(rows_of(PLAIN), interval_length=timedelta(minutes=-5))
    with pytest.raises(WarningSetupError, match="геометрия пустого ряда"):
        RowGeometry(
            bars=0,
            first_bar_ts=rows_of(PLAIN)[0].ts,
            last_bar_ts=rows_of(PLAIN)[0].ts,
            interval_length=INTERVAL,
            holes=0,
            missing_bars=0,
            largest_step_multiple=0,
        )


def test_otkaz_proishodit_do_polovinchatogo_otcheta() -> None:
    """Плохие входы не оставляют отчёта: отказ предшествует посчитанным кодам."""
    rows, run = quiet_run()
    with pytest.raises(WarningSetupError):
        evaluate_warnings(
            rows[:2],
            interval_length=INTERVAL,
            runs=(run,),
            stability=overfit_outcome(),
        )


def test_preduprezhdeniya_ne_izobrazhayut_hranenie_i_zhurnal() -> None:
    """Отчёт — значения в памяти: имени таблицы-носителя и журнала в нём нет.

    Половина `T-506` с хранением прогонов и страница ждут решения заказчика о носителе значения
    (`docs/HANDOFF.md §4`); срез не изображает ни хранение, ни подтверждение оператора.
    """
    rows = rows_of(PLAIN)
    report = evaluate_warnings(rows, interval_length=INTERVAL)
    text = repr(report)
    for needle in ("backtest_runs", "backtest_metrics", "audit_log", "INSERT", "0009"):
        assert needle not in text, f"носитель значения заведён раньше времени: {needle}"
    assert isinstance(report, WarningReport)


# --- защиты формы: каждый отказ назван и проверен ---------------------------------------


def plain_geometry() -> RowGeometry:
    """Корректная геометрия ряда без разрывов: базы проб на защиту по одному полю достаточно."""
    return row_geometry(rows_of(PLAIN), interval_length=INTERVAL)


def test_geometriya_pustogo_ryada_otvergaetsya() -> None:
    """`bars = 0`: геометрию нечем печатать, а «разрывов нет» — вывод из пустоты."""
    with pytest.raises(WarningSetupError, match="пустого ряда"):
        RowGeometry(
            bars=0,
            first_bar_ts=rows_of(PLAIN)[0].ts,
            last_bar_ts=rows_of(PLAIN)[-1].ts,
            interval_length=INTERVAL,
            holes=0,
            missing_bars=0,
            largest_step_multiple=0,
        )


def test_geometriya_s_perevyornutymi_granicami_otvergaetsya() -> None:
    """Последняя свеча раньше первой: числа шагов были бы числами без смысла."""
    with pytest.raises(WarningSetupError, match="границы ряда перевёрнуты"):
        replace(plain_geometry(), last_bar_ts=rows_of(PLAIN)[0].ts)


def test_geometriya_s_nepolozhitelnym_interervalom_otvergaetsya() -> None:
    """Интервал ноль: деление шага на интервал — это деление на ноль, замаскированное под геометрию."""
    with pytest.raises(WarningSetupError, match="положительной"):
        replace(plain_geometry(), interval_length=timedelta(0))


def test_geometriya_s_otricatelennym_schetchikom_otvergaetsya() -> None:
    """Отрицательный счётчик разрывов — отказ, а не «разрывов меньше»."""
    with pytest.raises(WarningSetupError, match="целым неотрицательным"):
        replace(plain_geometry(), holes=-1)


def test_geometriya_s_propuskami_bez_ryivov_otvergaetsya() -> None:
    """Пропущенные бары при нулевом числе разрывов противоречат самой геометрии."""
    with pytest.raises(WarningSetupError, match="пропуски без разрывов"):
        replace(plain_geometry(), missing_bars=3)


def test_predmet_s_chuzhim_kodom_otvergaetsya() -> None:
    """Код `§11.5` (`SUSPECT_MISMATCH`) вне перечня `§11.4`: слой не принимает чужих написаний."""
    with pytest.raises(WarningSetupError, match="вне перечня"):
        WarningItem(
            code="SUSPECT_MISMATCH",
            verdict=WARNING_CLEAR,
            measured=ZERO,
            unit="percent",
            reasons=(),
            detail="SUSPECT_MISMATCH: 0 percent",
        )


def test_predmet_s_chuzhim_ishodom_otvergaetsya() -> None:
    """`warn` похоже на правду и ровно поэтому его быть не должно: исходов три, и они закрыты."""
    with pytest.raises(WarningSetupError, match="вне перечня"):
        WarningItem(
            code=WARNING_FRAGILE,
            verdict="warn",
            measured=ZERO,
            unit="percent",
            reasons=(),
            detail="FRAGILE: warn",
        )


def test_snyatyy_kod_ne_byvaet_s_prichinoy() -> None:
    """`clear` с причиной — два утверждения в одном предмете: снят и «не измерено»."""
    with pytest.raises(WarningSetupError, match="не бывает с причиной"):
        WarningItem(
            code=WARNING_FORCED_EXITS,
            verdict=WARNING_CLEAR,
            measured=ZERO,
            unit="count",
            reasons=(WARNING_REASON_NO_TRACES,),
            detail="FORCED_EXITS: 0 count",
        )


def test_podnyatyy_kod_ne_nuzhdaetsya_v_prichine() -> None:
    """Поднятое предупреждение обязано называть число, а не оправдание."""
    with pytest.raises(WarningSetupError, match="не нуждается в причине"):
        WarningItem(
            code=WARNING_FORCED_EXITS,
            verdict=WARNING_RAISED,
            measured=Decimal(2),
            unit="count",
            reasons=(WARNING_REASON_NO_TRACES,),
            detail="FORCED_EXITS: 2 count",
        )


def test_podnyatyy_kod_s_nulevym_chislom_otvergaetsya() -> None:
    """«Поднято: 0» — тот же дефект, что и молчание: код обязан назвать положительное число."""
    with pytest.raises(WarningSetupError, match="положительное число"):
        WarningItem(
            code=WARNING_FORCED_EXITS,
            verdict=WARNING_RAISED,
            measured=ZERO,
            unit="count",
            reasons=(),
            detail="FORCED_EXITS: 0 count",
        )


def test_pustaya_stroka_dlya_kartochki_otvergaetsya() -> None:
    """Пустой `detail`: предмет с числом и без строки не что напечатать в карточке."""
    with pytest.raises(WarningSetupError, match="пустая строка"):
        WarningItem(
            code=WARNING_FORCED_EXITS,
            verdict=WARNING_CLEAR,
            measured=ZERO,
            unit="count",
            reasons=(),
            detail="   ",
        )


def _report() -> WarningReport:
    """Отчёт на ряду без разрывов и без следов: база для проб на формы отказа отчёта."""
    return evaluate_warnings(rows_of(PLAIN), interval_length=INTERVAL)


def test_otchet_bez_odnogo_koda_otvergaetsya() -> None:
    """Три кода вместо четырёх: «предупреждений нет» без одного кода — не вывод."""
    report = _report()
    with pytest.raises(WarningSetupError, match="набор кодов разошёлся"):
        replace(report, items=report.items[:3])


def test_otchet_s_chuzhim_verdiktom_dopuska_otvergaetsya() -> None:
    """`ok` — вне закрытого перечня вердиктов допуска (`REQ-backtest-03`)."""
    with pytest.raises(WarningSetupError, match="вердикт допуска"):
        replace(_report(), production_use="ok")


def test_verdik_dopuska_nelzya_vypisat_ryadom_s_ishodami() -> None:
    """Вердикт выводится из исходов кодов, а не вписывается рядом: «заблокирован» без поднятых — отказ."""
    report = _report()
    assert report.production_use == PRODUCTION_USE_UNMEASURED
    with pytest.raises(WarningSetupError, match="не следует из исходов"):
        replace(report, production_use=PRODUCTION_USE_BLOCKED)


def test_stable_bez_izmerennogo_otkloneniya_otvergaetsya() -> None:
    """`stable` без измеренного отклонения: снять код можно только по числу (`ADR-061` п. 8)."""
    with pytest.raises(WarningSetupError, match="без измеренного отклонения"):
        stability_warning(replace(stable_outcome(), max_difference_percent=None))


def test_overfit_bez_izmerennogo_otkloneniya_otvergaetsya() -> None:
    """`overfit` без числа: код поднялся бы без числа в карточке — ровно то, что запрещает `§11.4`."""
    with pytest.raises(WarningSetupError, match="без измеренного отклонения"):
        stability_warning(overfit_outcome(difference=None))


def test_chuzhogo_sostoyaniya_ustoychivosti_ne_byvaet() -> None:
    """Состояние вне перечня оптимизатора — отказ слоя, а не «не измерено» по умолчанию."""
    with pytest.raises(WarningSetupError, match="вне перечня оптимизатора"):
        stability_warning(replace(stable_outcome(), state="almost_stable"))


def test_progon_ne_v_razreshennom_dlya_M1_rezhime_otvergaetsya() -> None:
    """След в запрещённом режиме не бывает «предупреждением о выключенном допущении»: такого прогона движок не исполняет."""
    _, run = quiet_run()
    alien = replace(run, look_ahead_mode=BAR_CLOSE_ASSUMPTION)
    with pytest.raises(WarningSetupError, match="вне разрешённого для стратегий M1"):
        look_ahead_warning((alien,), requested_look_ahead_mode=BAR_CLOSE_ASSUMPTION)


def test_geyt_chuzhogo_nabora_kodov_ne_schitaet() -> None:
    """Гейт не выводит вердикт по неполному набору: четыре кода — часть требования `§11.4`."""
    report = _report()
    with pytest.raises(WarningSetupError, match="набор кодов разошёлся"):
        production_use_verdict(report.items[:3])


def test_odna_svecha_daet_geometriyu_bez_shagov() -> None:
    """Один бар: шагов нет вовсе, и «разрывов нет» — следствие отсутствия шагов, а не полноты ряда."""
    geometry = row_geometry(rows_of(PLAIN)[:1], interval_length=INTERVAL)
    assert geometry.bars == 1
    assert geometry.holes == 0
    assert geometry.missing_bars == 0
    assert geometry.largest_step_multiple == 0
    assert geometry.first_bar_ts == geometry.last_bar_ts
    item = gaps_warning(geometry)
    assert item.verdict == WARNING_UNMEASURED
    assert item.reasons == (WARNING_REASON_SESSION_CARRIER_ABSENT,)


def test_naibolshiy_shag_imeryaetsya_po_narastayushchim_ryivam() -> None:
    """Два разрыва, второй меньше первого: «наибольший шаг» обязан остаться числом первого.

    Ряд с одним разрывом не различает `max` и «последний шаг»: подмена `largest = шаг` (без
    сравнения) на нём зелёная, а карточка на реальном ряду напечатала бы неверную геометрию.
    """
    front = rows_of(PLAIN[:2])
    middle = rows_of(PLAIN[2:3], start=front[-1].ts + 3 * INTERVAL)
    back = rows_of(PLAIN[3:], start=middle[-1].ts + 2 * INTERVAL)
    rows = front + middle + back
    geometry = row_geometry(rows, interval_length=INTERVAL)
    assert geometry.holes == 2
    assert geometry.missing_bars == 3
    assert geometry.largest_step_multiple == 3
    assert geometry.bars == len(PLAIN)
