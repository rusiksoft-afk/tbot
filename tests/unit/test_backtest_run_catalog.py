"""Файловый носитель значения прогона бэктеста (`T-506` срез `R2a`, `ADR-080`).

Задача `T-506` требует карточки прогона и истории прогонов (`TZ` §9.3 п. 19, §11.4), а значения
прогона нигде не хранились: `ADR-060` п. 2 и п. 12 называли это прямо. Основание носителя —
**ответ заказчика** из пакета позиций `docs/HANDOFF.md §4` (ask
`1f659ffe-0968-44bd-8193-b119a51c03b3`): файловый каталог на диске, а не таблица; слот Alembic
`0009` под него не занимается.

Что доказывают проверки:

* круг «записать → прочесть» сохраняет числа, единицы, формулы и **причины отсутствия**
  (отсутствие значения не превращается в ноль), а прочитанные числа остаются `Decimal`;
* запись читается только целиком: незнакомый ключ, пропавший ключ раздела, чужая версия формы,
  выпавшая метрика, удвоенная метрика, лишнее имя метрики, дубли рядов/параметров/полей модели,
  перестановка кодов предупреждений, незнакомый род значения — отказ, а не половинчатое значение;
* отпечатки ловят подмену чисел результата и подмену половины входа **независимо** друг от
  друга, и хранятся в самой записи;
* имя прогона — ключ каталога: его грамматика работает до обращения к файловой системе, отказ не
  создаёт каталогов, повторная публикация того же имени отвергается, а «записи нет» и
  «запись битая» — разные отказы;
* значения на стыке (ряд ↔ отчёт метрик ↔ геометрия предупреждений) обязаны сходиться: иначе
  «запись прогона» собирается из кусков двух прогонов;
* `float`, структура в параметрах, изменяемый словарь параметров, момент без часового пояса,
  дробный интервал и имя параметра про секрет отвергаются;
* три исхода воспроизводимости различимы, причём исход «входы различаются» называет, **что
  именно** различилось, а версия формы метрик отделяет прогоны друг от друга;
* каталог читается полностью (посторонний файл и пустой каталог прогона — отказ), история
  упорядочена по моменту записи, а счётчики держат закрытый набор **со всеми нулями**.

Чего проверки сознательно не доказывают (названные границы, а не недоделка): страниц консоли в
этом срезе нет — `apps/web/routes/backtests.py` отсутствует и носитель из процесса никто не
читает; таблиц схемы и слотов Alembic нет; состояния «предупреждение закрыто» и подтверждения
оператора нет; строк сделок и пар «in-sample против out-of-sample» нет. Всё это названо
оформлением среза.

Ряды, прогоны и общих носитель даёт `tests/unit/backtest_rows.py`; отчёты метрик и предупреждений
— готовые, из `run_metrics` и `evaluate_warnings`: второй формул и второй копии правил модели в
проверках нет.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, cast
from uuid import UUID

import pytest

from packages.backtest.datasets import (
    DATASET_REFERENCE_COVERED,
    DATASET_REFERENCE_IDENTITY_DIVERGED,
    DATASET_REFERENCE_UNIDENTIFIED,
    DatasetManifest,
    DatasetRow,
    build_manifest,
    catalog_manifests,
    dataset_reference,
    run_record_verdict,
    write_manifest,
)
from packages.backtest.engine import BacktestRun
from packages.backtest.fill_model import FillModelConfig
from packages.backtest.metrics import METRIC_NAMES, METRIC_SERIES_NAMES, MetricsReport, run_metrics
from packages.backtest.optimizer import (
    MAX_NEIGHBOUR_DIFFERENCE_PERCENT,
    STABILITY_OVERFIT,
    StabilityOutcome,
)
from packages.backtest.phases import CLOSED_BARS_ONLY, BacktestError
from packages.backtest.run_catalog import (
    CARRIER_SCHEMA,
    DATASET_KEYS,
    NO_DECLARED_CHECKSUM,
    NO_MANIFEST_IDENTITY,
    RECORD_FILE_NAME,
    RECORD_KEYS,
    REPRO_DIVERGED,
    REPRO_MATCH,
    REPRO_NOT_COMPARABLE,
    DatasetReference,
    ReproductionVerdict,
    RunCatalogRecordError,
    RunCatalogSetupError,
    RunRecord,
    catalog_records,
    decode_record,
    production_use_counts,
    read_record,
    record_path,
    reproducibility_verdict,
    warning_run_counts,
    write_record,
)
from packages.backtest.warnings import (
    PRODUCTION_USE_BLOCKED,
    PRODUCTION_USE_CLEAN,
    PRODUCTION_USE_UNMEASURED,
    PRODUCTION_USE_VERDICTS,
    WARNING_CLEAR,
    WARNING_CODES,
    WARNING_RAISED,
    WARNING_UNMEASURED,
    WARNING_VERDICTS,
    WarningReport,
    evaluate_warnings,
)
from packages.indicators import Candle
from tests.unit.backtest_rows import (
    DAY,
    INTERVAL_NAME,
    STRATEGY_ID,
    T0,
    UID,
    OpenTouchModel,
    ScriptStrategy,
    long_plan,
    rows_of,
    run_of,
    specs_by_close,
)

ZERO: Final = Decimal("0")
FIRST_UID: Final = "run-2026-12-08-a1"
SECOND_UID: Final = "run-2026-12-08-a2"
RECORDED_AT: Final = datetime(2026, 12, 8, 3, 0, tzinfo=UTC)
CLOSES: Final[tuple[Decimal, ...]] = (Decimal("10"), Decimal("10"), Decimal("11"), Decimal("12"))
LOTS: Final = 1
CASH: Final = Decimal("10")
ANNUAL: Final = Decimal("365")
SHAPE: Final = (
    "ema_fast",
    "ema_slow",
    "entry_fraction",
    "signal",
    "allow_short",
    "warmup_from",
    "max_hold",
    "note",
)
PARAMETERS: Final[MappingProxyType[str, object]] = MappingProxyType(
    {
        "ema_fast": 9,
        "ema_slow": 21,
        "entry_fraction": Decimal("0.05"),
        "signal": "пересечение",
        "allow_short": False,
        "warmup_from": datetime(2026, 1, 1, tzinfo=UTC),
        "max_hold": timedelta(days=3),
        "note": None,
    }
)


# --- готовые значения --------------------------------------------------------------------


def row_set() -> tuple[Candle, ...]:
    """Четыре закрытые свечи с дневным шагом: ровно тот ряд, что подаётся движку."""
    return rows_of(specs_by_close(CLOSES), start=T0, step=DAY)


def trace(rows: tuple[Candle, ...], *, cash: Decimal = CASH * LOTS) -> BacktestRun:
    """Прогон по ряду: длинная позиция по закрытию первого бара."""
    return run_of(
        rows,
        ScriptStrategy(plan=long_plan(lots=LOTS, entry=CLOSES[0])),
        OpenTouchModel(commission=ZERO),
        initial_cash=cash,
        interval_length=DAY,
    )


def reference(rows: tuple[Candle, ...]) -> DatasetReference:
    return DatasetReference(
        label="полный ряд 2026-06",
        instrument_uid=UID,
        interval_length=DAY,
        rows=len(rows),
        first_bar_ts=rows[0].ts,
        last_bar_ts=rows[-1].ts,
        declared_rows_sha256=None,
    )


def tariff() -> FillModelConfig:
    """Тариф оператора: 10 б.п. с суммы сделки, минимум нуля, постоянный спред 2 б.п."""
    return FillModelConfig(
        commission_flat_bps=10,
        commission_min_fee=ZERO,
        spread_source="constant_bps",
        spread_constant_bps=2,
    )


def overfit() -> StabilityOutcome:
    """Устойчивость `overfit`: вердикт оптимизатора входит в половину результата."""
    return overfit_stability()


def overfit_stability(*, difference: str = "45") -> StabilityOutcome:
    """Вердикт `overfit`: половина результата обязана уметь расходиться при тех же входах."""
    return StabilityOutcome(
        state=STABILITY_OVERFIT,
        limit_percent=Decimal(MAX_NEIGHBOUR_DIFFERENCE_PERCENT),
        max_difference_percent=Decimal(difference),
        neighbours=(1, 2),
        reasons=(),
    )


def built(
    *,
    run_uid: str = FIRST_UID,
    recorded_at: datetime = RECORDED_AT,
    equity: Decimal = CASH,
    annual: Decimal = ANNUAL,
    parameters: MappingProxyType[str, object] = PARAMETERS,
    stability: StabilityOutcome | None = None,
) -> RunRecord:
    """Запись целиком, а не подменой полей: отчёт метрик видит тот же капитал и ту же годовизацию.

    Половинка «возьмём готовую запись и поменяем капитал» не годится: согласованность значений
    обязана соблюдаться и в проверке, иначе отказывал бы не тестируемый смысл, а сборка.
    """
    rows = row_set()
    run = trace(rows, cash=equity * LOTS)
    return RunRecord(
        run_uid=run_uid,
        recorded_at=recorded_at,
        strategy_id=STRATEGY_ID,
        dataset=reference(rows),
        look_ahead_mode=CLOSED_BARS_ONLY,
        initial_equity=equity,
        annual_observations=annual,
        parameters=parameters,
        fill_model=tariff(),
        metrics=run_metrics(run, rows, initial_equity=equity, annual_observations=annual),
        warnings=warn(rows, run, stability=stability),
    )


def base_record() -> RunRecord:
    """Запись из готовых отчётов: ни одной формулы и ни одного правила здесь не пересчитывают."""
    return built()


def measure(rows: tuple[Candle, ...], run: BacktestRun) -> MetricsReport:
    return run_metrics(run, rows, initial_equity=CASH, annual_observations=ANNUAL)


def warn(
    rows: tuple[Candle, ...], run: BacktestRun, *, stability: StabilityOutcome | None = None
) -> WarningReport:
    return evaluate_warnings(rows, interval_length=DAY, runs=(run,), stability=stability)


def published(tmp_path: Path, item: RunRecord) -> Path:
    """Опубликовать запись в каталоге этого прогона и вернуть путь её файла."""
    return write_record(runs_dir(tmp_path), item)


def runs_dir(tmp_path: Path) -> Path:
    """Каталог прогонов заводит вызывающий слой: носитель каталог не создаёт."""
    runs = tmp_path / "runs"
    runs.mkdir(exist_ok=True)
    return runs


def catalog_of(path: Path) -> Path:
    """Каталог по пути записи: файл лежит в `<каталог>/<имя прогона>/record.json`."""
    return path.parent.parent


def payload_of(path: Path) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return payload


def rewrite(path: Path, payload: dict[str, Any]) -> None:
    """Подменённая запись пишется напрямую: носитель такую не пишет, но обязан отвергнуть."""
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


def list_at(payload: dict[str, Any], chain: tuple[str, ...]) -> list[Any]:
    """Список внутри записи по цепочке ключей: разбор JSON-дерева в одном месте."""
    node: Any = payload
    for key in chain[:-1]:
        node = node[key]
    items = node[chain[-1]]
    assert isinstance(items, list)
    return items


def tampered(tmp_path: Path, mutate: Callable[[dict[str, Any]], None]) -> Path:
    """Опубликовать запись и внести в её файл одну подменую правку."""
    item = base_record()
    path = published(tmp_path, item)
    payload = payload_of(path)
    mutate(payload)
    rewrite(path, payload)
    return path


# --- восстановление значения ---------------------------------------------------------------


def test_zapis_vosstanavlivaetsya_chislo_v_chislo(tmp_path: Path) -> None:
    """Круг «записать → прочесть» сохраняет числа, единицы, формулы и причины отсутствия."""
    item = base_record()
    path = published(tmp_path, item)
    back = read_record(catalog_of(path), item.run_uid)

    assert path.name == RECORD_FILE_NAME
    assert back.run_uid == item.run_uid
    assert back.recorded_at == item.recorded_at
    assert back.strategy_id == item.strategy_id
    assert back.look_ahead_mode == item.look_ahead_mode
    assert back.initial_equity == item.initial_equity
    assert back.annual_observations == item.annual_observations
    assert dict(back.parameters) == dict(item.parameters)
    assert back.fill_model == item.fill_model
    assert back.dataset == item.dataset

    left = {entry.name: entry for entry in item.metrics.scalars}
    right = {entry.name: entry for entry in back.metrics.scalars}
    assert set(left) == set(right) == set(METRIC_NAMES)
    for name in METRIC_NAMES:
        assert left[name].value == right[name].value, name
        assert left[name].unit == right[name].unit, name
        assert left[name].formula == right[name].formula, name
        assert left[name].formula_version == right[name].formula_version, name
        assert left[name].absent_reason == right[name].absent_reason, name
    assert {entry.name for entry in back.metrics.series} == set(METRIC_SERIES_NAMES)
    for original, restored in zip(item.metrics.series, back.metrics.series, strict=True):
        assert original.unit == restored.unit
        assert [(point.label, point.value) for point in original.points] == [
            (point.label, point.value) for point in restored.points
        ]
    for before, after in zip(item.warnings.items, back.warnings.items, strict=True):
        assert before == after
    assert back.warnings.row_geometry == item.warnings.row_geometry
    assert back.digest_inputs() == item.digest_inputs()
    assert back.digest_outcome() == item.digest_outcome()


def test_otsutstvuyushchaya_metrika_vosstanavlivaetsya_prichinoy(tmp_path: Path) -> None:
    """Отсутствие значения переживает запись вместе с причиной: ноль подставлять нечем."""
    item = base_record()
    path = published(tmp_path, item)
    absent = [entry for entry in item.metrics.scalars if entry.value is None]
    assert absent, "проверка теряет смысл, если в эталонном прогоне нет отсутствующих метрик"
    back = read_record(catalog_of(path), item.run_uid)
    for entry in absent:
        restored = next(x for x in back.metrics.scalars if x.name == entry.name)
        assert restored.value is None
        assert restored.absent_reason == entry.absent_reason


def test_chislo_v_zapisi_ne_stanovitsya_floatom(tmp_path: Path) -> None:
    """Ни одно прочитанное число не `float` (`TZ` §15)."""
    item = base_record()
    path = published(tmp_path, item)
    back = read_record(catalog_of(path), item.run_uid)
    kinds: list[type[object]] = [
        type(entry.value) for entry in back.metrics.scalars if entry.value is not None
    ]
    kinds += [type(point.value) for series in back.metrics.series for point in series.points]
    kinds += [type(entry.measured) for entry in back.warnings.items if entry.measured is not None]
    kinds += [type(back.initial_equity), type(back.annual_observations)]
    kinds += [type(value) for value in dict(back.parameters).values() if value is not None]
    assert set(kinds) <= {Decimal, int, bool, str, datetime, timedelta}, sorted(
        str(kind) for kind in kinds
    )
    assert not any(isinstance(value, float) for value in _all_numbers(back))


def _all_numbers(item: RunRecord) -> list[object]:
    numbers: list[object] = []
    numbers += [entry.value for entry in item.metrics.scalars]
    numbers += [point.value for series in item.metrics.series for point in series.points]
    numbers += [entry.measured for entry in item.warnings.items]
    numbers += [item.initial_equity, item.annual_observations]
    numbers += list(dict(item.parameters).values())
    return numbers


def test_otpechatki_ne_zavisyat_ot_poryadka_parametrov() -> None:
    """Два порядка осей дают один отпечаток входа: иначе «те же параметры» не читались бы."""
    forward = base_record()
    reversed_axes = MappingProxyType({key: PARAMETERS[key] for key in reversed(SHAPE)})
    reverse = replace(base_record(), run_uid=SECOND_UID, parameters=reversed_axes)
    assert forward.digest_inputs() == reverse.digest_inputs()
    assert reproducibility_verdict(forward, reverse).verdict == REPRO_MATCH


def test_predstavlenie_zapisi_ne_printuet_znacheniy() -> None:
    """`repr` называет имя, число свечей и отпечаток, но не значения прогона (`ADR-019`).

    Граница пробы: короткие значения (меньше четырёх знаков) могли бы случайно совпасть с
    частью числа свечей или отпечатка, поэтому они не считаются. Это названная граница, а не
    снятый контроль.
    """
    item = base_record()
    printed = repr(item)
    assert item.run_uid in printed
    numbers = [str(entry.value) for entry in item.metrics.scalars if entry.value is not None]
    numbers += [str(point.value) for series in item.metrics.series for point in series.points]
    long_numbers = [number for number in numbers if len(number) >= 4]
    assert long_numbers, "проверка вырождена: в эталонном прогоне нет длинных значений"
    leaked = [number for number in long_numbers if number in printed]
    assert not leaked, f"значения прогона уехали в представление: {leaked}"


# --- имя как ключ каталога -----------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_uid",
    [
        "Run-2026-12-08",
        "run 2026 12 08",
        "run/../evil",
        "runs/evil",
        "..",
        "run-2026-12-08-a1/x",
        "run--2026",
        "run__2026",
        "-run-2026",
        "run-2026-",
        "short",
        "zapis-2026-\u0431",
    ],
)
def test_imya_progona_otvergaetsya_do_faylovoy_sistemy(tmp_path: Path, bad_uid: str) -> None:
    """Каталог прогона — имя прогона: разделители, пробелы и регистр отвергаются грамматикой.

    Отказ обязан произойти до обращения к `Path`: иначе «проверка имени» превращается в запись
    туда, куда захотел автор имени, а каталогов становится больше, чем прогонов.
    """
    runs = runs_dir(tmp_path)
    with pytest.raises(RunCatalogSetupError):
        record_path(runs, bad_uid)
    with pytest.raises(RunCatalogSetupError):
        replace(base_record(), run_uid=bad_uid)
    assert list(runs.iterdir()) == [], "отказ создал каталог прогона"


def test_katalog_progona_ne_sozdaetsya_molcha(tmp_path: Path) -> None:
    """Опечатка в пути каталога не порождает пустую «историю»."""
    item = base_record()
    missing = tmp_path / "runs-typo"
    with pytest.raises(RunCatalogSetupError) as error:
        write_record(missing, item)
    assert not missing.exists(), "носитель создал каталог, которого не было"
    assert "каталога прогонов нет" in str(error.value)


def test_naivnyy_moment_v_fayle_otvergaetsya_pri_chtenii(tmp_path: Path) -> None:
    """Файл лежит вне контроля слоя: момент без смещения не читается значением периода."""
    item = built(parameters=MappingProxyType({"at": RECORDED_AT}))
    path = published(tmp_path, item)
    payload = payload_of(path)
    for entry in list_at(payload, ("inputs", "parameters")):
        if entry["kind"] == "timestamp":
            entry["value"] = "2026-07-01T00:00:00"
    rewrite(path, payload)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), item.run_uid)
    assert "без часового пояса" in str(error.value)


def test_nulevye_sekundy_v_fayle_otvergaetsya_pri_chtenii(tmp_path: Path) -> None:
    """Длительность не могла родиться дробной, но файл правят не только носитель."""
    item = built(parameters=MappingProxyType({"max_hold": timedelta(minutes=30)}))
    path = published(tmp_path, item)
    payload = payload_of(path)
    for entry in list_at(payload, ("inputs", "parameters")):
        if entry["name"] == "max_hold":
            entry["value"] = 0
    rewrite(path, payload)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), item.run_uid)
    assert "положительным числом секунд" in str(error.value)


def test_propushchennoe_pole_modeli_v_fayle_otvergaetsya(tmp_path: Path) -> None:
    """Пропущенное поле модели — отказ: значение правила не имеет права исчезнуть молча."""

    def drop_field(payload: dict[str, Any]) -> None:
        list_at(payload, ("inputs", "fill_model")).pop()

    path = tampered(tmp_path, drop_field)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "разошёлся" in str(error.value)
    assert "нет" in str(error.value)


def test_izlishnoe_imya_pola_modeli_v_fayle_otvergaetsya(tmp_path: Path) -> None:
    """Лишнее имя поля в записи — отказ, а не «прочитали и выбросили»."""

    def rename_field(payload: dict[str, Any]) -> None:
        for entry in list_at(payload, ("inputs", "fill_model")):
            if entry["name"] == "spread_source":
                entry["name"] = "spread_source_extra"
                return

    path = tampered(tmp_path, rename_field)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "разошёлся" in str(error.value)
    assert "незнакомые" in str(error.value)


def test_chislo_v_fayle_ne_chitaetsya_veshchestvennym(tmp_path: Path) -> None:
    """Числа записываются строками: `365.0` в файле — отказ, а не молчаливое преобразование."""

    def float_number(payload: dict[str, Any]) -> None:
        payload["inputs"]["annual_observations"] = 365.0

    path = tampered(tmp_path, float_number)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "обязан быть строкой" in str(error.value)


def test_veshchestvennoe_znachenie_parametra_v_fayle_otvergaetsya(tmp_path: Path) -> None:
    """Параметр прогона в файле тоже хранится числом-строкой: float не читается значением."""

    def float_parameter(payload: dict[str, Any]) -> None:
        for entry in list_at(payload, ("inputs", "parameters")):
            if entry["name"] == "entry_fraction":
                entry["value"] = 2.5
                return

    path = tampered(tmp_path, float_parameter)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "обязан быть строкой" in str(error.value)


def test_povtornaya_publikaciya_togo_zhe_imeni_otvergaetsya(tmp_path: Path) -> None:
    """Запись не перезаписывается: прогон — факт, а не поле, которое можно поправить."""
    item = base_record()
    path = published(tmp_path, item)
    before = path.read_bytes()
    with pytest.raises(RunCatalogSetupError) as error:
        write_record(catalog_of(path), item)
    assert "не перезаписывается" in str(error.value)
    assert path.read_bytes() == before, "отказ тронул прежнюю запись"


def test_zapisi_net_otlichaetsya_ot_zapisi_bitoy(tmp_path: Path) -> None:
    """«Записи нет» и «запись битая» — разные отказы: карточка печатает разные строки."""
    item = base_record()
    path = published(tmp_path, item)
    runs = catalog_of(path)
    with pytest.raises(RunCatalogRecordError) as absent:
        read_record(runs, SECOND_UID)
    assert "записи прогона" in str(absent.value)

    path.write_text("{ это не json", encoding="utf-8")
    with pytest.raises(RunCatalogRecordError) as broken:
        read_record(runs, item.run_uid)
    assert "разобран не был" in str(broken.value)


# --- закрытость набора и отпечатки ---------------------------------------------------------


def test_neznakomyy_klyuch_otvergaetsya(tmp_path: Path) -> None:
    """«Автор записи добавил своё поле» и опечатка в имени поля красны одинаково."""

    def add(payload: dict[str, Any]) -> None:
        payload["variant"] = "europe"

    path = tampered(tmp_path, add)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "незнакомые" in str(error.value)


def test_propavshiy_klyuch_razdela_otvergaetsya(tmp_path: Path) -> None:
    """Без момента записи история не упорядочивается: раздел обязан быть полным."""

    def drop(payload: dict[str, Any]) -> None:
        del payload["identity"]["recorded_at"]

    path = tampered(tmp_path, drop)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "recorded_at" in str(error.value)


def test_chuzhaya_versiya_formy_otvergaetsya(tmp_path: Path) -> None:
    """Запись другой формы не читается как эта: сравнивать пришлось бы разные наборы полей.

    Прежняя форма `run-record/1` теперь тоже чужая (`ADR-092`): в ней раздела манифеста не было,
    и читать её молча — значит напечатать «манифеста нет» о прогоне, который манифеста ни о чём
    не объявлял.
    """

    def bump(payload: dict[str, Any]) -> None:
        payload["carrier_schema"] = "run-record/1"

    path = tampered(tmp_path, bump)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "run-record/1" in str(error.value)
    assert CARRIER_SCHEMA in str(error.value)


def test_zapisa_formy_run_record_1_ne_chitaetsya_kak_run_record_2(tmp_path: Path) -> None:
    """Настоящая запись `run-record/1` отвергается, а не «дополняется пустотой» до нынешней формы.

    У прежней формы раздела манифеста не было: задним числом дописать туда пустые клетки — значит
    наврать, что прогон сверялся с датасетом и сумма не объявлена.
    """

    def downgrade(payload: dict[str, Any]) -> None:
        payload["carrier_schema"] = "run-record/1"
        for key in ("manifest_descriptor_sha256", "manifest_facts_sha256"):
            del payload["inputs"]["dataset"][key]

    path = tampered(tmp_path, downgrade)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    text = str(error.value)
    assert "run-record/1" in text
    assert CARRIER_SCHEMA in text


def test_otpechatok_rezultata_lovit_podmenu_chisla(tmp_path: Path) -> None:
    """Подменённое число отчёта красит отпечаток результата, а не половину входа."""

    def tamper(payload: dict[str, Any]) -> None:
        for entry in list_at(payload, ("outcome", "metrics", "scalars")):
            if entry.get("value") is not None:
                entry["value"] = str(Decimal(str(entry["value"])) + Decimal("1"))
                return

    path = tampered(tmp_path, tamper)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "отпечаток результата" in str(error.value)


def test_otpechatok_vhoda_lovit_podmenu_parametra(tmp_path: Path) -> None:
    """Параметр прогона — часть половины входа: его правка красит вход, а не результат."""

    def tamper(payload: dict[str, Any]) -> None:
        for entry in list_at(payload, ("inputs", "parameters")):
            if entry.get("kind") == "int":
                entry["value"] = 999999
                return

    path = tampered(tmp_path, tamper)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "половины входа" in str(error.value)


def test_otpechatki_hranyatsya_v_zapisi_i_sravnivayutsya(tmp_path: Path) -> None:
    """Отпечатки в файле — те же, что считает запись, и короче закрытой длины быть не могут."""
    item = base_record()
    path = published(tmp_path, item)
    payload = payload_of(path)
    assert set(payload) == set(RECORD_KEYS)
    assert payload["carrier_schema"] == CARRIER_SCHEMA
    digests = payload["digests"]
    assert isinstance(digests, dict)
    assert digests["inputs"] == item.digest_inputs()
    assert digests["outcome"] == item.digest_outcome()

    payload["digests"] = {"inputs": "0" * 8, "outcome": "0" * 8}
    rewrite(path, payload)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "64" in str(error.value)


def test_propavshaya_metrika_iz_zapisi_otvergaetsya(tmp_path: Path) -> None:
    """Выпадение метрики из набора `§11.2` красит запись, а не «метрики просто нет»."""

    def drop(payload: dict[str, Any]) -> None:
        list_at(payload, ("outcome", "metrics", "scalars")).pop()

    path = tampered(tmp_path, drop)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "разошлись" in str(error.value)


def test_udvoennaya_metrika_otvergaetsya(tmp_path: Path) -> None:
    """Дубль метрики — не «ещё одна точка»: карточка напечатала бы два числа об одном и том же."""

    def duplicate(payload: dict[str, Any]) -> None:
        scalars = list_at(payload, ("outcome", "metrics", "scalars"))
        scalars.append(dict(scalars[0]))

    path = tampered(tmp_path, duplicate)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "дважды" in str(error.value)


def test_lyshnee_imya_metriki_otvergaetsya(tmp_path: Path) -> None:
    """Своя метрика «от носителя» вне набора `§11.2` — отказ, а не расширение перечня."""

    def rename(payload: dict[str, Any]) -> None:
        scalars = list_at(payload, ("outcome", "metrics", "scalars"))
        clone = dict(scalars[0])
        clone["name"] = "sharpe_superlative"
        scalars[-1] = clone

    path = tampered(tmp_path, rename)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "sharpe_superlative" in str(error.value)


@pytest.mark.parametrize(
    ("chain", "refusal"),
    [
        (("outcome", "metrics", "series"), "ряд метрик записан дважды"),
        (("inputs", "parameters"), "записан дважды"),
        (("inputs", "fill_model"), "записано дважды"),
        (("outcome", "metrics", "scalars"), "записана дважды"),
        (("outcome", "warnings", "items"), "не следуют"),
    ],
    ids=["series", "parameters", "fill_model", "scalars", "warning_items"],
)
def test_dubli_ryadov_parametrov_i_poleys_modeli_otvergayutsya(
    tmp_path: Path, chain: tuple[str, ...], refusal: str
) -> None:
    """Дубль в любом повторяемом списке — отказ: второй набор того же значения нечитаем.

    Строка отказа у каждого списка своя, и она названа: дубль кода предупреждения отвергается
    закрытым набором `§11.4`, а не особым «детектором дублей», и это разные правила.
    """
    item = base_record()
    path = published(tmp_path, item)
    payload = payload_of(path)
    items = list_at(payload, chain)
    items.append(dict(items[0]))
    rewrite(path, payload)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert refusal in str(error.value)


def test_poryadok_kodov_preduprezhdeniy_iz_TZ_v_zapisi(tmp_path: Path) -> None:
    """Коды в файле стоят в порядке `§11.4`, и перестановка красна: карточка печатает по порядку."""
    item = base_record()
    path = published(tmp_path, item)
    back = read_record(catalog_of(path), item.run_uid)
    assert tuple(entry.code for entry in back.warnings.items) == WARNING_CODES

    payload = payload_of(path)
    entries = list_at(payload, ("outcome", "warnings", "items"))
    entries[0], entries[1] = entries[1], entries[0]
    rewrite(path, payload)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), item.run_uid)
    assert "не следуют" in str(error.value)


def test_model_ispolneniya_v_zapisi_bez_vtoroy_kopii_pravil(tmp_path: Path) -> None:
    """Модель исполнения в записи — те же значения; запрещённое правило отвергает запись.

    Имён полей модели проверка не печатает: она меняет первое строковое значение, а отказывает
    сама модель. Второй копии перечня полей в проверке нет (`ADR-059` п. 1).
    """
    item = base_record()
    path = published(tmp_path, item)
    back = read_record(catalog_of(path), item.run_uid)
    assert back.fill_model == item.fill_model

    payload = payload_of(path)
    for entry in list_at(payload, ("inputs", "fill_model")):
        if entry.get("kind") == "text":
            entry["value"] = "iz prazdnoy pochki"
            break
    rewrite(path, payload)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), item.run_uid)
    assert "модель исполнения" in str(error.value)


def test_neznakomyy_rod_znacheniya_otvergaetsya(tmp_path: Path) -> None:
    """Род значения вне закрытого перечня — отказ разбора, а не «прочитали как строку»."""

    def tamper(payload: dict[str, Any]) -> None:
        list_at(payload, ("inputs", "parameters"))[0]["kind"] = "blob"

    path = tampered(tmp_path, tamper)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "blob" in str(error.value)


def test_pustoe_znachenie_s_rodom_null_ne_podmetsya(tmp_path: Path) -> None:
    """`null` обязано быть пустым: «пустого значения нет» неотличимо от «его подменили»."""

    def tamper(payload: dict[str, Any]) -> None:
        for entry in list_at(payload, ("inputs", "parameters")):
            if entry.get("kind") == "null":
                entry["value"] = ""
                return

    path = tampered(tmp_path, tamper)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), FIRST_UID)
    assert "пустым" in str(error.value)


# --- согласованность на стыке значений -----------------------------------------------------


def test_chislo_barov_ryada_otchyota_i_geometrii_odno() -> None:
    """Ряд, отчёт метрик и геометрия предупреждений обязаны смотреть на один отрезок."""
    rows = row_set()
    item = base_record()

    with pytest.raises(RunCatalogSetupError) as longer:
        replace(item, dataset=replace(reference(rows), rows=len(rows) + 1))
    assert "числу свечей" in str(longer.value)

    with pytest.raises(RunCatalogSetupError) as border:
        replace(item, dataset=replace(reference(rows), first_bar_ts=rows[0].ts + DAY))
    assert "границы ряда" in str(border.value)

    with pytest.raises(RunCatalogSetupError) as step:
        replace(item, dataset=replace(reference(rows), interval_length=timedelta(days=2)))
    assert "интервала разошлась" in str(step.value)

    with pytest.raises(RunCatalogSetupError) as half_row:
        replace(base_record(), dataset=reference(row_set()[:2]))
    assert "числу свечей" in str(half_row.value)


def test_identifikator_instrumenta_ne_podmetsya_metkoy_progona() -> None:
    """Инструмент прогона и метка прогона — разные значения (`ADR-061` п. 10)."""
    rows = row_set()
    item = base_record()
    with pytest.raises(RunCatalogSetupError) as error:
        replace(item, dataset=replace(reference(rows), instrument_uid=FIRST_UID))
    assert "идентификатор инструмента" in str(error.value)


def test_kapital_i_godovoe_nablyudenie_odni_na_vhody_i_otchyot() -> None:
    """Капитал и `annual_observations` не могут разойтись с отчётом: доли считаются по ним."""
    item = base_record()
    with pytest.raises(RunCatalogSetupError) as equity:
        replace(item, initial_equity=Decimal("11"))
    assert "капиталу отчёта" in str(equity.value)

    with pytest.raises(RunCatalogSetupError) as annual:
        replace(item, annual_observations=Decimal("252"))
    assert "annual_observations" in str(annual.value)

    with pytest.raises(RunCatalogSetupError) as zero_cash:
        replace(base_record(), initial_equity=ZERO)
    assert "положительным" in str(zero_cash.value)


def test_zapis_bez_chasovogo_poyasa_otvergaetsya() -> None:
    """Моменты без смещения делают период прогона непроверяемым (`ADR-012`)."""
    rows = row_set()
    item = base_record()
    with pytest.raises(RunCatalogSetupError) as recorded:
        replace(item, recorded_at=RECORDED_AT.replace(tzinfo=None))
    assert "часовым поясом" in str(recorded.value)

    with pytest.raises(RunCatalogSetupError) as first:
        replace(item, dataset=replace(reference(rows), first_bar_ts=T0.replace(tzinfo=None)))
    assert "часовым поясом" in str(first.value)

    with pytest.raises(RunCatalogSetupError) as bad_uuid:
        replace(item, strategy_id=cast(UUID, "ne-uuid"))
    assert "UUID" in str(bad_uuid.value)


def test_znacheniya_parametrov_zamknuty_skalyarami() -> None:
    """Структура в параметрах отвергается с именем параметра: такую запись не прочитать."""
    item = base_record()
    with pytest.raises(RunCatalogSetupError) as nested:
        replace(item, parameters=MappingProxyType({"grid": {"ema_fast": 9}}))
    assert "grid" in str(nested.value)

    with pytest.raises(RunCatalogSetupError) as listed:
        replace(item, parameters=MappingProxyType({"axes": [9, 21]}))
    assert "axes" in str(listed.value)

    with pytest.raises(RunCatalogSetupError) as unnamed:
        replace(item, parameters=MappingProxyType({"": 9}))
    assert "непустой строкой" in str(unnamed.value)

    with pytest.raises(RunCatalogSetupError) as too_long:
        replace(item, parameters=MappingProxyType({"a" * 200: 9}))
    assert "64" in str(too_long.value)


def test_float_v_parametrax_i_kapitale_otvergaetsya() -> None:
    """`float` не приводится к Decimal молча: `TZ` §15."""
    item = base_record()
    with pytest.raises(RunCatalogSetupError) as parameter:
        replace(item, parameters=MappingProxyType({"fraction": 0.05}))
    assert "float" in str(parameter.value)

    with pytest.raises(RunCatalogSetupError) as equity:
        replace(item, initial_equity=cast(Decimal, 10.5))
    assert "Decimal" in str(equity.value)

    with pytest.raises(RunCatalogSetupError) as annual:
        replace(item, annual_observations=Decimal("NaN"))
    assert "конечным" in str(annual.value)


def test_imya_parametra_sekret_otvergaetsya() -> None:
    """Запись лежит на диске открыто: имя вида «токен» — утечка значения (`ADR-019`)."""
    item = base_record()
    for name in ("sandbox_token", "dbPassword", "api_key_cipher", "passphrase_hint"):
        with pytest.raises(RunCatalogSetupError) as error:
            replace(item, parameters=MappingProxyType({name: "znachenie"}))
        assert name in str(error.value)


def test_parametry_ne_menayutsya_posle_sborki() -> None:
    """Изменяемый словарь в записи отвергается: отпечаток считается по неизменяемому значению."""
    with pytest.raises(RunCatalogSetupError) as error:
        replace(base_record(), parameters={"ema_fast": 9})
    assert "неизменяемым" in str(error.value)


def test_interval_drobnymi_sekundami_otvergaetsya() -> None:
    """Дробный интервал не округляется: он входит в отпечаток входа."""
    rows = row_set()
    item = base_record()
    with pytest.raises(RunCatalogSetupError) as fraction:
        replace(
            item,
            dataset=replace(reference(rows), interval_length=timedelta(milliseconds=1500)),
        )
    assert "целым числом секунд" in str(fraction.value)
    with pytest.raises(RunCatalogSetupError) as backwards:
        replace(item, dataset=replace(reference(rows), interval_length=timedelta(days=-1)))
    assert "положительным интервалом" in str(backwards.value)
    with pytest.raises(RunCatalogSetupError) as zero:
        replace(item, dataset=replace(reference(rows), interval_length=timedelta(0)))
    assert "положительным интервалом" in str(zero.value)


def test_drobnaya_dlitelnost_parametra_ne_pomeshchaetsya_v_zapis() -> None:
    """Длительность параметра хранится целыми секундами: запись не собирается вовсе.

    Отказ называет имя параметра: «тот же интервал» не имеет права превратиться в другое число
    при округлении, а половинчатое тело записи читалось бы как настоящее значение.
    """
    with pytest.raises(RunCatalogSetupError) as error:
        built(parameters=MappingProxyType({"max_hold": timedelta(milliseconds=1500)}))
    assert "max_hold" in str(error.value)
    assert "целым числом секунд" in str(error.value)


def test_odna_svecha_i_dve_svechi_proveryayutsya_na_granice_pravila() -> None:
    """Обе ветви границ ряда мерятся ровно на границе: одна свеча и две свечи.

    `rows == 1` с равными границами — законно, `rows == 2` с равными границами — переворот
    (период не читается). Передвинуть границу правила на единицу нельзя: двухсвечный ряд с
    совпавшими границами прошёл бы молча, а односвечный начал бы отказывать там, где он прав.
    """
    rows = row_set()

    lonely = replace(reference(rows), rows=1, first_bar_ts=rows[0].ts, last_bar_ts=rows[0].ts)
    assert lonely.rows == 1
    assert lonely.first_bar_ts == lonely.last_bar_ts

    with pytest.raises(RunCatalogSetupError) as lonely_bounds:
        replace(lonely, last_bar_ts=rows[0].ts + DAY)
    assert "одна свеча, а границы разные" in str(lonely_bounds.value)

    pair = replace(reference(rows), rows=2, first_bar_ts=rows[0].ts, last_bar_ts=rows[1].ts)
    assert pair.rows == 2
    assert pair.last_bar_ts > pair.first_bar_ts

    with pytest.raises(RunCatalogSetupError) as flat_bounds:
        replace(pair, last_bar_ts=rows[0].ts)
    assert "границы ряда перевёрнуты" in str(flat_bounds.value)


def test_pustaya_stroka_znacheniya_parametra_vosstanavlivaetsya_strokoy(tmp_path: Path) -> None:
    """Пустая строка значения — это значение, а не «значения нет».

    Грамматика значений различает `None` и `""`: свести второе к первому — значит потерять
    объявленное значение оператора и прочитать запись другим смыслом, не заметив подмены.
    """
    item = built(parameters=MappingProxyType({"blank_option": ""}))
    published(tmp_path, item)
    restored = read_record(runs_dir(tmp_path), item.run_uid)
    assert restored.parameters["blank_option"] == ""
    assert isinstance(restored.parameters["blank_option"], str)


def test_ssylka_na_ryad_bez_checksummy_pechataetsya_slavami() -> None:
    """«Суммы нет» — строка, а не пустая клетка: ряд ни с чем не сверялся (`ADR-034` приём)."""
    rows = row_set()
    without = reference(rows)
    assert not without.checksum_declared
    assert without.checksum_note() == NO_DECLARED_CHECKSUM

    declared = replace(reference(rows), declared_rows_sha256="a" * 64)
    assert declared.checksum_declared
    assert "объявлена" in declared.checksum_note()

    with pytest.raises(RunCatalogSetupError) as malformed:
        replace(reference(rows), declared_rows_sha256="a" * 12)
    assert "64" in str(malformed.value)

    with pytest.raises(RunCatalogSetupError) as empty_label:
        replace(reference(rows), label="   ")
    assert "без метки" in str(empty_label.value)

    single_row = reference(row_set()[:1])
    with pytest.raises(RunCatalogSetupError) as single:
        replace(single_row, last_bar_ts=rows[-1].ts)
    assert "одна свеча, а границы разные" in str(single.value)

    with pytest.raises(RunCatalogSetupError) as backwards_rows:
        replace(reference(rows), rows=len(rows) - 1, first_bar_ts=rows[-1].ts)
    assert "перевёрнуты" in str(backwards_rows.value)

    with pytest.raises(RunCatalogSetupError) as no_rows:
        replace(reference(rows), rows=0)
    assert "целым положительным" in str(no_rows.value)

    with pytest.raises(RunCatalogSetupError) as blank_uid:
        replace(reference(rows), instrument_uid="  ")
    assert "без идентификатора инструмента" in str(blank_uid.value)


# --- манифест датасета в ссылке на ряд (`ADR-092`) -----------------------------------------


def pinned_record(*, run_uid: str = FIRST_UID) -> RunRecord:
    """Запись, у которой ссылку на ряд собрал слой датасетов: сумма и обе половины манифеста."""
    item = built(run_uid=run_uid)
    return replace(
        item,
        dataset=replace(
            item.dataset,
            declared_rows_sha256="a" * 64,
            manifest_descriptor_sha256="b" * 64,
            manifest_facts_sha256="c" * 64,
        ),
    )


def tampered_pinned(
    tmp_path: Path,
    item: RunRecord,
    mutate: Callable[[dict[str, Any]], None],
) -> Path:
    """Опубликовать запись с манифестом и внести в её файл одну подменую правку."""
    path = published(tmp_path, item)
    payload = payload_of(path)
    mutate(payload)
    rewrite(path, payload)
    return path


def test_manifest_nazyvaetsya_paroy_otpechatkov_a_ne_odnoy_polovinoy() -> None:
    """Половины манифеста пишутся только парой: одна половина не отвечает на вопрос «тот ли?».

    Три законные формы ссылки — «ничего», «сумма», «сумма + обе половины манифеста»; четвёртой
    нет, и отказ называет причиной смысл, а не перечень полей.
    """
    rows = row_set()
    base = replace(reference(rows), declared_rows_sha256="a" * 64)
    assert not base.manifest_declared
    assert base.manifest_note() == NO_MANIFEST_IDENTITY

    whole = replace(
        base,
        manifest_descriptor_sha256="b" * 64,
        manifest_facts_sha256="c" * 64,
    )
    assert whole.manifest_declared
    assert "двумя отпечатками половин" in whole.manifest_note()
    assert whole.checksum_note() == ("контрольная сумма ряда объявлена вызывающим слоем и записана")

    with pytest.raises(RunCatalogSetupError) as lonely_descriptor:
        replace(base, manifest_descriptor_sha256="b" * 64)
    assert "пишутся парой" in str(lonely_descriptor.value)

    with pytest.raises(RunCatalogSetupError) as lonely_facts:
        replace(base, manifest_facts_sha256="c" * 64)
    assert "пишутся парой" in str(lonely_facts.value)

    for bad in ("b" * 63, "B" * 64, "b" * 63 + "g"):
        with pytest.raises(RunCatalogSetupError) as malformed:
            replace(base, manifest_descriptor_sha256=bad, manifest_facts_sha256="c" * 64)
        assert "64 шестнадцатеричными" in str(malformed.value)

    # Пустая клетка отличается от отсутствующей половины: её отвергает грамматика отпечатка,
    # и читатель не вправе прочесть пустое значение как «манифеста нет».
    with pytest.raises(RunCatalogSetupError) as empty_value:
        replace(base, manifest_descriptor_sha256="", manifest_facts_sha256="c" * 64)
    assert "64 шестнадцатеричными" in str(empty_value.value)
    assert "пишутся парой" not in str(empty_value.value)

    with pytest.raises(RunCatalogSetupError) as wrong_type:
        replace(
            base,
            manifest_descriptor_sha256=cast("str | None", 7),
            manifest_facts_sha256="c" * 64,
        )
    assert "или пустым" in str(wrong_type.value)
    # Число знаков названо и в отказе про тип: «из 64 знаков» — та же граница, что и
    # «ровно 64 шестнадцатеричными» ниже; перенумеровать её можно только вместе с обоими текстами.
    assert "из 64 знаков" in str(wrong_type.value)


def test_manifest_nazvan_a_summa_ne_obyavlena_otvergaetsya() -> None:
    """Пара «манифест назван, суммы нет» — это расхождение суммы с манифестом, а не недосказанность.

    Половина `facts` манифеста сама держит сумму строк (`ADR-086`), поэтому пустая клетка суммы
    рядом с названным манифестом означала бы две разные суммы в одной записи.
    """
    rows = row_set()
    with pytest.raises(RunCatalogSetupError) as error:
        replace(
            reference(rows),
            manifest_descriptor_sha256="b" * 64,
            manifest_facts_sha256="c" * 64,
        )
    text = str(error.value)
    assert "манифест назван, а сумма ряда не объявлена" in text
    assert "половина `facts`" in text


def test_manifest_v_hode_vhodit_v_otpechatok_vhoda_i_razlichie_nazvano() -> None:
    """Два прогона на одном отрезке, но по разным манифестам, — разные входы.

    Отпечаток входа обязан расходиться от подмены любой из половин манифеста, а исход
    воспроизводимости — назвать раздел, который разошёлся: иначе «тот же ряд» читался бы по метке,
    а метку пишет вызывающий слой.
    """
    plain = built()
    pinned = pinned_record(run_uid=SECOND_UID)
    assert plain.digest_inputs() != pinned.digest_inputs()

    verdict = reproducibility_verdict(plain, pinned)
    assert verdict.verdict == REPRO_NOT_COMPARABLE
    assert verdict.differing_inputs == ("dataset",)

    shifted_facts = replace(
        pinned,
        dataset=replace(pinned.dataset, manifest_facts_sha256="d" * 64),
    )
    assert pinned.digest_inputs() != shifted_facts.digest_inputs()
    shifted_descriptor = replace(
        pinned,
        dataset=replace(pinned.dataset, manifest_descriptor_sha256="e" * 64),
    )
    assert pinned.digest_inputs() != shifted_descriptor.digest_inputs()


def test_krug_zapisi_sohranyaetsya_obe_otpechatka(tmp_path: Path) -> None:
    """Круг «записать → прочесть» сохраняет обе половины манифеста и не придумывает их."""
    item = pinned_record()
    path = published(tmp_path, item)
    read_back = read_record(catalog_of(path), item.run_uid)
    assert read_back.dataset.manifest_descriptor_sha256 == "b" * 64
    assert read_back.dataset.manifest_facts_sha256 == "c" * 64
    assert read_back.digest_inputs() == item.digest_inputs()

    payload = json.loads(path.read_text(encoding="utf-8"))
    assert sorted(payload["inputs"]["dataset"]) == sorted(DATASET_KEYS)
    assert payload["inputs"]["dataset"]["manifest_descriptor_sha256"] == "b" * 64
    assert payload["inputs"]["dataset"]["manifest_facts_sha256"] == "c" * 64


def test_podmena_otpechatka_poloviny_lovit_polovinu_vhoda(tmp_path: Path) -> None:
    """Подменённый в файле отпечаток половины красит сверку отпечатка входа.

    Читатель обязан отличить «манифест другой» от «ряд другой»: обе половины подписаны одним
    отпечатком входа, и подмена любой из них не должна проходить как целая запись.
    """
    item = pinned_record()

    def swap(payload: dict[str, Any]) -> None:
        payload["inputs"]["dataset"]["manifest_facts_sha256"] = "d" * 64

    path = tampered_pinned(tmp_path, item, swap)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), item.run_uid)
    assert "отпечаток половины входа не сошёлся" in str(error.value)


def test_poloy_otpechatok_poloviny_manifesta_otvergaetsya_na_chtenii(tmp_path: Path) -> None:
    """Поле отпечатка, подменённое на число, читается как битая запись, а не как «сверки нет».

    Ключ на месте, значения нет — это отказ разбора: «манифеста нет» печатает ссылка, которая его
    не называла, а не запись с битым полем.
    """
    item = pinned_record()

    def blank(payload: dict[str, Any]) -> None:
        payload["inputs"]["dataset"]["manifest_descriptor_sha256"] = 7

    path = tampered_pinned(tmp_path, item, blank)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), item.run_uid)
    assert "descriptor" in str(error.value)
    assert "из 64 знаков" in str(error.value)


def test_otpechatok_poloviny_korotche_granicy_lovit_chtenie(tmp_path: Path) -> None:
    """Строка отпечатка короче границы читается отказом с тем же числом, что и конструктор.

    Читатель и писатель держат одну грамматику отпечатка: если бы читатель принимал короткое
    значение, подменённый (усечённый) отпечаток прошёл бы в запись как законный.
    """
    item = pinned_record()

    def short(payload: dict[str, Any]) -> None:
        payload["inputs"]["dataset"]["manifest_facts_sha256"] = "c" * 63

    path = tampered_pinned(tmp_path, item, short)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), item.run_uid)
    assert "facts" in str(error.value)
    assert "ровно 64 шестнадцатеричными" in str(error.value)


def test_poloviny_manifesta_bezjanny_hranyatsya_odnoy_grammatikoy(tmp_path: Path) -> None:
    """Лишний ключ в разделе ряда отвергается, а не игнорируется: закрытость двусторонняя.

    «Добавим третью половину манифеста» — это вторая версия формы под видом нынешней, и читатель
    обязан отказаться собирать из такой записи значение.
    """
    item = pinned_record()

    def extra(payload: dict[str, Any]) -> None:
        payload["inputs"]["dataset"]["manifest_gaps_sha256"] = "f" * 64

    path = tampered_pinned(tmp_path, item, extra)
    with pytest.raises(RunCatalogRecordError) as error:
        read_record(catalog_of(path), item.run_uid)
    assert "незнакомые" in str(error.value)


# --- запись прогона сверяется каталогом манифестов (`ADR-092`) ---------------------------

DATASET_UID: Final = "ds-2026-06-01-a"
OTHER_DATASET_UID: Final = "ds-2026-06-01-b"


def datasets_dir_of(tmp_path: Path) -> Path:
    """Каталог манифестов заводит вызывающий слой: каталог прогонов и каталог датасетов — разные."""
    datasets = tmp_path / "datasets"
    datasets.mkdir(exist_ok=True)
    return datasets


def manifest_of(rows: tuple[Candle, ...], *, dataset_uid: str = DATASET_UID) -> DatasetManifest:
    """Манифест ровно по тому ряду, на котором играет прогон этого файла проверок."""
    return build_manifest(
        dataset_uid=dataset_uid,
        dataset_name="полный ряд 2026-06",
        created_at=T0,
        extract_version="extract-1",
        source="MOEX",
        rows=tuple(DatasetRow(instrument_uid=UID, candle=item) for item in rows),
        interval_lengths={INTERVAL_NAME: DAY},
    )


def pinned_record_on_manifest(tmp_path: Path, manifest: DatasetManifest) -> RunRecord:
    """Опубликовать запись, ссылку которой объявил слой датасетов."""
    item = replace(built(), dataset=dataset_reference(manifest, label="полный ряд 2026-06"))
    published(tmp_path, item)
    return read_record(runs_dir(tmp_path), item.run_uid)


def test_zapis_s_manifestom_sveryaetsya_katalogom_tem_zhe_sloyom(tmp_path: Path) -> None:
    """Стык двух носителей: запись прогона читается каталогом манифестов без второй грамматики.

    Ссылка, собранная слоем датасетов, обязана сходиться с каталогом `reference_verdict`ом — тем
    же, которым сверяется всё остальное: второго сравнения ряда в репозитории не появляется.
    """
    manifest = manifest_of(row_set())
    datasets = datasets_dir_of(tmp_path)
    write_manifest(datasets, manifest)
    record = pinned_record_on_manifest(tmp_path, manifest)

    verdict = run_record_verdict(datasets, record)
    assert verdict.verdict == DATASET_REFERENCE_COVERED
    assert verdict.dataset_uids == (DATASET_UID,)
    assert verdict.differing_digests == ()

    # Тот же стык вторым счётом: отпечатки записи совпадают с пересчитанными отпечатками каталога.
    (read_back,) = catalog_manifests(datasets)
    assert record.dataset.manifest_descriptor_sha256 == read_back.digest_descriptor()
    assert record.dataset.manifest_facts_sha256 == read_back.digest_facts()


def test_zapis_na_chuzhniy_manifest_nazyvaet_poloviny_rashozhdeniya(tmp_path: Path) -> None:
    """Отрезок и сумма из каталога, а манифест — другой: карточка обязана это назвать.

    Вторая выгрузка (`extract_version` другой) даёт тот же отрезок и другой ряд: без названных
    половин ссылки прогон «покрывался бы» любым каталогом.
    """
    first = manifest_of(row_set())
    other = replace_manifest_extract(row_set(), dataset_uid=OTHER_DATASET_UID)
    datasets = datasets_dir_of(tmp_path)
    write_manifest(datasets, first)
    record = pinned_record_on_manifest(tmp_path, other)

    verdict = run_record_verdict(datasets, record)
    assert verdict.verdict == DATASET_REFERENCE_IDENTITY_DIVERGED
    assert verdict.dataset_uids == (DATASET_UID,)
    assert verdict.differing_digests == ("descriptor", "facts")
    assert "descriptor" in verdict.note


def test_zapis_bez_manifesta_pokryta_no_ne_nazyvaet_dataset(tmp_path: Path) -> None:
    """Запись без манифеста в ссылке остаётся сверяемой по сумме и называется отдельно.

    Так устроено у старых записей и у прогонов, где ссылку собрал не слой датасетов: «покрыто»
    тут было бы обещанием, поэтому исход другой, а не та же строка с другим настроением.
    """
    manifest = manifest_of(row_set())
    datasets = datasets_dir_of(tmp_path)
    write_manifest(datasets, manifest)
    blind = replace(
        dataset_reference(manifest, label="полный ряд 2026-06"),
        manifest_descriptor_sha256=None,
        manifest_facts_sha256=None,
    )
    item = replace(built(), dataset=blind)
    published(tmp_path, item)

    verdict = run_record_verdict(datasets, read_record(runs_dir(tmp_path), item.run_uid))
    assert verdict.verdict == DATASET_REFERENCE_UNIDENTIFIED
    assert verdict.dataset_uids == (DATASET_UID,)
    assert verdict.note.startswith(NO_MANIFEST_IDENTITY)


def replace_manifest_extract(
    rows: tuple[Candle, ...], *, dataset_uid: str = OTHER_DATASET_UID
) -> DatasetManifest:
    """Другая выгрузка того же отрезка: и описание (`extract_version`), и измеренная часть другие.

    Ровно этот случай и обязан быть различим: отрезок, число строк и моменты те же, а ряд другой —
    расходятся обе половины носителя, и молчаливое «покрыто» здесь было бы правкой истории прогонов.
    """
    return build_manifest(
        dataset_uid=dataset_uid,
        dataset_name="полный ряд 2026-06",
        created_at=T0,
        extract_version="extract-2",
        source="MOEX",
        rows=tuple(
            DatasetRow(
                instrument_uid=UID,
                candle=replace(candle, volume=candle.volume + 7),
            )
            for candle in rows
        ),
        interval_lengths={INTERVAL_NAME: DAY},
    )


# --- каталог и счётчики --------------------------------------------------------------------


def test_katalog_chitaetsya_polnostyu_i_svezie_pervymi(tmp_path: Path) -> None:
    """История упорядочена по моменту записи; неполный каталог не читается частично."""
    rows = row_set()
    run = trace(rows)
    runs = runs_dir(tmp_path)
    older = RunRecord(
        run_uid="run-2026-12-06-a1",
        recorded_at=datetime(2026, 12, 6, 1, 0, tzinfo=UTC),
        strategy_id=STRATEGY_ID,
        dataset=reference(rows),
        look_ahead_mode=CLOSED_BARS_ONLY,
        initial_equity=CASH,
        annual_observations=ANNUAL,
        parameters=PARAMETERS,
        fill_model=tariff(),
        metrics=measure(rows, run),
        warnings=warn(rows, run),
    )
    newer = replace(older, run_uid="run-2026-12-07-a1", recorded_at=RECORDED_AT)
    for item in (older, newer):
        write_record(runs, item)
    assert [entry.run_uid for entry in catalog_records(runs)] == [
        "run-2026-12-07-a1",
        "run-2026-12-06-a1",
    ]

    stray = runs / "README.txt"
    stray.write_text("не запись", encoding="utf-8")
    with pytest.raises(RunCatalogRecordError) as foreign:
        catalog_records(runs)
    assert "прочитан не был" in str(foreign.value)
    stray.unlink()

    (runs / "run-2026-12-08-b1").mkdir()
    with pytest.raises(RunCatalogRecordError) as empty_run:
        catalog_records(runs)
    assert "run-2026-12-08-b1" in str(empty_run.value)
    (runs / "run-2026-12-08-b1").rmdir()

    broken = runs / "run-2026-12-06-a1" / RECORD_FILE_NAME
    broken.write_text("{ не json", encoding="utf-8")
    with pytest.raises(RunCatalogRecordError) as spoiled:
        catalog_records(runs)
    assert "run-2026-12-06-a1" in str(spoiled.value)


def test_pustoy_katalog_chitaetsya_pustym_naborom(tmp_path: Path) -> None:
    """Пустой каталог — пустая история, а не отказ и не «один прогон с нулями»."""
    runs = runs_dir(tmp_path)
    assert catalog_records(runs) == ()

    counts = warning_run_counts(())
    assert set(counts) == set(WARNING_CODES)
    for code in WARNING_CODES:
        assert dict(counts[code]) == dict.fromkeys(WARNING_VERDICTS, 0), code
    assert dict(production_use_counts(())) == dict.fromkeys(PRODUCTION_USE_VERDICTS, 0)


def test_schyot_preduprezhdeniy_derzhit_zakrytyy_nabor_s_nullami() -> None:
    """Счётчик истории держит все коды × все исходы, включая нули (`ADR-062` п. 11)."""
    rows = row_set()
    run = trace(rows)
    quiet = base_record()
    fragile = replace(
        base_record(), run_uid="run-2026-12-07-a1", warnings=warn(rows, run, stability=overfit())
    )
    counts = warning_run_counts([quiet, fragile])

    assert isinstance(counts, MappingProxyType)
    assert set(counts) == set(WARNING_CODES)
    for outcomes in counts.values():
        assert isinstance(outcomes, MappingProxyType)
        assert set(outcomes) == set(WARNING_VERDICTS)
    assert counts["FRAGILE"] == MappingProxyType(
        {WARNING_RAISED: 1, WARNING_CLEAR: 0, WARNING_UNMEASURED: 1}
    )
    assert counts["FORCED_EXITS"][WARNING_CLEAR] == 2
    assert counts["GAPS_IN_DATA"][WARNING_UNMEASURED] == 2
    assert counts["LOOKAHEAD_DISABLED"][WARNING_RAISED] == 0
    for code in WARNING_CODES:
        assert sum(counts[code].values()) == 2, code


def test_schyot_dopuska_derzhit_vse_verdikty() -> None:
    """Сколько прогонов заблокировано и сколько с неизмеренным — одним закрытым набором."""
    rows = row_set()
    run = trace(rows)
    quiet = base_record()
    fragile = replace(
        base_record(), run_uid="run-2026-12-07-a1", warnings=warn(rows, run, stability=overfit())
    )
    counts = production_use_counts([quiet, fragile])
    assert set(counts) == set(PRODUCTION_USE_VERDICTS)
    assert counts[PRODUCTION_USE_UNMEASURED] == 1
    assert counts[PRODUCTION_USE_BLOCKED] == 1
    assert counts[PRODUCTION_USE_CLEAN] == 0


# --- воспроизводимость -----------------------------------------------------------------------


def test_tye_zhe_vhody_dayut_tye_zhe_chisla() -> None:
    """Две независимые сборки одного прогона совпадают по обоим отпечаткам (`REQ-backtest-01`)."""
    left = base_record()
    right = replace(base_record(), run_uid=SECOND_UID)
    verdict = reproducibility_verdict(left, right)
    assert verdict.verdict == REPRO_MATCH
    assert verdict.inputs_match
    assert verdict.differing_inputs == ()
    assert verdict.outcome_left == verdict.outcome_right
    assert verdict.outcome_left == left.digest_outcome()


def test_pri_tyh_zhe_vhodah_chisla_mogut_razoytisya() -> None:
    """Один и тот же вход, другой вердикт устойчивости: расхождение названо исходом, а не молчанием."""
    rows = row_set()
    run = trace(rows)
    left = base_record()
    right = replace(
        base_record(), run_uid=SECOND_UID, warnings=warn(rows, run, stability=overfit())
    )
    verdict = reproducibility_verdict(left, right)
    assert verdict.verdict == REPRO_DIVERGED
    assert verdict.differing_inputs == ()
    assert verdict.outcome_left != verdict.outcome_right
    with pytest.raises(RunCatalogSetupError) as lying:
        ReproductionVerdict(
            verdict=REPRO_MATCH,
            differing_inputs=(),
            inputs_match=True,
            outcome_left=left.digest_outcome(),
            outcome_right=right.digest_outcome(),
        )
    assert "разошлись" in str(lying.value)


def test_raznye_vhody_ne_sravnivayutsya_i_nazyvayut_razlichie() -> None:
    """Третий исход перечисляет, что именно различилось: «несравнимо» без списка бесполезно."""
    left = base_record()
    right = built(
        run_uid=SECOND_UID,
        equity=Decimal("12"),
        annual=Decimal("252"),
        parameters=MappingProxyType({"ema_fast": 8}),
    )
    verdict = reproducibility_verdict(left, right)
    assert verdict.verdict == REPRO_NOT_COMPARABLE
    assert not verdict.inputs_match
    assert {"initial_equity", "annual_observations", "parameters"} <= set(verdict.differing_inputs)
    with pytest.raises(RunCatalogSetupError) as unnamed:
        ReproductionVerdict(
            verdict=REPRO_NOT_COMPARABLE,
            differing_inputs=(),
            inputs_match=False,
            outcome_left=left.digest_outcome(),
            outcome_right=right.digest_outcome(),
        )
    assert "обязан называть" in str(unnamed.value)


def test_verziya_formy_metrik_otdelyaet_progony() -> None:
    """Прогон по другой версии формул — не «невоспроизводимость», а другой прогон."""
    left = base_record()
    right = replace(
        base_record(),
        run_uid=SECOND_UID,
        metrics=replace(left.metrics, formula_version="backtest.metrics/0"),
    )
    verdict = reproducibility_verdict(left, right)
    assert verdict.verdict == REPRO_NOT_COMPARABLE
    assert "formula_version" in verdict.differing_inputs
    assert right.stale_formula()
    assert "backtest.metrics/0" in right.formula_note()
    assert not left.stale_formula()


def test_znachenie_sverki_sobiraetsya_zanim_be_probelov() -> None:
    """Значение сверки непротиворечиво: исход без перечисления различий не строится."""
    left = base_record()

    with pytest.raises(RunCatalogSetupError) as same_printed:
        ReproductionVerdict(
            verdict=REPRO_DIVERGED,
            differing_inputs=(),
            inputs_match=True,
            outcome_left=left.digest_outcome(),
            outcome_right=left.digest_outcome(),
        )
    assert "одинаковых отпечатках" in str(same_printed.value)

    with pytest.raises(RunCatalogSetupError) as short_digest:
        ReproductionVerdict(
            verdict=REPRO_MATCH,
            differing_inputs=(),
            inputs_match=True,
            outcome_left="0" * 8,
            outcome_right="0" * 8,
        )
    assert "64" in str(short_digest.value)

    with pytest.raises(RunCatalogSetupError) as wrong_verdict:
        ReproductionVerdict(
            verdict="po glazam",
            differing_inputs=(),
            inputs_match=True,
            outcome_left=left.digest_outcome(),
            outcome_right=left.digest_outcome(),
        )
    assert "po glazam" in str(wrong_verdict.value)


def test_forma_zapisi_vhodit_v_otpechatok_vhoda(tmp_path: Path) -> None:
    """Две версии формы записи не сравниваются как одна: форма — часть половины входа."""
    item = base_record()
    path = published(tmp_path, item)
    payload = payload_of(path)
    assert payload["carrier_schema"] == CARRIER_SCHEMA
    payload["carrier_schema"] = "run-record/0"
    with pytest.raises(RunCatalogRecordError):
        decode_record(payload, where="проверка формы")


def test_otkaz_nositelya_imeet_obshchego_predka() -> None:
    """Два класса отказов носителя — потомки отказа движка: слой ловит их одним `except`."""
    assert issubclass(RunCatalogSetupError, BacktestError)
    assert issubclass(RunCatalogRecordError, BacktestError)
    with pytest.raises(BacktestError):
        write_record(Path("net-takogo-kataloga"), base_record())
