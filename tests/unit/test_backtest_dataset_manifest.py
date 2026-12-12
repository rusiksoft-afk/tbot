"""Поведение слоя датасетов (`T-501` срез `R1`, `ADR-086`, `REQ-backtest-01`).

Проверки делятся на четыре набора:

- **манифест воспроизводим** — один и тот же набор строк даёт побайтово одинаковую публикацию при
  любом порядке подачи, а изменение одной цены меняет сумму (половина «тот же датасет»);
- **полнота названа, а не выведена** — записями о разрывах, отказом на противоречивой сетке и
  отсутствием вывода о причине (`T-205`);
- **носитель читается целиком** — публикация один раз, отпечатки ловят подмену, чужой файл в
  каталоге красит чтение всей истории, а «манифеста нет» и «манифест не читается» различимы;
- **сверка прогона с датасетом называет исход** — пять исходов, и каждый обязан назвать, что
  разошлось или почему сверки не было.

Ряд собирается из `tests/unit/backtest_rows.py` — того же генератора, что у движка, метрик и
оптимизатора: второго описания свечи в проверках нет намеренно, и манифест считает сумму по тем же
значениям, которые потом видит прогон.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Final, cast

import pytest

from packages.backtest.datasets import (
    ARCHIVE_ABSENT,
    ARCHIVE_ALREADY_PUBLISHED,
    ARCHIVE_EMPTY,
    ARCHIVE_LINE_UNDECODABLE,
    ARCHIVE_LINES_DIFFER,
    ARCHIVE_NAME_FOREIGN,
    ARCHIVE_NOT_DECLARED,
    ARCHIVE_PART_UNFINISHED,
    ARCHIVE_ROWS_DIVERGE,
    ARCHIVE_STREAM_NOT_CANONICAL,
    ARCHIVE_TWICE_PUBLISHED,
    ARCHIVE_UNREADABLE,
    ARCHIVE_VALUES_DIVERGED,
    ARCHIVE_WRITE_FAILED,
    CANDLE_FIELD_NAMES,
    DATASET_EXTRACT_VERSION_MAX_CHARS,
    DATASET_NAME_MAX_CHARS,
    DATASET_REFERENCE_AMBIGUOUS,
    DATASET_REFERENCE_COVERED,
    DATASET_REFERENCE_DIVERGED,
    DATASET_REFERENCE_IDENTITY_DIVERGED,
    DATASET_REFERENCE_UNCOVERED,
    DATASET_REFERENCE_UNDECLARED,
    DATASET_REFERENCE_UNIDENTIFIED,
    DATASET_REFERENCE_VERDICTS,
    DATASET_ROWS_DIVERGED,
    DATASET_ROWS_MATCH,
    DATASET_SCHEMA,
    DATASET_SOURCE_MAX_CHARS,
    DATASET_UID_MAX_CHARS,
    DATASET_UID_MIN_CHARS,
    LEGAL_STEP_INTERVALS,
    MANIFEST_COVERAGE_KEYS,
    MANIFEST_FILE_NAME,
    MANIFEST_GAP_KEYS,
    MANIFEST_PART_FILE_NAME,
    PRICE_FIELD_NAMES,
    ROWS_ARCHIVE_PART_FILE_NAME,
    ROWS_ARCHIVE_PREFIX,
    ROWS_ARCHIVE_SUFFIX,
    ROWS_LINE_KEYS,
    DatasetError,
    DatasetFacts,
    DatasetGap,
    DatasetManifest,
    DatasetManifestError,
    DatasetRange,
    DatasetReferenceVerdict,
    DatasetRow,
    DatasetRowsArchive,
    DatasetSetupError,
    DatasetVerification,
    build_manifest,
    catalog_manifests,
    dataset_facts,
    dataset_reference,
    decode_manifest,
    has_rows_archive,
    interval_lengths_of,
    manifest_path,
    read_manifest,
    read_rows_archive,
    reference_verdict,
    rows_archive_checksum,
    rows_archive_name,
    rows_sha256,
    verify_rows,
    write_manifest,
    write_rows_archive,
)
from packages.backtest.run_catalog import (
    NO_DECLARED_CHECKSUM,
    NO_MANIFEST_IDENTITY,
    DatasetReference,
)
from packages.backtest.warnings import row_geometry
from packages.indicators import Candle
from tests.unit.backtest_rows import INTERVAL, INTERVAL_NAME, T0, BarSpec, rows_of

UID = "ds-inr-m1"
SOURCE = "mock-exchange"
EXTRACT_VERSION = "v1"
INSTRUMENT = "INSTR-M1"
SECOND_INSTRUMENT = "INSTR-M2"
NAME = "ряд шесть минут"

#: Длительность интервала подаётся значением: имён интервалов `§3.7` слой не знает — как и прогон
#: (`ADR-057`).
LENGTHS = {INTERVAL_NAME: INTERVAL}

#: Плоская свеча для проверок, где цены не важны.
FLAT_SPEC = BarSpec(
    open=Decimal("100"), high=Decimal("110"), low=Decimal("90"), close=Decimal("105")
)


def _moments(count: int, *, start: datetime = T0, step: timedelta = INTERVAL) -> list[datetime]:
    return [start + index * step for index in range(count)]


def _dataset_rows(
    moments: Sequence[datetime],
    *,
    instrument_uid: str = INSTRUMENT,
    interval: str = INTERVAL_NAME,
    close: Decimal = Decimal("105"),
) -> tuple[DatasetRow, ...]:
    return tuple(
        DatasetRow(
            instrument_uid=instrument_uid,
            candle=Candle(
                interval=interval,
                ts=moment,
                open=Decimal("100"),
                high=Decimal("110"),
                low=Decimal("90"),
                close=close,
                volume=50,
                is_complete=True,
            ),
        )
        for moment in moments
    )


def _flat_rows(count: int = 6) -> tuple[DatasetRow, ...]:
    return _dataset_rows(_moments(count))


def _row_with(row: DatasetRow, **changes: object) -> DatasetRow:
    """Копия строки с изменёнными полями свечи: подмена живёт в одном месте.

    Цена и объём меняются точечно, чтобы проверка «сумма чувствительна к данным» не превращалась в
    проверку «сумма чувствительна ко всему ряду сразу».
    """
    candle = row.candle
    values: dict[str, object] = {
        "open": candle.open,
        "high": candle.high,
        "low": candle.low,
        "close": candle.close,
        "volume": candle.volume,
        "is_complete": candle.is_complete,
    }
    values.update(changes)
    return DatasetRow(
        instrument_uid=row.instrument_uid,
        candle=Candle(
            interval=candle.interval,
            ts=candle.ts,
            open=cast(Decimal, values["open"]),
            high=cast(Decimal, values["high"]),
            low=cast(Decimal, values["low"]),
            close=cast(Decimal, values["close"]),
            volume=cast(int, values["volume"]),
            is_complete=cast(bool, values["is_complete"]),
        ),
    )


def _build(
    rows: Sequence[DatasetRow], *, dataset_uid: str = UID, source: str = SOURCE
) -> DatasetManifest:
    return build_manifest(
        dataset_uid=dataset_uid,
        dataset_name=NAME,
        created_at=T0,
        extract_version=EXTRACT_VERSION,
        source=source,
        rows=rows,
        interval_lengths=LENGTHS,
    )


def _as_dict(value: object, *, where: str) -> dict[str, object]:
    assert isinstance(value, dict), f"{where}: ожидался объект"
    return value


def _as_list(value: object, *, where: str) -> list[object]:
    assert isinstance(value, list), f"{where}: ожидался список"
    return value


# --- воспроизводимость --------------------------------------------------------------------


def test_dataset_manifest_reproducible() -> None:
    """Один набор строк даёт один манифест при любом порядке подачи (`REQ-backtest-01`).

    Это ядро половины «повторный прогон на том же датасете обязан дать идентичные метрики»: если
    бы манифест зависел от порядка строк, «тот же датасет» был бы неотличим от «тот же набор в
    другом порядке», и отпечаток ничего не доказывал бы.
    """
    rows = _flat_rows(8)
    first = _build(rows)
    second = _build(tuple(reversed(rows)))
    shuffled = tuple(sorted(rows, key=lambda row: row.moment.second % 3))
    third = _build(shuffled)

    assert first.manifest_payload() == second.manifest_payload() == third.manifest_payload()
    assert first.digest_facts() == second.digest_facts() == third.digest_facts()
    assert first.digest_descriptor() == second.digest_descriptor()
    assert first.facts.rows_sha256 == second.facts.rows_sha256
    assert first.ranges == second.ranges
    assert first.gaps == second.gaps == ()


def test_публикации_одного_набора_строк_побайтово_совпадают(tmp_path: Path) -> None:
    """Два вызова на одном наборе дают один и тот же файл: архив выгрузки не «плывёт»."""
    rows = _flat_rows(7)
    left = tmp_path / "left"
    right = tmp_path / "right"
    left.mkdir()
    right.mkdir()
    first_path = write_manifest(left, _build(rows))
    second_path = write_manifest(right, _build(tuple(reversed(rows))))
    assert first_path.read_bytes() == second_path.read_bytes()
    assert read_manifest(left, UID) == read_manifest(right, UID)


def test_сумма_рядов_не_зависит_от_порядка_строк() -> None:
    rows = _flat_rows(6)
    assert rows_sha256(rows) == rows_sha256(tuple(reversed(rows)))
    assert rows_sha256(rows) != rows_sha256(rows[:5])


def test_сумма_рядов_не_зависит_от_написания_числа() -> None:
    """`1.50` и `1.5` — одно число: сумма пишется по значению, а не по тексту поля.

    Иначе дозаписанный ноль в цене выглядел бы как другой датасет, и одна и та же выгрузка давала
    бы два отпечатка.
    """

    def build(open_text: str, high_text: str, low_text: str) -> tuple[DatasetRow, ...]:
        return tuple(
            DatasetRow(
                instrument_uid=INSTRUMENT,
                candle=Candle(
                    interval=INTERVAL_NAME,
                    ts=moment,
                    open=Decimal(open_text),
                    high=Decimal(high_text),
                    low=Decimal(low_text),
                    close=Decimal("1.50"),
                    volume=1,
                    is_complete=True,
                ),
            )
            for moment in _moments(3)
        )

    assert rows_sha256(build("1.5", "1.50", "1.500")) == rows_sha256(build("1.50", "1.5", "1.5"))


def test_изменение_одной_цены_или_объёма_меняет_сумму() -> None:
    """Сумма чувствительна к данным, а не только к их числу (`§11.1`)."""
    rows = _flat_rows(5)
    base = rows_sha256(rows)
    moved = tuple(
        _row_with(row, close=row.candle.close + Decimal("0.01")) if index == 2 else row
        for index, row in enumerate(rows)
    )
    quieter = tuple(
        _row_with(row, volume=row.candle.volume - 1) if index == 3 else row
        for index, row in enumerate(rows)
    )
    assert base != rows_sha256(moved)
    assert base != rows_sha256(quieter)
    assert rows_sha256(moved) != rows_sha256(quieter)


def test_пустого_манифеста_и_пустой_суммы_не_бывает() -> None:
    with pytest.raises(DatasetSetupError):
        rows_sha256(())
    with pytest.raises(DatasetSetupError):
        dataset_facts((), interval_lengths=LENGTHS)
    with pytest.raises(DatasetSetupError):
        _build(())


# --- покрытие ------------------------------------------------------------------------------


def test_покрытие_строится_из_строк_и_называет_границы_и_число_строк() -> None:
    """«Список `(uid, interval, from, to)`» и «число строк» строки `§11.1` приходят рядом строк."""
    facts = dataset_facts(_dataset_rows(_moments(7)), interval_lengths=LENGTHS)
    (one,) = facts.ranges
    assert one.instrument_uid == INSTRUMENT
    assert one.interval == INTERVAL_NAME
    assert one.rows == 7
    assert one.seconds == 60
    assert facts.total_rows == 7
    assert one.first_bar_ts == T0
    assert one.last_bar_ts == T0 + 6 * INTERVAL


def test_заявленный_интервал_без_строк_отвергается() -> None:
    """Опечатка в имени интервала не имеет права молча сокращать датасет.

    Ряд остаётся тем же, а «датасет» становится меньше: без отказа такая опечатка выглядела бы как
    легальная короткая выгрузка.
    """
    with pytest.raises(DatasetSetupError) as caught:
        dataset_facts(
            _flat_rows(6),
            interval_lengths={INTERVAL_NAME: INTERVAL, "5m": timedelta(minutes=5)},
        )
    assert "не дал ни одной строки" in str(caught.value)


def test_интервал_ряда_без_объявленной_длительности_отвергается() -> None:
    """Длительность интервала обязана прийти значением: имён интервалов `§3.7` пакет не знает."""
    with pytest.raises(DatasetSetupError) as caught:
        dataset_facts(_flat_rows(4), interval_lengths={})
    assert "не объявлен" in str(caught.value)


def test_пустая_метка_интервала_отвергается() -> None:
    with pytest.raises(DatasetSetupError, match="пустая метка"):
        dataset_facts(_flat_rows(3), interval_lengths={"": INTERVAL})


def test_дробный_интервал_отвергается_а_не_округляется() -> None:
    with pytest.raises(DatasetSetupError, match="целым числом секунд"):
        dataset_facts(
            _flat_rows(4), interval_lengths={INTERVAL_NAME: timedelta(milliseconds=1_500)}
        )


def test_два_ряда_покрытия_различаются_по_инструменту_и_по_интервалу() -> None:
    """Один датасет описывает несколько рядов — и порядок канонический, а не по подаче."""
    minute = _dataset_rows(_moments(5))
    other = _dataset_rows(_moments(4), instrument_uid=SECOND_INSTRUMENT)
    five = _dataset_rows(_moments(3, step=timedelta(minutes=5)), interval="5m")
    facts = dataset_facts(
        other + minute + five,
        interval_lengths={INTERVAL_NAME: INTERVAL, "5m": timedelta(minutes=5)},
    )
    keys = [item.key for item in facts.ranges]
    assert keys == sorted(keys)
    assert len(keys) == 3
    assert facts.total_rows == 12
    assert facts.ranges_of((INSTRUMENT, "5m"))[0].seconds == 300


# --- полнота -------------------------------------------------------------------------------


def test_разрыв_называется_записью_с_обоими_моментами_и_кратностью_шага() -> None:
    """«Разрывы >1 свечи → запись в `history_gaps`» строки `§11.1`."""
    moments = _moments(3) + _moments(3, start=T0 + 6 * INTERVAL)
    facts = dataset_facts(_dataset_rows(moments), interval_lengths=LENGTHS)
    assert facts.holes == 1
    assert facts.missing_bars == 3
    assert facts.largest_step_multiple == 4
    (gap,) = facts.gaps
    assert gap.before_bar_ts == T0 + 2 * INTERVAL
    assert gap.after_bar_ts == T0 + 6 * INTERVAL
    assert gap.step_intervals == 4
    assert gap.missing_bars == 4 - 1
    assert gap.key == (INSTRUMENT, INTERVAL_NAME)


def test_ровный_ряд_даёт_ноль_записей_и_не_называет_ряд_полным() -> None:
    """Ноль разрывов — это число, а не вывод о полноте: без сессий (`T-205`) вывод нечем вывести."""
    facts = dataset_facts(_flat_rows(8), interval_lengths=LENGTHS)
    assert facts.gaps == ()
    assert (facts.holes, facts.missing_bars, facts.largest_step_multiple) == (0, 0, 0)
    assert LEGAL_STEP_INTERVALS == 1


def test_две_независимые_меры_полноты_совпадают() -> None:
    """Записями о разрывах и геометрией свечей (`ADR-062`) — два счёта, а не один и тот же.

    Если бы оба числа считались одной функцией, их совпадение ничего не доказывало бы.
    """
    moments = _moments(3) + _moments(4, start=T0 + 6 * INTERVAL) + [T0 + 30 * INTERVAL]
    rows = _dataset_rows(moments)
    facts = dataset_facts(rows, interval_lengths=LENGTHS)
    measured = row_geometry([row.candle for row in rows], interval_length=INTERVAL)
    derived = facts.geometry_of((INSTRUMENT, INTERVAL_NAME))
    assert measured == derived
    assert derived.holes == 2
    assert derived.missing_bars == 3 + 20
    assert derived.largest_step_multiple == 21


def test_шаг_не_кратный_интервалу_отвергается() -> None:
    """Ряд противоречит заявленной сетке: «число пропусков» на нём — число без смысла."""
    moments = [T0, T0 + timedelta(seconds=90), T0 + timedelta(seconds=180)]
    with pytest.raises(DatasetSetupError) as caught:
        dataset_facts(_dataset_rows(moments), interval_lengths=LENGTHS)
    assert "не кратен" in str(caught.value)
    assert "сетке" in str(caught.value)


def test_ряд_где_каждый_шаг_кратен_одному_числу_отвергается() -> None:
    """Это либо неверно заявленный интервал, либо датасет с ровными дырами.

    Сессий (`T-205`) нет, и слой не выбирает одно из двух: иначе ряд `5m`, заявленный как `1m`,
    превратился бы в датасет с разрывом после каждого бара — и манифест это подтвердил бы.
    """
    with pytest.raises(DatasetSetupError) as caught:
        dataset_facts(_dataset_rows(_moments(4, step=2 * INTERVAL)), interval_lengths=LENGTHS)
    assert "неверно заявленный интервал" in str(caught.value)
    assert "T-205" in str(caught.value)


def test_ряду_из_трёх_строк_с_двумя_равными_разрывами_уже_хватает_доказательств() -> None:
    """Граница `MIN_UNIFORM_GRID_ROWS` держится с обеих сторон: двух шагов уже достаточно.

    Отказ противоречивой сетки требует, чтобы **каждый** шаг ряда был кратен одному числу больше
    одного. На трёх строках это ровно два шага — и это уже не единичная дыра: ряд, где каждый шаг
    равен двум интервалам, читается либо как «заявлен неверный интервал», либо как «датасет с
    ровными дырами», и различает их только носитель сессий (`T-205`). Ряд из двух свечей с одним
    шагом при этом остаётся законным — его держит соседняя проверка. Порог назван числом строк,
    и без этой проверки он двигался бы незамеченным.
    """
    with pytest.raises(DatasetSetupError) as caught:
        dataset_facts(_dataset_rows(_moments(3, step=2 * INTERVAL)), interval_lengths=LENGTHS)
    assert "каждый шаг" in str(caught.value)
    assert "T-205" in str(caught.value)


def test_два_бара_с_одним_разрывом_законны() -> None:
    """На ряду из двух свечей единственный шаг — это весь ряд: отличить сетку от дыры нечем."""
    facts = dataset_facts(_dataset_rows([T0, T0 + 4 * INTERVAL]), interval_lengths=LENGTHS)
    assert facts.holes == 1
    assert facts.largest_step_multiple == 4


def test_один_разрыв_на_ряду_из_четырёх_бартов_законен() -> None:
    """Ровный ряд с **одним** разрывом — это датасет с дырой, а не неверно заявленный интервал."""
    moments = [*_moments(3), T0 + 10 * INTERVAL]
    facts = dataset_facts(_dataset_rows(moments), interval_lengths=LENGTHS)
    assert facts.holes == 1
    assert facts.largest_step_multiple == 8


def test_разрывы_относятся_к_своему_ряду() -> None:
    first = _dataset_rows(_moments(3) + _moments(2, start=T0 + 4 * INTERVAL))
    other = _dataset_rows(_moments(4), instrument_uid=SECOND_INSTRUMENT)
    facts = dataset_facts(first + other, interval_lengths=LENGTHS)
    assert len(facts.gaps_of((INSTRUMENT, INTERVAL_NAME))) == 1
    assert facts.gaps_of((SECOND_INSTRUMENT, INTERVAL_NAME)) == ()
    assert facts.largest_step_multiple == 2


def test_дубликат_свечи_отвергается() -> None:
    """Дубликат завышает «число строк» и делает сетку невычислимой."""
    moments = _moments(4)
    moments.insert(2, moments[1])
    with pytest.raises(DatasetSetupError, match="одном месте"):
        dataset_facts(_dataset_rows(moments), interval_lengths=LENGTHS)


def test_открытая_свеча_в_датасете_отвергается() -> None:
    """`is_complete = false` — бар, который источник не подтвердил (`REQ-market-data-03`)."""
    with pytest.raises(DatasetSetupError, match="не закрыта источником"):
        dataset_facts(
            (_row_with(_flat_rows(1)[0], is_complete=False),),
            interval_lengths=LENGTHS,
        )


def test_голые_свечи_в_ряд_не_подаются() -> None:
    """Ряд собирается из `DatasetRow`: идентификатор инструмента обязателен (`ADR-056` п. 2)."""
    candles = rows_of([FLAT_SPEC, FLAT_SPEC, FLAT_SPEC])
    with pytest.raises(DatasetSetupError, match="DatasetRow"):
        dataset_facts(cast("Sequence[DatasetRow]", candles), interval_lengths=LENGTHS)
    with pytest.raises(DatasetSetupError, match="идентификатора"):
        DatasetRow(instrument_uid="   ", candle=candles[0])


def test_строка_без_свечи_отвергается() -> None:
    with pytest.raises(DatasetSetupError, match="Candle"):
        DatasetRow(instrument_uid=INSTRUMENT, candle=cast("Candle", "не свеча"))


def test_запись_о_разрыве_не_может_противоречить_себе() -> None:
    """Числа записи о разрыве связаны: шаг и подразумеваемые бары — одно и то же число."""
    with pytest.raises(DatasetSetupError, match="разрывом не является"):
        DatasetGap(
            instrument_uid=INSTRUMENT,
            interval=INTERVAL_NAME,
            before_bar_ts=T0,
            after_bar_ts=T0 + INTERVAL,
            step_intervals=1,
            missing_bars=0,
        )
    with pytest.raises(DatasetSetupError, match="подразумевает"):
        DatasetGap(
            instrument_uid=INSTRUMENT,
            interval=INTERVAL_NAME,
            before_bar_ts=T0,
            after_bar_ts=T0 + 4 * INTERVAL,
            step_intervals=4,
            missing_bars=1,
        )
    with pytest.raises(DatasetSetupError, match="перевёрнут"):
        DatasetGap(
            instrument_uid=INSTRUMENT,
            interval=INTERVAL_NAME,
            before_bar_ts=T0 + 4 * INTERVAL,
            after_bar_ts=T0,
            step_intervals=5,
            missing_bars=4,
        )
    with pytest.raises(DatasetSetupError, match="часовым поясом"):
        DatasetGap(
            instrument_uid=INSTRUMENT,
            interval=INTERVAL_NAME,
            before_bar_ts=T0.replace(tzinfo=None),
            after_bar_ts=T0,
            step_intervals=2,
            missing_bars=1,
        )


def test_ряд_покрытия_не_может_быть_перевёрнутым_или_без_границ() -> None:
    def build_range(**changes: object) -> None:
        values: dict[str, object] = {
            "instrument_uid": INSTRUMENT,
            "interval": INTERVAL_NAME,
            "interval_length": INTERVAL,
            "first_bar_ts": T0,
            "last_bar_ts": T0,
            "rows": 1,
        }
        values.update(changes)
        DatasetRange(
            instrument_uid=cast(str, values["instrument_uid"]),
            interval=cast(str, values["interval"]),
            interval_length=cast(timedelta, values["interval_length"]),
            first_bar_ts=cast(datetime, values["first_bar_ts"]),
            last_bar_ts=cast(datetime, values["last_bar_ts"]),
            rows=cast(int, values["rows"]),
        )

    with pytest.raises(DatasetSetupError, match="перевёрнуты"):
        build_range(first_bar_ts=T0 + INTERVAL, last_bar_ts=T0, rows=2)
    with pytest.raises(DatasetSetupError, match="одна строка"):
        build_range(last_bar_ts=T0 + INTERVAL)
    with pytest.raises(DatasetSetupError, match="положительным"):
        build_range(rows=0)
    with pytest.raises(DatasetSetupError, match="без метки интервала"):
        build_range(interval=" ")
    with pytest.raises(DatasetSetupError, match="без идентификатора"):
        build_range(instrument_uid=" ")


def test_покрытие_не_может_быть_пустым_повторным_или_неотсортированным() -> None:
    first = DatasetRange(
        instrument_uid=INSTRUMENT,
        interval=INTERVAL_NAME,
        interval_length=INTERVAL,
        first_bar_ts=T0,
        last_bar_ts=T0 + INTERVAL,
        rows=2,
    )
    other = DatasetRange(
        instrument_uid=SECOND_INSTRUMENT,
        interval=INTERVAL_NAME,
        interval_length=INTERVAL,
        first_bar_ts=T0,
        last_bar_ts=T0 + INTERVAL,
        rows=2,
    )
    with pytest.raises(DatasetSetupError, match="пуст"):
        DatasetFacts(ranges=(), gaps=(), rows_sha256="0" * 64)
    with pytest.raises(DatasetSetupError, match="дважды"):
        DatasetFacts(ranges=(first, first), gaps=(), rows_sha256="0" * 64)
    with pytest.raises(DatasetSetupError, match="ряд, которого нет в покрытии"):
        DatasetFacts(
            ranges=(first,),
            gaps=(
                DatasetGap(
                    instrument_uid="INSTR-X1",
                    interval=INTERVAL_NAME,
                    before_bar_ts=T0,
                    after_bar_ts=T0 + 3 * INTERVAL,
                    step_intervals=3,
                    missing_bars=2,
                ),
            ),
            rows_sha256="0" * 64,
        )
    with pytest.raises(DatasetSetupError, match="отсортирован"):
        DatasetFacts(ranges=(other, first), gaps=(), rows_sha256="0" * 64)
    with pytest.raises(DatasetSetupError, match="шестнадцатеричными"):
        DatasetFacts(ranges=(first,), gaps=(), rows_sha256="zz")


# --- форма манифеста -----------------------------------------------------------------------


def test_манифест_несёт_описание_выгрузки_и_измеренную_половину() -> None:
    """«Версия выгрузки, источник» строки `§11.1` живут в разделе `descriptor`."""
    payload = _build(
        _dataset_rows(_moments(3) + _moments(2, start=T0 + 6 * INTERVAL))
    ).manifest_payload()
    assert payload["carrier_schema"] == DATASET_SCHEMA
    descriptor = _as_dict(payload["descriptor"], where="descriptor")
    assert descriptor["dataset_uid"] == UID
    assert descriptor["source"] == SOURCE
    assert descriptor["extract_version"] == EXTRACT_VERSION
    assert descriptor["created_at"] == T0.isoformat()
    checksum = _as_dict(payload["checksum"], where="checksum")
    assert checksum["algorithm"] == "sha256"
    assert checksum["canonical_form"] == "dataset-rows/1"
    assert payload["totals"] == {"ranges": 1, "rows": 5}
    assert len(_as_list(payload["coverage"], where="coverage")) == 1
    completeness = _as_dict(payload["completeness"], where="completeness")
    assert len(_as_list(completeness["history_gaps"], where="history_gaps")) == 1


def test_запись_покрытия_и_запись_разрыва_пишутся_одним_набором_ключей() -> None:
    """Писатель и читатель держат один перечень ключей: второго описания разделов нет."""
    payload = _build(
        _dataset_rows(_moments(3) + _moments(2, start=T0 + 6 * INTERVAL))
    ).manifest_payload()
    coverage = _as_list(payload["coverage"], where="coverage")
    assert sorted(_as_dict(coverage[0], where="coverage[0]")) == sorted(MANIFEST_COVERAGE_KEYS)
    gaps = _as_list(
        _as_dict(payload["completeness"], where="completeness")["history_gaps"],
        where="history_gaps",
    )
    assert sorted(_as_dict(gaps[0], where="history_gaps[0]")) == sorted(MANIFEST_GAP_KEYS)


def test_два_отпечатка_раздельны_и_ловят_обе_половины() -> None:
    """Подмена описания и подмена измеренных чисел — разные расхождения (приём `ADR-080`)."""
    manifest = _build(_flat_rows(6))
    assert manifest.digest_descriptor() != manifest.digest_facts()

    renamed = build_manifest(
        dataset_uid=UID,
        dataset_name="ряд шесть часов",
        created_at=T0,
        extract_version=EXTRACT_VERSION,
        source=SOURCE,
        rows=_flat_rows(6),
        interval_lengths=LENGTHS,
    )
    assert renamed.digest_descriptor() != manifest.digest_descriptor()
    assert renamed.digest_facts() == manifest.digest_facts()

    shorter = _build(_flat_rows(5))
    assert shorter.digest_descriptor() == manifest.digest_descriptor()
    assert shorter.digest_facts() != manifest.digest_facts()


def test_числа_полноты_выводятся_из_записей_а_не_хранятся_вторым_набором() -> None:
    rows = _dataset_rows(_moments(3) + _moments(2, start=T0 + 6 * INTERVAL))
    facts = dataset_facts(rows, interval_lengths=LENGTHS)
    assert (facts.holes, facts.missing_bars, facts.largest_step_multiple) == (1, 3, 4)
    completeness = _as_dict(_build(rows).manifest_payload()["completeness"], where="completeness")
    assert completeness["holes"] == facts.holes
    assert completeness["missing_bars"] == facts.missing_bars
    assert completeness["largest_step_multiple"] == facts.largest_step_multiple
    assert len(_as_list(completeness["history_gaps"], where="history_gaps")) == 1


def test_одна_свеча_и_ровная_сетка_из_двух_шагов() -> None:
    """Одному бару шаг не придумывается, а ровная сетка из двух шагов отказывает.

    Матрица нашла ненаблюдаемыми и сдвиг стража `len(moments) < 2` (один бар — и отказ дал бы
    `max()` от пустого перечня кратностей), и сдвиг `len(multiples) >= 2` в правиле ровной сетки:
    при двух шагах правило переставало срабатывать, и датасет с дырами ровно в три интервала
    проходил как законный (`ADR-089` раздел 13).
    """
    single = dataset_facts(_dataset_rows(_moments(1)), interval_lengths=LENGTHS)
    assert (single.total_rows, single.gaps, single.largest_step_multiple) == (1, (), 0)

    two_steps = _dataset_rows([T0, T0 + 3 * INTERVAL, T0 + 6 * INTERVAL])
    with pytest.raises(DatasetSetupError, match="кратен 3 интервалам") as uniform:
        dataset_facts(two_steps, interval_lengths=LENGTHS)
    assert "ровными дырами" in str(uniform.value)

    single_step = _dataset_rows([T0, T0 + 3 * INTERVAL])
    facts = dataset_facts(single_step, interval_lengths=LENGTHS)
    assert (facts.holes, facts.missing_bars, facts.largest_step_multiple) == (1, 2, 3)


def test_идентификатор_датасета_проверяется_грамматикой() -> None:
    bad_names = (
        "short",
        "UPPERCASE-UID",
        "with/slash",
        "-leading",
        "trailing-",
        "double__under",
        "space not",
        "кириллица-тут-не-грамматика",
    )
    for bad in bad_names:
        with pytest.raises(DatasetSetupError):
            _build(_flat_rows(3), dataset_uid=bad)
    _build(_flat_rows(3), dataset_uid="ds-2026-12-09-a1")


def test_описание_выгрузки_не_бывает_пустым_длинным_многострочным_или_с_отметкой_секрета() -> None:
    rows = _flat_rows(3)
    bad_values = ("   ", "x" * 300, "строка\nс переносом", "ghcr_token выгрузки")
    for bad in bad_values:
        for slot in ("dataset_name", "extract_version", "source"):
            with pytest.raises(DatasetSetupError):
                build_manifest(
                    dataset_uid=UID,
                    dataset_name=bad if slot == "dataset_name" else NAME,
                    created_at=T0,
                    extract_version=bad if slot == "extract_version" else EXTRACT_VERSION,
                    source=bad if slot == "source" else SOURCE,
                    rows=rows,
                    interval_lengths=LENGTHS,
                )


def test_границы_длин_описания_измеряются_а_не_описываются() -> None:
    """Каждое число границ описания датасета проверяется на самой границе.

    Матрица подмен нашла, что сдвиг любого из пяти чисел (`DATASET_UID_MIN_CHARS`,
    `DATASET_UID_MAX_CHARS`, `DATASET_NAME_MAX_CHARS`, `DATASET_SOURCE_MAX_CHARS`,
    `DATASET_EXTRACT_VERSION_MAX_CHARS`) оставляет набор проверок зелёным: принятое значение
    проходит, а значение за границей обязано быть отвергнутым (`ADR-089` раздел 13).
    """
    rows = _flat_rows(3)

    def build(**changes: object) -> DatasetManifest:
        return build_manifest(
            dataset_uid=str(changes.get("dataset_uid", UID)),
            dataset_name=str(changes.get("dataset_name", NAME)),
            created_at=T0,
            extract_version=str(changes.get("extract_version", EXTRACT_VERSION)),
            source=str(changes.get("source", SOURCE)),
            rows=rows,
            interval_lengths=LENGTHS,
        )

    inside = {
        "dataset_uid": "d" * DATASET_UID_MIN_CHARS,
        "long_uid": "d" * DATASET_UID_MAX_CHARS,
        "dataset_name": "описание " + "д" * (DATASET_NAME_MAX_CHARS - 9),
        "source": "s" * DATASET_SOURCE_MAX_CHARS,
        "extract_version": "v" * DATASET_EXTRACT_VERSION_MAX_CHARS,
    }
    build(dataset_uid=inside["dataset_uid"])
    build(dataset_uid=inside["long_uid"])
    build(dataset_name=inside["dataset_name"])
    build(source=inside["source"])
    build(extract_version=inside["extract_version"])

    with pytest.raises(DatasetSetupError, match="вне диапазона длины"):
        build(dataset_uid="d" * (DATASET_UID_MIN_CHARS - 1))
    with pytest.raises(DatasetSetupError, match="вне диапазона длины"):
        build(dataset_uid="d" * (DATASET_UID_MAX_CHARS + 1))
    with pytest.raises(DatasetSetupError, match=f"длиннее {DATASET_NAME_MAX_CHARS} знаков"):
        build(dataset_name="x" * (DATASET_NAME_MAX_CHARS + 1))
    with pytest.raises(DatasetSetupError, match=f"длиннее {DATASET_SOURCE_MAX_CHARS} знаков"):
        build(source="x" * (DATASET_SOURCE_MAX_CHARS + 1))
    with pytest.raises(
        DatasetSetupError, match=f"длиннее {DATASET_EXTRACT_VERSION_MAX_CHARS} знаков"
    ):
        build(extract_version="x" * (DATASET_EXTRACT_VERSION_MAX_CHARS + 1))


def test_наивный_момент_создания_отвергается() -> None:
    with pytest.raises(DatasetSetupError, match="часовым поясом"):
        build_manifest(
            dataset_uid=UID,
            dataset_name=NAME,
            created_at=T0.replace(tzinfo=None),
            extract_version=EXTRACT_VERSION,
            source=SOURCE,
            rows=_flat_rows(3),
            interval_lengths=LENGTHS,
        )


# --- файловый носитель ----------------------------------------------------------------------


def test_публикация_один_раз_и_чтение_даёт_то_же_значение(tmp_path: Path) -> None:
    manifest = _build(_flat_rows(6))
    path = write_manifest(tmp_path, manifest)
    assert path.name == MANIFEST_FILE_NAME
    assert path.parent.name == UID
    assert read_manifest(tmp_path, UID) == manifest
    assert not (path.parent / MANIFEST_PART_FILE_NAME).exists()


def test_готовый_манифест_пишется_эталонной_формой_байтов(tmp_path: Path) -> None:
    """Форма байтов готового манифеста заперта: отступ, порядок ключей, терминальный перевод.

    Манифест — часть носителя значения: его байты попадают в отпечаток описания и в артефакты
    прогонов, поэтому форма записи сверяется эталоном, а не «ещё раз записывается так же»
    (`ADR-089` п. 3, находка матрицы про сдвиг отступа).
    """
    manifest = _build(_flat_rows(6))
    path = write_manifest(tmp_path, manifest)
    canonical = (
        json.dumps(manifest.manifest_payload(), sort_keys=True, ensure_ascii=False, indent=1) + "\n"
    )
    assert path.read_bytes() == canonical.encode("utf-8")


def test_повторная_публикация_отвергается_и_манифест_не_перезаписывается(tmp_path: Path) -> None:
    """Манифест — факт о конкретной выгрузке: правка задним числом это правка истории прогонов."""
    manifest = _build(_flat_rows(6))
    write_manifest(tmp_path, manifest)
    with pytest.raises(DatasetSetupError, match="уже есть"):
        write_manifest(tmp_path, _build(_flat_rows(5)))
    assert read_manifest(tmp_path, UID) == manifest


def test_каталог_носителя_слой_не_создаёт(tmp_path: Path) -> None:
    """Опечатка в пути не должна порождать пустой каталог, который выглядит как история."""
    missing = tmp_path / "catalog"
    with pytest.raises(DatasetSetupError, match="каталога датасетов нет"):
        write_manifest(missing, _build(_flat_rows(4)))
    assert not missing.exists()


def test_несколько_манифестов_читаются_целиком_свежие_первыми(tmp_path: Path) -> None:
    older = build_manifest(
        dataset_uid="ds-old-0001",
        dataset_name="старый ряд",
        created_at=T0 - timedelta(days=1),
        extract_version=EXTRACT_VERSION,
        source=SOURCE,
        rows=_flat_rows(4),
        interval_lengths=LENGTHS,
    )
    newer = build_manifest(
        dataset_uid="ds-new-0002",
        dataset_name="новый ряд",
        created_at=T0,
        extract_version=EXTRACT_VERSION,
        source=SOURCE,
        rows=_flat_rows(6),
        interval_lengths=LENGTHS,
    )
    write_manifest(tmp_path, older)
    write_manifest(tmp_path, newer)
    catalog = catalog_manifests(tmp_path)
    assert [item.dataset_uid for item in catalog] == ["ds-new-0002", "ds-old-0001"]
    verdict = reference_verdict(catalog, dataset_reference(newer, label="прогон"))
    assert verdict.verdict == DATASET_REFERENCE_COVERED


def test_чужой_файл_в_каталоге_красит_чтение_всей_истории(tmp_path: Path) -> None:
    """Молча пропущенный манифест — это усечённая история (приём `ADR-080`)."""
    write_manifest(tmp_path, _build(_flat_rows(5)))
    (tmp_path / "notes.txt").write_text("посторонний файл", encoding="utf-8")
    with pytest.raises(DatasetManifestError, match="прочитан не был полностью") as caught:
        catalog_manifests(tmp_path)
    assert "notes.txt" in str(caught.value)


def test_подкаталог_без_манифеста_докладывается(tmp_path: Path) -> None:
    write_manifest(tmp_path, _build(_flat_rows(5)))
    (tmp_path / "ds-empty-0001").mkdir()
    with pytest.raises(DatasetManifestError, match="ds-empty-0001"):
        catalog_manifests(tmp_path)


def test_неопубликованный_файл_виден_обходу_каталога_но_не_одиночному_чтению(
    tmp_path: Path,
) -> None:
    """Одиночный манифест цел, а каталог — нет: «прочитали историю» обязано включать находку.

    Полуиздание публикации ловится там, где о нём спрашивают: список датасетов обязан быть полным,
    а чтение одного целого манифеста не обязано отвергать файл из-за соседней помойки.
    """
    write_manifest(tmp_path, _build(_flat_rows(5)))
    part = manifest_path(tmp_path, UID).parent / MANIFEST_PART_FILE_NAME
    part.write_text("{", encoding="utf-8")
    assert read_manifest(tmp_path, UID).facts.total_rows == 5
    with pytest.raises(DatasetManifestError, match="незавершённая публикация"):
        catalog_manifests(tmp_path)


def test_лишний_файл_внутри_каталога_датасета_докладывается(tmp_path: Path) -> None:
    path = write_manifest(tmp_path, _build(_flat_rows(5)))
    (path.parent / "rows.bin").write_text("не наш формат", encoding="utf-8")
    with pytest.raises(DatasetManifestError, match="rows.bin"):
        catalog_manifests(tmp_path)


def test_отсутствующий_и_битый_манифест_отличаются_друг_от_друга(tmp_path: Path) -> None:
    with pytest.raises(DatasetManifestError, match="манифеста датасета") as missing:
        read_manifest(tmp_path, UID)
    assert "не читается" in str(missing.value)

    path = write_manifest(tmp_path, _build(_flat_rows(4)))
    path.write_text("{не json", encoding="utf-8")
    with pytest.raises(DatasetManifestError, match="разобран не был"):
        read_manifest(tmp_path, UID)


def test_несколько_поломок_докладываются_одним_отказом(tmp_path: Path) -> None:
    write_manifest(tmp_path, _build(_flat_rows(4)))
    good = manifest_path(tmp_path, UID)
    payload = json.loads(good.read_text(encoding="utf-8"))
    payload["carrier_schema"] = "dataset-manifest/9"
    broken = manifest_path(tmp_path, "ds-broken-1")
    broken.parent.mkdir(parents=True)
    broken.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    with pytest.raises(DatasetManifestError) as caught:
        catalog_manifests(tmp_path)
    text = str(caught.value)
    assert "ds-broken-1" in text
    assert "dataset-manifest/9" in text


# --- подмены в файле ------------------------------------------------------------------------


def _payload(
    tmp_path: Path, *, case: str = "кейс", rows: tuple[DatasetRow, ...] | None = None
) -> dict[str, object]:
    """Разбор записанного файла; файл пишется в отдельный каталог, чтобы кейсы не сталкивались.

    Каталог создаётся здесь же: носитель каталог не заводит (`_catalog_root` отказывает на
    несуществующем пути), а два кейса в одном каталоге сталкиваются на запрете перезаписи.
    """
    catalog = tmp_path / case
    catalog.mkdir()
    manifest = _build(rows if rows is not None else _flat_rows(6))
    path = write_manifest(catalog, manifest)
    loaded = json.loads(path.read_text(encoding="utf-8"))
    payload = _as_dict(loaded, where="файл манифеста")
    assert (
        decode_manifest(payload, where="база кейса", dataset_uid=manifest.dataset_uid) == manifest
    )
    return payload


def test_подмена_числа_строк_красит_сверку_чисел(tmp_path: Path) -> None:
    """Числа в файле напечатаны для читателя: подмена обязана быть видна, а не пересчитана."""
    payload = _payload(tmp_path)
    _as_dict(payload["totals"], where="totals")["rows"] = 999
    with pytest.raises(DatasetManifestError, match="totals.rows") as caught:
        decode_manifest(payload, where="probe", dataset_uid=UID)
    assert "999" in str(caught.value)


def test_подмена_числа_полноты_красит_сверку_чисел(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _as_dict(payload["completeness"], where="completeness")["holes"] = 7
    with pytest.raises(DatasetManifestError, match="completeness.holes"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_подмена_числа_рядов_покрытия_красит_сверку(tmp_path: Path) -> None:
    """Одно и то же число рядов напечатано дважды — и оба места обязаны краснеть (приём `ADR-068`)."""
    payload = _payload(tmp_path, case="ряды")
    _as_dict(payload["totals"], where="totals")["ranges"] = 2
    with pytest.raises(DatasetManifestError, match="totals.ranges"):
        decode_manifest(payload, where="probe", dataset_uid=UID)
    payload = _payload(tmp_path, case="полнота")
    _as_dict(payload["completeness"], where="completeness")["ranges"] = 3
    with pytest.raises(DatasetManifestError, match="completeness.ranges"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_подмена_строки_покрытия_красит_отпечаток_фактов(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    coverage = _as_list(payload["coverage"], where="coverage")
    _as_dict(coverage[0], where="coverage[0]")["rows"] = 5
    _as_dict(payload["totals"], where="totals")["rows"] = 5
    with pytest.raises(DatasetManifestError, match="отпечаток фактов"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_подмена_описания_красит_отпечаток_описания(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _as_dict(payload["descriptor"], where="descriptor")["source"] = "другой источник"
    with pytest.raises(DatasetManifestError, match="отпечаток описания"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_подмена_числа_в_записи_о_разрыве_красит_сверку(tmp_path: Path) -> None:
    rows = _dataset_rows(_moments(3) + _moments(2, start=T0 + 6 * INTERVAL))
    payload = _payload(tmp_path, rows=rows)
    gaps = _as_list(
        _as_dict(payload["completeness"], where="completeness")["history_gaps"], where="gaps"
    )
    _as_dict(gaps[0], where="gaps[0]")["missing_bars"] = 1
    with pytest.raises(DatasetError, match="противоречат"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_незнакомый_ключ_раздела_и_пропавший_ключ_красны_одинаково(tmp_path: Path) -> None:
    """Чужой ключ раздела и снятый ключ — один отказ: набор ключей закрыт с обеих сторон.

    Закрытость проверяется на **каждом** разделе, а не на одном: снятая проверка замкнутости
    одного раздела не должна выглядеть зелёной. Раздел полноты стоит в этом ряду намеренно: его
    числа сверяются с выведенными из записей о разрывах, и лишний ключ здесь — то место, где
    «наличие пропусков» читалось бы из подставленного поля.
    """
    sections = (
        ("корень", None, "checksum"),
        ("descriptor", "descriptor", "source"),
        ("totals", "totals", "rows"),
        ("checksum", "checksum", "rows_sha256"),
        ("completeness", "completeness", "holes"),
        ("digests", "digests", "facts"),
    )
    for where, section_key, gone in sections:
        payload = _payload(tmp_path, case=f"лишний_{where}")
        target = payload if section_key is None else _as_dict(payload[section_key], where=where)
        target["vendor_note"] = "лишний раздел"
        with pytest.raises(DatasetManifestError, match="набор ключей разошёлся"):
            decode_manifest(payload, where="probe", dataset_uid=UID)

        payload = _payload(tmp_path, case=f"нет_ключа_{where}")
        target = payload if section_key is None else _as_dict(payload[section_key], where=where)
        del target[gone]
        with pytest.raises(DatasetManifestError, match="набор ключей разошёлся"):
            decode_manifest(payload, where="probe", dataset_uid=UID)

    payload = _payload(tmp_path, case="чужая_форма")
    payload["carrier_schema"] = "dataset-manifest/2"
    with pytest.raises(DatasetManifestError, match="версия формы"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_незнакомый_ключ_записи_покрытия_красен(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    coverage = _as_list(payload["coverage"], where="coverage")
    _as_dict(coverage[0], where="coverage[0]")["adjustment"] = 1
    with pytest.raises(DatasetManifestError, match="запись покрытия"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_раздел_не_объект_или_не_список_красен(tmp_path: Path) -> None:
    payload = _payload(tmp_path, case="не_список")
    payload["coverage"] = "не список"
    with pytest.raises(DatasetManifestError, match="обязан быть списком"):
        decode_manifest(payload, where="probe", dataset_uid=UID)

    payload = _payload(tmp_path, case="не_объект")
    payload["checksum"] = []
    with pytest.raises(DatasetManifestError, match="обязан быть объектом"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_чужой_алгоритм_или_чужой_канонический_вид_суммы_не_сверяются(tmp_path: Path) -> None:
    payload = _payload(tmp_path, case="алгоритм")
    _as_dict(payload["checksum"], where="checksum")["algorithm"] = "md5"
    with pytest.raises(DatasetManifestError, match="алгоритмом"):
        decode_manifest(payload, where="probe", dataset_uid=UID)

    payload = _payload(tmp_path, case="канон")
    _as_dict(payload["checksum"], where="checksum")["canonical_form"] = "dataset-rows/2"
    with pytest.raises(DatasetManifestError, match="каноническому виду"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_наивный_или_битый_момент_в_файле_красен(tmp_path: Path) -> None:
    payload = _payload(tmp_path, case="наивный")
    _as_dict(payload["descriptor"], where="descriptor")["created_at"] = "2026-12-09T03:00:00"
    with pytest.raises(DatasetManifestError, match="без часового пояса"):
        decode_manifest(payload, where="probe", dataset_uid=UID)

    payload = _payload(tmp_path, case="битый")
    coverage = _as_list(payload["coverage"], where="coverage")
    _as_dict(coverage[0], where="coverage[0]")["first_bar_ts"] = "вчера"
    with pytest.raises(DatasetManifestError, match="first_bar_ts"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_отрицательное_или_нецелое_число_в_файле_красно(tmp_path: Path) -> None:
    payload = _payload(tmp_path, case="минус")
    _as_dict(payload["totals"], where="totals")["rows"] = -3
    with pytest.raises(DatasetManifestError, match="положительным"):
        decode_manifest(payload, where="probe", dataset_uid=UID)

    payload = _payload(tmp_path, case="слово")
    _as_dict(payload["totals"], where="totals")["rows"] = "шесть"
    with pytest.raises(DatasetManifestError, match="целым числом"):
        decode_manifest(payload, where="probe", dataset_uid=UID)

    payload = _payload(tmp_path, case="полнота_минус")
    _as_dict(payload["completeness"], where="completeness")["missing_bars"] = -1
    with pytest.raises(DatasetManifestError, match="неотрицательным"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_отпечаток_неправильной_формы_красен(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    _as_dict(payload["digests"], where="digests")["facts"] = "abc"
    with pytest.raises(DatasetError, match="шестнадцатеричными"):
        decode_manifest(payload, where="probe", dataset_uid=UID)


def test_идентификатор_вне_имени_каталога_красен(tmp_path: Path) -> None:
    payload = _payload(tmp_path)
    with pytest.raises(DatasetManifestError, match="именем каталога"):
        decode_manifest(payload, where="probe", dataset_uid="ds-other-0001")


def test_путь_за_пределы_каталога_отвергается_до_открытия_файла(tmp_path: Path) -> None:
    with pytest.raises(DatasetSetupError):
        manifest_path(tmp_path, "../outside1")
    with pytest.raises(DatasetSetupError, match="обязан быть путём"):
        manifest_path(cast("Path", str(tmp_path)), UID)


# --- сверка прогона с датасетом --------------------------------------------------------------


def _copy_reference(reference: DatasetReference, **changes: object) -> DatasetReference:
    return DatasetReference(
        label=cast(str, changes.get("label", reference.label)),
        instrument_uid=cast(str, changes.get("instrument_uid", reference.instrument_uid)),
        interval_length=cast(timedelta, changes.get("interval_length", reference.interval_length)),
        rows=cast(int, changes.get("rows", reference.rows)),
        first_bar_ts=cast(datetime, changes.get("first_bar_ts", reference.first_bar_ts)),
        last_bar_ts=cast(datetime, changes.get("last_bar_ts", reference.last_bar_ts)),
        declared_rows_sha256=cast(
            "str | None", changes.get("declared_rows_sha256", reference.declared_rows_sha256)
        ),
        manifest_descriptor_sha256=cast(
            "str | None",
            changes.get("manifest_descriptor_sha256", reference.manifest_descriptor_sha256),
        ),
        manifest_facts_sha256=cast(
            "str | None", changes.get("manifest_facts_sha256", reference.manifest_facts_sha256)
        ),
    )


def test_сверка_ряда_с_манифестом_совпадает_и_называет_расхождения() -> None:
    """Половина «данные вне датасета с манифестом»: ряд переснимается и сравнивается по половинам."""
    rows = _flat_rows(6)
    manifest = _build(rows)
    assert verify_rows(manifest, rows, interval_lengths=LENGTHS).verdict == DATASET_ROWS_MATCH

    moved = tuple(
        _row_with(row, close=row.candle.close + Decimal("1")) if index == 2 else row
        for index, row in enumerate(rows)
    )
    verdict = verify_rows(manifest, moved, interval_lengths=LENGTHS)
    assert verdict.verdict == DATASET_ROWS_DIVERGED
    assert verdict.differing == ("checksum",)


def test_сверка_ряда_называет_покрытие_когда_ряд_другой_длины() -> None:
    rows = _flat_rows(6)
    manifest = _build(rows)
    verdict = verify_rows(manifest, rows[:5], interval_lengths=LENGTHS)
    assert verdict.verdict == DATASET_ROWS_DIVERGED
    assert verdict.differing == ("coverage", "checksum")

    moved = verify_rows(
        manifest, _dataset_rows(_moments(6, start=T0 + INTERVAL)), interval_lengths=LENGTHS
    )
    assert moved.differing == ("coverage", "checksum")


def test_сверка_ряда_не_принимает_другой_датасет_за_тот_же() -> None:
    """Манифест минутного ряда не подтверждает ряд `5m` той же общей длительности.

    Ряды накрывают один и тот же отрезок времени, и без проверки сетки такой прогон выглядел бы
    «тем же датасетом»: у ссылки прогона и у покрытия ряд опознаётся по **длительности интервала**.
    """
    manifest = _build(_flat_rows(6))
    five = _dataset_rows(_moments(2, step=timedelta(minutes=5)), interval="5m")
    verdict = verify_rows(manifest, five, interval_lengths={"5m": timedelta(minutes=5)})
    assert verdict.verdict == DATASET_ROWS_DIVERGED
    assert set(verdict.differing) == {"coverage", "checksum"}


def test_сверка_ряда_отвергает_ряд_вне_сетки_а_не_называет_его_чужим() -> None:
    """Отказ и «ряд другой» — разные ответы: первый приходит до сравнения."""
    manifest = _build(_flat_rows(4))
    wild = _dataset_rows(
        [T0, T0 + timedelta(seconds=90), T0 + timedelta(seconds=180), T0 + timedelta(seconds=270)]
    )
    with pytest.raises(DatasetSetupError, match="не кратен"):
        verify_rows(manifest, wild, interval_lengths=LENGTHS)


def test_ссылка_прогона_по_манифесту_объявляет_сумму_манифеста() -> None:
    manifest = _build(_flat_rows(6))
    reference = dataset_reference(manifest, label="прогон R1")
    assert reference.declared_rows_sha256 == manifest.facts.rows_sha256
    assert reference.rows == 6
    assert reference.first_bar_ts == T0
    assert reference.label == "прогон R1"
    assert reference.checksum_declared


def test_ссылка_прогона_много_рядного_датасета_отвергается() -> None:
    """Названная граница: сумма считается по всем строкам датасета, а не по отрезку ряда."""
    minute = _dataset_rows(_moments(5))
    other = _dataset_rows(_moments(4), instrument_uid=SECOND_INSTRUMENT)
    manifest = _build(minute + other)
    with pytest.raises(DatasetSetupError, match="не обязана быть суммой одного отрезка"):
        dataset_reference(manifest, label="прогон R1")


def test_исход_сверки_ссылки_покрыт() -> None:
    manifest = _build(_flat_rows(6))
    reference = dataset_reference(manifest, label="прогон R1")
    verdict = reference_verdict([manifest], reference)
    assert verdict.verdict == DATASET_REFERENCE_COVERED
    assert verdict.dataset_uids == (UID,)
    assert NO_DECLARED_CHECKSUM not in verdict.note
    assert verdict.differing_digests == ()
    assert "обеим половинам носителя" in verdict.note
    assert "descriptor" in verdict.note
    assert "facts" in verdict.note


def test_ссылка_называет_манифест_обуими_половинами_и_это_второй_счёт() -> None:
    """Конструктор ссылки по манифесту обязан назвать половины носителя, а не только сумму.

    Пока отпечатков в ссылке нет, сверка отвечает только на вопрос «есть ли такой отрезок», и
    ответ её не отличается от угадывания по метке (`ADR-092`).
    """
    manifest = _build(_flat_rows(6))
    reference = dataset_reference(manifest, label="прогон R1")
    assert reference.manifest_declared is True
    assert reference.manifest_descriptor_sha256 == manifest.digest_descriptor()
    assert reference.manifest_facts_sha256 == manifest.digest_facts()
    assert reference.declared_rows_sha256 == manifest.facts.rows_sha256


def test_исход_сверки_ссылки_названный_манифест_не_совпал_половинами() -> None:
    """Отрезок тот же, сумма та же, а манифест другой — это отдельный исход, а не «покрыто».

    Два прогона на одном отрезке, но по разным описаниям выгрузки (разный `extract_version`) дают
    разные ряды: молчаливое «покрыто» здесь означало бы, что запись прогона сверяется с чем угодно.
    """
    first = _build(_flat_rows(6), dataset_uid="ds-first-001")
    second = build_manifest(
        dataset_uid="ds-second-002",
        dataset_name=NAME,
        created_at=T0,
        extract_version="v2",
        source=SOURCE,
        rows=_dataset_rows(_moments(6), close=Decimal("106")),
        interval_lengths=LENGTHS,
    )
    pinned = _copy_reference(
        dataset_reference(first, label="прогон R1"),
        manifest_descriptor_sha256="f" * 64,
        manifest_facts_sha256="e" * 64,
    )
    verdict = reference_verdict([first, second], pinned)
    assert verdict.verdict == DATASET_REFERENCE_IDENTITY_DIVERGED
    assert set(verdict.dataset_uids) == {"ds-first-001", "ds-second-002"}
    assert verdict.differing_digests == ("descriptor", "facts")
    assert "descriptor" in verdict.note
    assert "facts" in verdict.note

    only_facts = _copy_reference(
        dataset_reference(second, label="прогон R1"), manifest_facts_sha256="e" * 64
    )
    half = reference_verdict([first, second], only_facts)
    assert half.verdict == DATASET_REFERENCE_IDENTITY_DIVERGED
    assert half.differing_digests == ("facts",)


def test_исход_сверки_ссылки_манифест_в_ссылке_не_назван() -> None:
    """Сумма совпала, отрезок покрыт, а манифеста в ссылке нет — это не «покрыто».

    Разница между двумя утверждениями ровно одна: «где-то есть такой отрезок» против «вот этот
    датасет». Вторая половина требует названных отпечатков, и молча поставить её вместо первой
    нельзя (`ADR-092`).
    """
    manifest = _build(_flat_rows(6))
    blind = _copy_reference(
        dataset_reference(manifest, label="прогон R1"),
        manifest_descriptor_sha256=None,
        manifest_facts_sha256=None,
    )
    verdict = reference_verdict([manifest], blind)
    assert verdict.verdict == DATASET_REFERENCE_UNIDENTIFIED
    assert verdict.dataset_uids == (UID,)
    assert verdict.note.startswith(NO_MANIFEST_IDENTITY)
    assert UID in verdict.note
    assert verdict.differing_digests == ()


def test_названный_манифест_разрешает_неоднозначность_двух_датасетов() -> None:
    """Два манифеста описывают один отрезок по-разному: ссылка обязана назвать свой.

    Пока манифест не назван, выбрать нечем (`ADR-086`); названный — сверяется половинами, и
    неоднозначность исчезает ровно там, где у ссылки есть отпечатки.
    """
    first = _build(_flat_rows(6), dataset_uid="ds-first-001")
    second = build_manifest(
        dataset_uid="ds-second-002",
        dataset_name=NAME,
        created_at=T0,
        extract_version="v2",
        source=SOURCE,
        rows=_dataset_rows(_moments(6), close=Decimal("106")),
        interval_lengths=LENGTHS,
    )
    blind = _copy_reference(
        dataset_reference(first, label="прогон R1"),
        manifest_descriptor_sha256=None,
        manifest_facts_sha256=None,
    )
    ambiguous = reference_verdict([first, second], blind)
    assert ambiguous.verdict == DATASET_REFERENCE_AMBIGUOUS
    assert ambiguous.dataset_uids == ("ds-first-001", "ds-second-002")
    assert "2 датасетов" in ambiguous.note

    pinned = reference_verdict([first, second], dataset_reference(first, label="прогон R1"))
    assert pinned.verdict == DATASET_REFERENCE_COVERED
    assert pinned.dataset_uids == ("ds-first-001",)


def test_исход_сверки_ссылки_не_покрыт() -> None:
    """«Данные вне датасета с манифестом» — отдельный исход, а не «суммы разошлись»."""
    manifest = _build(_flat_rows(6))
    alien = _copy_reference(
        dataset_reference(manifest, label="прогон R2"),
        rows=9,
        last_bar_ts=T0 + 8 * INTERVAL,
        declared_rows_sha256=manifest.facts.rows_sha256,
    )
    verdict = reference_verdict([manifest], alien)
    assert verdict.verdict == DATASET_REFERENCE_UNCOVERED
    assert verdict.dataset_uids == ()
    assert "REQ-backtest-01" in verdict.note


def test_исход_сверки_ссылки_длительность_интервала_не_совпала() -> None:
    """Совпадение границ без совпадения длительности — это «не покрыто», а не «покрыто почти»."""
    manifest = _build(_flat_rows(6))
    slower = _copy_reference(
        dataset_reference(manifest, label="прогон R1"), interval_length=2 * INTERVAL
    )
    assert reference_verdict([manifest], slower).verdict == DATASET_REFERENCE_UNCOVERED


def test_исход_сверки_ссылки_один_отрезок_описывают_два_датасета() -> None:
    """Одинаковое покрытие и разные суммы — выбрать нечем, и это называется, а не угадывается."""
    first = _build(_flat_rows(6), dataset_uid="ds-first-001")
    second = build_manifest(
        dataset_uid="ds-second-002",
        dataset_name=NAME,
        created_at=T0,
        extract_version="v2",
        source=SOURCE,
        rows=_dataset_rows(_moments(6), close=Decimal("106")),
        interval_lengths=LENGTHS,
    )
    blind = _copy_reference(
        dataset_reference(first, label="прогон R1"),
        manifest_descriptor_sha256=None,
        manifest_facts_sha256=None,
    )
    verdict = reference_verdict([first, second], blind)
    assert verdict.verdict == DATASET_REFERENCE_AMBIGUOUS
    assert verdict.dataset_uids == ("ds-first-001", "ds-second-002")
    assert "2 датасетов" in verdict.note


def test_исход_сверки_ссылки_манифест_назван_а_сумма_разошлась() -> None:
    """Половины сошлись, а сумма — нет: расхождение суммы при названном манифесте названо.

    Так бывает, когда отпечатки списаны с манифеста, а сумму прогон объявил свою: называть тут
    «манифест не совпал» было бы наврать, а называть «покрыто» — спрятать расхождение.
    """
    manifest = _build(_flat_rows(6))
    forged = _copy_reference(
        dataset_reference(manifest, label="прогон R1"), declared_rows_sha256="0" * 64
    )
    verdict = reference_verdict([manifest], forged)
    assert verdict.verdict == DATASET_REFERENCE_DIVERGED
    assert verdict.differing == ("checksum",)
    assert verdict.differing_digests == ()
    assert "совпал половинами носителя" in verdict.note
    assert UID in verdict.dataset_uids


def test_исход_сверки_без_названного_манифеста_и_разошедшаяся_сумма_названа() -> None:
    """Форма «сумма есть, манифест не назван» обязана различать «сумма совпала» и «разошлась».

    Ветвь «манифест не назван» отвечает и на сумму: без неё подмена суммы в ссылке прогона
    выглядела бы «покрыто», а исход «суммы разошлись» остался бы достижимым только при
    названном манифесте — то есть ровно там, где его и так видно.
    """
    manifest = _build(_flat_rows(6))
    blind = _copy_reference(
        dataset_reference(manifest, label="прогон R1"),
        manifest_descriptor_sha256=None,
        manifest_facts_sha256=None,
        declared_rows_sha256="0" * 64,
    )
    verdict = reference_verdict([manifest], blind)
    assert verdict.verdict == DATASET_REFERENCE_DIVERGED
    assert verdict.dataset_uids == (UID,)
    assert verdict.differing == ("checksum",)
    assert verdict.differing_digests == ()
    assert "сумма строк разнилась" in verdict.note


def test_манифест_с_двумя_отрезками_покрытия_остаётся_кандидатом_по_одному_из_них() -> None:
    """Кандидатом делает **любое** совпадение отрезка: второй ряд того же датасета не мешает.

    Замена «хотя бы один отрезок» на «все отрезки» превратила бы прогон на датасете, который
    приносит ещё и другой интервал, в «данные вне датасета» — и молча сняла бы половину
    сверки, потому что кандидатов просто не стало бы.
    """
    short = _dataset_rows(_moments(6), interval=INTERVAL_NAME)
    wide = _dataset_rows(_moments(4, step=2 * INTERVAL), interval="5m")
    multi = build_manifest(
        dataset_uid=UID,
        dataset_name=NAME,
        created_at=T0,
        extract_version=EXTRACT_VERSION,
        source=SOURCE,
        rows=(*short, *wide),
        interval_lengths={INTERVAL_NAME: INTERVAL, "5m": 2 * INTERVAL},
    )
    assert len(multi.facts.ranges) == 2

    single = _build(_flat_rows(6))
    link = dataset_reference(single, label="прогон R3")
    verdict = reference_verdict([multi], link)
    assert verdict.verdict == DATASET_REFERENCE_IDENTITY_DIVERGED
    assert verdict.dataset_uids == (UID,)
    # `descriptor` описывает саму выгрузку (идентификатор, имя, срок, источник), а `facts` —
    # измеренную часть: у второго датасета она другая, поэтому разошёлась ровно она.
    assert verdict.differing_digests == ("facts",)
    assert "разошлись половины носителя" in verdict.note


def test_охрана_исхода_требует_отсортированных_перечней_без_повторов() -> None:
    """Перечни датасетов и половин носителя — список по порядку: порядок входит в значение.

    Тот же набор в другом порядке или с повтором — другое утверждение: страницу нельзя было бы
    сверить со следующим прогоном, а отпечаток ссылки не отвечал бы на вопрос «те ли половины».
    """
    with pytest.raises(DatasetSetupError) as unsorted_uids:
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_COVERED,
            dataset_uids=("ds-second-002", "ds-first-001"),
            differing=(),
            note="ряд покрыт, расхождений нет",
        )
    assert "отсортированным и без повторов" in str(unsorted_uids.value)

    with pytest.raises(DatasetSetupError) as doubled_halves:
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_IDENTITY_DIVERGED,
            dataset_uids=(UID,),
            differing=(),
            note="манифест не совпал, половины названы",
            differing_digests=("facts", "facts"),
        )
    assert "отсортированным и без повторов" in str(doubled_halves.value)


def test_охрана_исхода_отвергает_половину_вне_перечня_половин() -> None:
    """Слово расхождения обязано называть половину того носителя, о котором идёт речь.

    `differing` — словарь расхождений *измеренной* части (`coverage`/`gaps`/`checksum`);
    приписать ему чужое имя — значит напечатать отказ, который отвечает на другой вопрос.
    """
    with pytest.raises(DatasetSetupError) as error:
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_DIVERGED,
            dataset_uids=(UID,),
            differing=("checksum", "coverage_extra"),
            note="расхождение суммы названо",
        )
    assert "вне закрытого перечня половин" in str(error.value)


def test_охрана_исхода_требует_строку_карточки_у_исхода_без_объявленной_суммы() -> None:
    """«Суммы нет» печатается одной строкой на репозиторий: и карточка, и охрана исхода.

    Второй формулировки быть не может — иначе страница и сверка отвечали бы разными словами
    об одном и том же отсутствии значения.
    """
    with pytest.raises(DatasetSetupError) as error:
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_UNDECLARED,
            dataset_uids=(),
            differing=(),
            note="сверять сумму не с чем, датасет не выбирали",
        )
    assert "обязан печатать ту же строку, что и карточка прогона" in str(error.value)


def test_охрана_исхода_требует_называть_границу_словами() -> None:
    """Исход без объяснения — не исход: пустая строка отвергается, а не печатается.

    Пустая `note` лишает проверяющего ответа «почему сверки не было», и страница показала бы
    verdict без причины.
    """
    with pytest.raises(DatasetSetupError) as error:
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_UNCOVERED,
            dataset_uids=(),
            differing=(),
            note="   ",
        )
    assert "обязан называть границу словами" in str(error.value)


def test_исход_сверки_ссылки_сумма_не_объявлена_печатает_строку_карточки() -> None:
    """Второй формулировки «суммы нет» в репозитории нет: карточка и сверка печатают одну."""
    manifest = _build(_flat_rows(6))
    blind = _copy_reference(
        dataset_reference(manifest, label="прогон R1"),
        declared_rows_sha256=None,
        manifest_descriptor_sha256=None,
        manifest_facts_sha256=None,
    )
    verdict = reference_verdict([manifest], blind)
    assert verdict.verdict == DATASET_REFERENCE_UNDECLARED
    assert verdict.note.startswith(NO_DECLARED_CHECKSUM)
    assert verdict.dataset_uids == ()
    assert blind.manifest_note() == NO_MANIFEST_IDENTITY


def test_исходы_сверки_ссылок_различны_и_их_семь() -> None:
    seen = {
        DATASET_REFERENCE_COVERED,
        DATASET_REFERENCE_DIVERGED,
        DATASET_REFERENCE_AMBIGUOUS,
        DATASET_REFERENCE_UNCOVERED,
        DATASET_REFERENCE_UNDECLARED,
        DATASET_REFERENCE_IDENTITY_DIVERGED,
        DATASET_REFERENCE_UNIDENTIFIED,
    }
    assert len(seen) == 7
    assert seen == set(DATASET_REFERENCE_VERDICTS)


def test_исходы_сверки_не_могут_противоречить_своим_доказательствам() -> None:
    """Исход без доказательств — не исход: пустой перечень датасетов при «покрыто» красен."""
    with pytest.raises(DatasetSetupError, match="обязан называть датасет"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_COVERED, dataset_uids=(), differing=(), note="покрыто"
        )
    with pytest.raises(DatasetSetupError, match="не менее двух"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_AMBIGUOUS,
            dataset_uids=(UID,),
            differing=("checksum",),
            note="два датасета",
        )
    with pytest.raises(DatasetSetupError, match="расхождение суммы"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_DIVERGED, dataset_uids=(UID,), differing=(), note="разошлось"
        )
    with pytest.raises(DatasetSetupError, match="строку «суммы нет»"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_COVERED,
            dataset_uids=(UID,),
            differing=(),
            note=NO_DECLARED_CHECKSUM,
        )
    with pytest.raises(DatasetSetupError, match="не может называть датасеты"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_UNCOVERED,
            dataset_uids=(UID,),
            differing=(),
            note="не покрыто",
        )
    with pytest.raises(DatasetSetupError, match="вне перечня"):
        DatasetReferenceVerdict(verdict="covered", dataset_uids=(), differing=(), note="так себе")
    with pytest.raises(DatasetSetupError, match="отсортированным"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_AMBIGUOUS,
            dataset_uids=("ds-b", "ds-a"),
            differing=("checksum",),
            note="два датасета",
        )


def test_исходы_сверки_по_половинам_носителя_не_противоречат_доказательствам() -> None:
    """Новые исходы (`ADR-092`) держат те же правила: без названных половин исход не существует.

    «Манифест не совпал» без слова «где именно» не отвечает на вопрос, что переснимать; «манифест
    не назван» без датасета-кандидата неотличим от «не покрыто»; половины не своего перечня —
    вторая грамматика расхождения под видом первой.
    """
    with pytest.raises(DatasetSetupError, match="разошедшиеся половины носителя"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_IDENTITY_DIVERGED,
            dataset_uids=(UID,),
            differing=(),
            note="не совпал",
        )
    with pytest.raises(DatasetSetupError, match="обязан называть датасеты-кандидаты"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_IDENTITY_DIVERGED,
            dataset_uids=(),
            differing=(),
            note="не совпал",
            differing_digests=("facts",),
        )
    with pytest.raises(DatasetSetupError, match="вне закрытого перечня"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_IDENTITY_DIVERGED,
            dataset_uids=(UID,),
            differing=(),
            note="не совпал",
            differing_digests=("row_count",),
        )
    with pytest.raises(DatasetSetupError, match="отсортированным"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_IDENTITY_DIVERGED,
            dataset_uids=(UID,),
            differing=(),
            note="не совпал",
            differing_digests=("facts", "descriptor"),
        )
    with pytest.raises(DatasetSetupError, match="не вправе называть половины носителя"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_COVERED,
            dataset_uids=(UID,),
            differing=(),
            note="покрыто",
            differing_digests=("facts",),
        )
    with pytest.raises(DatasetSetupError, match="обязан назвать датасет"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_UNIDENTIFIED,
            dataset_uids=(),
            differing=(),
            note=NO_MANIFEST_IDENTITY,
        )
    with pytest.raises(DatasetSetupError, match="ровно ту же строку карточки"):
        DatasetReferenceVerdict(
            verdict=DATASET_REFERENCE_UNIDENTIFIED,
            dataset_uids=(UID,),
            differing=(),
            note="манифеста нет как-то иначе",
        )


def test_исход_сверки_ряда_обязан_назвать_половину() -> None:
    with pytest.raises(DatasetSetupError, match="обязан называть"):
        DatasetVerification(verdict=DATASET_ROWS_DIVERGED, differing=())
    with pytest.raises(DatasetSetupError, match="вне закрытого перечня"):
        DatasetVerification(verdict=DATASET_ROWS_DIVERGED, differing=("row_count",))
    with pytest.raises(DatasetSetupError, match="вне перечня"):
        DatasetVerification(verdict="same", differing=())


def test_отказы_слоя_ловятся_одним_обработчиком() -> None:
    """Вызывающий слой ловит `DatasetError`: отказ настройки и отказ чтения — родня, а не соседи."""
    with pytest.raises(DatasetError):
        _build(_flat_rows(2), dataset_uid="x")
    with pytest.raises(DatasetError):
        decode_manifest({}, where="probe", dataset_uid=UID)


def test_каталог_из_двух_датасетов_и_прогон_на_одном_из_них_покрыт(tmp_path: Path) -> None:
    """Составная половина `REQ-backtest-01`: запись прогона сверяется каталогом манифестов."""
    first = _build(_flat_rows(6), dataset_uid="ds-first-001")
    second = build_manifest(
        dataset_uid="ds-second-002",
        dataset_name="ряд четыре минуты",
        created_at=T0 + timedelta(hours=1),
        extract_version=EXTRACT_VERSION,
        source=SOURCE,
        rows=_flat_rows(4),
        interval_lengths=LENGTHS,
    )
    write_manifest(tmp_path, first)
    write_manifest(tmp_path, second)
    catalog = catalog_manifests(tmp_path)
    verdicts = [
        reference_verdict(catalog, dataset_reference(item, label=f"прогон {item.dataset_uid}"))
        for item in (first, second)
    ]
    assert [verdict.verdict for verdict in verdicts] == [
        DATASET_REFERENCE_COVERED,
        DATASET_REFERENCE_COVERED,
    ]
    assert {verdict.dataset_uids for verdict in verdicts} == {
        ("ds-first-001",),
        ("ds-second-002",),
    }


# --- архив ряда датасета (`T-501` срез `R2`, `ADR-089`) ----------------------------------

#: Отпечаток, который грамматикой имени проходит, но суммой этого ряда не является.
FOREIGN_SUM: Final = "0" * 64


def _dataset_dir_of(catalog: Path, dataset_uid: str = UID) -> Path:
    return manifest_path(catalog, dataset_uid).parent


def _publish(catalog: Path, rows: Sequence[DatasetRow], manifest: DatasetManifest) -> Path:
    write_manifest(catalog, manifest)
    return write_rows_archive(catalog, manifest.dataset_uid, rows)


def _archive_names(catalog: Path, dataset_uid: str = UID) -> list[str]:
    return sorted(
        name
        for name in (item.name for item in _dataset_dir_of(catalog, dataset_uid).iterdir())
        if rows_archive_checksum(name) is not None
    )


def test_архив_ряда_читается_тремя_счётами_одной_суммы(tmp_path: Path) -> None:
    """Файл ряда — это тот же поток, из которого считается сумма (`ADR-089` п. 4, п. 5).

    Пока три счёта сходятся, «ряд тот же» опирается не на честное слово о файле: сумма из имени,
    сумма по байтам файла и сумма по разобранным строкам считаются независимо. Отдельно проверяется
    перечитывание: прочитанный ряд сверяется с манифестом **тем же** `verify_rows`, что и прогон, —
    иначе «архив есть» и «ряд подходит прогону» были бы двумя разными утверждениями.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    assert not has_rows_archive(tmp_path, UID)
    path = _publish(tmp_path, rows, manifest)

    assert path.name == rows_archive_name(manifest.rows_sha256)
    assert path.name.startswith(ROWS_ARCHIVE_PREFIX)
    assert path.name.endswith(ROWS_ARCHIVE_SUFFIX)
    assert rows_archive_checksum(path.name) == manifest.rows_sha256
    assert has_rows_archive(tmp_path, UID)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == manifest.rows_sha256

    archive = read_rows_archive(tmp_path, UID)
    assert isinstance(archive, DatasetRowsArchive)
    assert archive.dataset_uid == UID
    assert (archive.rows_sha256, archive.stream_sha256, archive.values_sha256) == (
        (manifest.rows_sha256,) * 3
    )
    assert archive.line_count == manifest.facts.total_rows == len(archive.rows)
    check = verify_rows(
        manifest, list(archive.rows), interval_lengths=interval_lengths_of(manifest)
    )
    assert check.verdict == DATASET_ROWS_MATCH


def test_строка_архива_это_один_объект_и_те_же_поля_что_у_свечи(tmp_path: Path) -> None:
    """У архива нет своего описания свечи: ключи строки выводятся из полей `Candle`.

    Второй перечень полей разошёлся бы с первым в тот день, когда у свечи появится или пропадёт
    поле: архив продолжал бы читать старый набор, а сумма считалась бы по новому.
    """
    assert ("instrument_uid", *CANDLE_FIELD_NAMES) == ROWS_LINE_KEYS
    price_and_flag = set(CANDLE_FIELD_NAMES) - set(PRICE_FIELD_NAMES) - {"interval", "ts", "volume"}
    assert price_and_flag == {"is_complete"}
    assert set(PRICE_FIELD_NAMES) & {"interval", "ts", "volume", "is_complete"} == set()

    rows = _flat_rows(5)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == manifest.facts.total_rows
    for line in lines:
        payload = json.loads(line)
        assert set(payload) == set(ROWS_LINE_KEYS)
        assert isinstance(payload["close"], str), "цена обязана быть напечатана строкой"
        assert isinstance(payload["is_complete"], bool)
    archive = read_rows_archive(tmp_path, UID)
    assert [row.candle.close for row in archive.rows] == [Decimal("105")] * 5
    assert [row.instrument_uid for row in archive.rows] == [INSTRUMENT] * 5


def test_порядок_строк_архива_не_зависит_от_порядка_подачи(tmp_path: Path) -> None:
    """Файл пишется в порядке суммы: два ряда, данные которых совпадают, дают один байт-файл.

    Иначе «тот же датасет» отличался бы от «того же набора в другом порядке», а это ровно то
    расхождение, против которого сумма и заведена (`REQ-backtest-01`).
    """
    rows = _flat_rows(6)
    manifest = _build(tuple(reversed(rows)))
    path = _publish(tmp_path, tuple(reversed(rows)), manifest)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["ts"] for line in lines] == [
        moment.isoformat() for moment in _moments(6)
    ]


def test_ряд_под_тем_же_идентификатором_но_другой_не_публикуется(tmp_path: Path) -> None:
    """Публикация сверяет ряд с манифестом **до** записи: иначе архив врал бы о датасете.

    Две половины расхождения названы по-разному: ряд длиннее (покрытие расходится) и ряд с другой
    ценой (покрытие совпадает, расходится сумма). Второе важнее всего: число строк то же, сетка та
    же, и без суммы под тем же идентификатором лёг бы другой ряд.
    """
    manifest = _build(_flat_rows(6))
    write_manifest(tmp_path, manifest)

    with pytest.raises(DatasetManifestError, match=ARCHIVE_ROWS_DIVERGE) as longer:
        write_rows_archive(tmp_path, UID, _flat_rows(7))
    assert "половины" in str(longer.value)

    changed = tuple(
        _row_with(row, close=Decimal("104.5")) if index == 2 else row
        for index, row in enumerate(_flat_rows(6))
    )
    with pytest.raises(DatasetManifestError, match=ARCHIVE_ROWS_DIVERGE) as other_prices:
        write_rows_archive(tmp_path, UID, changed)
    assert "checksum" in str(other_prices.value)

    assert _archive_names(tmp_path) == []
    assert not (_dataset_dir_of(tmp_path) / ROWS_ARCHIVE_PART_FILE_NAME).exists()


def test_повторная_публикация_отказывается_а_файл_остаётся(tmp_path: Path) -> None:
    """Ряд не перезаписывается: вторая выгрузка — это другой идентификатор датасета."""
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    before = path.read_bytes()

    with pytest.raises(DatasetManifestError, match=ARCHIVE_ALREADY_PUBLISHED):
        write_rows_archive(tmp_path, UID, rows)

    assert path.read_bytes() == before
    assert _archive_names(tmp_path) == [path.name]


def test_незавершённая_публикация_не_стирается_и_не_продолжается(tmp_path: Path) -> None:
    """Половина прошлой публикации — находка, а не заготовка: её нельзя ни дописать, ни стереть.

    Иначе «архива нет» скрывало бы оборванную запись, а следующий писатель лег бы рядом с ней.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    write_manifest(tmp_path, manifest)
    part = _dataset_dir_of(tmp_path) / ROWS_ARCHIVE_PART_FILE_NAME
    part.write_text('{"половина": ', encoding="utf-8")

    with pytest.raises(DatasetManifestError, match=ARCHIVE_PART_UNFINISHED):
        write_rows_archive(tmp_path, UID, rows)
    assert part.read_text(encoding="utf-8") == '{"половина": '
    with pytest.raises(DatasetManifestError, match=ARCHIVE_PART_UNFINISHED):
        read_rows_archive(tmp_path, UID)
    with pytest.raises(DatasetManifestError, match="незавершённая публикация"):
        catalog_manifests(tmp_path)


def test_отказ_переименования_не_оставляет_незавершённой_публикации(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Атомарность проверяется отказом: после неудачной публикации в каталоге ничего не лежит.

    Без этого «архива нет» и «ряд писались, но не опубликовались» неразличимы для следующего
    вызова, а временное имя осело бы в каталоге навсегда.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    write_manifest(tmp_path, manifest)

    def refuse(*_args: object) -> Path:
        raise OSError("именованная файловая система отказала")

    monkeypatch.setattr(Path, "replace", refuse)
    with pytest.raises(DatasetManifestError, match=ARCHIVE_WRITE_FAILED):
        write_rows_archive(tmp_path, UID, rows)
    monkeypatch.undo()

    assert not (_dataset_dir_of(tmp_path) / ROWS_ARCHIVE_PART_FILE_NAME).exists()
    assert _archive_names(tmp_path) == []
    path = write_rows_archive(tmp_path, UID, rows)
    assert path.name == rows_archive_name(manifest.rows_sha256)


def test_архива_нет_и_архив_не_читается_это_разные_находки(tmp_path: Path) -> None:
    """«Архива нет» и «архив не читается» различимы: молчание о файле не равно отказу его читать."""
    rows = _flat_rows(6)
    manifest = _build(rows)
    write_manifest(tmp_path, manifest)
    with pytest.raises(DatasetManifestError, match=ARCHIVE_ABSENT) as absent:
        read_rows_archive(tmp_path, UID)
    assert "только манифест" in str(absent.value)

    path = write_rows_archive(tmp_path, UID, rows)
    path.unlink()
    (path.parent / path.name).mkdir()
    with pytest.raises(DatasetManifestError, match=ARCHIVE_UNREADABLE) as unreadable:
        read_rows_archive(tmp_path, UID)
    assert "прочитан не был" in str(unreadable.value)


def test_сначала_манифест_потом_ряд(tmp_path: Path) -> None:
    """Чтение ряда начинается с манифеста: без него ряд не о чём сверять."""
    with pytest.raises(DatasetManifestError, match="манифеста датасета") as caught:
        read_rows_archive(tmp_path, UID)
    assert "archive_" not in str(caught.value)


def test_имя_притворяется_архивом_и_отказывается_своим_словом(tmp_path: Path) -> None:
    """Файл с нашим префиксом и чужой серединой — находка, а не «архива нет» (`ADR-089` п. 6).

    Отличить это нужно и писателю, и читателю, и обходу каталога: иначе рядом с манифестом лежал
    бы файл, который один считает отсутствующим, другой — посторонним, а третий — ряд.
    """
    manifest = _build(_flat_rows(6))
    write_manifest(tmp_path, manifest)
    directory = _dataset_dir_of(tmp_path)
    (directory / f"{ROWS_ARCHIVE_PREFIX}мусор{ROWS_ARCHIVE_SUFFIX}").write_text(
        "{}\n", encoding="utf-8"
    )

    assert rows_archive_checksum(f"{ROWS_ARCHIVE_PREFIX}мусор{ROWS_ARCHIVE_SUFFIX}") is None
    assert rows_archive_checksum(42) is None
    assert rows_archive_checksum(rows_archive_name(FOREIGN_SUM)) == FOREIGN_SUM
    assert not has_rows_archive(tmp_path, UID)

    for word in (ARCHIVE_NAME_FOREIGN,):
        with pytest.raises(DatasetManifestError, match=word):
            read_rows_archive(tmp_path, UID)
        with pytest.raises(DatasetManifestError, match=word):
            write_rows_archive(tmp_path, UID, _flat_rows(6))

    with pytest.raises(DatasetManifestError, match="прочитан не был полностью") as catalog:
        catalog_manifests(tmp_path)
    assert "посторонний файл" in str(catalog.value)

    short = f"{ROWS_ARCHIVE_PREFIX}{'0' * (len(FOREIGN_SUM) - 1)}{ROWS_ARCHIVE_SUFFIX}"
    assert rows_archive_checksum(short) is None
    with pytest.raises(DatasetSetupError, match="шестнадцатеричными"):
        rows_archive_name("zz")


def test_имя_обязано_называть_сумму_этого_датасета(tmp_path: Path) -> None:
    """Ряд другого датасета, положенный в этот каталог, называется рядом другого датасета."""
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    path.rename(path.parent / rows_archive_name(FOREIGN_SUM))

    with pytest.raises(DatasetManifestError, match=ARCHIVE_NOT_DECLARED) as caught:
        read_rows_archive(tmp_path, UID)
    assert "не относится к ряду этого датасета" in str(caught.value)
    assert FOREIGN_SUM in str(caught.value)
    assert manifest.rows_sha256 in str(caught.value)
    with pytest.raises(DatasetManifestError, match="прочитан не был полностью") as catalog:
        catalog_manifests(tmp_path)
    assert "объявляет сумму" in str(catalog.value)


def test_два_архива_ряда_одного_датасета_отказывают(tmp_path: Path) -> None:
    """Два файла ряда — это вопрос «который из них ряд?», а не выбор читателя."""
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    (path.parent / rows_archive_name("f" * 64)).write_text('{"x": 1}\n', encoding="utf-8")

    for call in (
        lambda: read_rows_archive(tmp_path, UID),
        lambda: write_rows_archive(tmp_path, UID, rows),
    ):
        with pytest.raises(DatasetManifestError, match=ARCHIVE_TWICE_PUBLISHED):
            call()
    with pytest.raises(DatasetManifestError, match="прочитан не был полностью") as catalog:
        catalog_manifests(tmp_path)
    assert "архивов ряда 2" in str(catalog.value)


def test_подмена_значения_в_архиве_ловится_счётом_значений(tmp_path: Path) -> None:
    """Значения строк другие — это отдельное утверждение, а не «сумма не совпала».

    Цена меняется на законную для своей свечи (`105 → 104.5`), чтобы отказ не выглядел отклонением
    формы строки: разбор проходит, а счёт по разобранным строкам расходится с манифестом. Вторым
    предложением отказ обязан назвать счёт по байтам файла: читатель видит, что подменён и поток.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    text = path.read_text(encoding="utf-8")
    tampered = text.replace('"105"', '"104.5"')
    assert tampered != text
    path.write_text(tampered, encoding="utf-8", newline="\n")

    with pytest.raises(DatasetManifestError, match=ARCHIVE_VALUES_DIVERGED) as caught:
        read_rows_archive(tmp_path, UID)
    assert "значения строк другие" in str(caught.value)
    assert "счёт по байтам файла" in str(caught.value)


def test_файл_переписан_а_значения_те_же_называется_потоком(tmp_path: Path) -> None:
    """Разделители строк заменены на `\\r\\n`: значения те же, поток другой (`ADR-089` п. 5).

    Один счёт по «байтам разобранных строк» не различил бы эти два дефекта, а для повторного
    прогона важен и сам материал суммы: файл обязан быть ровно тем потоком, из которого сумма
    считалась.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    raw = path.read_bytes()
    path.write_bytes(raw.replace(b"\n", b"\r\n"))

    with pytest.raises(DatasetManifestError, match=ARCHIVE_STREAM_NOT_CANONICAL) as caught:
        read_rows_archive(tmp_path, UID)
    assert "не каноническим потоком" in str(caught.value)


def test_строки_архива_переставлены_значения_те_же_а_поток_другой(tmp_path: Path) -> None:
    """Две строки местами: набор значений тот же, а поток байтов — другой (`ADR-089` п. 5).

    Счёт по разобранным значениям считает сумму по сортировке, поэтому перестановка строк для него
    не находка: порядок строк файла держит именно счёт по байтам, и он же держит тот факт, что файл
    ряда — ровно материал суммы. Без этого слова переставленный ряд выглядел бы целым.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    lines = path.read_bytes().splitlines(keepends=True)
    lines[0], lines[1] = lines[1], lines[0]
    path.write_bytes(b"".join(lines))

    with pytest.raises(DatasetManifestError, match=ARCHIVE_STREAM_NOT_CANONICAL) as caught:
        read_rows_archive(tmp_path, UID)
    detail = str(caught.value)
    assert "значения строк совпали с манифестом" in detail
    assert ARCHIVE_VALUES_DIVERGED not in detail


def test_файл_без_перевода_строки_в_конце_не_канонический(tmp_path: Path) -> None:
    """Последняя строка и разделитель не должны склеиваться: поток обязан кончаться переводом."""
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    path.write_bytes(path.read_bytes().rstrip(b"\n"))

    with pytest.raises(DatasetManifestError, match=ARCHIVE_STREAM_NOT_CANONICAL) as caught:
        read_rows_archive(tmp_path, UID)
    assert "не кончается переводом строки" in str(caught.value)


def test_усечённый_архив_называется_усечённым(tmp_path: Path) -> None:
    """Строк меньше, чем объявляет манифест: это находка о длине, а не о подмене значений."""
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    path.write_text("".join(lines[:3]), encoding="utf-8", newline="\n")

    with pytest.raises(DatasetManifestError, match=ARCHIVE_LINES_DIFFER) as caught:
        read_rows_archive(tmp_path, UID)
    assert "строк в архиве 3" in str(caught.value)
    assert "6" in str(caught.value)


def test_пустой_архив_называется_пустым(tmp_path: Path) -> None:
    """Ноль байтов и один перевод строки — пустой ряд, а не «архива нет» и не «не читается»."""
    manifest = _build(_flat_rows(6))
    write_manifest(tmp_path, manifest)
    path = _dataset_dir_of(tmp_path) / rows_archive_name(manifest.rows_sha256)

    path.write_bytes(b"")
    with pytest.raises(DatasetManifestError, match=ARCHIVE_EMPTY) as zero:
        read_rows_archive(tmp_path, UID)
    assert "пуст" in str(zero.value)

    path.write_bytes(b"\n")
    with pytest.raises(DatasetManifestError, match=ARCHIVE_EMPTY) as blank:
        read_rows_archive(tmp_path, UID)
    assert "ни одной строки" in str(blank.value)


def test_строка_архива_не_разбирается_своим_словом(tmp_path: Path) -> None:
    """Три способа испортить строку названы одним словом, но разными причинами.

    Число как JSON-число (не строкой), незакрытая свеча и незнакомый ключ: сумма от любого
    расходится, но «файл не читается» и «значения другие» — разные находки, и чинить их надо
    по-разному.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    variants: tuple[tuple[Callable[[str], str], str], ...] = (
        (lambda text: text.replace('"105"', "105"), "печатает цену строкой"),
        (lambda text: text.replace('"is_complete":true', '"is_complete":false'), "не закрыта"),
        (lambda text: text.replace('"volume"', '"vol"'), "набор ключей разошёлся"),
    )
    for change, reason in variants:
        original = path.read_bytes()
        path.write_text(change(path.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
        with pytest.raises(DatasetManifestError, match=ARCHIVE_LINE_UNDECODABLE) as caught:
            read_rows_archive(tmp_path, UID)
        assert reason in str(caught.value)
        path.write_bytes(original)

    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[0] = "[1, 2]\n"
    path.write_text("".join(lines), encoding="utf-8", newline="\n")
    with pytest.raises(DatasetManifestError, match=ARCHIVE_LINE_UNDECODABLE) as not_object:
        read_rows_archive(tmp_path, UID)
    assert "обязан быть объектом" in str(not_object.value)


def test_отказ_читателя_архива_называет_номер_строки(tmp_path: Path) -> None:
    """Испорченная строка ряда называется своим номером, а не «одна из строк».

    Читатель считает строки с единицы: номер строки — то, по чему ряд чинят. Сдвиг счётчика
    матрица нашла ненаблюдаемым (`ADR-089` раздел 13), поэтому проба портит вторую строку и
    требует, чтобы отказ назвал именно её.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    assert len(lines) >= 3
    lines[1] = '{"instrument_uid": "не объект"}\n'
    path.write_text("".join(lines), encoding="utf-8", newline="\n")

    with pytest.raises(DatasetManifestError, match=ARCHIVE_LINE_UNDECODABLE) as caught:
        read_rows_archive(tmp_path, UID)
    assert "строка 2:" in str(caught.value), f"номер строки в отказе другой: {caught.value}"


def test_сетка_архива_берётся_из_манифеста_а_не_из_догадки() -> None:
    """Длительности интервалов берутся из покрытия манифеста: второй сетки у архива нет.

    Одна и та же метка интервала с двумя длительностями — повреждённый манифест: `interval_lengths`
    выбрал бы одну из двух, и сверка ряда с покрытием считалась бы по другой сетке, чем та, что
    записана.
    """
    manifest = _build(_flat_rows(6))
    assert interval_lengths_of(manifest) == LENGTHS

    ranges = (
        DatasetRange(
            instrument_uid=INSTRUMENT,
            interval=INTERVAL_NAME,
            interval_length=INTERVAL,
            first_bar_ts=T0,
            last_bar_ts=T0 + 5 * INTERVAL,
            rows=6,
        ),
        DatasetRange(
            instrument_uid=SECOND_INSTRUMENT,
            interval=INTERVAL_NAME,
            interval_length=2 * INTERVAL,
            first_bar_ts=T0,
            last_bar_ts=T0 + 10 * INTERVAL,
            rows=6,
        ),
    )
    twin = DatasetManifest(
        dataset_uid=UID,
        dataset_name=NAME,
        created_at=T0,
        extract_version=EXTRACT_VERSION,
        source=SOURCE,
        facts=DatasetFacts(ranges=ranges, gaps=(), rows_sha256=FOREIGN_SUM),
    )
    with pytest.raises(DatasetSetupError, match="с разной длительностью"):
        interval_lengths_of(twin)


def test_значение_архива_не_может_хранить_расхождение_счётов() -> None:
    """`DatasetRowsArchive` отвергает собственное расхождение: значение не врёт молча."""
    rows = _flat_rows(4)
    digest = rows_sha256(rows)
    other = rows_sha256(_flat_rows(5))

    with pytest.raises(DatasetSetupError, match="тремя счётами"):
        DatasetRowsArchive(
            dataset_uid=UID,
            rows_sha256=digest,
            stream_sha256=digest,
            values_sha256=other,
            line_count=len(rows),
            rows=tuple(rows),
        )
    with pytest.raises(DatasetSetupError, match="разобранных строк"):
        DatasetRowsArchive(
            dataset_uid=UID,
            rows_sha256=digest,
            stream_sha256=digest,
            values_sha256=digest,
            line_count=len(rows) + 1,
            rows=tuple(rows),
        )
    with pytest.raises(DatasetSetupError, match="пуст"):
        DatasetRowsArchive(
            dataset_uid=UID,
            rows_sha256=digest,
            stream_sha256=digest,
            values_sha256=digest,
            line_count=0,
            rows=(),
        )


def test_каталог_считает_архив_ряда_своей_половиной(tmp_path: Path) -> None:
    """Каталог датасетов читает манифест вместе с рядом: молча проигнорированный архив — усечение.

    Манифест без ряда — половина; ряд без манифеста — половина; имя ряда не из этой суммы —
    находка. Проверка обязана видеть все три случая, а не только второй.
    """
    rows = _flat_rows(6)
    manifest = _build(rows)
    path = _publish(tmp_path, rows, manifest)
    assert [item.dataset_uid for item in catalog_manifests(tmp_path)] == [UID]

    (path.parent / "notes.txt").write_text("чужой файл", encoding="utf-8")
    with pytest.raises(DatasetManifestError, match="прочитан не был полностью"):
        catalog_manifests(tmp_path)
