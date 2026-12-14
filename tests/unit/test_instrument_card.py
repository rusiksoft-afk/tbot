"""Карточка инструмента: полнота полей, возраст подтверждения, сигнал обновления
(`packages/instrument_catalog/card.py`).

Срез `R1` задачи `T-203` (`ADR-100` п. 3 и п. 5). Проверяется то, что приёмка формулирует двумя
требованиями:

- `REQ-instrument-catalog-01` — «стратегия может быть создана только для инструмента … с
  известными лотностью, шагом цены и валютой; инструмент без этих данных — отказ». Отказ
  здесь — **вердикт** `CATALOG_CARD_FIELDS_MISSING` с названными полями, а не исключение:
  отсутствие значения законно (`CARD_NULLABLE_FIELDS`), и «значения нет» обязано отличаться от
  «ряд испорчен».
- `REQ-instrument-catalog-02` — метаданные старше 24 ч без повторного подтверждения не
  используются; каталог обновляется раз в 6 ч и по событию. Обе границы измеряются на самой
  границе: ровно 24 ч — свежо, `24 ч + 1 мкс` — устарело; ровно 6 ч — «пора», `6 ч − 1 мкс` —
  «ещё рано». Возраст сравнивается `timedelta`, поэтому у слоя нет секунд в часе (см.
  `test_instrument_catalog_guards.py`).

Отдельный ряд проверок — **два независимых счёта состава карточки**: перечень полей слоя,
dataclass-поля ряда и объединение двух зеркал ТЗ (`docs/tz/03 §3.5` и `docs/tz/04 §4.3`) обязаны
сойтись числом и составом. Третьим контролем формы — «`text` ⟺ не отсутствует законно»:
множество обязательных форм совпадает с дополнением `CARD_NULLABLE_FIELDS`.

Чего здесь сознательно нет: носителя значения (отношений `instruments`/`instrument_snapshots`
в схеме нет, `ADR-100` п. 3), ответов брокера и их разбора (`ADR-054`), истории карточки
(`REQ-instrument-catalog-03` относится к носителю) и вердиктов допуска — они в
`test_instrument_admission.py`.
"""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Final, cast

import pytest

from packages.instrument_catalog import card as layer
from packages.instrument_catalog.card import InstrumentCard, MetadataFreshness, RefreshDecision
from packages.instrument_catalog.guards import (
    CATALOG_ARG_FIELD_UNKNOWN,
    CATALOG_ARG_MOMENT_NOT_AWARE,
    CATALOG_ARG_SIGNAL_UNKNOWN,
    CATALOG_ARG_TEXT_BLANK,
    CATALOG_ROW_AMOUNT_NOT_POSITIVE,
    CATALOG_ROW_COUNT_NOT_POSITIVE,
    CATALOG_ROW_FLAG_NOT_BOOL,
    CATALOG_ROW_KEY_MISMATCH,
    CATALOG_ROW_MOMENT_NOT_AWARE,
    CATALOG_ROW_MOMENT_REVERSED,
    CATALOG_ROW_TEXT_BLANK,
    CATALOG_ROW_VALUE_UNKNOWN,
    CatalogDataError,
    CatalogSetupError,
)

NOW: Final = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
CONFIRMED: Final = NOW - timedelta(minutes=1)
FULL_CARD: Final = {
    "uid": "9f0f8ac1-0000-4000-8000-000000000001",
    "figi": "BBG0047NGLJ0",
    "ticker": "LKOH",
    "class_code": "EQGD",
    "name": "Лукойр, акции ordinary",
    "instrument_type": "акция",
    "exchange": "MOEX",
    "real_exchange": "TQBR",
    "currency": "RUB",
    "lot": 1,
    "min_price_increment": Decimal("0.01"),
    "price": Decimal("7000.5"),
    "tradable": True,
    "status": "NORMAL_TRADING",
    "sector": "Нефтегазовый сектор",
    "country": "RU",
    "liquidation": "нет",
    "first_one_min_trading": datetime(2015, 1, 1, tzinfo=UTC),
    "is_in_default_portfolio": True,
    "deleted_at": None,
    "confirmed_at": CONFIRMED,
}


def card_of(**changes: object) -> InstrumentCard:
    """Законная карточка и точечная правка одной клетки."""
    values = dict(FULL_CARD)
    values.update(changes)
    return InstrumentCard(**cast("Any", values))


# --- состав карточки: два независимых счёта ------------------------------------------------


def test_поля_слоя_сходятся_с_полями_ряда_и_с_объединением_двух_зеркал_тз() -> None:
    row_fields = tuple(field.name for field in dataclasses.fields(InstrumentCard))
    assert row_fields == layer.CARD_FIELDS
    from_tz = set(layer.CARD_TZ35_TO_FIELD.values()) | set(layer.CARD_TZ43_TO_FIELD.values())
    assert from_tz == set(layer.CARD_FIELDS)
    assert len(layer.CARD_TZ35_TO_FIELD) + len(layer.CARD_TZ35_TOKENS_UNMODELED) == len(
        layer.CARD_TZ35_TOKENS
    )
    assert len(layer.CARD_TZ43_TO_FIELD) + len(layer.CARD_TZ43_COLUMNS_UNMODELED) == len(
        layer.CARD_TZ43_COLUMNS
    )
    assert set(layer.CARD_TZ35_TOKENS) - set(layer.CARD_TZ35_TOKENS_UNMODELED) == set(
        layer.CARD_TZ35_TO_FIELD
    )
    assert set(layer.CARD_TZ43_COLUMNS) - set(layer.CARD_TZ43_COLUMNS_UNMODELED) == set(
        layer.CARD_TZ43_TO_FIELD
    )


def test_реестры_полей_и_ролей_и_форм_закрыты_и_не_расходятся() -> None:
    assert set(layer.CARD_FIELD_ROLES) == set(layer.CARD_FIELDS)
    assert set(layer.CARD_FIELD_KINDS) == set(layer.CARD_FIELDS)
    assert set(layer.CARD_FIELD_ROLES.values()) == set(layer.CARD_ROLE_NAMES)
    assert set(layer.CARD_FIELD_KINDS.values()) == set(layer.CARD_KIND_NAMES)
    assert len(layer.CARD_ROLE_NAMES) == 6
    assert len(layer.CARD_KIND_NAMES) == 6
    for name in layer.CARD_FIELDS:
        assert layer.CARD_FIELD_ROLES[name] in layer.CARD_ROLE_NAMES
        assert layer.CARD_FIELD_KINDS[name] in layer.CARD_KIND_NAMES


def test_законное_отсутствие_это_дополнение_к_обязательным_формам() -> None:
    """Второй счёт «что у карточки законно нет»: форма `text` против перечня опциональных полей."""
    required = {name for name in layer.CARD_FIELDS if layer.CARD_FIELD_KINDS[name] == "text"}
    assert required == set(layer.CARD_FIELDS) - set(layer.CARD_NULLABLE_FIELDS)
    assert set(layer.CARD_NULLABLE_FIELDS) <= set(layer.CARD_FIELDS)
    assert layer.CARD_LEGACY_FIELDS <= layer.CARD_NULLABLE_FIELDS


def test_закрытые_группы_полей_состоят_из_полей_слоя_и_пересекаются_только_расчётными() -> None:
    groups = layer.CARD_FIELD_GROUPS
    assert set(groups) == {
        layer.CATALOG_FIELD_GROUP_COMPUTATION,
        layer.CATALOG_FIELD_GROUP_ADMISSION,
    }
    assert groups[layer.CATALOG_FIELD_GROUP_COMPUTATION] == layer.CARD_COMPUTATION_FIELDS
    assert groups[layer.CATALOG_FIELD_GROUP_ADMISSION] == layer.CARD_ADMISSION_FIELDS
    assert set(layer.CARD_COMPUTATION_FIELDS) <= set(layer.CARD_ADMISSION_FIELDS)
    assert set(layer.CARD_ADMISSION_FIELDS) <= set(layer.CARD_FIELDS)
    # `uid` — ключ ответа: он в группе допуска, но не в расчётной тройке `§6.1` п. 9
    assert "uid" in layer.CARD_ADMISSION_FIELDS
    assert "uid" not in layer.CARD_COMPUTATION_FIELDS
    role_fields = {
        field
        for field in layer.CARD_FIELDS
        if layer.CARD_FIELD_ROLES[field] == layer.CATALOG_FIELD_GROUP_COMPUTATION
    }
    # роль «расчёт_заявки» держит и `price`: цена участвует в расчёте, но `§6.1` п. 9 требует
    # ровно три значения; отсутствие цены — законно (`CARD_NULLABLE_FIELDS`), и это названо
    # расхождением роли и закрытой тройки, а не недостающей проверкой.
    assert role_fields - set(layer.CARD_COMPUTATION_FIELDS) == {"price"}
    assert set(layer.CARD_COMPUTATION_FIELDS) < role_fields


# --- полнота полей (`REQ-instrument-catalog-01`) --------------------------------------------


def test_расчётная_тройка_на_месте_и_отсутствует_по_одному_полю() -> None:
    complete = layer.card_metadata_gap(card_of())
    assert complete.verdict == layer.CATALOG_CARD_FIELDS_COMPLETE
    assert complete.missing_fields == ()
    assert complete.group == layer.CATALOG_FIELD_GROUP_COMPUTATION
    for name in layer.CARD_COMPUTATION_FIELDS:
        gap = layer.card_metadata_gap(card_of(**{name: None}))
        assert gap.verdict == layer.CATALOG_CARD_FIELDS_MISSING
        assert gap.missing_fields == (name,)


def test_лишние_отсутствующие_поля_в_расчётную_группу_не_попадают() -> None:
    gap = layer.card_metadata_gap(card_of(price=None, status=None, liquidation=None))
    assert gap.verdict == layer.CATALOG_CARD_FIELDS_COMPLETE
    assert gap.missing_fields == ()


def test_группа_допуска_называет_все_отсутствующие_поля_признаков() -> None:
    gap = layer.card_metadata_gap(
        card_of(tradable=None, status=None), group=layer.CATALOG_FIELD_GROUP_ADMISSION
    )
    assert gap.verdict == layer.CATALOG_CARD_FIELDS_MISSING
    assert set(gap.missing_fields) == {"tradable", "status"}
    gap = layer.card_metadata_gap(card_of(), group=layer.CATALOG_FIELD_GROUP_ADMISSION)
    assert gap.verdict == layer.CATALOG_CARD_FIELDS_COMPLETE


def test_чужая_группа_полей_это_отказ_вызова_а_не_пустой_ответ() -> None:
    with pytest.raises(CatalogSetupError) as caught:
        layer.card_metadata_gap(card_of(), group="чужая группа")
    assert CATALOG_ARG_FIELD_UNKNOWN in str(caught.value)
    assert "чужая группа" in str(caught.value)


def test_вердикт_о_полноте_не_может_противоречить_числу_полей() -> None:
    with pytest.raises(CatalogDataError) as caught:
        layer.CardGap(
            verdict=layer.CATALOG_CARD_FIELDS_COMPLETE,
            group=layer.CATALOG_FIELD_GROUP_COMPUTATION,
            missing_fields=("lot",),
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        layer.CardGap(
            verdict=layer.CATALOG_CARD_FIELDS_MISSING,
            group=layer.CATALOG_FIELD_GROUP_COMPUTATION,
            missing_fields=(),
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    # поле не из названной группы — отдельное слово
    with pytest.raises(CatalogDataError) as caught:
        layer.CardGap(
            verdict=layer.CATALOG_CARD_FIELDS_MISSING,
            group=layer.CATALOG_FIELD_GROUP_COMPUTATION,
            missing_fields=("price",),
        )
    assert CATALOG_ROW_KEY_MISMATCH in str(caught.value)
    with pytest.raises(CatalogSetupError):
        layer.CardGap(
            verdict=layer.CATALOG_CARD_FIELDS_COMPLETE,
            group="чужая группа",
            missing_fields=(),
        )
    with pytest.raises(CatalogSetupError) as caught_setup:
        layer.CardGap(
            verdict=layer.CATALOG_CARD_FIELDS_MISSING,
            group=layer.CATALOG_FIELD_GROUP_ADMISSION,
            missing_fields=("чужое_поле",),
        )
    assert CATALOG_ARG_FIELD_UNKNOWN in str(caught_setup.value)


def test_закрытые_вердикты_полноты_и_возраста_тотальны() -> None:
    assert set(layer.CATALOG_CARD_GAP_VERDICTS) == {
        layer.CATALOG_CARD_FIELDS_COMPLETE,
        layer.CATALOG_CARD_FIELDS_MISSING,
    }
    assert set(layer.CATALOG_FRESHNESS_VERDICTS) == {
        layer.CATALOG_METADATA_FRESH,
        layer.CATALOG_METADATA_STALE_24H,
        layer.CATALOG_METADATA_CONFIRMATION_UNMEASURED,
    }
    assert set(layer.CATALOG_REFRESH_VERDICTS) == {
        layer.CATALOG_REFRESH_BY_EVENT,
        layer.CATALOG_REFRESH_DUE,
        layer.CATALOG_REFRESH_NOT_DUE,
    }
    assert set(layer.CATALOG_REFRESH_SIGNALS) == {
        layer.CATALOG_EVENT_INSTRUMENT_NOT_FOUND,
        layer.CATALOG_EVENT_INSTRUMENT_UNAVAILABLE,
    }
    assert len(layer.CATALOG_REFRESH_SIGNALS) == 2


# --- возраст подтверждения (`REQ-instrument-catalog-02`) ------------------------------------


def test_граница_возраста_измеряется_на_самой_границе() -> None:
    limit = timedelta(hours=layer.CATALOG_METADATA_MAX_AGE_HOURS)
    fresh = layer.metadata_freshness(card_of(confirmed_at=NOW - limit), now=NOW)
    assert fresh.verdict == layer.CATALOG_METADATA_FRESH
    assert fresh.age == limit
    stale = layer.metadata_freshness(
        card_of(confirmed_at=NOW - limit - timedelta(microseconds=1)), now=NOW
    )
    assert stale.verdict == layer.CATALOG_METADATA_STALE_24H
    assert stale.max_age == limit
    assert stale.age == limit + timedelta(microseconds=1)


def test_подтверждения_нет_возраст_не_измерен_и_это_не_свежесть() -> None:
    state = layer.metadata_freshness(card_of(confirmed_at=None), now=NOW)
    assert state.verdict == layer.CATALOG_METADATA_CONFIRMATION_UNMEASURED
    assert state.age is None
    assert state.max_age == timedelta(hours=layer.CATALOG_METADATA_MAX_AGE_HOURS)


def test_момент_подтверждения_в_будущем_назван_испорченным_рядом() -> None:
    with pytest.raises(CatalogDataError) as caught:
        layer.metadata_freshness(card_of(confirmed_at=NOW + timedelta(microseconds=1)), now=NOW)
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    assert "в будущем" in str(caught.value)


def test_наивный_момент_запроса_это_отказ_вызова() -> None:
    with pytest.raises(CatalogSetupError) as caught:
        layer.metadata_freshness(card_of(), now=NOW.replace(tzinfo=None))
    assert CATALOG_ARG_MOMENT_NOT_AWARE in str(caught.value)


def test_каркас_возраста_не_позволяет_просроченное_значение_назвать_свежим() -> None:
    limit = timedelta(hours=layer.CATALOG_METADATA_MAX_AGE_HOURS)
    for verdict, age in (
        (layer.CATALOG_METADATA_STALE_24H, limit),
        (layer.CATALOG_METADATA_FRESH, limit + timedelta(microseconds=1)),
    ):
        with pytest.raises(CatalogDataError) as caught:
            MetadataFreshness(verdict=verdict, age=age, max_age=limit)
        assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        MetadataFreshness(verdict=layer.CATALOG_METADATA_FRESH, age=timedelta(-1), max_age=limit)
    assert CATALOG_ROW_MOMENT_REVERSED in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        MetadataFreshness(
            verdict=layer.CATALOG_METADATA_CONFIRMATION_UNMEASURED, age=timedelta(0), max_age=limit
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        MetadataFreshness(
            verdict=layer.CATALOG_METADATA_FRESH, age=timedelta(0), max_age=timedelta(minutes=1)
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogSetupError):
        MetadataFreshness(verdict="ЧУЖОЙ", age=timedelta(0), max_age=limit)


# --- решение об обновлении ------------------------------------------------------------------


def test_граница_срока_обновления_тоже_измеряется_на_границе() -> None:
    after = timedelta(hours=layer.CATALOG_REFRESH_HOURS)
    due = layer.refresh_decision(card_of(confirmed_at=NOW - after), now=NOW)
    assert due.verdict == layer.CATALOG_REFRESH_DUE
    assert due.age == after
    early = layer.refresh_decision(
        card_of(confirmed_at=NOW - after + timedelta(microseconds=1)), now=NOW
    )
    assert early.verdict == layer.CATALOG_REFRESH_NOT_DUE
    assert early.refresh_after == after


def test_подтверждения_нет_обновление_просрочено() -> None:
    decision = layer.refresh_decision(card_of(confirmed_at=None), now=NOW)
    assert decision.verdict == layer.CATALOG_REFRESH_DUE
    assert decision.age is None
    assert decision.signals == ()


def test_событие_обновляет_карточку_независимо_от_возраста_и_без_дублей() -> None:
    fresh_card = card_of(confirmed_at=NOW)
    decision = layer.refresh_decision(
        fresh_card,
        now=NOW,
        signals=(
            layer.CATALOG_EVENT_INSTRUMENT_NOT_FOUND,
            layer.CATALOG_EVENT_INSTRUMENT_NOT_FOUND,
            layer.CATALOG_EVENT_INSTRUMENT_UNAVAILABLE,
        ),
    )
    assert decision.verdict == layer.CATALOG_REFRESH_BY_EVENT
    assert decision.signals == (
        layer.CATALOG_EVENT_INSTRUMENT_NOT_FOUND,
        layer.CATALOG_EVENT_INSTRUMENT_UNAVAILABLE,
    )
    assert decision.age is None
    assert decision.refresh_after == timedelta(hours=layer.CATALOG_REFRESH_HOURS)


def test_чужой_род_события_это_отказ_вызова_а_не_молчание_о_сигнале() -> None:
    for signal in ("", "  ", "INSTRUMENT_NOT_FOUND", "CATALOG_EVENT_CANDLE_MISSING"):
        with pytest.raises(CatalogSetupError) as caught:
            layer.refresh_decision(card_of(), now=NOW, signals=(signal,))
        assert CATALOG_ARG_SIGNAL_UNKNOWN in str(caught.value)


def test_каркас_решения_об_обновлении_не_смешивает_событие_и_возраст() -> None:
    limit = timedelta(hours=layer.CATALOG_REFRESH_HOURS)
    with pytest.raises(CatalogDataError) as caught:
        RefreshDecision(
            verdict=layer.CATALOG_REFRESH_BY_EVENT,
            signals=(),
            age=None,
            refresh_after=limit,
        )
    assert CATALOG_ROW_KEY_MISMATCH in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        RefreshDecision(
            verdict=layer.CATALOG_REFRESH_NOT_DUE,
            signals=(layer.CATALOG_EVENT_INSTRUMENT_UNAVAILABLE,),
            age=timedelta(0),
            refresh_after=limit,
        )
    assert CATALOG_ROW_KEY_MISMATCH in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        RefreshDecision(
            verdict=layer.CATALOG_REFRESH_DUE,
            signals=(),
            age=timedelta(0),
            refresh_after=timedelta(hours=7),
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogSetupError) as caught_signals:
        RefreshDecision(
            verdict=layer.CATALOG_REFRESH_DUE,
            signals=("CATALOG_EVENT_UNKNOWN",),
            age=timedelta(0),
            refresh_after=limit,
        )
    assert CATALOG_ARG_SIGNAL_UNKNOWN in str(caught_signals.value)


# --- гигиена ряда -------------------------------------------------------------------------


def test_обязательные_строки_ряда_не_пустые() -> None:
    for name in ("uid", "ticker", "class_code", "instrument_type", "exchange", "real_exchange"):
        for value in ("", "   ", None, 7):
            with pytest.raises(CatalogDataError) as caught:
                card_of(**{name: value})
            assert CATALOG_ROW_TEXT_BLANK in str(caught.value), f"{name}={value!r}"


def test_пустая_клетка_у_устаревшего_идентификатора_сворачивается_в_отсутствие() -> None:
    for value in ("", "   ", None):
        assert card_of(figi=value).figi is None
    # у не-устаревших необязательных строк пустая клетка — испорченный ряд
    for name in ("currency", "status", "sector", "country", "liquidation", "name"):
        with pytest.raises(CatalogDataError) as caught:
            card_of(**{name: "  "})
        assert CATALOG_ROW_TEXT_BLANK in str(caught.value), name


def test_лотность_шаг_цены_и_флаг_ряда_держат_свои_слова() -> None:
    for value in (0, -1, True, 1.0, Decimal("1"), "1"):
        with pytest.raises(CatalogDataError) as caught:
            card_of(lot=value)
        assert CATALOG_ROW_COUNT_NOT_POSITIVE in str(caught.value), f"lot={value!r}"
    for value in (0.01, 1, "0.01", Decimal("0"), Decimal("-0.01")):
        with pytest.raises(CatalogDataError) as caught:
            card_of(min_price_increment=value)
        assert CATALOG_ROW_AMOUNT_NOT_POSITIVE in str(
            caught.value
        ), f"min_price_increment={value!r}"
    with pytest.raises(CatalogDataError) as caught:
        card_of(price=7.5)
    assert CATALOG_ROW_AMOUNT_NOT_POSITIVE in str(caught.value)
    assert "float" in str(caught.value)
    for name in ("tradable", "is_in_default_portfolio"):
        for value in (1, 0, "true", "0"):
            with pytest.raises(CatalogDataError) as caught:
                card_of(**{name: value})
            assert CATALOG_ROW_FLAG_NOT_BOOL in str(caught.value), f"{name}={value!r}"


def test_моменты_ряда_обязаны_быть_с_поясом() -> None:
    naive = NOW.replace(tzinfo=None)
    for name in ("confirmed_at", "deleted_at", "first_one_min_trading"):
        with pytest.raises(CatalogDataError) as caught:
            card_of(**{name: naive})
        assert CATALOG_ROW_MOMENT_NOT_AWARE in str(caught.value), name
        with pytest.raises(CatalogDataError) as caught:
            card_of(**{name: "2026-12-14T12:00:00+00:00"})
        assert CATALOG_ROW_MOMENT_NOT_AWARE in str(caught.value), name


def test_карточка_обязана_отвечать_на_тот_же_uid_о_котором_спрашивают() -> None:
    row = card_of()
    row.require_uid(row.uid)
    row.require_uid(" " + row.uid + " ")
    with pytest.raises(CatalogDataError) as caught:
        row.require_uid("9f0f8ac1-0000-4000-8000-000000000002")
    assert CATALOG_ROW_KEY_MISMATCH in str(caught.value)
    assert "9f0f8ac1-0000-4000-8000-000000000002" in str(caught.value)
    for blank in ("", "   "):
        with pytest.raises(CatalogSetupError) as caught_blank:
            row.require_uid(blank)
        assert CATALOG_ARG_TEXT_BLANK in str(caught_blank.value)


def test_значения_полей_читаюся_по_именам_из_закрытого_перечня() -> None:
    row = card_of()
    for name in layer.CARD_FIELDS:
        assert row.field_value(name) == getattr(row, name)
    for name in ("ЧУЖОЕ", "", "uid ", "price_2"):
        with pytest.raises(CatalogSetupError) as caught:
            row.field_value(name)
        assert CATALOG_ARG_FIELD_UNKNOWN in str(caught.value), name


def test_ряд_неизменяем_после_проверки() -> None:
    row: object = card_of()
    frozen_fields: tuple[tuple[str, object], ...] = (("lot", 2), ("confirmed_at", NOW))
    for field, value in frozen_fields:
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(row, field, value)


def test_два_числа_возраста_разные_и_отвечают_на_разные_вопросы() -> None:
    """Одно и то же значение подтверждения в 8 ч даёт «использовать можно» и «обновить пора»:
    числа 24 ч и 6 ч не могут свернуться в одно."""
    assert layer.CATALOG_METADATA_MAX_AGE_HOURS == 24
    assert layer.CATALOG_REFRESH_HOURS == 6
    eight_hours = card_of(confirmed_at=NOW - timedelta(hours=8))
    assert layer.metadata_freshness(eight_hours, now=NOW).verdict == layer.CATALOG_METADATA_FRESH
    assert layer.refresh_decision(eight_hours, now=NOW).verdict == layer.CATALOG_REFRESH_DUE
    assert layer.metadata_freshness(eight_hours, now=NOW).max_age == timedelta(hours=24)
    assert layer.refresh_decision(eight_hours, now=NOW).refresh_after == timedelta(hours=6)


# --- границы на самом совпадении и снятые ветви отказа (матрица подмен `ADR-100` п. 13) -----


def test_подтверждение_ровно_сейчас_законно_и_возраст_ровно_ноль_не_обратен() -> None:
    """Граница «не из будущего» измеряется на самой границе: `confirmed_at == now` — законный
    ряд с возрастом ноль. Подмены `K032`, `K037` (`>` -> `>=`) и `K052` (`<` -> `<=`) делали
    этот ряд отказом, и проверки среза этого не замечали."""
    fresh = layer.metadata_freshness(card_of(confirmed_at=NOW), now=NOW)
    assert fresh.verdict == layer.CATALOG_METADATA_FRESH
    assert fresh.age == timedelta(0)
    decision = layer.refresh_decision(card_of(confirmed_at=NOW), now=NOW)
    assert decision.verdict == layer.CATALOG_REFRESH_NOT_DUE
    assert decision.age == timedelta(0)
    row_limit = timedelta(hours=layer.CATALOG_METADATA_MAX_AGE_HOURS)
    zero = MetadataFreshness(
        verdict=layer.CATALOG_METADATA_FRESH, age=timedelta(0), max_age=row_limit
    )
    assert zero.age == timedelta(0)


def test_пустая_клетка_необязательного_поля_называет_ряд_а_устаревшее_поле_сворачивается() -> None:
    """Ветвь «пустая строка в необязательном поле» снималась подменой `R023` молча: пустая
    клетка не устаревшего поля обязана называться испорченным рядом, а `figi` (`§3.5`
    называет его устаревшим) — законным «идентификатора нет»."""
    for name in ("name", "sector", "country", "liquidation"):
        with pytest.raises(CatalogDataError) as caught:
            card_of(**{name: "   "})
        assert CATALOG_ROW_TEXT_BLANK in str(caught.value), name
    assert card_of(figi="   ").figi is None


def test_пропуск_всей_названной_группы_полей_законен() -> None:
    """Недостающие поля **всей** группы — законный вердикт, а не «поле вне группы»: подмена
    `K045` (`<=` -> `<`) превращала полный пропуск группы в отказ ряда."""
    for group in (layer.CATALOG_FIELD_GROUP_COMPUTATION, layer.CATALOG_FIELD_GROUP_ADMISSION):
        fields = layer.CARD_FIELD_GROUPS[group]
        gap = layer.CardGap(
            verdict=layer.CATALOG_CARD_FIELDS_MISSING, group=group, missing_fields=fields
        )
        assert gap.missing_fields == fields
        assert len(gap.missing_fields) == len(fields)


def test_чужой_вердикт_полноты_чужой_сигнал_и_будущее_подтверждение_отказываются() -> None:
    """Три снятые ветви отказа (`R026`, `R027`, `R028`, `R039`): опечатка в имени события,
    подтверждение из будущего и чужое имя вердикта обязаны называться, а не проходить молча."""
    with pytest.raises(CatalogSetupError) as caught_signal:
        layer.refresh_decision(card_of(), signals=("ЧУЖОЙ РОД СОБЫТИЯ",), now=NOW)
    assert CATALOG_ARG_SIGNAL_UNKNOWN in str(caught_signal.value)
    assert "ЧУЖОЙ РОД СОБЫТИЯ" in str(caught_signal.value)
    # источник отказа — проверка вызова, а не ряд `RefreshDecision`: снятая охрана сигнала
    # в самой функции (ряд `R026` матрицы подмен) давала бы то же слово от ряда
    assert "сигнал обновления:" in str(caught_signal.value)

    with pytest.raises(CatalogSetupError) as caught_row_verdict:
        RefreshDecision(
            verdict="ЧУЖОЙ ВЕРДИКТ",
            signals=(layer.CATALOG_EVENT_INSTRUMENT_NOT_FOUND,),
            age=None,
            refresh_after=timedelta(hours=layer.CATALOG_REFRESH_HOURS),
        )
    assert "RefreshDecision:" in str(caught_row_verdict.value)
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught_row_verdict.value)

    with pytest.raises(CatalogDataError) as caught_future:
        layer.refresh_decision(card_of(confirmed_at=NOW + timedelta(microseconds=1)), now=NOW)
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught_future.value)

    with pytest.raises(CatalogSetupError) as caught_verdict:
        layer.CardGap(
            verdict="ЧУЖОЙ ВЕРДИКТ",
            group=layer.CATALOG_FIELD_GROUP_COMPUTATION,
            missing_fields=(),
        )
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught_verdict.value)

    refresh_limit = timedelta(hours=layer.CATALOG_REFRESH_HOURS)
    with pytest.raises(CatalogSetupError) as caught_row:
        RefreshDecision(
            verdict=layer.CATALOG_REFRESH_BY_EVENT,
            signals=("ЧУЖОЙ РОД СОБЫТИЯ",),
            age=None,
            refresh_after=refresh_limit,
        )
    assert CATALOG_ARG_SIGNAL_UNKNOWN in str(caught_row.value)
