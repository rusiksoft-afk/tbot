"""Торговый статус и доступность рода заявки (`packages/instrument_catalog/trading_status.py`).

Срез `R1` задачи `T-203` (`ADR-100` п. 7). Основание приёмки — `docs/tz/03 §3.4`
(`REQ-risk-gate-01`, `AC-risk-gate-01`): «для статусов аукциона/паузы/недоступности заявка
отклоняется с кодом `TRADING_STATUS_FORBIDDEN`», «кэш статуса не старше 30 с».

Что измеряется:

- **домен статуса — четырнадцать токенов `§3.4`**, а «дилерские варианты» названы группой без
  имён: слой не изобретает токены; значение вне домена — отказ **ряда**, и он неотличим внешне
  от «торги запрещены» только словами, поэтому держится отдельной пробой;
- **класс статуса выводится из написания токена** (`STATUS_CLASS_MARKERS`), а не из второго
  перечня: прогон по всем четырнадцати токенам сверяет класс с независимым пересчётом;
- **своё слово на каждый исход**: `TRADING_STATUS_ALLOWED`, `TRADING_STATUS_FORBIDDEN` (текст
  ТЗ), `CATALOG_ORDER_TYPE_UNAVAILABLE` (флаг выключен), `CATALOG_ORDER_FLAG_NOT_NAMED` (у рода
  флага нет) и `CATALOG_STATUS_STALE_30S` (значение просрочено) — пять исходов выставляются
  вызовами, а не только объявлены;
- **порядок шагов**: возраст проверяется раньше класса, класс — раньше флага; пробы на
  «просроченный аукцион» и «аукцион с выключенным флагом» не дают смешать эти случаи;
- **два написания одного флага** (`§3.4` против колонок `§4.3`) сведены одним отображением, и
  второго словаря в слое нет;
- **граница 30 с точная**: ровно 30 с — живо, 30 с + 1 мкс — просрочено; сведение потолка к нулю
  красит каркас результата.

Чего здесь сознательно нет: клиента `GetTradingStatus` и стрима `Info` (порт приносит значение),
носителя `instrument_trading_status` (слот Alembic `0014` — следующий срез), истории статусов,
метрологии, журнала, своего времени.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Final, cast

import pytest

from packages.instrument_catalog import trading_status as layer
from packages.instrument_catalog.guards import (
    CATALOG_ARG_ORDER_KIND_UNKNOWN,
    CATALOG_ROW_FLAG_NOT_BOOL,
    CATALOG_ROW_MOMENT_NOT_AWARE,
    CATALOG_ROW_TEXT_BLANK,
    CATALOG_ROW_VALUE_UNKNOWN,
    CatalogDataError,
    CatalogSetupError,
)
from packages.instrument_catalog.trading_status import (
    AvailabilityVerdict,
    StatusFreshness,
    TradingStatusRow,
    order_availability,
    status_freshness,
)

NOW: Final = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
UID: Final = "9f0f8ac1-0000-4000-8000-000000000001"


def row_of(status: str = "NORMAL_TRADING", **changes: object) -> TradingStatusRow:
    values: dict[str, object] = {
        "uid": UID,
        "ts": NOW - timedelta(seconds=5),
        "status": status,
        "limit_available": True,
        "market_available": True,
    }
    values.update(changes)
    return TradingStatusRow(**cast("Any", values))


def availability(status: str, kind: str, *, age_seconds: int = 5, **flags: bool) -> str:
    changes: dict[str, object] = {"ts": NOW - timedelta(seconds=age_seconds)}
    changes.update(flags)
    return order_availability(row_of(status, **changes), order_kind=kind, now=NOW).verdict


# --- домен и классы -------------------------------------------------------------------------


def test_домен_статуса_это_четырнадцать_токенов_а_неизвестные_группы_названы_группой() -> None:
    assert len(layer.STATUS_TOKENS) == 14
    assert len(set(layer.STATUS_TOKENS)) == 14
    assert layer.STATUS_TZ_UNNAMED_GROUPS == ("дилерские варианты",)
    # слой не изобретает токены «дилерских вариантов»: ни одного вымышленного имени в домене нет
    assert not [token for token in layer.STATUS_TOKENS if "DEALER" in token]
    assert set(layer.STATUS_API_FLAG_TO_FIELD) == {
        "limit_order_available_flag",
        "market_order_available_flag",
    }
    assert set(layer.STATUS_API_FLAG_TO_FIELD.values()) == set(
        layer.ORDER_KIND_TO_FLAG_FIELD.values()
    )
    columns = {f.name for f in __import__("dataclasses").fields(TradingStatusRow)}
    assert set(layer.STATUS_API_FLAG_TO_FIELD.values()) <= columns


def test_класс_статуса_выводится_из_написания_токена_а_не_из_второго_перечня() -> None:
    recounted: dict[str, str] = {}
    for token in layer.STATUS_TOKENS:
        if any(marker in token for marker in layer.STATUS_CLASS_MARKERS):
            expected = layer.STATUS_CLASS_MARKERS[
                next(m for m in layer.STATUS_CLASS_MARKERS if m in token)
            ]
        elif token in layer.STATUS_UNAVAILABLE_TOKENS:
            expected = layer.STATUS_CLASS_UNAVAILABLE
        else:
            expected = layer.STATUS_CLASS_OTHER
        recounted[token] = expected
        assert row_of(token).status_class() == expected, token
    by_class: dict[str, int] = {}
    for klass in recounted.values():
        by_class[klass] = by_class.get(klass, 0) + 1
    assert set(by_class) == set(layer.STATUS_CLASS_NAMES)
    assert by_class[layer.STATUS_CLASS_AUCTION] == 6
    assert by_class[layer.STATUS_CLASS_PAUSE] == 1
    assert by_class[layer.STATUS_CLASS_UNAVAILABLE] == 3
    assert by_class[layer.STATUS_CLASS_OTHER] == 4
    # следствие механики маркёра, названное явно: токен `TRADING_AT_CLOSING_AUCTION_PRICE`
    # `§3.4` перечисляет среди аукционных имён, поэтому и заявка при нём отклоняется. Если
    # заказчик решит, что это торговое состояние, менять надо не маркёр, а явный перечень `§3.4`.
    assert row_of("TRADING_AT_CLOSING_AUCTION_PRICE").status_class() == layer.STATUS_CLASS_AUCTION
    assert availability("TRADING_AT_CLOSING_AUCTION_PRICE", "LIMIT") == (
        layer.TRADING_STATUS_FORBIDDEN
    )
    # явный перечень недоступности обязан быть именно явным: механики маркёра у этих токенов нет
    assert all(
        not any(marker in token for marker in layer.STATUS_CLASS_MARKERS)
        for token in layer.STATUS_UNAVAILABLE_TOKENS
    )
    assert len(set(layer.STATUS_CLASS_MARKERS.values())) == 3


def test_запрещённых_классов_три_и_они_названы_прозой_три_пять() -> None:
    assert set(layer.STATUS_FORBIDDEN_CLASSES) <= set(layer.STATUS_CLASS_NAMES)
    assert len(layer.STATUS_FORBIDDEN_CLASSES) == 3
    assert layer.STATUS_CLASS_OTHER not in layer.STATUS_FORBIDDEN_CLASSES
    for klass in layer.STATUS_FORBIDDEN_CLASSES:
        token = next(t for t in layer.STATUS_TOKENS if recounted_class(t) == klass)
        assert availability(token, "LIMIT") == layer.TRADING_STATUS_FORBIDDEN


def recounted_class(token: str) -> str:  # вспомогательная, вне проверок
    return row_of(token).status_class()


# --- форма ряда -----------------------------------------------------------------------------


def test_ряд_статуса_отвергает_наивный_момент_чужой_токен_и_не_флаг() -> None:
    with pytest.raises(CatalogDataError) as caught:
        row_of(ts=NOW.replace(tzinfo=None))
    assert CATALOG_ROW_MOMENT_NOT_AWARE in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        row_of("SESSION_MYSTERY")
    text = str(caught.value)
    assert CATALOG_ROW_VALUE_UNKNOWN in text
    assert "SESSION_MYSTERY" in text
    assert layer.TRADING_STATUS_FORBIDDEN not in text
    for blank_uid in ("", "   "):
        with pytest.raises(CatalogDataError) as caught_blank:
            row_of(uid=blank_uid)
        assert CATALOG_ROW_TEXT_BLANK in str(caught_blank.value)
    bad_flags: tuple[object, ...] = (1, 0, None, "true")
    for bad in bad_flags:
        # оба флага доступности `§3.4` проверяются рядом: снятая охрана одного из них
        # (ряд `X027` матрицы подмен) не имеет права выглядеть законным рядом
        with pytest.raises(CatalogDataError) as caught_limit:
            row_of(limit_available=bad)
        assert CATALOG_ROW_FLAG_NOT_BOOL in str(caught_limit.value), f"limit {bad!r}"
        with pytest.raises(CatalogDataError) as caught_market:
            row_of(market_available=bad)
        assert CATALOG_ROW_FLAG_NOT_BOOL in str(caught_market.value), f"market {bad!r}"


def test_значение_вне_домена_не_выглядит_как_запрет_торгов() -> None:
    """Отказ ряда и «заявка запрещена» — разные находки: первое говорит о брокере, второе — о рынке."""
    with pytest.raises(CatalogDataError):
        TradingStatusRow(
            uid=UID, ts=NOW, status="DILERSKIY VARIANT", limit_available=True, market_available=True
        )
    # законный ряд того же времени отвечает вердиктом, а не исключением
    assert availability("NORMAL_TRADING", "LIMIT") == layer.TRADING_STATUS_ALLOWED


def test_граница_возраста_ровно_тридцать_секунд() -> None:
    fresh = status_freshness(row_of(ts=NOW - timedelta(seconds=30)), now=NOW)
    assert fresh.verdict == layer.CATALOG_STATUS_FRESH
    assert fresh.age == timedelta(seconds=30)
    stale = status_freshness(row_of(ts=NOW - timedelta(seconds=30, microseconds=1)), now=NOW)
    assert stale.verdict == layer.CATALOG_STATUS_STALE_30S
    assert stale.max_age == timedelta(seconds=30)


def test_сведение_потолка_к_нулю_красится_каркасом() -> None:
    with pytest.raises(CatalogDataError) as caught:
        StatusFreshness(verdict=layer.CATALOG_STATUS_FRESH, age=timedelta(0), max_age=timedelta(0))
    assert CATALOG_ROW_VALUE_UNKNOWN in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        StatusFreshness(
            verdict=layer.CATALOG_STATUS_FRESH,
            age=timedelta(seconds=45),
            max_age=timedelta(seconds=30),
        )
    assert "вердикт и возраст" in str(caught.value)
    with pytest.raises(CatalogSetupError):
        StatusFreshness(verdict="СВЕЖИЙ", age=timedelta(0), max_age=timedelta(seconds=30))


def test_момент_наблюдения_раньше_момента_ряда_отказывает() -> None:
    with pytest.raises(CatalogDataError) as caught:
        status_freshness(row_of(ts=NOW), now=NOW - timedelta(seconds=1))
    assert "в будущем" in str(caught.value)
    with pytest.raises(CatalogSetupError):
        status_freshness(row_of(), now=NOW.replace(tzinfo=None))


# --- доступность рода заявки -----------------------------------------------------------------


def test_AC_risk_gate_01_двумя_исходами_одного_ряда() -> None:
    paused = row_of("BREAK_IN_TRADING", ts=NOW - timedelta(seconds=1))
    verdict = order_availability(paused, order_kind="LIMIT", now=NOW)
    assert verdict.verdict == layer.TRADING_STATUS_FORBIDDEN
    assert verdict.status_class == layer.STATUS_CLASS_PAUSE
    quiet = row_of(
        "NORMAL_TRADING",
        ts=NOW - timedelta(seconds=1),
        limit_available=False,
        market_available=True,
    )
    assert order_availability(quiet, order_kind="LIMIT", now=NOW).verdict == (
        layer.CATALOG_ORDER_TYPE_UNAVAILABLE
    )
    assert order_availability(quiet, order_kind="MARKET", now=NOW).verdict == (
        layer.TRADING_STATUS_ALLOWED
    )


def test_род_заявки_без_флага_называется_своим_словом_и_отличается_от_выключенного() -> None:
    both_off = row_of(limit_available=False, market_available=False)
    assert order_availability(both_off, order_kind="LIMIT", now=NOW).verdict == (
        layer.CATALOG_ORDER_TYPE_UNAVAILABLE
    )
    assert order_availability(both_off, order_kind="BESTPRICE", now=NOW).verdict == (
        layer.CATALOG_ORDER_FLAG_NOT_NAMED
    )
    # порядок шагов: класс статуса важнее отсутствия флага
    assert order_availability(
        row_of("CLOSING_AUCTION"), order_kind="BESTPRICE", now=NOW
    ).verdict == (layer.TRADING_STATUS_FORBIDDEN)


def test_порядок_шагов_озраст_опережает_класс_а_класс_опережает_флаг() -> None:
    stale_auction = row_of("CLOSING_AUCTION", ts=NOW - timedelta(seconds=31))
    verdict = order_availability(stale_auction, order_kind="LIMIT", now=NOW)
    assert verdict.verdict == layer.CATALOG_STATUS_STALE_30S
    assert verdict.status_class == layer.STATUS_CLASS_AUCTION
    assert verdict.age == timedelta(seconds=31)
    reached = {
        layer.TRADING_STATUS_ALLOWED: availability("NORMAL_TRADING", "LIMIT"),
        layer.TRADING_STATUS_FORBIDDEN: availability("DISCRETE_AUCTION", "LIMIT"),
        layer.CATALOG_ORDER_TYPE_UNAVAILABLE: availability(
            "NORMAL_TRADING", "MARKET", market_available=False
        ),
        layer.CATALOG_ORDER_FLAG_NOT_NAMED: availability("NORMAL_TRADING", "BESTPRICE"),
        layer.CATALOG_STATUS_STALE_30S: availability("NORMAL_TRADING", "LIMIT", age_seconds=31),
    }
    assert set(reached.values()) == set(layer.CATALOG_AVAILABILITY_VERDICTS)
    assert set(layer.AVAILABILITY_STEP_ORDER) <= set(layer.CATALOG_AVAILABILITY_VERDICTS)


def test_чужой_род_заявки_отказывается_до_всякого_вердикта() -> None:
    for kind in ("LIMIT_ORDER", "", "MARKET "):
        with pytest.raises(CatalogSetupError) as caught:
            order_availability(row_of(), order_kind=kind, now=NOW)
        assert CATALOG_ARG_ORDER_KIND_UNKNOWN in str(caught.value), kind
        # отказ называет проверкой вызова, а рядом вердикта: снятая проверка слоя
        # (ряд `R063` матрицы подмен) оставила бы то же слово от `AvailabilityVerdict`,
        # поэтому проба читает источник отказа
        assert "род заявки:" in str(caught.value), kind
    # даже просроченный и даже запрещённый ряд не отвечает вердиктом на ошибку вызова
    for status in ("CLOSING_AUCTION", "SESSION_CLOSE"):
        with pytest.raises(CatalogSetupError) as caught_stale:
            order_availability(
                row_of(status, ts=NOW - timedelta(seconds=90)), order_kind="STOP", now=NOW
            )
        assert CATALOG_ARG_ORDER_KIND_UNKNOWN in str(caught_stale.value), status
        # источник — проверка вызова, а не ряд вердикта (ряд `R063` матрицы подмен:
        # снятая проверка слоя оставляла то же слово от `AvailabilityVerdict`)
        assert "род заявки:" in str(caught_stale.value), status


def test_каркас_вердикта_не_позволяет_разрешить_запрещённый_класс_или_просроченное() -> None:
    for klass in layer.STATUS_FORBIDDEN_CLASSES:
        with pytest.raises(CatalogDataError) as caught:
            AvailabilityVerdict(
                verdict=layer.TRADING_STATUS_ALLOWED,
                status_class=klass,
                age=timedelta(seconds=1),
                order_kind="LIMIT",
            )
        assert "запрещённый класс разрешён" in str(caught.value)
    with pytest.raises(CatalogDataError) as caught:
        AvailabilityVerdict(
            verdict=layer.TRADING_STATUS_ALLOWED,
            status_class=layer.STATUS_CLASS_OTHER,
            age=timedelta(seconds=31),
            order_kind="LIMIT",
        )
    assert "просроченное значение разрешено" in str(caught.value)
    with pytest.raises(CatalogSetupError):
        AvailabilityVerdict(
            verdict=layer.TRADING_STATUS_ALLOWED,
            status_class="торги",
            age=timedelta(0),
            order_kind="LIMIT",
        )
    with pytest.raises(CatalogSetupError):
        AvailabilityVerdict(
            verdict="МОЖНО",
            status_class=layer.STATUS_CLASS_OTHER,
            age=timedelta(0),
            order_kind="LIMIT",
        )
    with pytest.raises(CatalogSetupError):
        AvailabilityVerdict(
            verdict=layer.TRADING_STATUS_ALLOWED,
            status_class=layer.STATUS_CLASS_OTHER,
            age=timedelta(0),
            order_kind="STOP",
        )


# --- границы на самом совпадении и снятые ветви отказа (матрица подмен `ADR-100` п. 13) -----


def test_граница_просрочки_строгая_а_наблюдение_ровно_сейчас_законно() -> None:
    """Подмены `K094` (`>` -> `>=`) и `K098` (`>` -> `>=`) передвигают границу «просрочено» на
    самое совпадение: возраст ровно 30 с остаётся свежим значением, а наблюдение с меткой
    `now` — законным рядом с возрастом ноль (`§3.4`)."""
    fresh = status_freshness(row_of(ts=NOW), now=NOW)
    assert fresh.age == timedelta(0)
    assert fresh.verdict == layer.CATALOG_STATUS_FRESH
    boundary = AvailabilityVerdict(
        verdict=layer.TRADING_STATUS_ALLOWED,
        status_class=layer.STATUS_CLASS_OTHER,
        age=timedelta(seconds=layer.CATALOG_STATUS_MAX_AGE_SECONDS),
        order_kind=layer.ORDER_KIND_TOKENS[0],
    )
    assert boundary.age == timedelta(seconds=layer.CATALOG_STATUS_MAX_AGE_SECONDS)
    assert boundary.verdict == layer.TRADING_STATUS_ALLOWED
