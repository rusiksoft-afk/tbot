"""Пробы прослойки учёта обращений веб-контоля (`T-701` срез `R2`, `TZ` §12.2).

Прослойка проверяется без HTTP-сервера: `scope`/`receive`/`send` собираются руками, потому что
важная часть поведения — реакция на сообщения ASGI (`http.response.start`) и на отказ
внутреннего приложения, а сервер этих веток не даёт. Боевое приложение с настоящей таблицей
маршрутов проверяет `tests/integration/test_web_http_metrics.py`: там метка обязана прийти из
реестра маршрутов FastAPI, а не из пути запроса.

Что именно проверяется:

1. метка `route` — `path_template` выбранного маршрута, а не путь запроса;
2. обращения без маршрута (`404`, редирект по слэшу) сворачиваются в одно значение `unmatched`,
   и перебор произвольных адресов не создаёт новых рядов — это ровно та кардинальность, из-за
   которой позиция реестра держалась отсроченной;
3. статус берётся из ответа, необработанный отказ даёт отдельный ряд `500`, а ответ, которого не
   было вовсе, — ряд `no-response`: падающий маршрут и маршрут без ответа не должны выглядеть
   одинаково;
4. служебные циклы (`lifespan`, `websocket`) обращением не считаются;
5. гистограмма времени ответа существует с сеткой корзин, названной реестром (`ADR-039`): сетку
   выбрал срез, и она обязана быть измерима, а не заявлена.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Final

import pytest
from starlette.types import Message, Receive, Scope, Send

from apps.web.http_metrics import (
    STATUS_NO_RESPONSE,
    STATUS_UNHANDLED,
    UNMATCHED_ROUTE,
    HttpMetricsMiddleware,
)
from packages.common import metrics

#: Строка ряда счётчика обращений с метками `route` и `status`. Порядок имён меток задаёт
#: `prometheus_client` (он выводит их алфавитно), поэтому регулярка держит оба имени в строке.
_SERIES: Final = re.compile(
    r'^tbot_http_requests_total\{route="(?P<route>[^"]*)",status="(?P<status>[^"]*)"\} '
)
_LE: Final = re.compile(r'^tbot_http_latency_seconds_bucket\{le="(?P<le>[^"]*)"\} ')
_COUNT: Final = re.compile(r"^tbot_http_latency_seconds_count (?P<value>[0-9.e+]+)$")

#: Метка запроса, которой нет среди маршрутов: проба кардинальности ищет её в выгрузке.
PROBE_MARKER: Final = "zz-probe-net-takogo-marshruta"


class _Route:
    """Заглушка маршрута Starlette: прослойка читает `path_template`, а у `Mount` — `path`."""

    def __init__(self, *, template: str | None = None, path: str | None = None) -> None:
        if template is not None:
            self.path_template = template
        if path is not None:
            self.path = path


def _series() -> set[tuple[str, str]]:
    """Пары «route, status» всех рядов счётчика в текущей выгрузке."""
    return {
        (match.group("route"), match.group("status"))
        for line in metrics.render().decode("utf-8").splitlines()
        if (match := _SERIES.match(line))
    }


def _buckets() -> set[str]:
    """Границы корзин гистограммы времени ответа.

    `+Inf` из сравнения убран намеренно: её `prometheus_client` добавляет к любой гистограмме
    автоматически, и проверяя её, проверка проверяла бы библиотеку, а не решение среза о сетке.
    """
    return {
        match.group("le")
        for line in metrics.render().decode("utf-8").splitlines()
        if (match := _LE.match(line)) and match.group("le") != "+Inf"
    }


def _latency_count() -> float:
    """Число наблюдений гистограммы: нужно дельтой, реестр метрик общий на процесс."""
    for line in metrics.render().decode("utf-8").splitlines():
        if match := _COUNT.match(line):
            return float(match.group("value"))
    raise AssertionError("в выгрузке нет `tbot_http_latency_seconds_count`")


def _http_scope(
    path: str,
    *,
    route: object = None,
    kind: str = "http",
    method: str = "GET",
) -> Scope:
    """Минимальный `scope` обращения: прослойке нужны `type`, `path` и (опционально) `route`."""
    scope: dict[str, Any] = {
        "type": kind,
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "headers": [],
        "scheme": "https",
        "server": ("testserver", 443),
        "client": ("127.0.0.1", 1234),
        "root_path": "",
    }
    if route is not None:
        scope["route"] = route
    return scope


def _call(
    scope: Scope,
    *,
    status: int = 200,
    boom: bool = False,
    silent: bool = False,
) -> list[Message]:
    """Прогнать обращение сквозь прослойку и вернуть сообщения, пропущенные наружу.

    `boom` — внутренний отказ, `silent` — «внутреннее приложение вернулось, ничего не ответив»:
    обе ветки прослойка обязана отразить в ряду, а не потерять.
    """

    async def _receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _inner(_scope: Scope, _recv: Receive, send_: Send) -> None:
        if silent:
            return
        if boom:
            raise RuntimeError("внутреннее приложение отказало")
        await send_({"type": "http.response.start", "status": status, "headers": []})
        await send_({"type": "http.response.body", "body": b"ok", "more_body": False})

    sent: list[Message] = []

    async def _send(message: Message) -> None:
        sent.append(message)

    asyncio.run(HttpMetricsMiddleware(_inner)(scope, _receive, _send))
    return sent


# ─────────────────────────── метка `route` и кардинальность ───────────────────────────
def test_метка_route_это_шаблон_маршрута_а_не_путь_запроса() -> None:
    """Обращение `/admin/users/42` даёт ряд `route="/admin/users/{user_id}"`."""
    template = "/admin/users/{user_id}"
    _call(_http_scope("/admin/users/42", route=_Route(template=template), method="POST"))
    assert (template, "200") in _series()


def test_ряды_не_размножаются_от_перебора_адресов() -> None:
    """Кардинальность держится замкнутой: 120 несуществующих адресов дают один ряд.

    Это та проверка, без которой позицию реестра нельзя перевести в «измерено»: прослойка,
    читающая `scope["path"]`, прошла бы предыдущую пробу и раздула бы выгрузку здесь.
    """
    routes_before = {route for route, _status in _series()}
    for index in range(120):
        _call(_http_scope(f"/{PROBE_MARKER}-{index}"))
    after = _series()
    routes_after = {route for route, _status in after}
    assert routes_after == routes_before | {UNMATCHED_ROUTE}, (
        f"перебор адресов изменил множество меток `route`: было {sorted(routes_before)}, "
        f"стало {sorted(routes_after)} — метка пошла из пути запроса"
    )
    assert UNMATCHED_ROUTE in routes_after, "обращений без маршрута в выгрузке не видно"
    leaked = [route for route, _status in after if PROBE_MARKER in route]
    assert not leaked, f"в метку попал путь запроса: {leaked}"


def test_точка_монтирования_даёт_свой_путь() -> None:
    """`Mount` шаблона не имеет, но его путь — элемент таблицы маршрутов, а не путь запроса."""
    _call(_http_scope("/static/app.css", route=_Route(path="/static")))
    assert ("/static", "200") in _series()


# ───────────────────────────────── статусы и отказ ─────────────────────────────────
def test_статус_берётся_из_ответа_включая_отказные() -> None:
    """`404`, `307` и `405` попадают в ряды своими кодами: отказные ветки — не провал учёта."""
    _call(_http_scope("/net-takogo"), status=404)
    _call(_http_scope("/login/"), status=307)
    _call(
        _http_scope("/login", route=_Route(template="/login"), method="DELETE"),
        status=405,
    )
    series = _series()
    assert (UNMATCHED_ROUTE, "404") in series
    assert (UNMATCHED_ROUTE, "307") in series
    assert ("/login", "405") in series


def test_необработанный_отказ_даёт_ряд_со_статусом_500() -> None:
    """Исключение не гасится, но ряд появляется: `ServerErrorMiddleware` выше отдаёт `500`."""

    with pytest.raises(RuntimeError, match="отказало"):
        _call(_http_scope("/login", route=_Route(template="/login")), boom=True)

    assert ("/login", STATUS_UNHANDLED) in _series()


def test_ответ_которого_не_было_это_отдельный_ряд() -> None:
    """«Приложение вернулось без ответа» видно отдельным значением, а не молчанием."""
    _call(_http_scope("/login", route=_Route(template="/login")), silent=True)
    assert ("/login", STATUS_NO_RESPONSE) in _series()


def test_служебные_циклы_обращениями_не_считаются() -> None:
    """`lifespan` и `websocket` не создают ряд: строка `§12.2` говорит про обращения к вебу."""
    before = _series()
    _call(_http_scope("/healthz", kind="lifespan"))
    _call(_http_scope("/ws", kind="websocket"))
    assert _series() == before


# ───────────────────────────────── время ответа ─────────────────────────────────
def test_время_ответа_попадает_в_гистограмму() -> None:
    before = _latency_count()
    _call(_http_scope("/healthz", route=_Route(template="/healthz")))
    assert _latency_count() == before + 1


def test_сетка_корзин_названа_реестром() -> None:
    """Границы корзин — часть решения среза (`ADR-039`): их обязано быть видно в выгрузке.

    Та же сетка, что у `tbot_api_latency_seconds` (строка `§12.2`), и потолок 5 с: порог
    `p95 > 2 с` из `§12.4` обязан читаться внутри гистограммы, а не за верхней корзиной.
    """
    assert _buckets() == {"0.05", "0.1", "0.25", "0.5", "1.0", "2.5", "5.0"}
