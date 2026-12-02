"""Ряды обращений веб-контоля на настоящем приложении (`T-701` срез `R2`, `TZ` §12.2).

Локальные пробы (`tests/unit/test_http_metrics_middleware.py`) проверяют механику прослойки на
подставном ASGI-приложении. Эта проверка нужна потому, что метку `route` обязана дать таблица
маршрутов боевого приложения: прослойка, читающая путь запроса, прошла бы локальные пробы и
раздула бы выгрузку здесь. Только на настоящем приложении видно и то, что считаются ответы
обработчиков исключений — редирект «сессия не подходит» и редирект по слэшу, — а не только
ответы самих маршрутов.

Репозиторий подменён `MemoryStore`: на ряды метрик это не влияет, а поднять боевое приложение
без репозитория нельзя (`create_app` его требует). Живой базы срез не требует: объём отношений
проверяет `tests/integration/test_jobs_integrity_db.py`.

Ряды читаются из `/metrics` того же приложения, поэтому в проверках есть сдвиг на одно
обращение: сам прогон выгрузки считается на общих основаниях (исключений у прослойки нет), и
инкремент его ряда происходит уже после того, как текст выгрузки отрендерен — то есть собственное
обращение видно в следующем скрейпе, а не в текущем.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Final

import pytest
from fastapi.testclient import TestClient

from apps.web.http_metrics import UNMATCHED_ROUTE
from apps.web.routes.admin_users import ADMIN_USERS_PATH
from apps.web.security.sessions import LOGIN_PATH
from packages.common.config import Settings
from tests.integration.web_support import MemoryStore, build_client

#: Метка адресов, которых среди маршрутов нет: проба кардинальности ищет её в выгрузке.
PROBE_MARKER: Final = "zz-probe-net-takogo-marshruta"

#: Пары «route, status» ряда `tbot_http_requests_total` и счётчик гистограммы времени ответа.
_SERIES: Final = re.compile(
    r'^tbot_http_requests_total\{route="(?P<route>[^"]*)",status="(?P<status>[^"]*)"\} '
    r"(?P<value>[0-9.e+]+)$"
)
_COUNT: Final = re.compile(r"^tbot_http_latency_seconds_count (?P<value>[0-9.e+]+)$")


@pytest.fixture
def store() -> MemoryStore:
    memory = MemoryStore()
    memory.seed_user()
    return memory


@pytest.fixture
def client(store: MemoryStore, settings: Settings) -> Iterator[TestClient]:
    with build_client(store, settings) as test_client:
        yield test_client


def _scrape(client: TestClient) -> str:
    """Текст выгрузки `§12.2` из самого приложения — тот же `/metrics`, что читает сборщик."""
    response = client.get("/metrics")
    assert response.status_code == 200
    return str(response.text)


def _series(body: str) -> set[tuple[str, str]]:
    return {
        (match.group("route"), match.group("status"))
        for line in body.splitlines()
        if (match := _SERIES.match(line))
    }


def _counter(body: str, route: str, status: str) -> float:
    """Значение ряда счётчика для пары меток; отсутствие ряда — ошибка проверки."""
    for line in body.splitlines():
        match = _SERIES.match(line)
        if match and match.group("route") == route and match.group("status") == status:
            return float(match.group("value"))
    raise AssertionError(f"в выгрузке нет ряда {route!r}/{status!r}")


def _latency_count(body: str) -> float:
    for line in body.splitlines():
        if match := _COUNT.match(line):
            return float(match.group("value"))
    raise AssertionError("в выгрузке нет `tbot_http_latency_seconds_count`")


def test_обращения_веба_дают_ряды_по_таблице_маршрутов(client: TestClient) -> None:
    """Каждое обращение даёт ряд с маршрутом из таблицы приложения и кодом ответа.

    Охраняемый маршрут без сессии попадает в ряд своим маршрутом и кодом `302`: ответ создаёт
    обработчик исключения (`SessionRedirect`), а не сам маршрут, и без прослойки такие ответы
    просто исчезли бы из статистики.
    """
    assert client.get("/healthz").status_code == 200
    assert client.get(LOGIN_PATH).status_code == 200
    guarded = client.get(ADMIN_USERS_PATH, follow_redirects=False)
    assert guarded.status_code == 302, "охраняемый маршрут обязан редиректить без сессии"

    series = _series(_scrape(client))
    assert ("/healthz", "200") in series
    assert (LOGIN_PATH, "200") in series
    assert (ADMIN_USERS_PATH, "302") in series


def test_редирект_по_слэшу_это_отдельное_значение_марки(client: TestClient) -> None:
    """`/login/` → `307`: маршрута нет, и обращение уходит в `unmatched`, а не в выдуманный путь."""
    response = client.get(f"{LOGIN_PATH}/", follow_redirects=False)
    assert response.status_code == 307
    assert (UNMATCHED_ROUTE, "307") in _series(_scrape(client))


def test_перебор_несуществующих_адресов_не_добавляет_рядов(client: TestClient) -> None:
    """Кардинальность замкнута: 40 выдуманных адресов не меняют множества меток `route`.

    Это ровно та причина, по которой позиция реестра держалась отсроченной: счётчик по пути
    запроса превращает `/metrics` в источник нагрузки и делает выгрузку невыносимо большой.
    """
    before = {route for route, _status in _series(_scrape(client))}
    for index in range(40):
        response = client.get(f"/{PROBE_MARKER}-{index}", follow_redirects=False)
        assert response.status_code == 404, "адреса пробы обязаны не иметь маршрута"
    after = _series(_scrape(client))
    routes = {route for route, _status in after}
    assert routes == before | {
        UNMATCHED_ROUTE
    }, f"перебор адресов изменил метки `route`: было {sorted(before)}, стало {sorted(routes)}"
    leaked = sorted(route for route, _status in after if PROBE_MARKER in route)
    assert not leaked, f"в метку `route` попал путь запроса: {leaked}"


def test_выгрузка_считается_на_общих_основаниях(client: TestClient) -> None:
    """Исключений у прослойки нет: `/metrics` — один ряд, и он виден в следующем скрейпе.

    Решение названо намеренно: таблица маршрутов держит кардинальность, а время отдачи выгрузки
    полезнее прятать. Проверка фиксирует сдвиг — инкремент собственного обращения происходит
    после рендера текста, поэтому ряд появляется во втором скрейпе, а не в первом.
    """
    first = _scrape(client)
    assert ("/metrics", "200") in _series(first), "выгрузка обязана считаться как обращение"
    before = _counter(first, "/metrics", "200")
    second = _scrape(client)
    assert _counter(second, "/metrics", "200") == before + 1, (
        "ряд собственного скрейпа обязан вырасти на единицу ровно к следующему скрейпу: "
        "инкремент происходит после рендера текста выгрузки"
    )


def test_время_ответа_накапливается_на_обращениях(client: TestClient) -> None:
    """Гистограмма `tbot_http_latency_seconds` получает по наблюдению на каждое обращение."""
    first = _scrape(client)
    before = _latency_count(first)
    assert client.get("/healthz").status_code == 200
    assert client.get(LOGIN_PATH).status_code == 200
    # Два обращения плюс сам первый скрейп: его инкремент пришёл уже после рендера `first`.
    assert _latency_count(_scrape(client)) == pytest.approx(before + 3)
