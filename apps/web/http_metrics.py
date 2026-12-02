"""Прослойка учёта обращений веб-контура (`TZ` §12.2, `T-701` срез `R2`, `ADR-039`).

Ряды — `tbot_http_requests_total{route,status}` и `tbot_http_latency_seconds`. Оба обязаны
держать кардинальность замкнутой: метка `route` берётся из таблицы маршрутов приложения, а не
из строки запроса. Иначе перебор несуществующих адресов раздувает множество рядов, а сам
`/metrics` становится источником нагрузки — ровно то основание отсрочки, которое было записано
в реестре `packages/common/metric_catalog.py` до этого среза.

Как метка получает значение:

* `route` — `path_template` маршрута, который выбрал маршрутизатор Starlette: он заполняет
  `scope["route"]` и на полном совпадении, и на частичном (ветка `405`). Прослойка читает его
  **после** внутреннего вызова: `scope` — один и тот же словарь на всю цепочку, поэтому
  «маршрут ещё не выбран при входе» не мешает узнать его при выходе. Проверено поведением
  (`tests/unit/test_http_metrics_middleware.py`), а не доверием к внутренней реализации:
  при смене Starlette на версию, которая перестанет писать `scope["route"]`, ряд не пропадёт и
  не распадётся на строки URL — все обращения уйдут в `unmatched`, и проба на настоящем
  приложении (`tests/integration/test_web_http_metrics.py`) это поймает.
* обращения без маршрута (`404`, редирект по слэшу) идут в одну метку `unmatched`: рядов от
  перебора адресов не прибывает, а различие «маршрут есть» / «маршрута нет» остаётся видимым.
* `status` — код из сообщения `http.response.start`. Если ответа не было вовсе, метка —
  `no-response`; необработанный отказ даёт `500`, потому что наружу отвечает
  `ServerErrorMiddleware`, стоящий **выше** прослойки, и наше `send` его сообщения не увидит.

Чистый ASGI, а не `@app.middleware("http")`: второй вариант гонит тело ответа через память и
канал, и измеренное время включало бы эту надбавку. Прослойка добавлена в фабрике приложения
последней, то есть стоит внешнее пользовательских middleware и меряет обращение целиком.

Исключений нет: `/metrics` считается на общих основаниях — это один ряд (таблица маршрутов), а
не множество, и честнее видеть время отдачи выгрузки, чем прятать его.
"""

from __future__ import annotations

from time import monotonic
from typing import Final

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from packages.common import metrics

__all__ = ["STATUS_NO_RESPONSE", "STATUS_UNHANDLED", "UNMATCHED_ROUTE", "HttpMetricsMiddleware"]

#: Метка маршрута для обращений, которым маршрутизатор не выбрал маршрут (`404`, редирект по
#: слэшу). Одна метка вместо множества: перебор несуществующих адресов иначе создавал бы новый
#: ряд на каждый адрес.
UNMATCHED_ROUTE: Final = "unmatched"

#: Метка статуса, когда ответ не начался: оторванное соединение, обрыв до первого байта.
STATUS_NO_RESPONSE: Final = "no-response"

#: Метка статуса при необработанном отказе: наружу отвечает `ServerErrorMiddleware` выше
#: прослойки, и его `500` в наше `send` не приходит.
STATUS_UNHANDLED: Final = "500"


class HttpMetricsMiddleware:
    """Счётчик обращений по маршруту и статусу плюс гистограмма времени ответа."""

    def __init__(self, inner: ASGIApp) -> None:
        self._inner = inner

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            # lifespan и websocket считаются самой службой, а не обращением: ряд
            # `tbot_http_requests_total` описывает строку §12.2 «веб», и служебные циклы в неё
            # входить не должны.
            await self._inner(scope, receive, send)
            return

        started = monotonic()
        status = STATUS_NO_RESPONSE

        async def _send(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = str(message["status"])
            await send(message)

        try:
            await self._inner(scope, receive, _send)
        except BaseException:
            # Отказ не гасится: его оформляет `ServerErrorMiddleware` выше. Метка нужна, чтобы
            # падающий маршрут не выглядел обращением без ответа.
            if status == STATUS_NO_RESPONSE:
                status = STATUS_UNHANDLED
            raise
        finally:
            metrics.record_http_call(
                route=_route_label(scope),
                status=status,
                elapsed_s=monotonic() - started,
            )


def _route_label(scope: Scope) -> str:
    """Метка `route`: путь маршрута из таблицы приложения, а не строка запроса."""
    route = scope.get("route")
    template = getattr(route, "path_template", None)
    if isinstance(template, str) and template:
        return template
    mounted = getattr(route, "path", None)
    if isinstance(mounted, str) and mounted:
        # `Mount` (точка монтирования) шаблона не имеет, а его путь — тоже элемент таблицы.
        return mounted
    return UNMATCHED_ROUTE
