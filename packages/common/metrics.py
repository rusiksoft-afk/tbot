"""Базовые метрики процесса (TZ §12.2, docs/tz/10 §10.7).

Здесь определяются только метрики, нужные инфраструктурной части M0 и обязательные алертам:
отличимость «сервис жив» от «сервис готов», версия сборки, состояние канала Telegram,
фактический адрес выхода, который видит Telegram, и итоги периодических задач. Полное покрытие
таблицы §12.2 и правил §12.4 перечисляет реестр `packages/common/metric_catalog.py`: в нём
посильно записаны и эти семейства, и те, у которых источника ещё нет (`T-701`, `ADR-039`).
"""

from __future__ import annotations

from typing import Final

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    REGISTRY,
    Counter,
    Gauge,
    Histogram,
    Info,
    generate_latest,
)

# `Info` даёт метрику `tbot_build_info{version,revision,build_time}`.
BUILD_INFO = Info("tbot_build", "Версия, ревизия и время сборки процесса")

PROCESS_ALIVE = Gauge(
    "tbot_process_heartbeat_timestamp_seconds",
    "Метка времени последнего цикла heartbeat процесса",
    labelnames=("app",),
)
DEPENDENCY_UP = Gauge(
    "tbot_dependency_up",
    "Доступность зависимости (1 — доступна): postgres, telegram, broker_api",
    labelnames=("dependency", "contour"),
)
TG_ENDPOINT_UP = Gauge(
    "tg_endpoint_up",
    "Доставляемость Telegram по каждому пути: direct, tunnel",
    labelnames=("path",),
)
TG_LAST_DELIVERY_AGE_S = Gauge(
    "tg_last_delivery_age_s",
    "Возраст последней успешно доставленной сообщения канала управления",
)
# Отдельная метрика для M0: сообщения прикладного уровня ещё не отправляются (веха M3),
# поэтому возраст доставки не выдумывается, а фиксируется успешная проверка транспорта.
TG_PROBE_LAST_SUCCESS_TS = Gauge(
    "tg_probe_last_success_timestamp_seconds",
    "Метка времени последней успешной проверки доступности Bot API (getMe)",
    labelnames=("path",),
)
TG_EGRESS_EXIT = Info("tg_egress_exit", "Адрес выхода, который видит Telegram (замер)")
TG_TUNNEL_UP = Gauge("tg_tunnel_up", "Локальный туннель-клиент отвечает (SOCKS-порт открыт)")

# Свободное место: нужна алерту §12.4 (`tbot_disk_free_bytes < 15%` / `< 8%` → `SYSTEM`) и
# ежедневной `integrity-check` §8.7 («проверка свободных мест», `ADR-025` п. 9, `T-109` `R3.2`).
# Порог §12.4 задан процентами, поэтому рядом заведена ёмкость: Prometheus считает долю из пары
# метрик, а не из одной.
DISK_FREE_BYTES = Gauge(
    "tbot_disk_free_bytes",
    "Свободное место на файловой системе процесса (байты)",
    labelnames=("app",),
)
DISK_TOTAL_BYTES = Gauge(
    "tbot_disk_total_bytes",
    "Полный объём файловой системы процесса (байты)",
    labelnames=("app",),
)


# Веб-контур (`TZ` §12.2: `tbot_http_requests_total{route,status}` и
# `tbot_http_latency_seconds`, `T-701` срез `R2`). Метка `route` приходит из прослойки
# `apps/web/http_metrics.py` — это путь маршрута из таблицы приложения, а не строка запроса:
# перебор несуществующих адресов иначе превратил бы сам `/metrics` в источник нагрузки.
HTTP_REQUESTS_TOTAL = Counter(
    "tbot_http_requests",
    "Обращения к веб-контуре (суффикс `_total` добавляет `prometheus_client`)",
    labelnames=("route", "status"),
)

#: Границы корзин времени ответа. `TZ` §12.2 не задаёт корзин `tbot_http_latency_seconds`, но
#: задаёт их для `tbot_api_latency_seconds` (`buckets 0.05…5`): та же шкала держит обе
#: гистограммы, чтобы различие «время ответа веб» и «RTT брокера» не читалось из разных сеток.
#: Последняя граница — потолок строки `§12.4` про p95 (`> 2` с) с запасом: наблюдение обязано
#: видеть и отказ, и «долго, но в пределах порога».
HTTP_LATENCY_BUCKETS: Final[tuple[float, ...]] = (0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)

HTTP_LATENCY_SECONDS = Histogram(
    "tbot_http_latency_seconds",
    "Время ответа веб-контура, секунды (гистограмма)",
    buckets=HTTP_LATENCY_BUCKETS,
)

# Ёмкость (`TZ` §12.2: `tbot_db_size_bytes{table}`): объём отношения с индексами и TOAST.
# Ряд выкладывает ежедневная `integrity-check` процесса `jobs` (`apps/jobs/integrity.py`),
# источник — каталог базы, а не список из конфига: список расходится с базой молча.
DB_SIZE_BYTES = Gauge(
    "tbot_db_size_bytes",
    "Объём отношения базы с индексами и TOAST (байты)",
    labelnames=("table",),
)


# Бюджет запросов к брокеру (`TZ` §12.2: `tbot_api_budget_remaining{service}` — ряд реестра
# `ADR-039`, и `tbot_api_budget_exhausted_total`, которую называет `REQ-broker-gateway-03` в
# `TZ` §3.2). Пишет их сам бюджетный слой `packages/broker_gateway/budget.py` (`T-202`, `ADR-055`):
# остаток бакета ставится при каждой попытке разрешения (в том числе при отказе — иначе «бюджет
# кончился» не было бы видно), счётчик исчерпания растёт ровно один раз на событие исчерпания.
# Значение ряда — **токены бакета**, а не проценты: ряд в токенах нельзя сравнивать с порогом
# `§12.4` «< 10 %» без знания вместимости, и это расхождение названо позицией реестра.
API_BUDGET_REMAINING = Gauge(
    "tbot_api_budget_remaining",
    "Остаток бюджета запросов к брокеру, токены бакета (`TZ` §3.2)",
    labelnames=("service",),
)
API_BUDGET_EXHAUSTED = Counter(
    "tbot_api_budget_exhausted",
    "События исчерпания бюджета запросов (`REQ-broker-gateway-03`; суффикс `_total` добавляет "
    "`prometheus_client`)",
    labelnames=("service",),
)


# Итоги периодических задач (`TZ` §12.2: `tbot_job_runs_total{job,state}` и
# `tbot_job_last_success_timestamp`). Пара отвечает на разные вопросы: счётчик попыток различает
# «задача запускалась и падала» и «задача не запускалась вовсе», а момент успеха — единственное
# основание для правила §12.4 «просрочка > 26 ч → `SYSTEM`». Провал момент успеха не сдвигает:
# иначе падающая задача выглядела бы свежей (`ADR-039` п. 3).
JOB_RUNS = Counter(
    "tbot_job_runs",
    "Попытки периодических задач процесса (суффикс `_total` добавляет `prometheus_client`)",
    labelnames=("job", "state"),
)
JOB_LAST_SUCCESS_TS = Gauge(
    "tbot_job_last_success_timestamp",
    "Момент последнего успешного прогона задачи (секунды эпохи)",
    labelnames=("job",),
)

#: Замкнутый словарь состояний прогона: `failed` совпадает с именем журнала `job_failed`, чтобы
#: метка метрики и строка процесса не писали провал по-разному.
JOB_STATE_OK: Final = "ok"
JOB_STATE_FAILED: Final = "failed"


def record_job_attempt(*, job: str, ok: bool, moment_s: float) -> None:
    """Отметить попытку задачи: попытку — всегда, успех — дополнительно в моменте последнего успеха.

    `moment_s` — настенные часы (`ms_timestamp() / 1000`), а не `time.monotonic()`: метку читает
    Prometheus и сравнивает её с моментами других процессов, а monotonic имеет смысл только внутри
    одного запуска процесса. Разделение намеренное: регламент запуска задач считает окна по
    monotonic (`apps/jobs/main.py`, `due_jobs`), а просрочку успеха — по настенному времени.
    """
    state = JOB_STATE_OK if ok else JOB_STATE_FAILED
    JOB_RUNS.labels(job=job, state=state).inc()
    if ok:
        JOB_LAST_SUCCESS_TS.labels(job=job).set(moment_s)


def record_http_call(*, route: str, status: str, elapsed_s: float) -> None:
    """Отметить обращение к веб-контуре: счётчик по маршруту и статусу плюс время ответа.

    `status` — строка: метка Prometheus — текст, и прослойка пишет туда и настоящие коды, и
    служебные значения (`no-response`) без перевода чисел в строку по пути вызова.
    """
    HTTP_REQUESTS_TOTAL.labels(route=route, status=status).inc()
    HTTP_LATENCY_SECONDS.observe(elapsed_s)


def record_db_size(*, table: str, total_bytes: int) -> None:
    """Выложить объём отношения.

    Значение ставится, а не накапливается: это состояние базы на момент замера, а ежедневная
    `integrity-check` не обязана знать, какой ряд она выкладывала раньше.
    """
    DB_SIZE_BYTES.labels(table=table).set(float(total_bytes))


def record_budget_exhaustion(*, service: str) -> None:
    """Отметить событие исчерпания бюджета по сервису (`REQ-broker-gateway-03`).

    Счётчик, а не гейдж: правило `§12.4` и приёмка читают прирост, а «сколько раз подряд»
    процессу неизвестно. Метка одна — `service`, тот же ключ, что у ряда остатка.
    """
    API_BUDGET_EXHAUSTED.labels(service=service).inc()


def set_budget_remaining(*, service: str, tokens: float) -> None:
    """Выложить остаток бакета. Ставится, а не накапливается: это состояние на момент попытки."""
    API_BUDGET_REMAINING.labels(service=service).set(tokens)


def set_build_info(*, version: str, revision: str, build_time: str, contour: str) -> None:
    """Заполнить `tbot_build_info`. Значения передаёт сборочный скрипт/образ, не конфиг.

    `commit` — метка строки `TZ` §12.2, и её даёт тот же git SHA, что лежит в `revision`:
    `Info` не умеет псевдонимов, поэтому значение записано дважды, а не переименовано. Прежние
    `revision` и `build_time` оставлены намеренно: на них завязаны приёмки `T-007` и записи
    прогонов (`ADR-039` п. 4 про метки сверх ТЗ и про поправку 2). `contour` обязателен аргументом, а не
    значением по умолчанию: процесс, забывший назвать контур, обязан упасть при подъёме, а не
    слить четыре выгрузки в одну.
    """
    BUILD_INFO.info(
        {
            "version": version,
            "revision": revision,
            "build_time": build_time,
            "commit": revision,
            "contour": contour,
        }
    )


def record_egress_exit(ip: str) -> None:
    """Зафиксировать IP выхода из туннеля (проверка детерминированности, T-714)."""
    TG_EGRESS_EXIT.info({"ip": ip})


def render() -> bytes:
    """Тело ответа `/metrics` в текстовом формате Prometheus."""
    return generate_latest(REGISTRY)


def content_type() -> str:
    return str(CONTENT_TYPE_LATEST)
