"""Замкнутый реестр покрытия метрик `TZ` §12.2 и правил `TZ` §12.4 (`T-701`, `ADR-039`).

Зачем он нужен: таблица §12.2 перечисляет 24 ряда метрик, а §12.4 — 13 правил, и большая часть
ряда ещё не имеет источника (клиента брокера, стримов, риск-гейта и стратегий в репозитории нет).
Без перечня прогресс `T-701` неотличим от «метрики почти есть»: семейство `tbot_disk_free_bytes`
лежит рядом с `tbot_order_unknown_total`, и на глаз оба выглядят «уже сделанными».

Реестр — данные, проверка — `tests/contract/test_metrics_coverage.py`: она разбирает обе таблицы
ТЗ и сверяет их с этим перечнем текстом ячеек, поэтому правка ТЗ (её делает только заказчик)
обязательно требует осознанной правки реестра, а не молчаливого расхождения.

Три статуса метрик (`ADR-039` п. 3):

* `измерено` — семейство объявлено в `packages/common/metrics.py`, ряд появляется в `/metrics`,
  значение пишет какой-то процесс (в `basis` названо, где именно);
* `отклонение` — ряд реализован, но не совпадает с ТЗ (метки, тип); расхождение названо текстом,
  а не спрятано: молча «починить» его нельзя, потому что на имена меток опираются готовые
  приёмки и дашборды;
* `нет источника` — семейства нет, и это честно: в `basis` сказано, чего именно не хватает,
  а в `owner` — живая задача из `tasks/todo.md`, которая источник принесёт.

Четыре статуса правил (§12.4, `ADR-039` п. 4 и поправка 1): `ждёт правила на принятом
носителе`, `нет источника`, `измерено вне боевого контура`, `правило заведено`. Носитель
алертов выбран заказчиком 2026-12-02 (ask `bb2c5daa-ead0-48c0-aa19-7c80cbba1de8`, выбор
`actions_gate`): оценки живут ежедневными job'ами CI с письмом подписчику — по образцу
`ADR-036` и `ADR-037`. Prometheus + Alertmanager в состав не вводится, каталога
`deploy/prometheus/` в репозитории нет, и держится это проверкой в обе стороны: файлы без
статуса `правило заведено` красят CI, статус без файлов — тоже; ввести их можно только
пересмотром решения (отдельный ADR). При этом суточный прогон не измеряет окон `§12.4`
(15 минут и 26 часов) — границы называет текстом сама позиция.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

# ───────────────────────────────── статусы метрик §12.2 ─────────────────────────────────
METRIC_MEASURED: Final = "измерено"
METRIC_DEVIATION: Final = "отклонение"
METRIC_NO_SOURCE: Final = "нет источника"
METRIC_STATUSES: Final = frozenset({METRIC_MEASURED, METRIC_DEVIATION, METRIC_NO_SOURCE})

# ───────────────────────────────── статусы правил §12.4 ─────────────────────────────────
#: Ряд измерим, но правила на принятом носителе ещё нет: оценивающего механизма нет
#: (`ADR-039`, поправка 1: выбор `actions_gate`). Прежняя метка статуса — «ждёт носитель
#: алертов» — описывала состояние до выбора носителя; теперь носитель выбран, и статус называет
#: то, чего не хватает на самом деле: правила, которое исполнял бы этот носитель.
ALERT_PENDING_RULE: Final = "ждёт правила на принятом носителе"
#: У правила нет измеряемого источника (дайджест, расхождение часов).
ALERT_NO_SOURCE: Final = "нет источника"
#: Правило исполнено вне боевого контура — ежедневный job CI и проба на площадке (`ADR-036`).
ALERT_ELSEWHERE: Final = "измерено вне боевого контура"
#: Вводится только вместе с пересмотром решения о носителе (отдельный ADR) и файлами правил:
#: статус без файлов красит CI, файлы без статуса — тоже.
ALERT_RULE: Final = "правило заведено"
ALERT_STATUSES: Final = frozenset(
    {ALERT_PENDING_RULE, ALERT_NO_SOURCE, ALERT_ELSEWHERE, ALERT_RULE}
)

#: Куда лягут файлы правил, когда носитель выбран (проверка «каталог есть ↔ статус есть»).
PROMETHEUS_RULES_DIR: Final = "deploy/prometheus"

# ────────────── решения заказчика о носителе алертов и о кодах (§12.4) ──────────────
#: Носитель алертов выбран заказчиком 2026-12-02 (ask
#: `bb2c5daa-ead0-48c0-aa19-7c80cbba1de8`, выбор `actions_gate`): оценивающим механизмом
#: остаются ежедневные job'ы CI с письмом подписчику — по образцу `ADR-036` и `ADR-037`.
#: Prometheus + Alertmanager в состав не вводится (`TZ` §14 вторым вариантом оставляет внешний
#: статус-монитор). Пересмотр решения — отдельный ADR, и только вместе с ним вводятся файлы
#: `deploy/prometheus/` и статус `правило заведено`.
ALERT_CARRIER_DECISION: Final = "actions_gate"
#: Тот же ask, выбор `system_code`: два события таблицы `§12.4`, кодов которых нет в замкнутом
#: списке `§10.3`, доставляются существующим кодом `SYSTEM`. Список `§10.3` не менялся:
#: расхождение таблиц остаётся, но способ доставки перестал быть неизвестным.
ALERT_CODE_DECISION: Final = "system_code"
#: Фразы, которые позиция обязана носить в `note`: иначе решения теряются при первой правке
#: реестра, а проверка перестаёт их требовать (`ADR-039`, поправка 1).
CARRIER_DECISION_MARK: Final = (
    "решение заказчика 2026-12-02 (ask bb2c5daa-ead0-48c0-aa19-7c80cbba1de8, выбор actions_gate)"
)
CODE_DECISION_MARK: Final = (
    "решение заказчика 2026-12-02 (ask bb2c5daa-ead0-48c0-aa19-7c80cbba1de8, выбор system_code)"
)
#: Честная граница закрытия позиций с принятым носителем: суточный прогон не измеряет окон
#: `§12.4` (15 минут и 26 часов), и позиция обязана называть это текстом.
CARRIER_WINDOW_LIMIT_MARK: Final = "окно в 15 минут не измеряет"
DAY_WINDOW_LIMIT_MARK: Final = "ежедневным прогоном не измеряется"

#: Источники кодов оповещений, на которые ссылается §12.4: закрытый список push-кодов `TZ` §10.3
#: и закрытый реестр риск-кодов `TZ` §6. Строка §12.4 про расхождение часов названа в §6 (п. 32),
#: но в списке §10.3 такого кода нет — расхождение ТЗ намеренно зафиксировано позицией ниже.
CODE_SOURCE_PUSH: Final = "TZ §10.3"
CODE_SOURCE_RISK: Final = "TZ §6"
#: Код назван только таблицей алертов `§12.4`, а закрытого списка оповещений `§10.3` (или
#: реестра риск-кодов `§6`) он не имеет: `DATA_STALE` и `API_BUDGET_LOW`. Расхождение двух
#: таблиц ТЗ зафиксировано позицией и передано заказчику: `TZ` правит только заказчик.
#: Ответ получен 2026-12-02 (тот же ask, выбор `system_code`): событие доставляется
#: существующим кодом `SYSTEM`, список `§10.3` не менялся — расхождение таблиц никуда не
#: делось, но способ доставки перестал быть неизвестным. Канала продуктовых кодов это не
#: создаёт: он ждёт `tgbot` (`T-714`).
CODE_SOURCE_ALERT_ONLY: Final = "только TZ §12.4"

#: §12.4 пишет `tbot_job_last_success`, а §12.2 — `tbot_job_last_success_timestamp`: ряд один,
#: формулировка в таблице алертов короче. Алиас записан, а не «подогнан молча».
ALERT_METRIC_ALIASES: Final = {"tbot_job_last_success": "tbot_job_last_success_timestamp"}


@dataclass(frozen=True)
class MetricCoverage:
    """Позиция реестра: один ряд таблицы §12.2 (строка ТЗ даёт и имя, и тип, и метки)."""

    #: Ячейка «Метрика» строки §12.2 ровно так, как она напечатана в ТЗ. Две метрики в одной
    #: строке дают две позиции с одинаковой ячейкой — контракт требует, чтобы каждая из них была
    #: закрыта отдельной позицией.
    tz_row: str
    #: Имя ряда, к которому относится позиция (после раскрытия `{a,b,c}`).
    name: str
    #: Ячейка «Тип» той же строки ТЗ (целиком, вместе с уточнением в скобках).
    tz_kind: str
    #: Какая часть ячейки «Тип» относится именно к этому ряду: `counter` / `gauge` / `histogram`.
    kind: str
    #: Метки, которые требует ТЗ (пусто — меток нет).
    tz_labels: tuple[str, ...]
    #: Метки сверх ТЗ: обязаны быть объяснены в `note` (`ADR-039` п. 3).
    extra_labels: tuple[str, ...]
    status: str
    #: Имя объявления в `packages/common/metrics.py` (для `измерено` и `отклонение`).
    family: str | None
    #: Чем подтверждён статус: где значение пишут (для `измерено`) или чего не хватает (для `нет источника`).
    basis: str
    #: Живая задача из `tasks/todo.md`, которая закрывает позицию.
    owner: str
    note: str = ""


@dataclass(frozen=True)
class AlertCoverage:
    """Позиция реестра: одна строка таблицы §12.4 (три ячейки сверяются текстом)."""

    tz_condition: str
    tz_duration: str
    tz_code: str
    #: Откуда код: список push-кодов `TZ` §10.3 или реестр риск-кодов `TZ` §6.
    code_source: str
    status: str
    #: Носитель сегодня: текстом — что именно измеряет и где, либо «носителя нет».
    carrier: str
    #: Файл workflow, если правило исполнено вне боевого контура (`ADR-036`).
    carrier_workflow: str | None
    #: Живая задача из `tasks/todo.md`, которая закрывает позицию.
    owner: str
    basis: str
    note: str = ""


# ─────────────── ряды, названные ТЗ вне таблицы §12.2 ───────────────


@dataclass(frozen=True)
class OffCatalogMetric:
    """Ряд, который называет техзадание, но не таблица `§12.2`.

    Реестр `METRIC_COVERAGE` замкнут двусторонней сверкой с таблицей `§12.2` и не вправе
    заводить позиции вне неё (`ADR-039` п. 2), поэтому такие ряды описаны здесь: семейство
    обязано быть объявленным в `packages/common/metrics.py` и появляться в выгрузке, а
    проверка требует, чтобы у него было основание (какой `REQ`/раздел ТЗ его называет) и
    объяснение, почему его нет в таблице.
    """

    name: str
    #: Тип ряда в выгрузке (`counter` / `gauge` / `histogram`).
    kind: str
    #: Имя объявления в `packages/common/metrics.py`.
    family: str
    #: Чем назван ряд (кроме таблицы `§12.2`) и почему её правка — не работа агента.
    source: str
    note: str = ""


#: Ряд счётчика исчерпания бюджета: его требует `REQ-broker-gateway-03` текстом в `TZ` §3.2,
#: а таблицы `§12.2` перечисляют только остаток бюджета (`tbot_api_budget_remaining`). Править
#: `§12.2` агент не вправе (`AGENTS.md`), поэтому ряд живёт здесь, а не позицией реестра.
BUDGET_EXHAUSTED_METRIC: Final[OffCatalogMetric] = OffCatalogMetric(
    "tbot_api_budget_exhausted_total",
    "counter",
    "API_BUDGET_EXHAUSTED",
    "названа `REQ-broker-gateway-03` (`TZ` §3.2) текстом «метрика `tbot_api_budget_exhausted_total` "
    "и алерт»; таблицы `§12.2` её не перечисляют, а `§12.4` для неё условия не имеет — там "
    "остаток бюджета",
    "пишет её бюджетный слой `packages/broker_gateway/budget.py` (`T-202`, `ADR-055`): одно "
    "событие «бакет не дал разрешения сразу» на попытку, метка `service` называет бакет, который "
    "держит (сервис или `ip_total`); `AC-broker-gateway-04` требует, чтобы при отказе метрика "
    "выросла — это держит юнит-проба через текст выгрузки, а не через приватные поля семейства",
)

METRICS_OUTSIDE_12_2: Final[tuple[OffCatalogMetric, ...]] = (BUDGET_EXHAUSTED_METRIC,)

#: Расхождение, которое обязана называть позиция правила про остаток бюджета: `§12.4` пишет
#: порог процентами, а ряд `tbot_api_budget_remaining` измерим только в токенах бакета.
BUDGET_PERCENT_MARK: Final = "правило в процентах, а ряд — в токенах"

#: Граница носителя бюджета, которую обязана называть позиция ряда остатка: бакеты живут
#: в памяти одного процесса, а общего между процессами носителя (`БД` из `REQ-broker-gateway-03`)
#: у среза нет — это новая таблица, то есть ревизия Alembic, слот под которую не занимался.
BUDGET_CARRIER_MARK: Final = "носитель бюджета — память одного процесса"
BUDGET_CARRIER_DECISION_MARK: Final = "общего между процессами носителя бюджета — нет"
# ─────────────────────────────── §12.2: 24 ряда метрик ────────────────────────────────
METRIC_COVERAGE: tuple[MetricCoverage, ...] = (
    # Ряды брокерского контура. Бюджет запросов (`T-202`, `ADR-055`) измерим уже теперь: его
    # считает слой `packages/broker_gateway/budget.py`, и граница «носитель — память одного
    # процесса» названа текстом позиции. Клиента `Tinkoff Invest` в репозитории нет, поэтому
    # обращения, ошибки и RTT мерить нечем. Публикатор остальных рядов — `T-207`.
    MetricCoverage(
        "`tbot_api_requests_total{service,method,kind}`",
        "tbot_api_requests_total",
        "counter",
        "counter",
        ("service", "method", "kind"),
        (),
        METRIC_NO_SOURCE,
        None,
        "нет точки обращения: бюджета запросов (`T-202`, `packages/broker_gateway/budget.py`) для "
        "этого ряда мало — считать надо вызов, а не разрешение, и нужен клиент брокера (`T-201`, "
        "позиция `docs/HANDOFF.md §4` о библиотеке)",
        "T-202",
        "смысл метки `kind` у ряда об обращениях ТЗ не определяет: у `tbot_api_errors_total` "
        "`kind` — восемь значений `REQ-broker-gateway-06`, а у успешного вызова отказа нет; какое "
        "значение просит `§12.2` у ряда обращений — позиция заказчику (`docs/HANDOFF.md §4`), "
        "агент его не подставляет",
    ),
    MetricCoverage(
        "`tbot_api_budget_remaining{service}`",
        "tbot_api_budget_remaining",
        "gauge",
        "gauge",
        ("service",),
        (),
        METRIC_MEASURED,
        "API_BUDGET_REMAINING",
        "пишет бюджетный слой `packages/broker_gateway/budget.py` (`T-202`, `ADR-055`): остаток "
        "бакета выкладывается при каждой попытке разрешения — и при разрешении, и при отказе, — "
        "плюс снимком всего набора через `publish_remaining()`; значение — токены бакета "
        f"({BUDGET_PERCENT_MARK})",
        "T-202",
        "граница статуса названа, а не спрятана: "
        f"{BUDGET_CARRIER_MARK} — так разрешено `REQ-broker-gateway-03` («общий для процессов "
        f"через БД/память»), но {BUDGET_CARRIER_DECISION_MARK}: БД-вариант требует новую таблицу, "
        "то есть ревизию Alembic, а слот `0009` этим срезом не занимался (`ADR-051`); процесса с "
        "обращениями к брокеру в репозитории тоже пока нет (`client.py` — `ADR-054`, позиция "
        "`docs/HANDOFF.md §4`), поэтому `измерено` описывает код и проверку, а не то, что живая "
        "выгрузка `tbot.rusiksoft.ru` уже этот ряд отдаёт; правило §12.4 `API_BUDGET_LOW` ждёт "
        "этот же ряд",
    ),
    MetricCoverage(
        "`tbot_api_errors_total{kind,contour}`",
        "tbot_api_errors_total",
        "counter",
        "counter",
        ("kind", "contour"),
        (),
        METRIC_NO_SOURCE,
        None,
        "классификации ответов брокера (401/403/429/5xx) нет — `T-201`",
        "T-201",
    ),
    MetricCoverage(
        "`tbot_api_latency_seconds{method}`",
        "tbot_api_latency_seconds",
        "histogram (buckets 0.05…5)",
        "histogram",
        ("method",),
        (),
        METRIC_NO_SOURCE,
        None,
        "замеров RTT до брокера нет — `T-201`; границы корзин задаёт ТЗ, их обязан принести "
        "тот же срез, что и счётчик",
        "T-201",
    ),
    MetricCoverage(
        "`tbot_stream_connected{type}`",
        "tbot_stream_connected",
        "gauge (0/1)",
        "gauge",
        ("type",),
        (),
        METRIC_NO_SOURCE,
        None,
        "стримов котировок/портфеля нет — `T-205`",
        "T-205",
        "правило §12.4 `STREAM_DISCONNECTED` ждёт этот же ряд",
    ),
    MetricCoverage(
        "`tbot_stream_reconnects_total{type}`",
        "tbot_stream_reconnects_total",
        "counter",
        "counter",
        ("type",),
        (),
        METRIC_NO_SOURCE,
        None,
        "переподключений считать нечем: reconnect/backoff появится вместе со стримами — `T-205`",
        "T-205",
    ),
    MetricCoverage(
        "`tbot_market_data_lag_ms{uid,interval}`",
        "tbot_market_data_lag_ms",
        "gauge",
        "gauge",
        ("uid", "interval"),
        (),
        METRIC_NO_SOURCE,
        None,
        "свежести данных нет: подписок и догрузки пропусков нет — `T-205`",
        "T-205",
        "правило §12.4 `DATA_STALE` (порог 5000 мс) ждёт этот же ряд",
    ),
    # Ряды риск-гейта, заявок, стратегий и сверки с брокером: расчётного и исполняющего контуров
    # в репозитории нет (вехи M3–M4).
    MetricCoverage(
        "`tbot_risk_denied_total{code}`",
        "tbot_risk_denied_total",
        "counter",
        "counter",
        ("code",),
        (),
        METRIC_NO_SOURCE,
        None,
        "риск-гейта нет, коды R01…R35 не выставлены — `T-303`",
        "T-303",
        "правило §12.4 `RISK_DENIED_BURST` ждёт этот же ряд",
    ),
    MetricCoverage(
        "`tbot_orders_total{state,contour}`",
        "tbot_orders_total",
        "counter",
        "counter",
        ("state", "contour"),
        (),
        METRIC_NO_SOURCE,
        None,
        "исполнителя заявок нет — `T-305`",
        "T-305",
    ),
    MetricCoverage(
        "`tbot_order_unknown_total`",
        "tbot_order_unknown_total",
        "counter",
        "counter",
        (),
        (),
        METRIC_NO_SOURCE,
        None,
        "протокола состояния `unknown` нет — `T-306`",
        "T-306",
        "правило §12.4 `ORDER_UNKNOWN` (§10.3: критический, дублируется) ждёт этот же ряд",
    ),
    MetricCoverage(
        "`tbot_order_roundtrip_seconds{contour}`",
        "tbot_order_roundtrip_seconds",
        "histogram",
        "histogram",
        ("contour",),
        (),
        METRIC_NO_SOURCE,
        None,
        "замеров «намерение → заявка у брокера» нет — `T-305`",
        "T-305",
        "правило §12.4 `EXEC_LATENCY` (p95 > 2 с) ждёт этот же ряд",
    ),
    MetricCoverage(
        "`tbot_strategy_state{strategy}`",
        "tbot_strategy_state",
        "gauge (enum)",
        "gauge",
        ("strategy",),
        (),
        METRIC_NO_SOURCE,
        None,
        "движка стратегий и самого состояния нет — `T-402`",
        "T-402",
    ),
    MetricCoverage(
        "`tbot_position_mismatch_total`",
        "tbot_position_mismatch_total",
        "counter",
        "counter",
        (),
        (),
        METRIC_NO_SOURCE,
        None,
        "сверки портфеля с брокером нет — `T-301`, `T-302`",
        "T-302",
        "правило §12.4 `POSITION_MISMATCH` ждёт этот же ряд",
    ),
    MetricCoverage(
        "`tbot_killswitch_engaged`",
        "tbot_killswitch_engaged",
        "gauge",
        "gauge",
        (),
        (),
        METRIC_NO_SOURCE,
        None,
        "kill-switch трёх уровней не построен — `T-304`",
        "T-304",
    ),
    MetricCoverage(
        "`tbot_notifications_{queued,sent,failed}`",
        "tbot_notifications_queued",
        "counter",
        "counter",
        (),
        (),
        METRIC_NO_SOURCE,
        None,
        "очереди уведомлений (outbox с backoff) нет — `T-408`",
        "T-408",
        "соседнее семейство `tg_last_delivery_age_s` объявлено и значения до M3 не имеет "
        "(`packages/common/metrics.py`) — оно не заменяет эти три ряда",
    ),
    MetricCoverage(
        "`tbot_notifications_{queued,sent,failed}`",
        "tbot_notifications_sent",
        "counter",
        "counter",
        (),
        (),
        METRIC_NO_SOURCE,
        None,
        "доставки сообщений прикладного уровня нет — `T-408`, транспорт — `T-714`",
        "T-408",
    ),
    MetricCoverage(
        "`tbot_notifications_{queued,sent,failed}`",
        "tbot_notifications_failed",
        "counter",
        "counter",
        (),
        (),
        METRIC_NO_SOURCE,
        None,
        "счёта отказов доставки нет: очереди нет — `T-408`, транспорт — `T-714`",
        "T-408",
    ),
    # Веб-контур: закрыто срезом `R2` (`T-701`). Кардинальность метки `route` — из
    # маршрутной таблицы, а не из строки URL: иначе перебор несуществующих адресов раздует
    # множество рядов и сам `/metrics` превратит в источник нагрузки.
    MetricCoverage(
        "`tbot_http_requests_total{route,status}` / `tbot_http_latency_seconds`",
        "tbot_http_requests_total",
        "counter/histogram",
        "counter",
        ("route", "status"),
        (),
        METRIC_MEASURED,
        "HTTP_REQUESTS_TOTAL",
        "пишет `apps/web/http_metrics.py` (`HttpMetricsMiddleware`): прослойка добавлена "
        "внешнее пользовательских middleware процесса `web`, поэтому в ряд попадают и отказы "
        "CSRF, и ответы лимитов, и редиректы «сессия не подходит»",
        "T-701",
        "метка `route` — путь маршрута из таблицы приложения (`path_template` выбранного "
        "маршрута), а не путь запроса; обращения без маршрута (`404`, редирект по слэшу) "
        "свёрнуты в одно значение `unmatched` — иначе перебор адресов создавал бы новый ряд на "
        "каждый адрес. Ряд живёт ровно пока жив процесс `web`, и это граница позиции",
    ),
    MetricCoverage(
        "`tbot_http_requests_total{route,status}` / `tbot_http_latency_seconds`",
        "tbot_http_latency_seconds",
        "counter/histogram",
        "histogram",
        (),
        (),
        METRIC_MEASURED,
        "HTTP_LATENCY_SECONDS",
        "пишет та же прослойка `apps/web/http_metrics.py`: время от прихода обращения до "
        "последнего сообщения ответа",
        "T-701",
        "границ корзин ТЗ не задаёт; срез взял ту же сетку 0.05…5, что у "
        "`tbot_api_latency_seconds`, чтобы две гистограммы читались с одной шкалы, а потолок 5 с "
        "накрывал порог p95 > 2 с из правила `§12.4`. Прослойка — чистый ASGI, не "
        "`BaseHTTPMiddleware`: иначе измеренное время включило бы надбавку на прогон тела ответа "
        "через канал. Ряд живёт ровно пока жив процесс `web`",
    ),
    # Задачи процесса `jobs` — закрыто первым срезом `T-701`: попытку пишет `run_job`, успех —
    # дополнительно в момент последнего успеха.
    MetricCoverage(
        "`tbot_job_runs_total{job,state}` / `tbot_job_last_success_timestamp`",
        "tbot_job_runs_total",
        "counter/gauge",
        "counter",
        ("job", "state"),
        (),
        METRIC_MEASURED,
        "JOB_RUNS",
        "пишет `apps/jobs/main.py` (`run_job`): по одной попытке на прогон исполнителя, состояния "
        "`ok` и `failed` разделены",
        "T-701",
        "провал не увеличивает `ok` — иначе падающая задача выглядела бы выполненной",
    ),
    MetricCoverage(
        "`tbot_job_runs_total{job,state}` / `tbot_job_last_success_timestamp`",
        "tbot_job_last_success_timestamp",
        "counter/gauge",
        "gauge",
        (),
        ("job",),
        METRIC_MEASURED,
        "JOB_LAST_SUCCESS_TS",
        "пишет `apps/jobs/main.py` (`run_job`) только при успехе; значение — настенные секунды "
        "эпохи (`packages/common/clock.py`)",
        "T-701",
        "метка `job` сверх ТЗ нужна, чтобы просрочка считалась по каждой задаче отдельно: "
        "правило §12.4 про «просрочку > 26 ч» иначе накрывалось бы самым свежим прогоном. "
        "До первого успеха ряда нет вовсе — правило обязано отличать «просрочка» от «ряда нет» "
        "(`absent()`), иначе молчаливый пропуск задания выглядел бы благополучием",
    ),
    MetricCoverage(
        "`tbot_db_size_bytes{table}` / `tbot_disk_free_bytes`",
        "tbot_db_size_bytes",
        "gauge",
        "gauge",
        ("table",),
        (),
        METRIC_MEASURED,
        "DB_SIZE_BYTES",
        "пишет `apps/jobs/integrity.py` (`publish_db_sizes`) в ежедневной `integrity-check` "
        "процесса `jobs`; источник — каталог базы (`pg_total_relation_size` по "
        "`pg_partition_tree`), а не перечень имён из конфига",
        "T-701",
        "частей партиционированных таблиц в схеме сейчас нет (`TZ` §4.4 обещает их для "
        "рыночных данных); запрос сворачивает их в родителя заранее, чтобы "
        "появление партиций не раздуло метку `table` и не добавил рядов нулевого размера. "
        "Замер идёт ролью приложения `tbot_app` (под ней ходит процесс `jobs`, `ADR-006` "
        "п. 4) в том же "
        "снимке, что и разбор цепочки; отдельной роли наблюдения ряд не заводится (`ADR-006` п. 5 "
        "не оставляет свободных имён под новую модель прав без нового ADR). Ряд появляется в "
        "выгрузке `jobs` только в сутки прогона `integrity-check`, а при отказе чтения каталога "
        "не появляется вовсе: отсутствие ряда и ряд со значением 0 — разные утверждения",
    ),
    MetricCoverage(
        "`tbot_db_size_bytes{table}` / `tbot_disk_free_bytes`",
        "tbot_disk_free_bytes",
        "gauge",
        "gauge",
        (),
        ("app",),
        METRIC_MEASURED,
        "DISK_FREE_BYTES",
        "пишет `apps/jobs/integrity.py` (`publish_disk_usage`) в ежедневной `integrity-check`",
        "T-109",
        "правило §12.4 выражено процентами, поэтому рядом заведена ёмкость "
        "(`tbot_disk_total_bytes`): долю считает Prometheus из пары рядов",
    ),
    MetricCoverage(
        "`tbot_build_info{version,commit,contour}`",
        "tbot_build_info",
        "gauge=1",
        "gauge",
        ("version", "commit", "contour"),
        ("revision", "build_time"),
        METRIC_MEASURED,
        "BUILD_INFO",
        "ряд есть в выгрузке каждого процесса (`set_build_info` вызывают все четыре процесса, и "
        "каждый называет контур из `settings.contour`); значения `commit`/`revision` и `build_time` "
        "приходят из образа — build-аргументов `TBOT_BUILD_COMMIT` и `TBOT_BUILD_TIME` "
        "(`deploy/Dockerfile`, значения подаёт `.github/workflows/image.yml`), а не из конфига "
        "процесса: процесс не может знать, из какой ревизии он собран",
        "T-701",
        "метки сверены срезом `R2`: `commit` и `contour` из строки ТЗ у ряда появились; `commit` "
        "несёт тот же git SHA, что `revision`, потому что у `Info` псевдонимов имён меток нет и "
        "значение записано дважды, а не переименовано. Прежние `revision` и `build_time` "
        "оставлены намеренно: на них завязаны приёмки `T-007` и записи прогонов (`ADR-039` п. 3 "
        "про отклонения меток), поэтому ряд — надстройка над строкой ТЗ, а не переименование "
        "готового ряда. `contour` — обязательный аргумент: процесс, забывший назвать контур, "
        "обязан упасть при подъёме, а не слить четыре выгрузки в один ряд. Срез `T-720` закрыл "
        "вторую половину позиции: метки были и раньше, а значения отвечали `unknown` (замер "
        "2026-12-03 внутри контейнера, "
        "`docs/acceptance/t-717-rollback-rto-and-deploy.md` §7). Имена build-аргументов держит "
        "одна программа `packages/common/build_stamp.py`, а значение сверяется с хэшем прогона "
        "job'ом `compose-smoke` (`ADR-042`). Сборка без штампа (ручная, локальный стенд, образ "
        "до `T-720`) обязана оставаться на `unknown`: значение не выводится из даты файла, "
        "`mtime` слоя или времени запуска процесса. `version` остаётся плейсхолдером `0.0.0` из "
        "`pyproject.toml` — релизных тегов и версионированного выпуска у проекта нет, и это "
        "названная граница ряда, а не молчаливая недоделка",
    ),
)

# ─────────────────────────────── §12.4: 13 правил алертов ────────────────────────────────
_ALERTS_WITHOUT_CARRIER = (
    "оценивающего правила нет, а доставку продуктовых кодов `§10.3` ждёт канал `tgbot` "
    "(`T-714`): отказ job'а CI — это письмо подписчику (`ADR-037`), и оно коды `§10.3` не "
    "переносит; оценок вне боевого контура это не касается — там носитель принят "
    "(`ADR-036`, `ALERT_CARRIER_DECISION`)"
)

#: Чем объясняют позиции, у которых ряд измеряется, а правила на принятом носителе ещё нет.
_ALERTS_PENDING_RULE = (
    "решение заказчика 2026-12-02 (ask bb2c5daa-ead0-48c0-aa19-7c80cbba1de8, выбор "
    "`actions_gate`): ряд измеряется, а оценивающего job'а CI ещё не заводили "
    "(`ADR-039`, поправка 1)"
)


ALERT_COVERAGE: tuple[AlertCoverage, ...] = (
    AlertCoverage(
        "`tbot_stream_connected==0`",
        "60 с",
        "`STREAM_DISCONNECTED`",
        CODE_SOURCE_PUSH,
        ALERT_NO_SOURCE,
        _ALERTS_WITHOUT_CARRIER,
        None,
        "T-205",
        "ряда нет (`tbot_stream_connected` — `нет источника`), правила нет",
    ),
    AlertCoverage(
        "`tbot_market_data_lag_ms > 5000`",
        "60 с",
        "`DATA_STALE`",
        CODE_SOURCE_ALERT_ONLY,
        ALERT_NO_SOURCE,
        _ALERTS_WITHOUT_CARRIER,
        None,
        "T-205",
        "ряда свежести данных нет — `T-205`",
        "кода `DATA_STALE` в замкнутом списке оповещений `TZ` §10.3 нет: его называет только "
        "таблица алертов §12.4, а §10.3 — закрытый перечень, который правит заказчик; порога "
        "свежести `R05`, на который ссылается §12.2, в перечне отказов §6 тоже нет; решение "
        "заказчика 2026-12-02 (ask bb2c5daa-ead0-48c0-aa19-7c80cbba1de8, выбор system_code): "
        "событие доставляется существующим кодом `SYSTEM`, замкнутый список оповещений `§10.3` "
        "заказчик не менял, то есть расхождение двух таблиц техзадания остаётся фактом "
        "техзадания; канала доставки продуктовых кодов выбор кода не создаёт — он ждёт `tgbot` "
        "(T-714)",
    ),
    AlertCoverage(
        '`tbot_api_errors_total{kind="auth"} > 0`',
        "мгновенно",
        "`TOKEN_INVALID`",
        CODE_SOURCE_PUSH,
        ALERT_NO_SOURCE,
        _ALERTS_WITHOUT_CARRIER,
        None,
        "T-201",
        "счёта ошибок брокера нет — `T-201`; истечение срока токена при этом измеряется "
        "иное: напоминания 14/7/3 дня относятся к `T-108`, и это не метрика §12.2",
    ),
    AlertCoverage(
        "`tbot_api_budget_remaining < 10%`",
        "5 мин",
        "`API_BUDGET_LOW`",
        CODE_SOURCE_ALERT_ONLY,
        ALERT_PENDING_RULE,
        _ALERTS_PENDING_RULE,
        None,
        "T-202",
        "ряд заведён и заполняется бюджетным слоем (`tbot_api_budget_remaining` — `измерено`, "
        "`ADR-055`), а оценивающего правила на принятом носителе ещё нет; правило обязано знать "
        f"вместимость бакета, потому что {BUDGET_PERCENT_MARK}: процент считается от "
        "`allowance_per_minute`, а это константа кода, а не второй ряд таблицы §12.2",
        "кода `API_BUDGET_LOW` в замкнутом списке оповещений `TZ` §10.3 нет: таблицей алертов "
        "он назван, а как он доставляется — решение заказчика (список §10.3 закрыт); решение "
        "заказчика 2026-12-02 (ask bb2c5daa-ead0-48c0-aa19-7c80cbba1de8, выбор system_code): "
        "событие доставляется существующим кодом `SYSTEM`, замкнутый список оповещений `§10.3` "
        "заказчик не менял, то есть расхождение двух таблиц техзадания остаётся фактом "
        "техзадания; канала доставки продуктовых кодов выбор кода не создаёт — он ждёт `tgbot` "
        "(T-714); "
        + CARRIER_DECISION_MARK
        + ": носитель оценок принят (job'ы CI), но оценивающего правила по этому ряду ещё не "
        "заводили; граница окна: порог «< 10 %» держится пять минут, а "
        "ежедневным прогоном не измеряется — суточной проверкой позиция не закрывается "
        "(`ADR-039` поправка 1); отдельно названо расхождение формы правила и ряда: "
        f"{BUDGET_PERCENT_MARK}, сравнение требует `allowance_per_minute` из "
        "`packages/broker_gateway/budget.py`, второго ряда-вместимости таблицы §12.2 не заводят "
        "(`ADR-055`)",
    ),
    AlertCoverage(
        "`tbot_order_unknown_total` прирост > 0",
        "мгновенно",
        "`ORDER_UNKNOWN`",
        CODE_SOURCE_PUSH,
        ALERT_NO_SOURCE,
        _ALERTS_WITHOUT_CARRIER,
        None,
        "T-306",
        "протокола `unknown` нет — `T-306`; §10.3 требует критический код с дублированием",
    ),
    AlertCoverage(
        "`tbot_position_mismatch_total` прирост > 0",
        "мгновенно",
        "`POSITION_MISMATCH`",
        CODE_SOURCE_PUSH,
        ALERT_NO_SOURCE,
        _ALERTS_WITHOUT_CARRIER,
        None,
        "T-302",
        "сверки портфеля с брокером нет — `T-302`",
    ),
    AlertCoverage(
        "`tbot_risk_denied_total` прирост > 10/мин",
        "1 мин",
        "`RISK_DENIED_BURST`",
        CODE_SOURCE_PUSH,
        ALERT_NO_SOURCE,
        _ALERTS_WITHOUT_CARRIER,
        None,
        "T-303",
        "отказов риск-гейта считать нечем — `T-303`",
    ),
    AlertCoverage(
        "p95 `tbot_order_roundtrip_seconds > 2`",
        "10 мин",
        "`EXEC_LATENCY`",
        CODE_SOURCE_PUSH,
        ALERT_NO_SOURCE,
        _ALERTS_WITHOUT_CARRIER,
        None,
        "T-305",
        "гистограммы обращения нет — `T-305`; целевое время определено `TZ` §7.7",
    ),
    AlertCoverage(
        "`tbot_disk_free_bytes < 15%` / `< 8%`",
        "15 мин",
        "`SYSTEM` (warn/crit)",
        CODE_SOURCE_PUSH,
        ALERT_PENDING_RULE,
        _ALERTS_PENDING_RULE,
        None,
        "T-701",
        "оба ряда пары есть и пишутся ежедневно (`tbot_disk_free_bytes`, `tbot_disk_total_bytes`); "
        "в боевом контуре порог дополнительно проверяют `integrity-check` и гейт готовности "
        "(`ADR-034`), но правила Prometheus из этих рядов ещё не заведено",
        "два порога (15 % и 8 %) — два правила с разными уровнями: `warn` и `crit`; решение "
        "заказчика 2026-12-02 (ask bb2c5daa-ead0-48c0-aa19-7c80cbba1de8, выбор actions_gate): "
        "граница принята и не прячется: ежедневный прогон job'а CI окно в 15 минут не измеряет, "
        "поэтому суточной проверкой позиция не закрывается — нужен либо замер внутри боевого "
        "контура по образцу ADR-034 с доставкой tgbot (T-714), либо отдельное решение заказчика "
        "об окне",
    ),
    AlertCoverage(
        "`tbot_job_last_success` просрочка > 26 ч",
        "—",
        "`SYSTEM`",
        CODE_SOURCE_PUSH,
        ALERT_PENDING_RULE,
        _ALERTS_PENDING_RULE,
        None,
        "T-701",
        "ряд `tbot_job_last_success_timestamp` заведён первым срезом `T-701` (пишет `jobs`); "
        "правило ждёт носитель, а до первого успеха задачи ряда нет — это отдельный случай, "
        "его обязано различать правило",
        "формулировка §12.4 короче имени ряда — соответствие записано в "
        "`ALERT_METRIC_ALIASES`; решение заказчика 2026-12-02 (ask "
        "bb2c5daa-ead0-48c0-aa19-7c80cbba1de8, выбор actions_gate): та же граница по окну: "
        "правило «просрочка > 26 ч» ежедневным прогоном не измеряется (сам прогон и есть "
        "ежедневный), поэтому суточной проверкой позиция не закрывается",
    ),
    AlertCoverage(
        "отсутствие суточного дайджеста к 20:45 МСК",
        "—",
        "`SYSTEM`",
        CODE_SOURCE_PUSH,
        ALERT_NO_SOURCE,
        "дайджест не строится: `notifications` (правила, outbox, суточный дайджест) — `T-408`; "
        "доставка — `T-714`",
        None,
        "T-408",
        "мерить нечего: ни формирования дайджеста, ни факта доставки. `TZ` §10.3 требует, чтобы "
        "дайджест приходил даже без торговли — это «система жива», и подмена его «процесс жив» "
        "(heartbeat) недопустима",
    ),
    AlertCoverage(
        "расхождение часов (chrony offset > 2 с)",
        "5 мин",
        "`R32/CLOCK_SKEW`",
        CODE_SOURCE_RISK,
        ALERT_NO_SOURCE,
        "метрики расхождения часов нет: `chrony` на ВМ заведён (`T-011`), но значение offset "
        "никуда не публикуется",
        None,
        "T-701",
        "источника нет; возможны два пути — замер внутри `jobs` по образцу `ADR-034` или "
        "экспортёр узла вместе с выбранным носителем",
        "код назван в `TZ` §6 (п. 32 «`R32 CLOCK_SKEW`»), но списка оповещений `TZ` §10.3 он "
        "не содержит: расхождение двух таблиц ТЗ зафиксировано позицией, а не исправлено "
        "в одностороннем порядке (`TZ` правит только заказчик); заказа про код расхождения "
        "часов не было: вопрос был про два кода `§12.4` (`DATA_STALE`, `API_BUDGET_LOW`), "
        "ответа про `R32/CLOCK_SKEW` нет — расхождение списка `§10.3` и таблицы `§12.4` "
        "остаётся; из двух путей, названных позицией, один закрыт выбором носителя: экспортёр "
        "узла вместе с Prometheus в состав не вводится (пересмотр — отдельный ADR), остаётся "
        "замер внутри боевого контура по образцу `ADR-034`",
    ),
    AlertCoverage(
        "срок до истечения сертификата TLS-периметра < 14 суток (проверка раз в сутки)",
        "—",
        "`SYSTEM`",
        CODE_SOURCE_PUSH,
        ALERT_ELSEWHERE,
        "ежедневный job `perimeter-tls` (рукопожатие к публикации и проба доверия) плюс "
        "хозяйский вход гейта готовности; носителем отказа признано письмо Actions "
        "(`ADR-036`, `ADR-037`)",
        "perimeter-tls.yml",
        "T-716",
        "единственная строка §12.4, измеренная сегодня: порог и ярусы срока — "
        "`scripts/ca_policy.py` (`MIN_LEAF_DAYS_LEFT = 14`), уровни решает "
        "`scripts/deploy_policy.py`",
        "живая строка `perimeter_cert` получена на площадке 2026-12-02 "
        "(`docs/acceptance/prod-deploy-gate-rows-and-jobs-adr034.md`); доставка в `tgbot` — "
        "остаток `T-714`",
    ),
)
