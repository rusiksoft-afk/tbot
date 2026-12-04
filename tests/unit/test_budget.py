"""Юниты бюджета запросов к брокеру (`REQ-broker-gateway-03`, `AC-broker-gateway-04`, `ADR-055`).

Числа таблицы `TZ` §3.2 и их прочтение держит `tests/contract/test_budget_limits.py`. Здесь —
поведение бакета: вместимость равна запасу, простой не накапливает сверх вместимости, пополнение
идёт по скорости разрешения, отказ печатается раньше истечения ожидания, `AC-broker-gateway-04`
(счётчик вырос, остаток назван), атомарность списания нитями и границы среза: бюджет не трогает
`ADR-054`, не знает стратегии честной очереди и не выдаёт себя за точку обращения к брокеру.

Окна в пробах — минутные и кратные минуте: лимиты таблицы §3.2 поминутные, а бакет с запасом
держит ровно это окно. В секундном окне вспышка равна вместимости (запасу) — это и есть смысл
запаса, граница названа `ADR-055`.
"""

from __future__ import annotations

import asyncio
import dataclasses
import re
import threading
from pathlib import Path
from typing import cast

import pytest

from packages.broker_gateway import budget
from packages.broker_gateway.budget import (
    IP_LIMIT,
    IP_RECOMMENDATION_PER_SECOND,
    IP_SERVICE_KEY,
    LIMITS,
    RESERVE_PERCENT,
    TABLE_LIMITS,
    BudgetAttempt,
    BudgetExhausted,
    RequestBudget,
)
from packages.broker_gateway.errors import BrokerError
from packages.common import metrics

_LABEL_RE: re.Pattern[str] = re.compile(r'(\w+)="([^"]*)"')
BUDGET_SOURCE: Path = Path(budget.__file__)


def _series(name: str) -> dict[str, float]:
    """Значения ряда по метке `service` из текстовой выгрузки."""
    found: dict[str, float] = {}
    for line in metrics.render().decode("utf-8").splitlines():
        if line.startswith(f"{name}{{"):
            labels = dict(_LABEL_RE.findall(line.split("}", 1)[0] + "}"))
            found[labels.get("service", "")] = float(line.rsplit(" ", 1)[1])
    return found


def _counter(name: str) -> float:
    return _series("tbot_api_budget_exhausted_total").get(name, 0.0)


class FakeClock:
    """Часы пробы: время идёт только по явным шагам и снам бюджета."""

    def __init__(self, start: float = 10_000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def read(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _fresh() -> tuple[RequestBudget, FakeClock]:
    clock = FakeClock()
    return RequestBudget(now=clock.read, sleep=clock.sleep), clock


def _drain(target: RequestBudget, key: str, attempts: int) -> int:
    """Сколько разрешений выдал бакет при подряд идущих попытках (часы стоят)."""
    granted = 0
    for _ in range(attempts):
        if target.try_acquire(key).granted:
            granted += 1
    return granted


def _greedy_grants(
    target: RequestBudget, clock: FakeClock, key: str, horizon: float
) -> list[float]:
    """Моменты разрешений при непрерывном спросе: при отказе часы сдвигаются на названное ожидание."""
    stamps: list[float] = []
    for _ in range(200_000):
        attempt = target.try_acquire(key)
        if attempt.granted:
            stamps.append(clock.now)
            continue
        assert attempt.wait_seconds > 0, f"бакет {key} отказал без ожидания"
        # Шаг не меньше наносекунды: иначе добавка тоньше шага представления часов и набор не сходится.
        clock.now += max(attempt.wait_seconds, 1e-9)
        if clock.now > stamps[0] + horizon:
            break
    else:
        pytest.fail(f"жадный набор для {key} не сошёлся")
    return stamps


def _max_in_window(stamps: list[float], width: float) -> int:
    """Максимум разрешений в любом скользящем окне длиной `width` секунд (правый край исключён)."""
    best = 0
    left = 0
    for right, moment in enumerate(stamps):
        while moment - stamps[left] >= width:
            left += 1
        best = max(best, right - left + 1)
    return best


# ─────────────────────────────── состав и производные числа ───────────────────────────────
def test_бакеты_накрыли_таблицу_и_порог_по_IP() -> None:
    assert len(TABLE_LIMITS) == 16
    assert list(LIMITS) == [item.key for item in TABLE_LIMITS] + [IP_SERVICE_KEY]
    assert LIMITS[IP_SERVICE_KEY] is IP_LIMIT
    with pytest.raises(KeyError):
        _ = LIMITS["нет_такой_строки"]


def test_разрешение_и_вместимость_это_запас_в_двадцать_процентов() -> None:
    for item in LIMITS.values():
        assert item.allowance_per_minute == item.limit_per_minute * (100 - RESERVE_PERCENT) // 100
        assert item.burst_capacity == item.limit_per_minute - item.allowance_per_minute
        assert item.burst_capacity > 0, f"бакет {item.key} остался бы без вместимости"
    post_order = LIMITS["post_order"]
    assert (post_order.limit_per_minute, post_order.allowance_per_minute) == (900, 720)
    assert post_order.burst_capacity == 180
    assert post_order.refill_per_second == pytest.approx(12.0)
    reports = LIMITS["operations_reports"]
    assert (reports.limit_per_minute, reports.allowance_per_minute) == (5, 4)
    assert reports.burst_capacity == 1
    assert LIMITS["instruments_methods"].allowance_per_minute == 12
    assert LIMITS["signals"].burst_capacity == 20


def test_свежий_бакет_заполнен_вместимостью_а_не_лимитом() -> None:
    target, _clock = _fresh()
    for key, item in LIMITS.items():
        assert target.remaining(key) == pytest.approx(item.burst_capacity), key
    target.publish_remaining()
    values = _series("tbot_api_budget_remaining")
    for key, item in LIMITS.items():
        assert values[key] == pytest.approx(item.burst_capacity), key


def test_длительный_простой_не_накапливает_свыше_вместимости() -> None:
    target, clock = _fresh()
    ip_before = target.remaining(IP_SERVICE_KEY)
    assert _drain(target, "market_data", LIMITS["market_data"].burst_capacity) == 120
    clock.now += 3_600.0
    assert target.remaining("market_data") == pytest.approx(LIMITS["market_data"].burst_capacity)
    assert target.remaining(IP_SERVICE_KEY) == pytest.approx(ip_before)
    assert (
        target.remaining("market_data") < LIMITS["market_data"].limit_per_minute
    ), "остаток вырос до табличного лимита: накоплен быть может только запас"


def test_пополнение_идёт_по_скорости_разрешения() -> None:
    target, clock = _fresh()
    item = LIMITS["operations_reports"]
    assert target.try_acquire(item.key).granted
    refused = target.try_acquire(item.key)
    assert not refused.granted
    assert refused.wait_seconds == pytest.approx(1.0 / item.refill_per_second)
    clock.now += refused.wait_seconds * 0.99
    assert not target.try_acquire(
        item.key
    ).granted, "бакет пропустил вызов, не дождавшись целого токена"
    clock.now += 1.0
    assert target.try_acquire(item.key).granted


def test_пополнения_меньше_токена_не_хватает() -> None:
    target, clock = _fresh()
    item = LIMITS["cancel_order"]
    assert _drain(target, item.key, item.burst_capacity) == 60
    clock.now += 0.5 / item.refill_per_second
    attempt = target.try_acquire(item.key)
    assert not attempt.granted, "бакет выдал разрешение за полтокена"
    assert target.remaining(item.key) == pytest.approx(0.5)


# ───────────────── AC-broker-gateway-04: защита окнами таблицы §3.2 ─────────────────
def test_AC_broker_gateway_04_ни_одно_окно_не_просит_больше_табличного_лимита() -> None:
    """Защита бюджетом проверяется по каждой строке: жадный спрос в окнах 60/120/150 с.

    Бакет наполнен запасом, скорость пополнения равна разрешению. Значит в окне в `W` секунд
    проходит не больше `запас + разрешение × W/60`, а это и есть табличный лимит, умноженный на
    `W/60` — окно целое, `mutation_safe` из `ADR-054` к этому числу не причём.
    """
    for item in LIMITS.values():
        target, clock = _fresh()
        stamps = _greedy_grants(target, clock, item.key, horizon=200.0)
        assert stamps, f"бакет {item.key} не выдал ни одного разрешения"
        for width in (60.0, 120.0, 200.0):
            inside = _max_in_window(stamps, width)
            bound = item.limit_per_minute * width / 60.0
            assert inside <= bound + 1e-6, (
                f"бакет {item.key}: в окне {width:.0f} с {inside} разрешений, таблицей §3.2 "
                f"разрешено {bound:.1f}"
            )


def test_AC_broker_gateway_04_минутное_окно_порога_по_IP_целое() -> None:
    target, clock = _fresh()
    stamps = _greedy_grants(target, clock, IP_SERVICE_KEY, horizon=300.0)
    assert _max_in_window(stamps, 60.0) <= IP_LIMIT.limit_per_minute
    assert _max_in_window(stamps, 180.0) <= IP_LIMIT.limit_per_minute * 3


def test_вспышка_равна_запасу_и_может_превысить_мягкую_рекомендацию() -> None:
    """Бакет держит жёсткий порог 1000/мин, а рекомендацию 50/с — нет: выбор назван `ADR-055`.

    Вспышка равна вместимости, то есть запасу (200 вызовов для порога по IP). Именно поэтому
    связывающим числом взят порог, а не рекомендация: удерживать рекомендацию бакетом означало бы
    молча заменить прочтение таблицы §3.2.
    """
    target, _clock = _fresh()
    burst = _drain(target, IP_SERVICE_KEY, IP_LIMIT.burst_capacity)
    assert burst == IP_LIMIT.burst_capacity
    assert burst > IP_RECOMMENDATION_PER_SECOND
    assert IP_LIMIT.limit_per_minute < IP_RECOMMENDATION_PER_SECOND * 60


# ─────────────────────────────── отказ и счётчик исчерпания ───────────────────────────────
def test_AC_broker_gateway_04_счётчик_вырос_а_остаток_назван() -> None:
    target, _clock = _fresh()
    before = _counter("operations_reports")
    assert target.try_acquire("operations_reports").granted
    assert (
        _counter("operations_reports") == before
    ), "счётчик исчерпания вырос там, где отказа не было"
    with pytest.raises(BudgetExhausted) as caught:
        asyncio.run(target.acquire("operations_reports", max_wait_seconds=0.5))
    assert _counter("operations_reports") == pytest.approx(before + 1)
    refusal = caught.value
    assert refusal.service == "operations_reports"
    assert refusal.blocked_by == "operations_reports"
    assert 0.0 <= refusal.remaining < 1.0
    assert refusal.wait_seconds > 0.0
    assert refusal.ceiling_seconds == 0.5
    assert refusal.cost == 1
    assert refusal.blocked_remaining == pytest.approx(refusal.remaining)
    assert _series("tbot_api_budget_remaining")["operations_reports"] == pytest.approx(
        refusal.remaining
    )
    assert "operations_reports" in str(refusal)


def test_актор_ждёт_и_получает_разрешение_после_пополнения() -> None:
    target, clock = _fresh()
    item = LIMITS["operations_reports"]
    before = _counter(item.key)
    assert target.try_acquire(item.key).granted
    started = clock.now
    attempt = asyncio.run(target.acquire(item.key, max_wait_seconds=20.0))
    assert attempt.granted
    expected_wait = 1.0 / item.refill_per_second
    assert clock.sleeps == [pytest.approx(expected_wait)]
    assert clock.now - started == pytest.approx(expected_wait)
    assert _counter(item.key) == pytest.approx(before + 1), "ожидание не учтено как исчерпание"


def test_актор_отказывается_до_истечения_потолка_ожидания() -> None:
    target, clock = _fresh()
    item = LIMITS["operations_reports"]
    assert target.try_acquire(item.key).granted
    needed = 1.0 / item.refill_per_second
    with pytest.raises(BudgetExhausted) as caught:
        asyncio.run(target.acquire(item.key, max_wait_seconds=needed / 2))
    assert caught.value.ceiling_seconds == pytest.approx(needed / 2)
    assert caught.value.wait_seconds == pytest.approx(needed)
    assert (
        clock.sleeps == []
    ), "актор лег спать на срок дольше края: отказ обязан случиться раньше истечения ожидания"
    assert target.remaining(item.key) < 1.0, "отказ случился после пополнения бакета"


def test_несколько_отказов_учтены_каждый_в_своём_бакете() -> None:
    target, _clock = _fresh()
    sandbox_before = _counter("sandbox")
    users_before = _counter("users")
    other_before = _counter("market_data")
    assert _drain(target, "sandbox", LIMITS["sandbox"].burst_capacity) == 40
    assert _drain(target, "users", LIMITS["users"].burst_capacity) == 20
    assert not target.try_acquire("sandbox").granted
    assert not target.try_acquire("users").granted
    assert _counter("sandbox") - sandbox_before == pytest.approx(1.0)
    assert _counter("users") - users_before == pytest.approx(1.0)
    assert (
        _counter("market_data") == other_before
    ), "счётчик по чужому бакету вырос — отказ обязан называть причину"


def test_бакет_порога_по_IP_блокирует_раньше_сервисного() -> None:
    target, _clock = _fresh()
    assert _drain(target, "market_data", LIMITS["market_data"].burst_capacity) == 120
    assert _drain(target, "post_order", 80) == 80
    assert target.remaining(IP_SERVICE_KEY) == pytest.approx(0.0)
    assert target.remaining("post_order") == pytest.approx(
        LIMITS["post_order"].burst_capacity - 80
    ), "сервисный бакет должен оставаться полным"
    before_ip = _counter(IP_SERVICE_KEY)
    before_service = _counter("post_order")
    attempt = target.try_acquire("post_order")
    assert not attempt.granted
    assert attempt.blocked_by == IP_SERVICE_KEY
    assert attempt.remaining == pytest.approx(
        LIMITS["post_order"].burst_capacity - 80
    ), "сервисный бакет при отказе по порогу IP остаётся полным — это надо называть числом"
    assert attempt.blocked_remaining == pytest.approx(0.0)
    # Событие обязано называть бакет-держатель, а не обратившийся сервис: иначе ряд отвечает
    # «сервис кончился» там, где кончился общий порог, и `API_BUDGET_LOW` показало бы не то.
    assert _counter(IP_SERVICE_KEY) - before_ip == pytest.approx(1.0)
    assert _counter("post_order") == pytest.approx(
        before_service
    ), "отказ по общему порогу IP не должен выглядеть как исчерпание сервисного бакета"
    with pytest.raises(BudgetExhausted) as caught:
        asyncio.run(target.acquire("post_order", max_wait_seconds=0.0))
    assert caught.value.service == "post_order"
    assert caught.value.blocked_by == IP_SERVICE_KEY
    assert caught.value.blocked_remaining == pytest.approx(0.0)
    assert caught.value.log_fields()["budget_blocked_by"] == IP_SERVICE_KEY
    assert _counter(IP_SERVICE_KEY) - before_ip == pytest.approx(2.0)
    assert _counter("post_order") == pytest.approx(
        before_service
    ), "второе событие тоже относится к держателю, а не к сервису"


def test_сервисный_бакет_не_тратит_чужие_сервисные_бакеты() -> None:
    target, _clock = _fresh()
    stop_before = target.remaining("stop_orders")
    get_before = target.remaining("get_stop_orders")
    assert target.try_acquire("get_stop_orders").granted
    assert target.remaining("stop_orders") == pytest.approx(
        stop_before
    ), "у строки методов появился отцовский бакет: иерархию выводят там, где ТЗ её не даёт"
    assert target.remaining("get_stop_orders") == pytest.approx(get_before - 1)
    assert target.try_acquire("stop_orders").granted
    assert target.remaining("get_stop_orders") == pytest.approx(get_before - 1)
    assert target.remaining(IP_SERVICE_KEY) == pytest.approx(
        IP_LIMIT.burst_capacity - 2
    ), "пара «сервисный бакет + порог по IP» не списалась оба бакета"


def test_имя_бакета_за_пределами_таблицы_отказывается() -> None:
    """Опечатка в имени не должна тихо создать новый бакет с неограниченным спросом."""
    target, _clock = _fresh()
    for bad in ("post_orders", "Instruments", ""):
        with pytest.raises(budget.UnknownBudgetServiceError) as caught:
            target.try_acquire(bad)
        assert bad in str(caught.value)
        assert "§3.2" in str(caught.value)
    with pytest.raises(budget.UnknownBudgetServiceError):
        target.remaining("post_orders")


def test_стоимость_вне_диапазона_отклоняется_до_списания() -> None:
    target, _clock = _fresh()
    item = LIMITS["operations_reports"]
    for bad in (0, -1, -2):
        with pytest.raises(budget.BudgetParameterError) as caught:
            target.try_acquire(item.key, cost=bad)
        assert "стоимость" in str(caught.value)
        assert target.remaining(item.key) == pytest.approx(item.burst_capacity)
    with pytest.raises(budget.BudgetParameterError) as caught:
        target.try_acquire(item.key, cost=cast("int", 0.5))
    assert "целым числом" in str(caught.value)
    assert target.remaining(item.key) == pytest.approx(item.burst_capacity)
    with pytest.raises(budget.BudgetParameterError) as caught:
        target.try_acquire(item.key, cost=item.burst_capacity + 1)
    assert "вместим" in str(caught.value)
    assert target.remaining(item.key) == pytest.approx(item.burst_capacity)
    with pytest.raises(budget.UnknownBudgetServiceError):
        target.try_acquire("nope", cost=1)


def test_стоимость_больше_одного_списывается_целиком() -> None:
    target, _clock = _fresh()
    item = LIMITS["sandbox"]
    attempt = target.try_acquire(item.key, cost=10)
    assert attempt.granted
    assert attempt.remaining == pytest.approx(item.burst_capacity - 10)
    assert target.remaining(item.key) == pytest.approx(item.burst_capacity - 10)
    assert target.remaining(IP_SERVICE_KEY) == pytest.approx(IP_LIMIT.burst_capacity - 10)


def test_отрицательный_потолок_ожидания_отклоняется() -> None:
    target, _clock = _fresh()
    item = LIMITS["users"]
    with pytest.raises(budget.BudgetParameterError):
        asyncio.run(target.acquire(item.key, max_wait_seconds=-0.1))
    assert target.remaining(item.key) == pytest.approx(item.burst_capacity)
    with pytest.raises(budget.UnknownBudgetServiceError):
        asyncio.run(target.acquire("nope", max_wait_seconds=1.0))


# ─────────────────────────────── метрика и её форма ───────────────────────────────
def test_снимок_выкладывает_остатки_всех_бакетов() -> None:
    target, _clock = _fresh()
    assert target.try_acquire("signals").granted
    target.publish_remaining()
    values = _series("tbot_api_budget_remaining")
    assert set(values) >= set(LIMITS)
    for key, item in LIMITS.items():
        expected = item.burst_capacity - (1 if key in ("signals", IP_SERVICE_KEY) else 0)
        assert values[key] == pytest.approx(expected), key


def test_ряда_бюджета_объявлены_своими_типами_и_меткой_service() -> None:
    target, _clock = _fresh()
    assert _drain(target, "operations_reports", 1) == 1
    assert not target.try_acquire("operations_reports").granted
    body = metrics.render().decode("utf-8")
    assert "# TYPE tbot_api_budget_remaining gauge" in body
    assert "# TYPE tbot_api_budget_exhausted_total counter" in body
    assert 'tbot_api_budget_remaining{service="operations_reports"}' in body
    assert 'tbot_api_budget_exhausted_total{service="operations_reports"}' in body


def test_поля_вердикта_и_отказа_называют_числа_без_лишнего_материала() -> None:
    target, _clock = _fresh()
    item = LIMITS["replace_order"]
    assert _drain(target, item.key, item.burst_capacity) == 60
    attempt = target.try_acquire(item.key)
    assert isinstance(attempt, BudgetAttempt)
    assert {field.name for field in dataclasses.fields(attempt)} == {
        "service",
        "granted",
        "cost",
        "remaining",
        "wait_seconds",
        "blocked_by",
        "blocked_remaining",
        "limit_per_minute",
        "allowance_per_minute",
        "burst_capacity",
    }
    assert attempt.service == item.key
    assert attempt.blocked_by == item.key
    assert attempt.blocked_remaining == pytest.approx(0.0)
    assert isinstance(attempt.remaining, float)
    assert isinstance(attempt.wait_seconds, float)
    assert attempt.granted is False
    assert len(repr(attempt)) < 500

    with pytest.raises(BudgetExhausted) as caught:
        asyncio.run(target.acquire(item.key, max_wait_seconds=0.0))
    fields = caught.value.log_fields()
    assert set(fields) == {
        "budget_service",
        "budget_blocked_by",
        "budget_cost",
        "budget_wait_seconds",
        "budget_ceiling_seconds",
        "budget_remaining",
        "budget_blocked_remaining",
    }
    assert all(isinstance(value, str | int | float) for value in fields.values())
    assert fields["budget_service"] == item.key
    assert len(str(caught.value)) < 500


# ─────────────────────────────── атомарность и границы ───────────────────────────────
THREADS = 8
ATTEMPTS_PER_THREAD = 40


def test_нити_не_получают_одни_и_те_же_токены() -> None:
    """Списание под замком: суммарное число разрешений равно вместимости бакета.

    Гонку на CPython воспроизвести нельзя (GIL), поэтому проба фиксирует итог при параллельных
    попытках, а факт замка держит контракт `test_учёт_разрешений_атомарен`.
    """
    target, _clock = _fresh()
    item = LIMITS["post_order"]
    before = _counter(item.key)
    barrier = threading.Barrier(THREADS)
    results: list[int] = []
    results_lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        granted = _drain(target, item.key, ATTEMPTS_PER_THREAD)
        with results_lock:
            results.append(granted)

    threads = [threading.Thread(target=worker) for _ in range(THREADS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(results) == item.burst_capacity
    assert target.remaining(item.key) == pytest.approx(0.0)
    refused = THREADS * ATTEMPTS_PER_THREAD - item.burst_capacity
    assert _counter(item.key) - before == pytest.approx(refused)


def test_исчерпание_бюджета_не_отказ_брокера() -> None:
    """Ветвление `ADR-054` не ловит отказ бюджета: классы не в родстве, и `except` не срабатывает.

    Иначе «бюджет исчерпан» выглядел бы ответом брокера, а `mutation_safe` из `ADR-054` решал бы,
    можно ли повторить обращение, которого брокер ещё не видел.
    """
    target, _clock = _fresh()
    assert _drain(target, "operations_reports", 1) == 1
    caught_by_broker_branch = False
    refusal: BudgetExhausted | None = None
    try:
        asyncio.run(target.acquire("operations_reports", max_wait_seconds=0.0))
    except BrokerError:
        caught_by_broker_branch = True
    except BudgetExhausted as error:
        refusal = error
    assert refusal is not None, "бюджет не отказал при пустом бакете"
    assert caught_by_broker_branch is False, "исчерпание бюджета поймано ветвлением отказа брокера"
    assert refusal.service == "operations_reports"


def test_очереди_ожидания_у_бюджета_нет() -> None:
    """Бюджет не обещает очередь: он отказывает по часам, а не по порядку пришедших запросов.

    Честная очередь (`Nothing` в §7.2 п. 8) — стратегия повторной отправки, её заводит срез `R3`
    вместе с ответами брокера. Проба держит отсутствие структуры очереди в модуле.
    """
    text = BUDGET_SOURCE.read_text(encoding="utf-8")
    for marker in ("deque", "heapq", "Queue", "queue", "sort(", "priority"):
        assert marker not in text, f"в модуле появилась структура очереди: {marker!r}"
    target, _clock = _fresh()
    assert _drain(target, "operations_reports", 1) == 1
    first = target.try_acquire("operations_reports")
    second = target.try_acquire("operations_reports")
    assert not first.granted
    assert not second.granted
    assert first.wait_seconds == pytest.approx(second.wait_seconds)


def test_бюджет_не_дергает_брокера_и_не_знает_про_сеть() -> None:
    """Точка обращения — не здесь: модуль бюджета не открывает соединений и не импортирует транспорт.

    Ряд `tbot_api_requests_total` остаётся «нет источника» ровно по этой причине: проба не даёт
    переименовать «разрешение на вызов» в «факт вызова».
    """
    text = BUDGET_SOURCE.read_text(encoding="utf-8")
    sdk = "t" + "_tech"  # имя собрано из частей: `test_no_forbidden_references` следит за путём SDK
    for marker in ("http", "socket", "grpc", "stub", sdk, "Invoke", "GetOperations("):
        assert marker not in text, f"в бюджете появился транспорт или вызов: {marker!r}"
    target, _clock = _fresh()
    attempt = target.try_acquire("users")
    assert isinstance(attempt, BudgetAttempt)
    assert attempt.service == "users"


def test_ожидание_не_раздувает_счётчик_исчерпания() -> None:
    """Цикл ожидания спит ровно до своего слота: одно обращение — одно событие ряда.

    Значение `tbot_api_budget_exhausted_total` не должно зависеть от того, сколько итераций сделал
    цикл ожидания: сон берётся из `wait_seconds`, поэтому повторная проверка после сна завершается
    разрешением и второго события не даёт.
    """
    target, clock = _fresh()
    item = LIMITS["instruments_methods"]
    assert _drain(target, item.key, item.burst_capacity) == item.burst_capacity
    before = _counter(item.key)
    attempt = asyncio.run(target.acquire(item.key, max_wait_seconds=30.0))
    assert attempt.granted, "ожидание до своего слота не завершилось разрешением"
    assert clock.sleeps, "ожидания не было — повторная попытка не покрыта"
    assert _counter(item.key) - before == pytest.approx(1.0)


def test_каждый_отказ_учтён_по_одному_разу() -> None:
    target, _clock = _fresh()
    before = _counter("instruments_methods")
    item = LIMITS["instruments_methods"]
    assert _drain(target, item.key, item.burst_capacity) == 3
    for _ in range(5):
        assert not target.try_acquire(item.key).granted
    assert _counter(item.key) - before == pytest.approx(5.0)
